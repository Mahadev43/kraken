import type { ToolId } from '@kraken/shared';
import type { ToolRunOutput } from '../tools/runners.js';
import type {
  SystemSnapshot,
  SecurityFinding,
  SecurityScoreResult,
  SeverityCounts
} from './types.js';

export function calculateSecurityScore(
  findings: SecurityFinding[],
  executedInput: ToolRunOutput[] | ToolId[] | SystemSnapshot
): SecurityScoreResult {
  const counts: SeverityCounts = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    total: findings.length
  };

  for (const f of findings) {
    counts[f.severity]++;
  }

  let executedTools: ToolId[] = [];
  const failedOrIncompleteChecks: Array<{ toolId: string; status: string; detail?: string }> = [];

  if (Array.isArray(executedInput)) {
    if (executedInput.length > 0 && typeof executedInput[0] === 'string') {
      // Explicit ToolId[]
      executedTools = Array.from(new Set(executedInput as ToolId[]));
    } else {
      // ToolRunOutput[]
      const outputs = executedInput as ToolRunOutput[];
      for (const r of outputs) {
        if (r.status === 'success' || r.status === 'partial') {
          if (!executedTools.includes(r.toolId)) {
            executedTools.push(r.toolId);
          }
        } else {
          const rDetail = r.summary || (r.errors.length > 0 ? r.errors[0] : undefined);
          failedOrIncompleteChecks.push({
            toolId: r.toolId,
            status: r.status,
            ...(rDetail !== undefined ? { detail: rDetail } : {})
          });
        }
      }
    }
  } else if (executedInput && typeof executedInput === 'object') {
    const snapshot = executedInput as SystemSnapshot;

    if (snapshot.toolExecutionStatus && snapshot.toolExecutionStatus.length > 0) {
      for (const st of snapshot.toolExecutionStatus) {
        if (st.status === 'success' || st.status === 'partial') {
          if (!executedTools.includes(st.toolId)) {
            executedTools.push(st.toolId);
          }
        } else {
          const stDetail = st.summary || (st.errors && st.errors.length > 0 ? st.errors[0] : undefined);
          failedOrIncompleteChecks.push({
            toolId: st.toolId,
            status: st.status,
            ...(stDetail !== undefined ? { detail: stDetail } : {})
          });
        }
      }
    } else {
      // Fallback for snapshots lacking execution status tracking:
      // Only verify tools where genuine captured evidence or explicit metadata is present.
      // NEVER assume successful execution from empty arrays!
      if (snapshot.sockets && snapshot.sockets.length > 0) {
        executedTools.push('ss');
      }
      if (
        snapshot.firewall &&
        snapshot.firewall.manager !== 'none' &&
        snapshot.firewall.rawSummary !== 'Firewall status not evaluated' &&
        (snapshot.firewall.statusKnown !== false)
      ) {
        executedTools.push(snapshot.firewall.manager === 'firewalld' ? 'ufw' : (snapshot.firewall.manager as ToolId));
      }
      if (snapshot.services && snapshot.services.length > 0) {
        executedTools.push('systemctl');
      }
    }

    // Include source tools from confirmed findings
    for (const f of findings) {
      if (!executedTools.includes(f.sourceTool) && f.confidence !== 'low') {
        executedTools.push(f.sourceTool);
      }
    }
  }

  // Verify essential baseline checks (Network exposure via ss, packet filtering via firewall)
  const missingKeyChecks: string[] = [];

  const hasSs = executedTools.includes('ss');
  if (!hasSs) {
    const ssFail = failedOrIncompleteChecks.find((c) => c.toolId === 'ss');
    missingKeyChecks.push(ssFail ? `ss (${ssFail.status}: ${ssFail.detail ?? 'check did not complete'})` : 'ss');
  }

  const hasFw = executedTools.some((t) => t === 'ufw' || t === 'nftables');
  if (!hasFw) {
    const fwFail = failedOrIncompleteChecks.find((c) => c.toolId === 'ufw' || c.toolId === 'nftables' || c.toolId === 'firewall');
    missingKeyChecks.push(fwFail ? `firewall (${fwFail.status}: ${fwFail.detail ?? 'check did not complete'})` : 'firewall');
  }

  // Insufficient evidence rule:
  // If essential tools did not complete successfully, report UNKNOWN score.
  if (missingKeyChecks.length > 0 || executedTools.length < 2) {
    return {
      score: null,
      grade: 'UNKNOWN',
      status: 'insufficient_evidence',
      reason: `Insufficient inspection evidence. Missing or failed essential checks: ${missingKeyChecks.join('; ') || 'multiple key inspection tools'}.`,
      findingsCount: counts,
      evaluatedTools: executedTools,
      missingKeyTools: missingKeyChecks,
      disclaimer: 'Security score is unknown because essential inspection checks are incomplete or failed. A system cannot be assessed or declared secure without evaluating network exposure and firewall status.'
    };
  }

  // Calculate score starting at 100 with weighted deductions
  let rawScore = 100;
  rawScore -= counts.critical * 35;
  rawScore -= counts.high * 20;
  rawScore -= counts.medium * 10;
  rawScore -= counts.low * 3;

  const score = Math.max(0, Math.min(100, rawScore));

  let grade: 'A' | 'B' | 'C' | 'D' | 'F';
  if (score >= 90) grade = 'A';
  else if (score >= 80) grade = 'B';
  else if (score >= 70) grade = 'C';
  else if (score >= 60) grade = 'D';
  else grade = 'F';

  let reason = '';
  if (counts.critical > 0) {
    reason = `Critical risk detected: ${counts.critical} critical finding(s) require immediate remediation (e.g. malware or rootkit indicators).`;
  } else if (counts.high > 0) {
    reason = `Elevated risk: ${counts.high} high severity finding(s) detected (e.g. exposed plaintext services or inactive firewall).`;
  } else if (counts.medium > 0) {
    reason = `Moderate risk: ${counts.medium} medium severity finding(s) detected (e.g. wildcard socket bindings or audit recommendations).`;
  } else if (counts.low > 0) {
    reason = `Low risk: ${counts.low} low severity finding(s) detected.`;
  } else {
    reason = 'No vulnerabilities or weaknesses detected across executed security inspections.';
  }

  let disclaimer: string;
  if (failedOrIncompleteChecks.length > 0) {
    const list = failedOrIncompleteChecks.map((f) => `${f.toolId} [${f.status}]`).join(', ');
    disclaimer = `Warning: Incomplete inspection evidence. The following checks did not complete successfully: ${list}. Do NOT treat this system as clean or fully verified.`;
  } else if (counts.total === 0) {
    disclaimer = 'Notice: Zero findings detected across the executed tools. This reflects the scope of checks performed and must not be taken as proof that the system is entirely secure or uncompromised.';
  } else {
    disclaimer = 'Score represents local posture evaluated across the indicated tools. Continued monitoring and baseline verification are recommended.';
  }

  return {
    score,
    grade,
    status: 'evaluated',
    reason,
    findingsCount: counts,
    evaluatedTools: executedTools,
    missingKeyTools: [],
    disclaimer
  };
}
