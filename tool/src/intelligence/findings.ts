import type { ToolId } from '@kraken/shared';
import type { ToolRunOutput } from '../tools/runners.js';
import type {
  SecurityFinding,
  FindingSeverity,
  FindingConfidence,
  FindingCategory
} from './types.js';

let findingCounter = 1;

export function resetFindingCounter(): void {
  findingCounter = 1;
}

export function generateFindingId(toolId: ToolId, category: FindingCategory, suffix: string): string {
  const cleanSuffix = suffix.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 24);
  const num = (findingCounter++).toString().padStart(3, '0');
  return `FIND-${toolId.toUpperCase()}-${category.toUpperCase()}-${num}${cleanSuffix ? `-${cleanSuffix}` : ''}`;
}

export class FindingsEngine {
  /**
   * Extract structured, evidence-grounded security findings from a list of tool run outputs.
   * NEVER generates findings without actual tool execution evidence.
   */
  public extractFindings(results: ToolRunOutput[]): SecurityFinding[] {
    const findings: SecurityFinding[] = [];

    for (const res of results) {
      // Skip executions that produced no evidence or were cancelled/not run.
      // If a tool failed or had a permission error, do NOT create findings from error messages alone.
      // (ClamAV is inspected even on partial/timeout specifically to preserve any verified malware detections).
      if (res.status === 'cancelled' || res.status === 'not_run') {
        continue;
      }
      if (res.toolId !== 'clamav' && res.status !== 'success' && res.status !== 'partial') {
        continue;
      }

      switch (res.toolId) {
        case 'clamav':
          this.extractClamavFindings(res, findings);
          break;
        case 'rkhunter':
          this.extractRkhunterFindings(res, findings);
          break;
        case 'lynis':
          this.extractLynisFindings(res, findings);
          break;
        case 'ss':
          this.extractSsFindings(res, findings);
          break;
        case 'ufw':
        case 'nftables':
          this.extractFirewallFindings(res, findings);
          break;
        case 'systemctl':
          this.extractSystemctlFindings(res, findings);
          break;
        case 'auditd':
          this.extractAuditdFindings(res, findings);
          break;
        default:
          break;
      }
    }

    return findings;
  }

  private extractClamavFindings(res: ToolRunOutput, list: SecurityFinding[]): void {
    const output = (res.output || '') + '\n' + (res.evidence.join('\n') || '');
    const now = new Date().toISOString();

    // 1. Detected Malware Infections (CRITICAL) - Preserved from valid partial output even on timeout
    const infectionMatches = output.match(/^[^\n]+:\s+[^\n]+\s+FOUND$/gim);
    if (infectionMatches && infectionMatches.length > 0) {
      const uniqueMatches = Array.from(new Set(infectionMatches.map((m) => m.trim())));
      for (const inf of uniqueMatches) {
        const parts = inf.split(':');
        const filePath = parts[0]?.trim() ?? 'unknown file';
        const signature = parts[1]?.replace(/FOUND$/i, '').trim() ?? 'Malware signature';

        list.push({
          id: generateFindingId('clamav', 'malware', 'infected'),
          title: `Malware Signature Detected: ${signature}`,
          description: `ClamAV detected active malware signature "${signature}" in file "${filePath}".`,
          severity: 'critical',
          severityRationale: 'Known malicious pattern confirmed on local filesystem by ClamAV scanner.',
          category: 'malware',
          evidence: [inf.trim()],
          sourceTool: 'clamav',
          detectedAt: now,
          confidence: 'confirmed',
          recommendedAction: `Isolate and quarantine "${filePath}" immediately. Inspect process activity and verify origin of the binary.`,
          metadata: { filePath, signature }
        });
      }
    }
  }

  private extractRkhunterFindings(res: ToolRunOutput, list: SecurityFinding[]): void {
    const output = (res.output || '') + '\n' + (res.evidence.join('\n') || '');
    const now = new Date().toISOString();

    // 1. Possible Rootkits Detected (CRITICAL)
    const rootkitSuspects = output.split('\n').filter((l) => /\[\s*(?:WARNING|INFECTED)\s*\]/i.test(l) && /rootkit/i.test(l));
    if (rootkitSuspects.length > 0) {
      list.push({
        id: generateFindingId('rkhunter', 'rootkit', 'suspect'),
        title: 'Possible Rootkit Activity Detected by Rkhunter',
        description: 'Rkhunter detected suspected rootkit files or anomalous system behaviors.',
        severity: 'critical',
        severityRationale: 'Rootkits compromise operating system kernel integrity and hide unauthorized access.',
        category: 'rootkit',
        evidence: rootkitSuspects,
        sourceTool: 'rkhunter',
        detectedAt: now,
        confidence: 'high',
        recommendedAction: 'Disconnect host from network immediately. Conduct memory forensics and verify binary checksums against clean installation.'
      });
    }

    // 2. Modified System Files / Warnings (MEDIUM)
    const warningLines = output.split('\n').filter((l) => /Warning:/i.test(l) && !/rootkit/i.test(l));
    if (warningLines.length > 0) {
      list.push({
        id: generateFindingId('rkhunter', 'rootkit', 'file-change'),
        title: 'System Binary / Configuration Discrepancies Detected',
        description: `Rkhunter flagged ${warningLines.length} system warning(s) regarding modified binaries or configuration files.`,
        severity: 'medium',
        severityRationale: 'Unexpected changes to core system files may indicate unauthorized modifications or pending package manager updates.',
        category: 'rootkit',
        evidence: warningLines.slice(0, 5),
        sourceTool: 'rkhunter',
        detectedAt: now,
        confidence: 'medium',
        recommendedAction: 'Verify package integrity using OS package manager (e.g. `rpm -Va` or `debsums`) and update rkhunter hash database with `rkhunter --propupd`.'
      });
    }
  }

  private extractLynisFindings(res: ToolRunOutput, list: SecurityFinding[]): void {
    const output = (res.output || '') + '\n' + (res.evidence.join('\n') || '');
    const now = new Date().toISOString();

    // 1. Hardening Index Score Assessment
    const scoreMatch = output.match(/Hardening index\s*:\s*(\d+)/i);
    if (scoreMatch && scoreMatch[1]) {
      const score = parseInt(scoreMatch[1], 10);
      if (score < 50) {
        list.push({
          id: generateFindingId('lynis', 'audit', 'low-hardening-score'),
          title: `Low System Hardening Score (${score}/100)`,
          description: `Lynis security audit reported a hardening index of ${score}/100, which is below the minimum recommended security baseline.`,
          severity: 'high',
          severityRationale: 'A hardening index below 50 indicates multiple fundamental OS security controls are disabled or unconfigured.',
          category: 'audit',
          evidence: [scoreMatch[0]],
          sourceTool: 'lynis',
          detectedAt: now,
          confidence: 'confirmed',
          recommendedAction: 'Review Lynis suggestions to enable firewall, kernel hardening, filesystem mounting options, and secure authentication settings.',
          metadata: { hardeningScore: score }
        });
      } else if (score < 70) {
        list.push({
          id: generateFindingId('lynis', 'audit', 'moderate-hardening-score'),
          title: `Moderate System Hardening Score (${score}/100)`,
          description: `Lynis security audit reported a hardening index of ${score}/100. Standard recommendation is 70+.`,
          severity: 'medium',
          severityRationale: 'Score between 50 and 69 indicates several recommended defensive measures are absent.',
          category: 'audit',
          evidence: [scoreMatch[0]],
          sourceTool: 'lynis',
          detectedAt: now,
          confidence: 'confirmed',
          recommendedAction: 'Implement recommended Lynis audit suggestions to achieve a hardening score of 70+.',
          metadata: { hardeningScore: score }
        });
      }
    }

    // 2. Specific Lynis Warnings (MEDIUM)
    const warnings = output
      .split('\n')
      .filter((l) => /^\s*!\s+/i.test(l) || /Warning:/i.test(l))
      .map((l) => l.trim());

    if (warnings.length > 0) {
      list.push({
        id: generateFindingId('lynis', 'audit', 'warnings'),
        title: `Lynis Audit Warnings Detected (${warnings.length})`,
        description: `Lynis audit identified ${warnings.length} warning items requiring review.`,
        severity: 'medium',
        severityRationale: 'Lynis warnings highlight specific system configurations that expose the host to elevated risk.',
        category: 'audit',
        evidence: warnings.slice(0, 6),
        sourceTool: 'lynis',
        detectedAt: now,
        confidence: 'high',
        recommendedAction: 'Inspect /var/log/lynis.log for detailed remediation guidance for each warning.'
      });
    }
  }

  private extractSsFindings(res: ToolRunOutput, list: SecurityFinding[]): void {
    const now = new Date().toISOString();

    // Look for SocketRecord evidence in res.evidence
    let records: Array<{
      protocol: string;
      localPort: number;
      localAddress: string;
      bindingScope: string;
      state: string;
      process?: string;
    }> = [];

    for (const ev of res.evidence) {
      try {
        const parsed = JSON.parse(ev);
        if (parsed && Array.isArray(parsed.sockets)) {
          for (const s of parsed.sockets) {
            records.push({
              protocol: s.netid,
              localPort: s.local.port,
              localAddress: s.local.address,
              bindingScope: s.local.scope,
              state: s.state,
              process: s.peer
            });
          }
          break;
        } else if (Array.isArray(parsed) && parsed.length > 0) {
          for (const s of parsed) {
            records.push({
              protocol: s.netid ?? s.protocol ?? 'tcp',
              localPort: s.local?.port ?? s.localPort,
              localAddress: s.local?.address ?? s.localAddress,
              bindingScope: s.local?.scope ?? s.bindingScope,
              state: s.state,
              process: s.peer ?? s.process
            });
          }
          break;
        }
      } catch {
        // Not a JSON socket list
      }
    }

    // Fallback: parse text lines if JSON evidence was not present
    if (records.length === 0 && res.output) {
      const lines = res.output.split('\n');
      for (const line of lines) {
        const m = line.match(/^\s*(tcp|udp)\s+(\S+)\s+\S+\s+\S+\s+(\S+):(\d+)/i);
        if (m) {
          const addr = m[3]!;
          const port = parseInt(m[4]!, 10);
          const isWildcard = addr === '0.0.0.0' || addr === '*' || addr === '::' || addr === '[::]';
          const isLoopback = addr === '127.0.0.1' || addr === '::1' || addr.startsWith('127.');
          records.push({
            protocol: m[1]!.toLowerCase(),
            localPort: port,
            localAddress: addr,
            bindingScope: isLoopback ? 'loopback' : isWildcard ? 'wildcard' : 'interface',
            state: m[2]!
          });
        }
      }
    }

    for (const rec of records) {
      // Only inspect listening sockets
      if (rec.state !== 'LISTEN' && rec.state !== 'UNCONN' && rec.state !== 'listening') {
        continue;
      }

      // Insecure legacy protocols
      const insecurePorts: Record<number, string> = {
        21: 'FTP (unencrypted credentials)',
        23: 'Telnet (plaintext communication)',
        69: 'TFTP (unauthenticated file transfer)',
        513: 'rlogin (unencrypted remote login)',
        514: 'rsh (unencrypted remote shell)'
      };

      if (insecurePorts[rec.localPort]) {
        list.push({
          id: generateFindingId('ss', 'network', `port-${rec.localPort}`),
          title: `Insecure Plaintext Service Listening: Port ${rec.localPort} (${insecurePorts[rec.localPort]})`,
          description: `A known insecure service (${insecurePorts[rec.localPort]}) is listening on port ${rec.localPort} (${rec.localAddress}).`,
          severity: 'high',
          severityRationale: 'Plaintext protocols transmit credentials and data without encryption, allowing network eavesdropping and interception.',
          category: 'network',
          evidence: [`${rec.protocol.toUpperCase()} socket listening on ${rec.localAddress}:${rec.localPort} (${rec.process ?? 'unknown process'})`],
          sourceTool: 'ss',
          detectedAt: now,
          confidence: 'confirmed',
          recommendedAction: `Disable legacy service on port ${rec.localPort} and migrate to encrypted alternatives (e.g., SSH, SFTP).`,
          metadata: { port: rec.localPort, protocol: rec.protocol, address: rec.localAddress }
        });
      } else if (rec.bindingScope === 'wildcard') {
        // Uncorrelated wildcard finding (Correlation Engine will enrich with firewall context)
        list.push({
          id: generateFindingId('ss', 'network', `wildcard-${rec.localPort}`),
          title: `Wildcard Listening Socket: ${rec.protocol.toUpperCase()}:${rec.localPort}`,
          description: `Process "${rec.process ?? 'unknown'}" is listening on all network interfaces (${rec.localAddress}:${rec.localPort}).`,
          severity: 'medium',
          severityRationale: 'Wildcard binding binds to all IP addresses on the host. External exposure depends on host firewall rules.',
          category: 'network',
          evidence: [`Socket ${rec.protocol.toUpperCase()} ${rec.localAddress}:${rec.localPort} (state: ${rec.state}, process: ${rec.process ?? 'unknown'})`],
          sourceTool: 'ss',
          detectedAt: now,
          confidence: 'high',
          recommendedAction: `If this service only requires local access, reconfigure it to bind strictly to 127.0.0.1. Otherwise, verify firewall ingress rules for port ${rec.localPort}.`,
          metadata: { port: rec.localPort, protocol: rec.protocol, address: rec.localAddress, process: rec.process }
        });
      }
    }
  }

  private extractFirewallFindings(res: ToolRunOutput, list: SecurityFinding[]): void {
    if (res.status !== 'success') return;
    const output = (res.output || '') + '\n' + (res.summary || '');
    const now = new Date().toISOString();

    const isConfirmedInactive =
      (/Status:\s*inactive/i.test(output) || /not running/i.test(output) || /dead/i.test(output)) &&
      !/active\s*\(running\)/i.test(output) &&
      !/running/i.test(res.summary);

    if (isConfirmedInactive) {
      list.push({
        id: generateFindingId(res.toolId, 'firewall', 'inactive'),
        title: 'Host Firewall Is Inactive or Not Running',
        description: `The host firewall (${res.toolId}) was verified as inactive. Inbound traffic filtering is not enforced.`,
        severity: 'high',
        severityRationale: 'Without an active packet filtering firewall, all services listening on non-loopback interfaces are directly exposed to incoming network connections.',
        category: 'firewall',
        evidence: [res.summary || res.output || 'Firewall reported inactive'],
        sourceTool: res.toolId,
        detectedAt: now,
        confidence: 'confirmed',
        recommendedAction: 'Enable and activate host firewall (e.g. `systemctl enable --now firewalld` or `ufw enable`).'
      });
    }
  }

  private extractSystemctlFindings(res: ToolRunOutput, list: SecurityFinding[]): void {
    const output = (res.output || '') + '\n' + (res.summary || '');
    const now = new Date().toISOString();

    const failedLines = output
      .split('\n')
      .filter((l) => /failed\s+failed/i.test(l) || /●\s+\S+\.service\s+loaded\s+failed/i.test(l));

    if (failedLines.length > 0) {
      list.push({
        id: generateFindingId('systemctl', 'service', 'failed-units'),
        title: `Failed Systemd Service Units Detected (${failedLines.length})`,
        description: `Detected ${failedLines.length} system service unit(s) in failed state.`,
        severity: 'low',
        severityRationale: 'Failed services may cause degraded system functionality, security logging disruptions, or reflect crash loops.',
        category: 'service',
        evidence: failedLines.slice(0, 5),
        sourceTool: 'systemctl',
        detectedAt: now,
        confidence: 'confirmed',
        recommendedAction: 'Inspect service logs with `journalctl -xeu <service>` to determine the cause of failure and restart failed units.'
      });
    }
  }

  private extractAuditdFindings(res: ToolRunOutput, list: SecurityFinding[]): void {
    const output = (res.output || '') + '\n' + (res.summary || '');
    const now = new Date().toISOString();

    if (/enabled\s+0/i.test(output) || /auditd is not running/i.test(output)) {
      list.push({
        id: generateFindingId('auditd', 'audit', 'disabled'),
        title: 'Linux Audit Subsystem (auditd) Is Disabled',
        description: 'Kernel audit subsystem is currently disabled or auditd daemon is not running.',
        severity: 'medium',
        severityRationale: 'Disabled auditd prevents security telemetry, privileged command tracking, and compliance event logging.',
        category: 'audit',
        evidence: [output.slice(0, 200)],
        sourceTool: 'auditd',
        detectedAt: now,
        confidence: 'confirmed',
        recommendedAction: 'Enable the kernel audit system with `auditctl -e 1` and start the auditd daemon (`systemctl start auditd`).'
      });
    }
  }
}

export const findingsEngine = new FindingsEngine();
