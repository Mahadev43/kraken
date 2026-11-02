import { writeFileSync } from 'node:fs';
import type {
  SystemSnapshot,
  SecurityScoreResult,
  SnapshotComparison,
  ReportExportOptions
} from './types.js';

export interface FullReportData {
  generatedAt: string;
  scope: string;
  snapshot: SystemSnapshot;
  score: SecurityScoreResult;
  comparison?: SnapshotComparison | undefined;
  incompleteChecks: string[];
  limitations: string[];
}

export class ReportGenerator {
  public generateJson(data: FullReportData): string {
    return JSON.stringify(data, null, 2);
  }

  public generateMarkdown(data: FullReportData): string {
    const { snapshot, score, comparison, incompleteChecks, limitations, generatedAt, scope } = data;
    const lines: string[] = [];

    lines.push(`# Kraken Cybersecurity Intelligence Report`);
    lines.push(`**Generated At:** ${generatedAt}`);
    lines.push(`**Scope:** ${scope}`);
    lines.push(`**Target Host:** ${snapshot.metadata.hostname} (${snapshot.metadata.platform} ${snapshot.metadata.release} ${snapshot.metadata.arch})`);
    lines.push('');

    // Executive Summary & Score
    lines.push(`## 1. Executive Summary & Security Score`);
    lines.push('');
    if (score.status === 'insufficient_evidence') {
      lines.push(`> [!WARNING]`);
      lines.push(`> **Security Posture:** INSUFFICIENT EVIDENCE (Grade: ${score.grade})`);
      lines.push(`> ${score.reason}`);
      lines.push(`> *${score.disclaimer}*`);
    } else {
      lines.push(`| Metric | Value |`);
      lines.push(`| :--- | :--- |`);
      lines.push(`| **Overall Security Score** | **${score.score} / 100** |`);
      lines.push(`| **Posture Grade** | **${score.grade}** |`);
      lines.push(`| **Assessment Status** | ${score.status.toUpperCase()} |`);
      lines.push(`| **Evaluation Rationale** | ${score.reason} |`);
      lines.push('');
      lines.push(`*${score.disclaimer}*`);
    }
    lines.push('');

    // Severity Breakdown Table
    lines.push(`### Severity Breakdown`);
    lines.push(`| Critical | High | Medium | Low | Informational | Total Findings |`);
    lines.push(`| :---: | :---: | :---: | :---: | :---: | :---: |`);
    lines.push(`| **${score.findingsCount.critical}** | **${score.findingsCount.high}** | **${score.findingsCount.medium}** | ${score.findingsCount.low} | ${score.findingsCount.info} | **${score.findingsCount.total}** |`);
    lines.push('');

    // Incomplete Checks Notice
    if (incompleteChecks.length > 0) {
      lines.push(`> [!NOTE]`);
      lines.push(`> **Incomplete or Skipped Checks:**`);
      for (const check of incompleteChecks) {
        lines.push(`> - ${check}`);
      }
      lines.push('');
    }

    // Security Findings Section
    lines.push(`## 2. Identified Security Findings`);
    lines.push('');
    if (snapshot.findings.length === 0) {
      lines.push(`*No security weaknesses or policy violations were detected across executed inspection tools.*`);
      lines.push('');
    } else {
      for (const f of snapshot.findings) {
        const severityBadge = f.severity.toUpperCase();
        lines.push(`### [${severityBadge}] ${f.title}`);
        lines.push(`- **Finding ID:** \`${f.id}\``);
        lines.push(`- **Category:** ${f.category} | **Source Tool:** \`${f.sourceTool}\` | **Confidence:** ${f.confidence}`);
        lines.push(`- **Severity Rationale:** ${f.severityRationale}`);
        lines.push(`- **Description:** ${f.description}`);
        if (f.evidence.length > 0) {
          lines.push(`- **Tool Evidence:**`);
          for (const ev of f.evidence) {
            lines.push(`  - \`${ev}\``);
          }
        }
        lines.push(`- **Recommended Defensive Action:** ${f.recommendedAction}`);
        lines.push('');
      }
    }

    // Baseline & Change Detection Diff
    if (comparison) {
      lines.push(`## 3. Baseline Change Detection`);
      lines.push(`*Compared with baseline:* **${comparison.baselineName}** (${comparison.baselineDate.slice(0, 19)})`);
      lines.push(`- **Observed Configuration Changes:** ${comparison.observedChangesCount}`);
      lines.push(`- **Confirmed Risk Changes:** ${comparison.confirmedRiskChangesCount}`);
      lines.push(`- **Summary:** ${comparison.summary}`);
      lines.push('');

      if (comparison.newListeningPorts.length > 0) {
        lines.push(`#### New Listening Sockets:`);
        for (const p of comparison.newListeningPorts) {
          lines.push(`- \`${p.protocol.toUpperCase()}:${p.port}\` (${p.binding}, process: \`${p.process ?? 'unknown'}\`)`);
        }
        lines.push('');
      }

      if (comparison.newFindings.length > 0) {
        lines.push(`#### New Security Findings (since baseline):`);
        for (const nf of comparison.newFindings) {
          lines.push(`- **[${nf.severity.toUpperCase()}]** ${nf.title} (\`${nf.id}\`)`);
        }
        lines.push('');
      }

      if (comparison.resolvedFindings.length > 0) {
        lines.push(`#### Resolved Findings:`);
        for (const rf of comparison.resolvedFindings) {
          lines.push(`- ~[${rf.severity.toUpperCase()}] ${rf.title}~ (\`${rf.id}\`)`);
        }
        lines.push('');
      }
    }

    // System Environment & Tool State
    lines.push(`## 4. System Environment & Inspection Scope`);
    lines.push(`| Component | Status / Details |`);
    lines.push(`| :--- | :--- |`);
    lines.push(`| Host Firewall | ${snapshot.firewall.active ? `ACTIVE (${snapshot.firewall.manager})` : 'INACTIVE'} |`);
    lines.push(`| Open Firewall Ports | ${snapshot.firewall.openPorts?.join(', ') || 'None specified'} |`);
    lines.push(`| Open Firewall Services | ${snapshot.firewall.openServices?.join(', ') || 'None specified'} |`);
    lines.push(`| Listening Sockets | ${snapshot.sockets.length} active sockets |`);
    lines.push(`| Systemd Services | ${snapshot.services.length} loaded units |`);
    lines.push(`| ClamAV Database | ${snapshot.clamavDatabase.present ? 'Present' : 'MISSING / UNAVAILABLE'} |`);
    lines.push('');

    // Limitations Section
    lines.push(`## 5. Assessment Limitations & Disclaimers`);
    lines.push('');
    for (const lim of limitations) {
      lines.push(`- ${lim}`);
    }
    lines.push('');

    return lines.join('\n');
  }

  public generateHtml(data: FullReportData): string {
    const { snapshot, score, comparison, incompleteChecks, limitations, generatedAt, scope } = data;

    const severityColors: Record<string, string> = {
      critical: '#ef4444',
      high: '#f97316',
      medium: '#eab308',
      low: '#3b82f6',
      info: '#6b7280'
    };

    const gradeColor =
      score.grade === 'A'
        ? '#10b981'
        : score.grade === 'B'
          ? '#3b82f6'
          : score.grade === 'C'
            ? '#eab308'
            : score.grade === 'D'
              ? '#f97316'
              : score.grade === 'F'
                ? '#ef4444'
                : '#6b7280';

    const findingsHtml = snapshot.findings.map((f) => {
      const color = severityColors[f.severity] ?? '#6b7280';
      const evidenceList = f.evidence.map((e) => `<code>${escapeHtml(e)}</code>`).join('<br>');
      return `
      <div class="card finding-card" style="border-left: 5px solid ${color};">
        <div class="finding-header">
          <span class="badge" style="background: ${color}; color: #fff;">${f.severity.toUpperCase()}</span>
          <span class="finding-id">${escapeHtml(f.id)}</span>
          <span class="finding-meta">${escapeHtml(f.category)} &bull; ${escapeHtml(f.sourceTool)} &bull; ${escapeHtml(f.confidence)}</span>
        </div>
        <h3 class="finding-title">${escapeHtml(f.title)}</h3>
        <p class="finding-desc">${escapeHtml(f.description)}</p>
        <div class="finding-rationale"><strong>Severity Rationale:</strong> ${escapeHtml(f.severityRationale)}</div>
        ${f.evidence.length > 0 ? `<div class="finding-evidence"><strong>Tool Evidence:</strong><br>${evidenceList}</div>` : ''}
        <div class="finding-action"><strong>Recommended Action:</strong> ${escapeHtml(f.recommendedAction)}</div>
      </div>
      `;
    }).join('\n');

    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Kraken Security Intelligence Report - ${escapeHtml(snapshot.metadata.hostname)}</title>
  <style>
    :root {
      --bg: #0f172a;
      --card-bg: #1e293b;
      --text: #f8fafc;
      --text-muted: #94a3b8;
      --border: #334155;
    }
    body {
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.6;
      margin: 0;
      padding: 30px 20px;
    }
    .container {
      max-width: 1000px;
      margin: 0 auto;
    }
    header {
      border-bottom: 1px solid var(--border);
      padding-bottom: 20px;
      margin-bottom: 30px;
    }
    h1 { margin: 0 0 10px 0; color: #38bdf8; }
    .header-meta { color: var(--text-muted); font-size: 0.95rem; }
    .card {
      background: var(--card-bg);
      border-radius: 8px;
      padding: 20px;
      margin-bottom: 24px;
      border: 1px solid var(--border);
    }
    .score-banner {
      display: flex;
      align-items: center;
      gap: 30px;
      flex-wrap: wrap;
    }
    .score-circle {
      width: 100px;
      height: 100px;
      border-radius: 50%;
      border: 6px solid ${gradeColor};
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      font-weight: bold;
    }
    .score-val { font-size: 1.8rem; line-height: 1; color: ${gradeColor}; }
    .score-grade { font-size: 0.9rem; color: var(--text-muted); }
    .score-details { flex: 1; }
    .score-breakdown {
      display: flex;
      gap: 15px;
      margin-top: 15px;
      flex-wrap: wrap;
    }
    .breakdown-pill {
      background: rgba(255,255,255,0.05);
      padding: 6px 14px;
      border-radius: 20px;
      font-size: 0.85rem;
      border: 1px solid var(--border);
    }
    .badge {
      display: inline-block;
      padding: 3px 8px;
      border-radius: 4px;
      font-size: 0.75rem;
      font-weight: bold;
      letter-spacing: 0.5px;
    }
    .finding-header {
      display: flex;
      align-items: center;
      gap: 12px;
      margin-bottom: 10px;
      font-size: 0.85rem;
    }
    .finding-id { font-family: monospace; color: #38bdf8; font-weight: bold; }
    .finding-meta { color: var(--text-muted); margin-left: auto; }
    .finding-title { margin: 0 0 10px 0; font-size: 1.15rem; }
    .finding-desc { margin: 0 0 10px 0; color: #e2e8f0; }
    .finding-rationale, .finding-action, .finding-evidence {
      background: rgba(0,0,0,0.2);
      padding: 10px 14px;
      border-radius: 6px;
      font-size: 0.9rem;
      margin-top: 8px;
    }
    .finding-action { border-left: 3px solid #10b981; }
    .finding-evidence { font-family: monospace; font-size: 0.8rem; color: #cbd5e1; }
    table {
      width: 100%;
      border-collapse: collapse;
      margin-top: 10px;
    }
    th, td {
      padding: 10px 14px;
      text-align: left;
      border-bottom: 1px solid var(--border);
    }
    th { background: rgba(0,0,0,0.2); color: var(--text-muted); font-size: 0.85rem; }
    .alert-box {
      background: rgba(234, 179, 8, 0.1);
      border: 1px solid rgba(234, 179, 8, 0.3);
      border-radius: 6px;
      padding: 12px 16px;
      margin-bottom: 20px;
      color: #fef08a;
    }
    @media print {
      body { background: #fff; color: #000; }
      .card { border: 1px solid #ccc; background: #fff; color: #000; }
    }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>Kraken Cybersecurity Intelligence Report</h1>
      <div class="header-meta">
        <strong>Host:</strong> ${escapeHtml(snapshot.metadata.hostname)} &bull;
        <strong>Generated:</strong> ${escapeHtml(generatedAt)} &bull;
        <strong>Scope:</strong> ${escapeHtml(scope)}
      </div>
    </header>

    <div class="card">
      <div class="score-banner">
        <div class="score-circle">
          <span class="score-val">${score.score !== null ? score.score : '?'}</span>
          <span class="score-grade">${escapeHtml(score.grade)}</span>
        </div>
        <div class="score-details">
          <h2>Security Posture: ${escapeHtml(score.status.toUpperCase())}</h2>
          <p>${escapeHtml(score.reason)}</p>
          <div class="score-breakdown">
            <span class="breakdown-pill">Critical: <strong style="color: #ef4444;">${score.findingsCount.critical}</strong></span>
            <span class="breakdown-pill">High: <strong style="color: #f97316;">${score.findingsCount.high}</strong></span>
            <span class="breakdown-pill">Medium: <strong style="color: #eab308;">${score.findingsCount.medium}</strong></span>
            <span class="breakdown-pill">Low: <strong style="color: #3b82f6;">${score.findingsCount.low}</strong></span>
            <span class="breakdown-pill">Total: <strong>${score.findingsCount.total}</strong></span>
          </div>
        </div>
      </div>
    </div>

    ${incompleteChecks.length > 0 ? `
    <div class="alert-box">
      <strong>Incomplete or Skipped Checks:</strong>
      <ul>
        ${incompleteChecks.map((c) => `<li>${escapeHtml(c)}</li>`).join('')}
      </ul>
    </div>` : ''}

    <h2>Security Findings (${snapshot.findings.length})</h2>
    ${findingsHtml || '<p><em>No security weaknesses or policy violations detected.</em></p>'}

    ${comparison ? `
    <h2>Baseline Change Detection</h2>
    <div class="card">
      <p><strong>Baseline:</strong> ${escapeHtml(comparison.baselineName)} &bull; <strong>Observed Changes:</strong> ${comparison.observedChangesCount} &bull; <strong>Risk Changes:</strong> ${comparison.confirmedRiskChangesCount}</p>
      <p>${escapeHtml(comparison.summary)}</p>
    </div>` : ''}

    <h2>Assessment Limitations & Disclaimers</h2>
    <div class="card">
      <ul>
        ${limitations.map((l) => `<li>${escapeHtml(l)}</li>`).join('')}
      </ul>
    </div>
  </div>
</body>
</html>`;
  }

  public exportReport(data: FullReportData, options: ReportExportOptions): { output: string; savedPath?: string } {
    let content: string;
    const fmt = options.format.toLowerCase();

    if (fmt === 'json') {
      content = this.generateJson(data);
    } else if (fmt === 'html') {
      content = this.generateHtml(data);
    } else {
      content = this.generateMarkdown(data);
    }

    if (options.outputPath) {
      writeFileSync(options.outputPath, content, 'utf8');
      return { output: content, savedPath: options.outputPath };
    }

    return { output: content };
  }
}

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

export const reportGenerator = new ReportGenerator();
