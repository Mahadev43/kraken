import type { ToolMetadata, ToolCategory } from '@kraken/shared';
import type { ToolRunOutput } from './tools/runners.js';
import type { HistoryEntry, HistoryStoreStatus } from './history.js';
import type {
  SecurityFinding,
  SecurityScoreResult,
  SnapshotSummary,
  SnapshotComparison
} from './intelligence/types.js';

// ANSI colors
export const colors = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  magenta: '\x1b[35m',
  cyan: '\x1b[36m',
  white: '\x1b[37m',
  gray: '\x1b[90m'
};

export function formatSeverityBadge(severity: string): string {
  switch (severity.toLowerCase()) {
    case 'critical':
      return `${colors.red}${colors.bold}[CRITICAL]${colors.reset}`;
    case 'high':
      return `${colors.red}[HIGH]${colors.reset}`;
    case 'medium':
      return `${colors.yellow}[MEDIUM]${colors.reset}`;
    case 'low':
      return `${colors.blue}[LOW]${colors.reset}`;
    case 'info':
    case 'informational':
      return `${colors.gray}[INFO]${colors.reset}`;
    default:
      return `[${severity.toUpperCase()}]`;
  }
}

export function formatBadge(status: string): string {
  switch (status) {
    case 'available':
    case 'success':
      return `${colors.green}[${status.toUpperCase()}]${colors.reset}`;
    case 'missing':
    case 'unavailable':
    case 'failed':
      return `${colors.red}[${status.toUpperCase()}]${colors.reset}`;
    case 'permission_limited':
    case 'permission_error':
      return `${colors.yellow}[PERMISSION LIMITED]${colors.reset}`;
    case 'partial':
      return `${colors.yellow}[PARTIAL]${colors.reset}`;
    case 'timeout':
      return `${colors.yellow}[TIMEOUT]${colors.reset}`;
    case 'cancelled':
      return `${colors.gray}[CANCELLED]${colors.reset}`;
    default:
      return `[${status.toUpperCase()}]`;
  }
}

export function formatToolsList(tools: ToolMetadata[]): string {
  const categories: Record<ToolCategory, ToolMetadata[]> = {
    utility: [],
    network: [],
    system: [],
    firewall: [],
    logs: [],
    audit: [],
    antimalware: [],
    'packet-analysis': []
  };

  for (const tool of tools) {
    const cat = tool.category ?? 'utility';
    if (!categories[cat]) categories[cat] = [];
    categories[cat].push(tool);
  }

  const lines: string[] = [
    `${colors.bold}${colors.cyan}=== Registered Kraken Security Tools ===${colors.reset}`,
    `${colors.gray}Total tools: ${tools.length}${colors.reset}\n`
  ];

  for (const [cat, list] of Object.entries(categories)) {
    if (list.length === 0) continue;
    lines.push(`${colors.bold}${colors.magenta}[${cat.toUpperCase()}]${colors.reset}`);
    for (const tool of list) {
      let statusStr = '';
      if (!tool.installed) {
        statusStr = `${colors.red}[Missing]${colors.reset}`;
      } else if (tool.permissionLimited) {
        statusStr = `${colors.yellow}[Permission Limited]${colors.reset}`;
      } else if (tool.available && tool.usable) {
        statusStr = `${colors.green}[Available]${colors.reset}`;
      } else {
        statusStr = `${colors.red}[Unavailable]${colors.reset}`;
      }

      const approvalBadge = tool.approvalRequired
        ? `${colors.yellow}[Approval Required]${colors.reset}`
        : `${colors.gray}[Auto]${colors.reset}`;

      const versionStr = tool.version ? ` (${tool.version})` : '';
      lines.push(
        `  ${colors.bold}${tool.id.padEnd(16)}${colors.reset} ${statusStr} ${approvalBadge}${colors.dim}${versionStr}${colors.reset}`
      );
      lines.push(`    ${tool.description}`);
      if (tool.statusReason) {
        lines.push(`    ${colors.yellow}Note: ${tool.statusReason}${colors.reset}`);
      }
    }
    lines.push('');
  }

  lines.push(`${colors.dim}Type '<tool-id>' or '<category>' to run or inspect any tool.${colors.reset}`);
  return lines.join('\n');
}

export function formatHistoryTable(
  entries: HistoryEntry[],
  dbStatus?: HistoryStoreStatus | undefined
): string {
  const isDbUnavailable = dbStatus && !dbStatus.available;
  const warningBanner = isDbUnavailable
    ? `${colors.yellow}[Kraken Warning] SQLite history database is unavailable at ${dbStatus.path}${dbStatus.error ? `: ${dbStatus.error}` : ''}.${colors.reset}\n`
    : '';

  if (entries.length === 0) {
    if (isDbUnavailable) {
      return `${warningBanner}${colors.dim}No in-memory execution records found in current session.${colors.reset}`;
    }
    return `${colors.dim}No execution records found in history.${colors.reset}`;
  }

  const header = `${colors.bold}${'ID'.padEnd(5)} ${'TOOL'.padEnd(16)} ${'STATUS'.padEnd(18)} ${'DURATION'.padEnd(10)} ${'STARTED'.padEnd(20)} SUMMARY${colors.reset}`;
  const divider = '-'.repeat(90);

  const rows = entries.map((e) => {
    const id = String(e.id).padEnd(5);
    const tool = e.toolId.padEnd(16);
    const status = formatBadge(e.status).padEnd(28);
    const duration = `${e.durationMs}ms`.padEnd(10);
    const started = e.startedAt.replace('T', ' ').slice(0, 19).padEnd(20);
    const summary = e.summary.length > 50 ? `${e.summary.slice(0, 47)}...` : e.summary;
    return `${id} ${tool} ${status} ${duration} ${started} ${summary}`;
  });

  const sessionNotice = isDbUnavailable
    ? `${colors.dim}(Displaying ${entries.length} temporary in-memory session record(s))${colors.reset}\n`
    : '';

  return `${warningBanner}${sessionNotice}${[header, divider, ...rows].join('\n')}`;
}

export function formatStatus(
  ollama: { status: string; modelAvailable: boolean | null; url: string; model: string },
  db: HistoryStoreStatus,
  toolsSummary: { total: number; available: number; missing: number; permissionLimited: number },
  subnet: string
): string {
  const ollamaBadge =
    ollama.status === 'available'
      ? `${colors.green}ONLINE${colors.reset}`
      : `${colors.red}OFFLINE${colors.reset}`;

  const modelBadge =
    ollama.modelAvailable === true
      ? `${colors.green}Found (${ollama.model})${colors.reset}`
      : ollama.modelAvailable === false
        ? `${colors.yellow}Missing model ${ollama.model}${colors.reset}`
        : `${colors.gray}Not checked${colors.reset}`;

  const dbBadge = db.available
    ? `${colors.green}ONLINE${colors.reset} (${db.count} executions recorded)`
    : `${colors.yellow}IN-MEMORY ONLY${colors.reset}${db.error ? ` [Error: ${db.error}]` : ''}`;

  return [
    `${colors.bold}${colors.cyan}=== Kraken System Status ===${colors.reset}`,
    `  ${colors.bold}Ollama:${colors.reset}           ${ollamaBadge} at ${ollama.url}`,
    `  ${colors.bold}AI Model:${colors.reset}         ${modelBadge}`,
    `  ${colors.bold}SQLite Database:${colors.reset}  ${dbBadge} [${db.path}]`,
    `  ${colors.bold}Approved Subnet:${colors.reset}  ${subnet}`,
    `  ${colors.bold}Tools Summary:${colors.reset}    ${toolsSummary.available}/${toolsSummary.total} ready, ${toolsSummary.permissionLimited} permission-limited, ${toolsSummary.missing} missing`,
    ''
  ].join('\n');
}

export function formatToolResult(res: ToolRunOutput): string {
  const badge = formatBadge(res.status);
  const duration = `${colors.dim}(${res.durationMs}ms)${colors.reset}`;
  const lines: string[] = [`[Kraken] ${res.toolId} ${badge} ${duration}`];

  if (res.summary) {
    lines.push(`Summary: ${res.summary}`);
  }

  if (res.warnings && res.warnings.length > 0) {
    for (const w of res.warnings) {
      lines.push(`${colors.yellow}Warning: ${w}${colors.reset}`);
    }
  }

  if (res.errors && res.errors.length > 0) {
    for (const err of res.errors) {
      lines.push(`${colors.red}Error: ${err}${colors.reset}`);
    }
  }

  if (res.output && res.output.trim() && res.output !== res.summary) {
    lines.push(`\n${colors.dim}--- Output ---${colors.reset}`);
    lines.push(res.output.trim());
  }

  return lines.join('\n');
}

export function formatHelp(topic?: string): string {
  if (topic) {
    const t = topic.toLowerCase().trim();
    switch (t) {
      case 'calculator':
      case 'calc':
        return [
          `${colors.bold}Command: calculator [expression]${colors.reset}`,
          'Safely evaluate arithmetic expressions without shell execution.',
          'Examples:',
          '  calculator 125 * 8 + 40',
          '  calculator (50 + 20) / 2',
          '  calc 2 * 3.14159 * 10'
        ].join('\n');
      case 'nmap':
        return [
          `${colors.bold}Command: nmap <tcp|service|discovery> [target]${colors.reset}`,
          'Run approved Nmap network scans (strictly limited to localhost or RFC1918 private IPv4).',
          'Examples:',
          '  nmap tcp localhost',
          '  nmap tcp 127.0.0.1',
          '  nmap service 192.168.31.1',
          '  nmap discovery'
        ].join('\n');
      case 'network':
        return [
          `${colors.bold}Command: network <discovery|scan|services|ss> [args]${colors.reset}`,
          'Inspect network devices, ports, services, and listening sockets.',
          'Examples:',
          '  network discovery',
          '  network scan 127.0.0.1',
          '  network ss'
        ].join('\n');
      case 'services':
      case 'systemctl':
        return [
          `${colors.bold}Command: services [list|failed|status <service>]${colors.reset}`,
          'Inspect systemd services in read-only mode.',
          'Examples:',
          '  services failed',
          '  services list',
          '  services status sshd'
        ].join('\n');
      case 'firewall':
      case 'ufw':
      case 'nftables':
        return [
          `${colors.bold}Command: firewall [ufw|nftables|status]${colors.reset}`,
          'Inspect firewall rules and status in read-only mode.',
          'Examples:',
          '  firewall',
          '  firewall ufw',
          '  firewall nftables'
        ].join('\n');
      case 'logs':
      case 'journalctl':
        return [
          `${colors.bold}Command: logs [journalctl|auditd] [options]${colors.reset}`,
          'Query system and audit logs safely with bounded limits.',
          'Examples:',
          '  logs',
          '  logs journalctl -n 25 -p err',
          '  logs journalctl -u sshd',
          '  logs auditd'
        ].join('\n');
      case 'security':
      case 'lynis':
      case 'clamav':
      case 'rkhunter':
        return [
          `${colors.bold}Command: security [lynis|clamav|rkhunter] [options]${colors.reset}`,
          'Run security audits, malware scans, or rootkit detection (requires approval).',
          'Examples:',
          '  security lynis quick',
          '  security clamav /tmp',
          '  security rkhunter'
        ].join('\n');
      default:
        break;
    }
  }

  return [
    `${colors.bold}${colors.cyan}=== Kraken CLI Commands ===${colors.reset}`,
    '',
    `  ${colors.bold}help${colors.reset} [command]          Show this help or detailed usage for a command`,
    `  ${colors.bold}tools${colors.reset} [category]        List all implemented security tools and their live availability`,
    `  ${colors.bold}status${colors.reset}                  Display system status, Ollama connection, and DB health`,
    `  ${colors.bold}calculator${colors.reset} <expression> Safely evaluate arithmetic expressions (or 'calc')`,
    `  ${colors.bold}nmap${colors.reset} <tcp|svc|disc> ... Run approved Nmap scans (TCP scan, service, discovery)`,
    `  ${colors.bold}network${colors.reset} <subcommand>   Network discovery, port scans, or socket inspection`,
    `  ${colors.bold}services${colors.reset} [list|failed]  Inspect systemd services and check for failed units`,
    `  ${colors.bold}firewall${colors.reset} [ufw|nftables] Inspect active firewall status and rulesets`,
    `  ${colors.bold}logs${colors.reset} [journalctl]       Inspect bounded system logs (journalctl / auditd)`,
    `  ${colors.bold}security${colors.reset} <tool> ...     Run security auditing (lynis), malware (clamav), or rootkits`,
    `  ${colors.bold}history${colors.reset} [limit]         Display recent tool execution history from SQLite`,
    '',
    `${colors.bold}${colors.green}=== Security Intelligence & Baseline Commands ===${colors.reset}`,
    `  ${colors.bold}security-report${colors.reset}         Run comprehensive security inspection and report`,
    `  ${colors.bold}security-score${colors.reset}          Display security risk score, severity breakdown & rationale`,
    `  ${colors.bold}baseline${colors.reset} [save|show|list] Manage read-only security baseline snapshots`,
    `  ${colors.bold}compare${colors.reset} [baseline|id]   Compare baseline or snapshot against current posture`,
    `  ${colors.bold}findings${colors.reset} [--severity <l>] List structured security findings grounded in evidence`,
    `  ${colors.bold}export${colors.reset} [--format <f>]   Export security report (json, md, html)`,
    '',
    `  ${colors.bold}exit${colors.reset} / ${colors.bold}quit${colors.reset}             Exit the assistant cleanly`,
    '',
    `${colors.bold}${colors.magenta}=== Direct Tool Commands ===${colors.reset}`,
    `  ss, systemctl, ufw, nftables, journalctl, lynis, clamav, auditd, tshark, rkhunter`,
    '',
    `${colors.dim}You can also ask questions or make requests in natural language (e.g. "Check listening sockets").${colors.reset}`,
    `${colors.dim}Sensitive operations (scans, audits) strictly require explicit user approval before running.${colors.reset}`
  ].join('\n');
}

export function formatFindingsTable(findings: SecurityFinding[]): string {
  if (findings.length === 0) {
    return `${colors.green}No security findings identified. All inspected components meet baseline security rules.${colors.reset}`;
  }

  const lines: string[] = [
    `${colors.bold}Security Findings (${findings.length})${colors.reset}`,
    `${colors.dim}──────────────────────────────────────────────────────────────────────────${colors.reset}`
  ];

  for (const f of findings) {
    const badge = formatSeverityBadge(f.severity);
    lines.push(`${badge} ${colors.bold}${f.title}${colors.reset} ${colors.gray}(${f.id})${colors.reset}`);
    lines.push(`  ${colors.dim}Category:${colors.reset} ${f.category}  ${colors.dim}Tool:${colors.reset} ${f.sourceTool}  ${colors.dim}Confidence:${colors.reset} ${f.confidence}`);
    lines.push(`  ${colors.yellow}Rationale:${colors.reset} ${f.severityRationale}`);
    lines.push(`  ${colors.dim}Details:${colors.reset} ${f.description}`);
    if (f.evidence.length > 0) {
      lines.push(`  ${colors.cyan}Evidence:${colors.reset} ${f.evidence[0]}`);
    }
    lines.push(`  ${colors.green}Action:${colors.reset} ${f.recommendedAction}`);
    lines.push('');
  }

  return lines.join('\n');
}

export function formatSecurityScore(scoreResult: SecurityScoreResult): string {
  const lines: string[] = [
    `${colors.bold}${colors.cyan}=== Kraken Security Risk Scorecard ===${colors.reset}`,
    ''
  ];

  if (scoreResult.status === 'insufficient_evidence') {
    lines.push(`${colors.yellow}${colors.bold}Score Status: INSUFFICIENT EVIDENCE (Grade: ${scoreResult.grade})${colors.reset}`);
    lines.push(`${colors.dim}Reason:${colors.reset} ${scoreResult.reason}`);
    lines.push('');
    lines.push(`${colors.gray}${scoreResult.disclaimer}${colors.reset}`);
    return lines.join('\n');
  }

  const scoreColor =
    scoreResult.score! >= 90
      ? colors.green
      : scoreResult.score! >= 70
        ? colors.yellow
        : colors.red;

  lines.push(`  ${colors.bold}Overall Score:${colors.reset} ${scoreColor}${colors.bold}${scoreResult.score} / 100 (Grade: ${scoreResult.grade})${colors.reset}`);
  lines.push(`  ${colors.bold}Posture Status:${colors.reset} ${scoreResult.status.toUpperCase()}`);
  lines.push(`  ${colors.bold}Evaluation:${colors.reset} ${scoreResult.reason}`);
  lines.push('');
  lines.push(`  ${colors.bold}Severity Breakdown:${colors.reset}`);
  lines.push(`    Critical: ${colors.red}${scoreResult.findingsCount.critical}${colors.reset}  High: ${colors.red}${scoreResult.findingsCount.high}${colors.reset}  Medium: ${colors.yellow}${scoreResult.findingsCount.medium}${colors.reset}  Low: ${colors.blue}${scoreResult.findingsCount.low}${colors.reset}  Info: ${scoreResult.findingsCount.info}`);
  lines.push(`    Total Active Findings: ${colors.bold}${scoreResult.findingsCount.total}${colors.reset}`);
  lines.push('');
  lines.push(`  ${colors.dim}${scoreResult.disclaimer}${colors.reset}`);

  return lines.join('\n');
}

export function formatSnapshotList(snapshots: SnapshotSummary[]): string {
  if (snapshots.length === 0) {
    return `${colors.yellow}No security snapshots found in SQLite.${colors.reset} Run 'baseline save' to create one.`;
  }

  const lines: string[] = [
    `${colors.bold}Saved Security Snapshots (${snapshots.length})${colors.reset}`,
    `${colors.dim}ID   Baseline  Created Date         Name                     Sockets  Services  Firewall  Findings${colors.reset}`,
    `${colors.dim}───  ────────  ───────────────────  ───────────────────────  ───────  ────────  ────────  ────────${colors.reset}`
  ];

  for (const s of snapshots) {
    const isBase = s.isBaseline ? `${colors.green}[ACTIVE]${colors.reset}` : '        ';
    const date = s.createdAt.slice(0, 19).replace('T', ' ');
    const name = s.name.slice(0, 23).padEnd(23);
    const fw = s.firewallActive ? `${colors.green}Active${colors.reset}` : `${colors.red}Off${colors.reset}   `;
    lines.push(
      `${s.id.toString().padEnd(4)} ${isBase}  ${date}  ${name}  ${s.socketsCount.toString().padEnd(7)}  ${s.servicesCount.toString().padEnd(8)}  ${fw}   ${s.findingsCount}`
    );
  }

  return lines.join('\n');
}

export function formatComparison(comp: SnapshotComparison): string {
  const lines: string[] = [
    `${colors.bold}${colors.cyan}=== Security Baseline Change Detection ===${colors.reset}`,
    `${colors.dim}Baseline:${colors.reset} ${comp.baselineName} (${comp.baselineDate.slice(0, 10)})`,
    `${colors.dim}Current:${colors.reset}  ${comp.currentName} (${comp.currentDate.slice(0, 10)})`,
    '',
    `Summary: ${comp.summary}`,
    '',
    `Observed Configuration Differences: ${colors.bold}${comp.observedChangesCount}${colors.reset}`,
    `Confirmed Security Risk Changes:    ${comp.confirmedRiskChangesCount > 0 ? colors.red : colors.green}${colors.bold}${comp.confirmedRiskChangesCount}${colors.reset}`,
    ''
  ];

  if (comp.newListeningPorts.length > 0) {
    lines.push(`${colors.yellow}New Listening Sockets (${comp.newListeningPorts.length}):${colors.reset}`);
    for (const p of comp.newListeningPorts) {
      lines.push(`  + ${p.protocol.toUpperCase()}:${p.port} (${p.binding}, process: ${p.process ?? 'unknown'})`);
    }
    lines.push('');
  }

  if (comp.removedListeningPorts.length > 0) {
    lines.push(`${colors.gray}Removed Listening Sockets (${comp.removedListeningPorts.length}):${colors.reset}`);
    for (const p of comp.removedListeningPorts) {
      lines.push(`  - ${p.protocol.toUpperCase()}:${p.port} (${p.binding})`);
    }
    lines.push('');
  }

  if (comp.serviceChanges.length > 0) {
    lines.push(`${colors.yellow}Service State Changes (${comp.serviceChanges.length}):${colors.reset}`);
    for (const s of comp.serviceChanges) {
      lines.push(`  * ${s.name}: ${s.changeType} (${s.oldState ?? 'none'} -> ${s.newState ?? 'none'})`);
    }
    lines.push('');
  }

  if (comp.firewallChanges.length > 0) {
    lines.push(`${colors.yellow}Firewall Delta (${comp.firewallChanges.length}):${colors.reset}`);
    for (const fw of comp.firewallChanges) {
      lines.push(`  * [${fw.category}] ${fw.description}`);
    }
    lines.push('');
  }

  if (comp.newFindings.length > 0) {
    lines.push(`${colors.red}${colors.bold}NEW Security Findings (${comp.newFindings.length}):${colors.reset}`);
    for (const nf of comp.newFindings) {
      lines.push(`  + ${formatSeverityBadge(nf.severity)} ${nf.title} (${nf.id})`);
    }
    lines.push('');
  }

  if (comp.resolvedFindings.length > 0) {
    lines.push(`${colors.green}Resolved Security Findings (${comp.resolvedFindings.length}):${colors.reset}`);
    for (const rf of comp.resolvedFindings) {
      lines.push(`  - [RESOLVED] ${rf.title} (${rf.id})`);
    }
    lines.push('');
  }

  return lines.join('\n');
}
