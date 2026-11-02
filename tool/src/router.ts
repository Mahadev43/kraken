import fs from 'node:fs';
import { registry, detectNetworkInterfaces, type ToolMetadata } from '@kraken/shared';
import {
  runCalculator,
  runSs,
  runSystemctl,
  runUfw,
  runNftables,
  runFirewalld,
  runFirewall,
  runJournalctl,
  runLynis,
  runClamav,
  runAuditd,
  runTshark,
  runRkhunter,
  runNmapTcp,
  runNmapService,
  runNmapDiscovery,
  type ExecutionContext,
  type ToolRunOutput
} from './tools/runners.js';
import { detectLocalNetwork, describeApprovedScope, getConfiguredExtraScopes } from './tools/network-scope.js';
import { historyStore } from './history.js';
import {
  formatBadge,
  formatToolsList,
  formatHistoryTable,
  formatStatus,
  formatToolResult,
  formatHelp,
  formatFindingsTable,
  formatSecurityScore,
  formatSnapshotList,
  formatComparison,
  colors
} from './ui.js';
import {
  captureCurrentSnapshot,
  compareSnapshots,
  calculateSecurityScore,
  reportGenerator,
  type FullReportData,
  type SystemSnapshot,
  type SnapshotComparison
} from './intelligence/index.js';

export interface RouteResult {
  handled: boolean;
  output: string;
  exit?: boolean;
  execution?: ToolRunOutput;
}

function buildReportData(snapshot: SystemSnapshot, comparison?: SnapshotComparison): FullReportData {
  const score = calculateSecurityScore(snapshot.findings, snapshot);
  const incompleteChecks: string[] = [];
  for (const tool of snapshot.toolAvailability) {
    if (!tool.installed) {
      incompleteChecks.push(`${tool.toolId}: not installed`);
    } else if (!tool.usable) {
      incompleteChecks.push(`${tool.toolId}: not usable / permission limited`);
    }
  }
  const limitations = [
    'Automated read-only analysis without system modification or invasive scanning.',
    'Offline/local evaluation using host security tools and current system configuration.',
    'Zero detected findings indicates all inspected checks passed, but does not guarantee the absence of undetected vulnerabilities.',
    'Rootkit scans and deep filesystem malware checks require dedicated manual review.'
  ];

  return {
    generatedAt: snapshot.createdAt,
    scope: 'Local System Security Intelligence Assessment',
    snapshot,
    score,
    comparison,
    incompleteChecks,
    limitations
  };
}

const KNOWN_COMMANDS = new Set([
  'help',
  'tools',
  'status',
  'calculator',
  'calc',
  'nmap',
  'network',
  'services',
  'systemctl',
  'firewall',
  'firewalld',
  'ufw',
  'nftables',
  'nft',
  'logs',
  'journalctl',
  'security',
  'lynis',
  'clamav',
  'clamscan',
  'auditd',
  'auditctl',
  'tshark',
  'rkhunter',
  'ss',
  'history',
  'security-report',
  'security-score',
  'baseline',
  'compare',
  'findings',
  'export',
  'exit',
  'quit'
]);

const NATURAL_LANGUAGE_STARTERS = new Set([
  'what',
  'how',
  'why',
  'who',
  'where',
  'when',
  'can',
  'could',
  'would',
  'should',
  'is',
  'are',
  'do',
  'does',
  'did',
  'please',
  'tell',
  'explain',
  'check',
  'find',
  'scan',
  'show',
  'list'
]);

export function isCommand(input: string): boolean {
  const trimmed = input.trim();
  if (!trimmed) return false;

  // Explicit command prefix: '/' or '!'
  if (trimmed.startsWith('/') || trimmed.startsWith('!')) return true;

  const parts = trimmed.split(/\s+/);
  const first = parts[0]?.toLowerCase() ?? '';

  if (KNOWN_COMMANDS.has(first)) return true;

  // If it's a single word with no spaces and not a common question word, it's an unknown command
  if (parts.length === 1 && !trimmed.endsWith('?')) {
    if (!NATURAL_LANGUAGE_STARTERS.has(first)) {
      return true;
    }
  }

  // If it looks like a CLI flag invocation (e.g. `foo --bar` or `--help`)
  if (parts.some((p) => p.startsWith('-'))) {
    return true;
  }

  return false;
}

export async function checkOllamaHealth(endpoint = 'http://127.0.0.1:11434', model = 'qwen2.5:7b') {
  try {
    const res = await fetch(`${endpoint.replace(/\/$/, '')}/api/tags`, {
      signal: AbortSignal.timeout(1800)
    });
    if (!res.ok) return { status: 'unavailable', modelAvailable: null, url: endpoint, model };
    const j = (await res.json()) as { models?: Array<{ name?: string }> };
    const modelAvailable = (j.models ?? []).some((m) => m.name === model || m.name?.startsWith(`${model}:`));
    return { status: 'available', modelAvailable, url: endpoint, model };
  } catch {
    return { status: 'unavailable', modelAvailable: null, url: endpoint, model };
  }
}

export async function routeCommand(
  rawInput: string,
  ctx: ExecutionContext = {}
): Promise<RouteResult> {
  const input = rawInput.trim();
  if (!input) return { handled: true, output: '' };

  // Strip leading slash if user typed '/help' or '/tools'
  const commandLine = input.startsWith('/') || input.startsWith('!') ? input.slice(1).trim() : input;
  const parts = commandLine.split(/\s+/);
  const cmd = parts[0]?.toLowerCase() ?? '';
  const rest = parts.slice(1);
  const restJoined = rest.join(' ');

  // 1. Exit / Quit
  if (cmd === 'exit' || cmd === 'quit') {
    return { handled: true, output: `${colors.cyan}Exiting Kraken. Stay safe!${colors.reset}`, exit: true };
  }

  // 2. Help
  if (cmd === 'help') {
    const subtopic = rest[0];
    return { handled: true, output: formatHelp(subtopic) };
  }

  // 3. Tools
  if (cmd === 'tools') {
    const allMetadata = await registry.getAllMetadata();
    return { handled: true, output: formatToolsList(allMetadata) };
  }

  // 4. Status
  if (cmd === 'status') {
    const ollamaUrl = process.env.OLLAMA_URL ?? 'http://127.0.0.1:11434';
    const ollamaModel = process.env.OLLAMA_MODEL ?? 'qwen2.5:7b';
    const [ollama, metadata] = await Promise.all([
      checkOllamaHealth(ollamaUrl, ollamaModel),
      registry.getAllMetadata()
    ]);

    const db = historyStore.getStatus();
    const toolsSummary = {
      total: metadata.length,
      available: metadata.filter((m) => m.installed && m.available && m.usable && !m.permissionLimited).length,
      missing: metadata.filter((m) => !m.installed).length,
      permissionLimited: metadata.filter((m) => m.permissionLimited).length
    };

    return {
      handled: true,
      output: formatStatus(ollama, db, toolsSummary, describeApprovedScope(detectLocalNetwork(), getConfiguredExtraScopes()))
    };
  }

  // 5. History
  if (cmd === 'history') {
    const limit = rest[0] ? parseInt(rest[0], 10) : 20;
    const dbStatus = historyStore.getStatus();
    const records = historyStore.getHistory(isNaN(limit) ? 20 : limit);
    return { handled: true, output: formatHistoryTable(records, dbStatus) };
  }

  // 6. Calculator / calc
  if (cmd === 'calculator' || cmd === 'calc') {
    if (!restJoined) {
      return {
        handled: true,
        output: `${colors.yellow}Please provide an arithmetic expression. Example: calculator 125 * 8 + 40${colors.reset}`
      };
    }
    const res = await runCalculator({ expression: restJoined }, ctx);
    historyStore.recordExecution(res);
    return { handled: true, output: formatToolResult(res), execution: res };
  }

  // 7. ss (Socket Statistics)
  if (cmd === 'ss') {
    const tcpOnly = rest.includes('-t') || rest.includes('tcp');
    const udpOnly = rest.includes('-u') || rest.includes('udp');
    const isConnected = rest.includes('connections') || rest.includes('connected') || rest.includes('active');
    const isListening = rest.includes('listening') || rest.includes('listen') || rest.includes('-l');
    const allSockets = rest.includes('-a') || rest.includes('all');
    const includeProcess = rest.includes('-p') || rest.includes('process');

    const state = isConnected ? 'connected' : isListening ? 'listening' : allSockets ? 'all' : undefined;

    const res = await runSs(
      {
        tcpOnly,
        udpOnly,
        state,
        listeningOnly: !isConnected && !allSockets,
        includeProcess
      },
      ctx
    );
    historyStore.recordExecution(res);
    return { handled: true, output: formatToolResult(res), execution: res };
  }

  // 8. systemctl / services
  if (cmd === 'systemctl' || cmd === 'services') {
    const sub = rest[0]?.toLowerCase();
    let res: ToolRunOutput;

    if (sub === 'failed') {
      res = await runSystemctl({ mode: 'failed' }, ctx);
    } else if (sub === 'status') {
      const svc = rest[1] ?? 'systemd';
      res = await runSystemctl({ mode: 'status', service: svc }, ctx);
    } else if (sub === 'list' || !sub) {
      res = await runSystemctl({ mode: 'list' }, ctx);
    } else {
      // Treat argument as service name for status
      res = await runSystemctl({ mode: 'status', service: sub }, ctx);
    }

    historyStore.recordExecution(res);
    return { handled: true, output: formatToolResult(res), execution: res };
  }

  // 9. ufw
  if (cmd === 'ufw') {
    const res = await runUfw({}, ctx);
    historyStore.recordExecution(res);
    return { handled: true, output: formatToolResult(res), execution: res };
  }

  // 10. nftables / nft
  if (cmd === 'nftables' || cmd === 'nft') {
    const res = await runNftables({}, ctx);
    historyStore.recordExecution(res);
    return { handled: true, output: formatToolResult(res), execution: res };
  }

  // 11. firewall / firewalld
  if (cmd === 'firewall' || cmd === 'firewalld') {
    const sub = rest[0]?.toLowerCase();
    let res: ToolRunOutput;

    if (sub === 'ufw') {
      res = await runUfw({}, ctx);
    } else if (sub === 'nft' || sub === 'nftables') {
      res = await runNftables({}, ctx);
    } else if (sub === 'firewalld' || cmd === 'firewalld') {
      res = await runFirewalld({}, ctx);
    } else {
      // Auto-detect active firewall manager
      res = await runFirewall({}, ctx);
    }

    historyStore.recordExecution(res);
    return { handled: true, output: formatToolResult(res), execution: res };
  }

  // 12. journalctl / logs
  if (cmd === 'journalctl' || cmd === 'logs') {
    const sub = rest[0]?.toLowerCase();

    if (sub === 'auditd' || sub === 'audit') {
      const res = await runAuditd({}, ctx);
      historyStore.recordExecution(res);
      return { handled: true, output: formatToolResult(res), execution: res };
    }

    let lines = 50;
    let priority: string | undefined;
    let service: string | undefined;

    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if ((arg === '-n' || arg === 'lines') && rest[i + 1]) {
        const parsed = parseInt(rest[i + 1]!, 10);
        if (!isNaN(parsed)) lines = parsed;
        i++;
      } else if ((arg === '-p' || arg === 'priority') && rest[i + 1]) {
        priority = rest[i + 1];
        i++;
      } else if ((arg === '-u' || arg === 'service') && rest[i + 1]) {
        service = rest[i + 1];
        i++;
      }
    }

    // Default 'logs' without args inspects recent warnings/errors
    if (cmd === 'logs' && rest.length === 0) {
      priority = 'err';
      lines = 25;
    }

    const res = await runJournalctl(
      {
        lines,
        ...(priority ? { priority } : {}),
        ...(service ? { service } : {})
      },
      ctx
    );
    historyStore.recordExecution(res);
    return { handled: true, output: formatToolResult(res), execution: res };
  }

  // 13. auditd / auditctl
  if (cmd === 'auditd' || cmd === 'auditctl') {
    // Default: kernel audit status. `auditd service` = unprivileged service state only;
    // `auditd full` = both checks reported separately.
    const sub = rest[0]?.toLowerCase();
    const auditScope = sub === 'service' ? 'service' : sub === 'full' || sub === 'all' ? 'full' : 'kernel';
    const res = await runAuditd({ scope: auditScope }, ctx);
    historyStore.recordExecution(res);
    return { handled: true, output: formatToolResult(res), execution: res };
  }

  // 14. lynis
  if (cmd === 'lynis') {
    const auditMode = rest[0] === 'system' ? 'system' : 'quick';
    const res = await runLynis({ auditMode }, ctx);
    historyStore.recordExecution(res);
    return { handled: true, output: formatToolResult(res), execution: res };
  }

  // 15. clamav / clamscan
  if (cmd === 'clamav' || cmd === 'clamscan') {
    const recursive = rest.includes('-r') || rest.includes('--recursive');
    let timeoutMs: number | undefined;
    const timeoutIdx = rest.findIndex((r) => r === '--timeout' || r === '-t');
    if (timeoutIdx !== -1 && rest[timeoutIdx + 1]) {
      const parsed = parseInt(rest[timeoutIdx + 1]!, 10);
      if (!Number.isNaN(parsed)) timeoutMs = parsed;
    } else {
      const timeoutEq = rest.find((r) => /^--timeout=\d+$/.test(r));
      if (timeoutEq) {
        timeoutMs = parseInt(timeoutEq.split('=')[1]!, 10);
      }
    }
    const scanPath = rest.find(
      (r, idx) =>
        r !== '-r' &&
        r !== '--recursive' &&
        r !== '--timeout' &&
        r !== '-t' &&
        !r.startsWith('--timeout=') &&
        !(timeoutIdx !== -1 && idx === timeoutIdx + 1)
    ) ?? '~';
    const res = await runClamav({ path: scanPath, recursive, timeoutMs }, ctx);
    historyStore.recordExecution(res);
    return { handled: true, output: formatToolResult(res), execution: res };
  }

  // 16. tshark
  if (cmd === 'tshark') {
    const sub = rest[0]?.toLowerCase();
    if (sub === 'interfaces' || sub === 'list-interfaces') {
      const discovery = await detectNetworkInterfaces({
        signal: ctx.signal,
        customEnv: ctx.customEnv
      });
      const lines = [
        `${colors.bold}Network Interfaces Discovery:${colors.reset}`,
        `Default route interface: ${colors.green}${discovery.defaultInterface ?? 'None'}${colors.reset}${discovery.isAmbiguous ? ' (ambiguous)' : ''}`,
        '',
        '| Interface | Type | State | Operational | Default | Description |',
        '| --- | --- | --- | --- | --- | --- |'
      ];
      for (const iface of discovery.interfaces) {
        lines.push(
          `| ${iface.name} | ${iface.type} | ${iface.state} | ${iface.operational ? 'Yes' : 'No'} | ${iface.isDefault ? 'YES' : 'No'} | ${iface.description} |`
        );
      }
      return { handled: true, output: lines.join('\n') };
    }

    let isLive = sub === 'live' || sub === 'capture';
    let durationSeconds = 60;
    let iface: string | undefined;
    let captureFile: string | undefined;

    const remainingArgs = isLive ? rest.slice(1) : rest;
    for (let i = 0; i < remainingArgs.length; i++) {
      const arg = remainingArgs[i]!;
      if ((arg === '-d' || arg === '--duration') && remainingArgs[i + 1]) {
        const d = parseInt(remainingArgs[i + 1]!, 10);
        if (!isNaN(d)) durationSeconds = d;
        i++;
      } else if (arg.startsWith('--duration=')) {
        const d = parseInt(arg.split('=')[1]!, 10);
        if (!isNaN(d)) durationSeconds = d;
      } else if ((arg === '-i' || arg === '--interface') && remainingArgs[i + 1]) {
        iface = remainingArgs[i + 1];
        isLive = true;
        i++;
      } else if (arg.startsWith('--interface=')) {
        iface = arg.split('=')[1];
        isLive = true;
      } else if (!arg.startsWith('-')) {
        if (isLive && !iface && !arg.endsWith('.pcap') && !arg.endsWith('.cap') && isNaN(Number(arg))) {
          iface = arg;
        } else if (isLive && /^\d+$/.test(arg)) {
          durationSeconds = parseInt(arg, 10);
        } else if (!captureFile && (arg.endsWith('.pcap') || arg.endsWith('.cap') || arg.includes('/'))) {
          captureFile = arg;
        } else if (!iface && !captureFile) {
          if (fs.existsSync(arg)) {
            captureFile = arg;
          } else {
            iface = arg;
            isLive = true;
          }
        }
      }
    }

    const tsharkArgs = isLive || !captureFile
      ? { mode: 'live' as const, ...(iface ? { interface: iface } : {}), durationSeconds }
      : { mode: 'offline' as const, captureFile: captureFile ?? '' };

    const res = await runTshark(tsharkArgs, ctx);
    historyStore.recordExecution(res);
    return { handled: true, output: formatToolResult(res), execution: res };
  }

  // 17. rkhunter
  if (cmd === 'rkhunter') {
    const res = await runRkhunter({}, ctx);
    historyStore.recordExecution(res);
    return { handled: true, output: formatToolResult(res), execution: res };
  }

  // 18. security
  if (cmd === 'security') {
    const sub = rest[0]?.toLowerCase();
    if (sub === 'lynis') {
      const res = await runLynis({}, ctx);
      historyStore.recordExecution(res);
      return { handled: true, output: formatToolResult(res), execution: res };
    }
    if (sub === 'clamav') {
      const subRest = rest.slice(1);
      const recursive = subRest.includes('-r') || subRest.includes('--recursive');
      let timeoutMs: number | undefined;
      const timeoutIdx = subRest.findIndex((r) => r === '--timeout' || r === '-t');
      if (timeoutIdx !== -1 && subRest[timeoutIdx + 1]) {
        const parsed = parseInt(subRest[timeoutIdx + 1]!, 10);
        if (!Number.isNaN(parsed)) timeoutMs = parsed;
      } else {
        const timeoutEq = subRest.find((r) => /^--timeout=\d+$/.test(r));
        if (timeoutEq) {
          timeoutMs = parseInt(timeoutEq.split('=')[1]!, 10);
        }
      }
      const scanPath = subRest.find(
        (r, idx) =>
          r !== '-r' &&
          r !== '--recursive' &&
          r !== '--timeout' &&
          r !== '-t' &&
          !r.startsWith('--timeout=') &&
          !(timeoutIdx !== -1 && idx === timeoutIdx + 1)
      ) ?? '~';
      const res = await runClamav({ path: scanPath, recursive, timeoutMs }, ctx);
      historyStore.recordExecution(res);
      return { handled: true, output: formatToolResult(res), execution: res };
    }
    if (sub === 'rkhunter') {
      const res = await runRkhunter({}, ctx);
      historyStore.recordExecution(res);
      return { handled: true, output: formatToolResult(res), execution: res };
    }
    return {
      handled: true,
      output: [
        `${colors.bold}Security Commands:${colors.reset}`,
        '  security lynis       Run Lynis hardening audit (requires approval)',
        '  security clamav <p>  Scan path with ClamAV malware scanner (requires approval)',
        '  security rkhunter    Run Rootkit Hunter diagnostic check (requires approval)'
      ].join('\n')
    };
  }

  // 19. nmap
  if (cmd === 'nmap') {
    const sub = rest[0]?.toLowerCase();
    const target = rest[1] ?? 'localhost';

    if (sub === 'tcp') {
      const res = await runNmapTcp({ target }, ctx);
      historyStore.recordExecution(res);
      return { handled: true, output: formatToolResult(res), execution: res };
    }
    if (sub === 'service' || sub === 'svc') {
      const res = await runNmapService({ target }, ctx);
      historyStore.recordExecution(res);
      return { handled: true, output: formatToolResult(res), execution: res };
    }
    if (sub === 'discovery' || sub === 'disc') {
      const res = await runNmapDiscovery(rest[1] ? { target: rest[1] } : {}, ctx);
      historyStore.recordExecution(res);
      return { handled: true, output: formatToolResult(res), execution: res };
    }

    return {
      handled: true,
      output: [
        `${colors.bold}Nmap Commands (Strictly authorized private IPv4 targets only):${colors.reset}`,
        '  nmap tcp <target>        Scan top 20 TCP ports (e.g. localhost, 127.0.0.1)',
        '  nmap service <target>    Detect service versions on 20 common ports',
        '  nmap discovery [target]  Discover hosts on the detected local network (needs approval; target must be inside it)'
      ].join('\n')
    };
  }

  // 20. network
  if (cmd === 'network') {
    const sub = rest[0]?.toLowerCase();
    if (sub === 'detect' || sub === 'current') {
      const det = detectLocalNetwork();
      if (det.status !== 'detected') {
        return { handled: true, output: `${colors.yellow}No scannable network detected:${colors.reset} ${det.reason}` };
      }
      const n = det.network;
      return {
        handled: true,
        output: [
          `Detected interface: ${n.interface}`,
          `Detected IP: ${n.ip}`,
          `Detected subnet: ${n.subnet}`,
          ...(n.gateway ? [`Default gateway: ${n.gateway}`] : []),
          `Proposed scan range: ${n.scanRange}`,
          ...n.warnings,
          'No scan was run. "network discovery" will ask you to confirm you are authorized to scan this network.'
        ].join('\n')
      };
    }
    if (sub === 'discovery' || sub === 'disc') {
      const res = await runNmapDiscovery(rest[1] ? { target: rest[1] } : {}, ctx);
      historyStore.recordExecution(res);
      return { handled: true, output: formatToolResult(res), execution: res };
    }
    if (sub === 'scan' || sub === 'tcp') {
      const target = rest[1] ?? 'localhost';
      const res = await runNmapTcp({ target }, ctx);
      historyStore.recordExecution(res);
      return { handled: true, output: formatToolResult(res), execution: res };
    }
    if (sub === 'services' || sub === 'svc') {
      const target = rest[1] ?? 'localhost';
      const res = await runNmapService({ target }, ctx);
      historyStore.recordExecution(res);
      return { handled: true, output: formatToolResult(res), execution: res };
    }
    if (sub === 'connections' || sub === 'active') {
      const res = await runSs({ state: 'connected', listeningOnly: false }, ctx);
      historyStore.recordExecution(res);
      return { handled: true, output: formatToolResult(res), execution: res };
    }
    if (sub === 'listening' || sub === 'ports' || sub === 'sockets' || sub === 'ss') {
      const res = await runSs({ state: 'listening', listeningOnly: true }, ctx);
      historyStore.recordExecution(res);
      return { handled: true, output: formatToolResult(res), execution: res };
    }
    if (sub === 'interfaces' || sub === 'iface') {
      const discovery = await detectNetworkInterfaces({
        signal: ctx.signal,
        customEnv: ctx.customEnv
      });
      const lines = [
        `${colors.bold}Network Interfaces Discovery:${colors.reset}`,
        `Default route interface: ${colors.green}${discovery.defaultInterface ?? 'None'}${colors.reset}${discovery.isAmbiguous ? ' (ambiguous)' : ''}`,
        '',
        '| Interface | Type | State | Operational | Default | Description |',
        '| --- | --- | --- | --- | --- | --- |'
      ];
      for (const iface of discovery.interfaces) {
        lines.push(
          `| ${iface.name} | ${iface.type} | ${iface.state} | ${iface.operational ? 'Yes' : 'No'} | ${iface.isDefault ? 'YES' : 'No'} | ${iface.description} |`
        );
      }
      return { handled: true, output: lines.join('\n') };
    }
    if (sub === 'capture' || sub === 'tshark') {
      const iface = rest[1];
      const durationSeconds = rest[2] ? parseInt(rest[2], 10) : 60;
      const res = await runTshark({
        mode: 'live',
        ...(iface ? { interface: iface } : {}),
        durationSeconds: isNaN(durationSeconds) ? 60 : durationSeconds
      }, ctx);
      historyStore.recordExecution(res);
      return { handled: true, output: formatToolResult(res), execution: res };
    }
    return {
      handled: true,
      output: [
        `${colors.bold}Network Commands:${colors.reset}`,
        '  network interfaces      List discovered host network interfaces and default route',
        '  network capture [iface] [sec] Live network packet capture and markdown report',
        '  network detect          Show the detected interface, IP and proposed scan range (no scan)',
        '  network discovery [tgt] Discover devices on the detected local network (needs approval)',
        '  network scan <target>   Scan 20 common TCP ports on private target',
        '  network services <tgt>  Detect services running on private target',
        '  network listening       List listening network sockets and ports',
        '  network connections     List active/connected network sockets'
      ].join('\n')
    };
  }

  // 21. security-report
  if (cmd === 'security-report') {
    const snapshot = await captureCurrentSnapshot({ name: 'Live Security Report' }, ctx);
    const id = historyStore.saveSnapshot(snapshot);
    const score = calculateSecurityScore(snapshot.findings, snapshot);
    const scoreOutput = formatSecurityScore(score);
    const findingsOutput = formatFindingsTable(snapshot.findings);
    return {
      handled: true,
      output: [
        scoreOutput,
        '',
        findingsOutput,
        '',
        `${colors.dim}Snapshot saved with ID: ${id}. Use 'export --format html' to export a standalone report.${colors.reset}`
      ].join('\n')
    };
  }

  // 22. security-score
  if (cmd === 'security-score') {
    const targetArg = rest[0];
    let snapshot: SystemSnapshot | null = null;
    if (targetArg) {
      const parsedId = parseInt(targetArg, 10);
      snapshot = historyStore.getSnapshot(isNaN(parsedId) ? (targetArg as 'baseline' | 'latest') : parsedId);
      if (!snapshot) {
        return {
          handled: true,
          output: `${colors.red}Snapshot "${targetArg}" not found.${colors.reset}`
        };
      }
    } else {
      snapshot = await captureCurrentSnapshot({ name: 'Live Security Score' }, ctx);
      historyStore.saveSnapshot(snapshot);
    }

    const score = calculateSecurityScore(snapshot.findings, snapshot);
    return {
      handled: true,
      output: formatSecurityScore(score)
    };
  }

  // 23. baseline
  if (cmd === 'baseline') {
    const sub = rest[0]?.toLowerCase();

    if (sub === 'save') {
      const customName = rest.slice(1).join(' ').trim();
      const snapshot = await captureCurrentSnapshot(
        { name: customName || 'Security Baseline', isBaseline: true },
        ctx
      );
      const id = historyStore.saveSnapshot(snapshot);
      historyStore.setBaseline(id);
      return {
        handled: true,
        output: [
          `${colors.green}${colors.bold}Security baseline successfully captured and saved.${colors.reset}`,
          `  Snapshot ID:     ${id}`,
          `  Name:            ${snapshot.name}`,
          `  Timestamp:       ${snapshot.createdAt}`,
          `  Listening Ports: ${snapshot.sockets.length}`,
          `  Active Services: ${snapshot.services.length}`,
          `  Firewall:        ${snapshot.firewall.manager} (${snapshot.firewall.active ? 'active' : 'inactive'})`,
          `  Findings:        ${snapshot.findings.length}`,
          '',
          `${colors.dim}Run 'compare baseline' at any time to detect deviations from this baseline.${colors.reset}`
        ].join('\n')
      };
    }

    if (sub === 'show' || sub === 'status') {
      const baseline = historyStore.getSnapshot('baseline');
      if (!baseline) {
        return {
          handled: true,
          output: [
            `${colors.yellow}No security baseline currently set.${colors.reset}`,
            `Run ${colors.bold}'baseline save [name]'${colors.reset} to capture the current system state as a baseline.`
          ].join('\n')
        };
      }

      const score = calculateSecurityScore(baseline.findings, baseline);
      return {
        handled: true,
        output: [
          `${colors.bold}${colors.cyan}=== Active Security Baseline ===${colors.reset}`,
          `  Snapshot ID:     ${baseline.id ?? 'baseline'}`,
          `  Name:            ${baseline.name}`,
          `  Captured At:     ${baseline.createdAt}`,
          `  Listening Ports: ${baseline.sockets.length}`,
          `  Active Services: ${baseline.services.length}`,
          `  Firewall:        ${baseline.firewall.manager} (${baseline.firewall.active ? 'active' : 'inactive'})`,
          `  Security Score:  ${score.score !== null ? `${score.score}/100` : 'UNKNOWN'} (Grade: ${score.grade})`,
          `  Total Findings:  ${baseline.findings.length}`,
          '',
          formatFindingsTable(baseline.findings)
        ].join('\n')
      };
    }

    if (sub === 'list') {
      const snapshots = historyStore.listSnapshots();
      return {
        handled: true,
        output: formatSnapshotList(snapshots)
      };
    }

    if (sub === 'set') {
      const targetId = parseInt(rest[1] ?? '', 10);
      if (isNaN(targetId)) {
        return {
          handled: true,
          output: `${colors.red}Usage: baseline set <snapshot-id>${colors.reset}`
        };
      }
      const success = historyStore.setBaseline(targetId);
      if (!success) {
        return {
          handled: true,
          output: `${colors.red}Snapshot #${targetId} not found.${colors.reset}`
        };
      }
      return {
        handled: true,
        output: `${colors.green}Baseline updated to snapshot #${targetId}.${colors.reset}`
      };
    }

    return {
      handled: true,
      output: [
        `${colors.bold}Security Baseline Commands:${colors.reset}`,
        '  baseline save [name]    Capture and save current system state as baseline',
        '  baseline show           Display active baseline snapshot details',
        '  baseline list           List all stored snapshots',
        '  baseline set <id>       Set an existing snapshot as the active baseline'
      ].join('\n')
    };
  }

  // 24. compare
  if (cmd === 'compare') {
    let baseSnapshot: SystemSnapshot | null = null;
    let targetSnapshot: SystemSnapshot | null = null;

    if (rest.length === 0 || (rest.length === 1 && rest[0]?.toLowerCase() === 'baseline')) {
      baseSnapshot = historyStore.getSnapshot('baseline');
      if (!baseSnapshot) {
        return {
          handled: true,
          output: [
            `${colors.yellow}No baseline snapshot found to compare against.${colors.reset}`,
            `First capture a baseline with ${colors.bold}'baseline save'${colors.reset}, or compare two snapshots: ${colors.bold}'compare <id1> <id2>'${colors.reset}.`
          ].join('\n')
        };
      }
      targetSnapshot = await captureCurrentSnapshot({ name: 'Live Comparison' }, ctx);
    } else if (rest.length === 1) {
      const id1 = parseInt(rest[0] ?? '', 10);
      baseSnapshot = historyStore.getSnapshot(isNaN(id1) ? (rest[0] as 'baseline' | 'latest') : id1);
      if (!baseSnapshot) {
        return { handled: true, output: `${colors.red}Snapshot "${rest[0]}" not found.${colors.reset}` };
      }
      targetSnapshot = await captureCurrentSnapshot({ name: 'Live Comparison' }, ctx);
    } else {
      const id1 = parseInt(rest[0] ?? '', 10);
      const id2 = parseInt(rest[1] ?? '', 10);
      baseSnapshot = historyStore.getSnapshot(isNaN(id1) ? (rest[0] as 'baseline' | 'latest') : id1);
      targetSnapshot = historyStore.getSnapshot(isNaN(id2) ? (rest[1] as 'baseline' | 'latest') : id2);
      if (!baseSnapshot) {
        return { handled: true, output: `${colors.red}Snapshot "${rest[0]}" not found.${colors.reset}` };
      }
      if (!targetSnapshot) {
        return { handled: true, output: `${colors.red}Snapshot "${rest[1]}" not found.${colors.reset}` };
      }
    }

    const comparison = compareSnapshots(baseSnapshot, targetSnapshot);
    return {
      handled: true,
      output: formatComparison(comparison)
    };
  }

  // 25. findings
  if (cmd === 'findings') {
    let filterSeverity: string | undefined;
    let filterTool: string | undefined;
    let filterCategory: string | undefined;

    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (arg === '--severity' || arg === '-s') {
        filterSeverity = rest[++i]?.toLowerCase();
      } else if (arg === '--tool' || arg === '-t') {
        filterTool = rest[++i]?.toLowerCase();
      } else if (arg === '--category' || arg === '-c') {
        filterCategory = rest[++i]?.toLowerCase();
      }
    }

    let allFindings = historyStore.getRecentFindings(100);
    if (allFindings.length === 0) {
      const snapshot = await captureCurrentSnapshot({ name: 'Live Findings Check' }, ctx);
      historyStore.saveSnapshot(snapshot);
      allFindings = snapshot.findings;
    }

    let filtered = allFindings;
    if (filterSeverity) {
      filtered = filtered.filter((f) => f.severity === filterSeverity);
    }
    if (filterTool) {
      filtered = filtered.filter((f) => f.sourceTool === filterTool);
    }
    if (filterCategory) {
      filtered = filtered.filter((f) => f.category === filterCategory);
    }

    return {
      handled: true,
      output: formatFindingsTable(filtered)
    };
  }

  // 26. export
  if (cmd === 'export') {
    let format: 'json' | 'markdown' | 'html' = 'json';
    let outputPath: string | undefined;
    let snapshotArg: string | undefined;

    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (arg === '--format' || arg === '-f') {
        const val = rest[++i]?.toLowerCase();
        if (val === 'json' || val === 'html' || val === 'markdown' || val === 'md') {
          format = val === 'md' ? 'markdown' : (val as 'json' | 'markdown' | 'html');
        }
      } else if (arg === '--output' || arg === '-o') {
        outputPath = rest[++i];
      } else if (arg === '--snapshot' || arg === '-s') {
        snapshotArg = rest[++i];
      }
    }

    let snapshot: SystemSnapshot | null = null;
    if (snapshotArg) {
      const id = parseInt(snapshotArg, 10);
      snapshot = historyStore.getSnapshot(isNaN(id) ? (snapshotArg as 'baseline' | 'latest') : id);
      if (!snapshot) {
        return { handled: true, output: `${colors.red}Snapshot "${snapshotArg}" not found.${colors.reset}` };
      }
    } else {
      snapshot = historyStore.getSnapshot('latest');
      if (!snapshot) {
        snapshot = await captureCurrentSnapshot({ name: 'Export Snapshot' }, ctx);
        historyStore.saveSnapshot(snapshot);
      }
    }

    const reportData = buildReportData(snapshot);
    const result = reportGenerator.exportReport(
      reportData,
      outputPath ? { format, outputPath } : { format }
    );

    if (result.savedPath) {
      return {
        handled: true,
        output: [
          `${colors.green}${colors.bold}Security report successfully exported.${colors.reset}`,
          `  Format: ${format.toUpperCase()}`,
          `  Path:   ${result.savedPath}`,
          `  Size:   ${Buffer.byteLength(result.output, 'utf8')} bytes`
        ].join('\n')
      };
    }

    return {
      handled: true,
      output: result.output
    };
  }

  // 27. Unknown command handling
  if (isCommand(rawInput)) {
    return {
      handled: true,
      output: [
        `${colors.red}Unknown command: "${cmd}"${colors.reset}`,
        `Type ${colors.bold}'help'${colors.reset} to see all available commands, or ${colors.bold}'tools'${colors.reset} to list security tools.`,
        `To ask a cybersecurity question, enter a complete sentence (e.g. "What ports are listening on localhost?").`
      ].join('\n')
    };
  }

  return { handled: false, output: '' };
}
