import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {
  evaluateArithmeticExpression,
  parseNmapXml,
  parseNeighborTable,
  enrichWithNeighborTable,
  executeCommand,
  hasClamavDatabase,
  registry,
  checkPermissionPreflight,
  executePrivilegedOperation,
  isRunningAsRoot,
  detectNetworkInterfaces,
  type ToolId,
  type ToolAvailability,
  type CommandResult,
  type PermissionPreflightResult,
  type PrivilegedExecutionOptions
} from '@kraken/shared';
import { isAllowedIPv4 } from '../safety.js';
import { runTsharkLiveCapture, sanitizeTsharkOutput, boundTimeout } from './capture.js';
import {
  detectLocalNetwork,
  validateDiscoveryTarget,
  getConfiguredExtraScopes,
  parseCidr,
  cidrContains,
  scannableHostCount,
  resolveDiscoveryTimeoutMs,
  classifyNmapFailure,
  recordDiscoveryProposal,
  getActiveDiscoveryProposal,
  clearDiscoveryProposal,
  MIN_DISCOVERY_TIMEOUT_MS,
  type Cidr,
  type NetworkDetectionResult
} from './network-scope.js';

export type ToolStatusClassification = 'available' | 'missing' | 'permission_limited' | 'error';

export type ToolRunStatus =
  | 'success'
  | 'partial'
  | 'failed'
  | 'permission_error'
  | 'timeout'
  | 'cancelled'
  | 'unavailable'
  | 'not_run';

export interface ToolRunOutput {
  toolId: ToolId;
  status: ToolRunStatus;
  summary: string;
  output: string;
  durationMs: number;
  evidence: string[];
  warnings: string[];
  errors: string[];
  permissionLimited: boolean;
  exitCode?: number | null | undefined;
  scope?: string | undefined;
}

// Resolve scan paths: ~ and 'home' map to os.homedir(), placeholder paths are replaced
export function resolveScanPath(rawPath?: string): string {
  const p = (rawPath ?? '/tmp').trim();
  if (p === '~' || p === 'home' || p === '$HOME') return os.homedir();
  if (p.startsWith('~/')) return path.join(os.homedir(), p.slice(2));
  // Replace common placeholder strings with real home
  if (/\/home\/your_username/i.test(p)) return p.replace(/\/home\/your_username/gi, os.homedir());
  return p;
}

export const CLAMAV_DEFAULT_TIMEOUT_MS = 3_600_000; // 60 minutes
export const CLAMAV_HOME_TIMEOUT_MS = 3_600_000;    // 60 minutes
export const CLAMAV_MAX_TIMEOUT_MS = 5_400_000;    // 90 minutes

export function resolveClamavTimeout(requested?: number, _scanPath?: string): number {
  if (typeof requested !== 'number' || Number.isNaN(requested) || requested <= 0) {
    return CLAMAV_DEFAULT_TIMEOUT_MS;
  }
  return Math.min(Math.max(1_000, Math.floor(requested)), CLAMAV_MAX_TIMEOUT_MS);
}

export interface ClamavScanReport {
  engineVersion: string | null;
  knownViruses: number | null;
  scannedDirectories: number | null;
  scannedFiles: number | null;
  infectedFiles: number | null;
  dataScanned: string | null;
  dataRead: string | null;
  timeTaken: string | null;
  scanErrors: number | null;
  scanCompleted: boolean;
  infections: string[];
  errors: string[];
}

export function parseClamavOutput(output: string): ClamavScanReport {
  const report: ClamavScanReport = {
    engineVersion: null,
    knownViruses: null,
    scannedDirectories: null,
    scannedFiles: null,
    infectedFiles: null,
    dataScanned: null,
    dataRead: null,
    timeTaken: null,
    scanErrors: null,
    scanCompleted: false,
    infections: [],
    errors: []
  };

  const lines = output.split('\n');
  for (const line of lines) {
    const trimmed = line.trim();
    let m: RegExpMatchArray | null;

    if ((m = trimmed.match(/^Engine version:\s*(.+)/i))) report.engineVersion = m[1]!.trim();
    else if ((m = trimmed.match(/^Known viruses:\s*([\d,]+)/i))) report.knownViruses = parseInt(m[1]!.replace(/,/g, ''), 10);
    else if ((m = trimmed.match(/^Scanned directories:\s*(\d+)/i))) report.scannedDirectories = parseInt(m[1]!, 10);
    else if ((m = trimmed.match(/^Scanned files:\s*(\d+)/i))) report.scannedFiles = parseInt(m[1]!, 10);
    else if ((m = trimmed.match(/^Infected files:\s*(\d+)/i))) report.infectedFiles = parseInt(m[1]!, 10);
    else if ((m = trimmed.match(/^Data scanned:\s*(.+)/i))) report.dataScanned = m[1]!.trim();
    else if ((m = trimmed.match(/^Data read:\s*(.+)/i))) report.dataRead = m[1]!.trim();
    else if ((m = trimmed.match(/^Time:\s*(.+)/i))) report.timeTaken = m[1]!.trim();
    else if (trimmed.match(/: .+ FOUND$/)) report.infections.push(trimmed);
    else if (
      /permission denied/i.test(trimmed) ||
      /can't (?:open|access)/i.test(trimmed) ||
      /access denied/i.test(trimmed) ||
      /^ERROR:/i.test(trimmed) ||
      /\. ERROR$/i.test(trimmed)
    ) {
      report.errors.push(trimmed);
    }
  }

  // Scan errors from stderr or summary
  const errMatch = output.match(/Total errors:\s*(\d+)/i);
  report.scanErrors = errMatch ? parseInt(errMatch[1]!, 10) : (report.errors.length > 0 ? report.errors.length : null);

  report.scanCompleted = report.scannedFiles !== null;
  return report;
}

export type ApprovalHandler = (prompt: string) => Promise<boolean>;

export interface ExecutionContext {
  approved?: boolean | undefined;
  approvalHandler?: ApprovalHandler | undefined;
  signal?: AbortSignal | undefined;
  customBinary?: string | undefined;
  customEnv?: Record<string, string> | undefined;
  timeoutMs?: number | undefined;
  /**
   * Internal dependency-injection seams. Populated ONLY by trusted in-process callers (tests);
   * never derived from user or model input. They cannot grant approval: approval is evaluated
   * independently via `approved` / `approvalHandler`, and elevation still requires explicit
   * authorization.
   */
  permissionPreflight?: ((toolId: ToolId, operationKey?: string) => PermissionPreflightResult) | undefined;
  privilegedExecutor?: PrivilegedExecutionOptions['privilegedExecutor'] | undefined;
}

const SERVICE_NAME_REGEX = /^[a-zA-Z0-9_\-@.]+(\.service)?$/;
const PRIORITY_SET = new Set(['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug']);

export function classifyAvailability(avail: ToolAvailability): ToolStatusClassification {
  if (!avail.installed) return 'missing';
  if (avail.permissionLimited) return 'permission_limited';
  if (!avail.available || !avail.usable) return 'error';
  return 'available';
}

async function checkApproval(
  toolName: string,
  targetOrScope: string,
  ctx: ExecutionContext,
  detailLines: string[] = []
): Promise<boolean> {
  if (ctx.approved === true) return true;
  if (!ctx.approvalHandler) return false;
  const question = `Approve running ${toolName} on ${targetOrScope}?`;
  return await ctx.approvalHandler(detailLines.length ? `${detailLines.join('\n')}\n${question}` : question);
}

// 1. Calculator
export async function runCalculator(
  args: { expression?: string; a?: number; b?: number },
  ctx: ExecutionContext = {}
): Promise<ToolRunOutput> {
  const started = Date.now();
  let expression = args.expression;
  if (!expression && args.a !== undefined && args.b !== undefined) {
    expression = `${args.a} + ${args.b}`;
  }
  if (!expression || typeof expression !== 'string') {
    return {
      toolId: 'calculator',
      status: 'failed',
      summary: 'Calculator requires an expression string.',
      output: '',
      durationMs: Date.now() - started,
      evidence: [],
      warnings: [],
      errors: ['No arithmetic expression provided.'],
      permissionLimited: false
    };
  }

  try {
    const result = evaluateArithmeticExpression(expression.trim());
    const durationMs = Date.now() - started;
    return {
      toolId: 'calculator',
      status: 'success',
      summary: `Calculated result: ${result}`,
      output: `${expression.trim()} = ${result}`,
      durationMs,
      evidence: [JSON.stringify({ expression: expression.trim(), result })],
      warnings: [],
      errors: [],
      permissionLimited: false,
      scope: 'calculator'
    };
  } catch (err) {
    const durationMs = Date.now() - started;
    const msg = err instanceof Error ? err.message : 'Invalid arithmetic expression';
    return {
      toolId: 'calculator',
      status: 'failed',
      summary: `Calculator error: ${msg}`,
      output: '',
      durationMs,
      evidence: [],
      warnings: [],
      errors: [msg],
      permissionLimited: false,
      scope: 'calculator'
    };
  }
}

export type SocketScope = 'loopback' | 'wildcard' | 'interface' | 'unknown';

export interface SocketBindingInfo {
  raw: string;
  address: string;
  port: number | null;
  scope: SocketScope;
  reachability: string;
}

export interface SocketRecord {
  netid: string;
  state: string;
  local: SocketBindingInfo;
  peer: string;
  isTcpListen: boolean;
  isTcpEstablished: boolean;
  isUdpUnconn: boolean;
}

export function classifySocketBinding(localAddress: string): SocketBindingInfo {
  const raw = (localAddress ?? '').trim();
  let addr = raw;
  let port: number | null = null;

  // Extract port: [::]:22 or 0.0.0.0:22 or 127.0.0.1:8080 or *:80
  const lastColon = addr.lastIndexOf(':');
  if (lastColon !== -1) {
    const portStr = addr.slice(lastColon + 1);
    if (/^\d+$/.test(portStr)) {
      port = parseInt(portStr, 10);
      addr = addr.slice(0, lastColon);
    }
  }

  // Strip enclosing brackets for IPv6
  addr = addr.replace(/^\[|\]$/g, '');

  if (addr === '127.0.0.1' || addr === '::1' || addr.startsWith('127.')) {
    return {
      raw,
      address: addr,
      port,
      scope: 'loopback',
      reachability: 'Localhost loopback only (cannot be reached from outside the local machine).'
    };
  }

  if (addr === '0.0.0.0' || addr === '::' || addr === '*' || addr === '') {
    return {
      raw,
      address: addr || '0.0.0.0',
      port,
      scope: 'wildcard',
      reachability: 'Wildcard binding (listens on ALL network interfaces; external reachability is subject to host and network firewall rules).'
    };
  }

  return {
    raw,
    address: addr,
    port,
    scope: 'interface',
    reachability: `Interface binding (${addr}; external reachability on this interface depends on firewall and routing).`
  };
}

// 2. ss (Socket Statistics)
export async function runSs(
  args: {
    listeningOnly?: boolean | undefined;
    state?: 'listening' | 'connected' | 'all' | undefined;
    tcpOnly?: boolean | undefined;
    udpOnly?: boolean | undefined;
    includeProcess?: boolean | undefined;
  } = {},
  ctx: ExecutionContext = {}
): Promise<ToolRunOutput> {
  const started = Date.now();
  const cmdArgs: string[] = ['-n'];

  if (args.tcpOnly && !args.udpOnly) {
    cmdArgs.push('-t');
  } else if (args.udpOnly && !args.tcpOnly) {
    cmdArgs.push('-u');
  } else {
    cmdArgs.push('-t', '-u');
  }

  const isConnected = args.state === 'connected' || (args.listeningOnly === false && args.state !== 'all');
  const isAll = args.state === 'all';
  if (isConnected) {
    // ss -n -t -u lists established/active connections
  } else if (isAll) {
    cmdArgs.push('-a');
  } else {
    cmdArgs.push('-l');
  }

  if (args.includeProcess) {
    cmdArgs.push('-p');
  }

  const binary = ctx.customBinary ?? 'ss';
  const res = await executeCommand(binary, cmdArgs, {
    timeoutMs: 10_000,
    maxBytes: 32_000,
    signal: ctx.signal,
    customEnv: ctx.customEnv
  });

  const durationMs = Date.now() - started;

  if (res.unavailable) {
    return {
      toolId: 'ss',
      status: 'unavailable',
      summary: 'ss executable is not installed.',
      output: '',
      durationMs,
      evidence: [],
      warnings: [],
      errors: ['ss command not found in PATH.'],
      permissionLimited: false
    };
  }

  if (res.timedOut) {
    return {
      toolId: 'ss',
      status: 'timeout',
      summary: 'ss query timed out.',
      output: '',
      durationMs,
      evidence: [],
      warnings: [],
      errors: ['Execution exceeded 10-second timeout.'],
      permissionLimited: false
    };
  }

  if (res.permissionDenied) {
    return {
      toolId: 'ss',
      status: 'permission_error',
      summary: 'Permission denied querying socket statistics.',
      output: res.stdout,
      durationMs,
      evidence: [],
      warnings: [res.stderr],
      errors: ['Insufficient privileges to query some socket details.'],
      permissionLimited: true
    };
  }

  const rawLines = res.stdout.trim().split('\n').filter(Boolean);
  const dataLines = rawLines.slice(1);
  const socketCount = dataLines.length;

  let loopbackCount = 0;
  let wildcardCount = 0;
  let interfaceCount = 0;
  let tcpListenCount = 0;
  let tcpEstablishedCount = 0;
  let udpUnconnectedCount = 0;
  const socketRecords: SocketRecord[] = [];

  for (const line of dataLines) {
    const parts = line.trim().split(/\s+/);
    const netid = (parts[0] ?? '').toLowerCase();
    const state = (parts[1] ?? '').toUpperCase();
    const localCol = parts[4] ?? '';
    const peerCol = parts[5] ?? '';

    const isTcpListen = netid.startsWith('tcp') && state === 'LISTEN';
    const isTcpEstablished = netid.startsWith('tcp') && state === 'ESTAB';
    const isUdpUnconn = netid.startsWith('udp') && (state === 'UNCONN' || state === '');

    if (isTcpListen) tcpListenCount++;
    if (isTcpEstablished) tcpEstablishedCount++;
    if (isUdpUnconn) udpUnconnectedCount++;

    const localInfo = classifySocketBinding(localCol);
    if (localInfo.scope === 'loopback') loopbackCount++;
    else if (localInfo.scope === 'wildcard') wildcardCount++;
    else if (localInfo.scope === 'interface') interfaceCount++;

    socketRecords.push({
      netid,
      state,
      local: localInfo,
      peer: peerCol,
      isTcpListen,
      isTcpEstablished,
      isUdpUnconn
    });
  }

  let summary: string;
  if (res.aborted) {
    summary = 'Socket query was aborted.';
  } else if (!res.ok) {
    summary = `ss failed: ${res.stderr.trim() || 'Process exited unsuccessfully'}`;
  } else if (isConnected) {
    const tcpStr = `${tcpEstablishedCount} TCP ESTABLISHED`;
    const udpStr = udpUnconnectedCount > 0 ? `, ${udpUnconnectedCount} UDP` : '';
    summary = `Found ${socketCount} active connection(s) (${tcpStr}${udpStr}).`;
  } else {
    const protoBreakdown =
      socketCount > 0
        ? ` (${tcpListenCount} TCP LISTEN, ${udpUnconnectedCount} UDP UNCONN)`
        : '';
    const udpNote =
      udpUnconnectedCount > 0
        ? ' Note: UDP sockets are connectionless and should not be treated as TCP listening connections.'
        : '';
    summary = `Found ${socketCount} socket(s)${protoBreakdown}: ${loopbackCount} loopback only (local access only), ${wildcardCount} wildcard bindings (0.0.0.0/[::] - reachable remotely if firewall permits), ${interfaceCount} interface-bound.${udpNote}`;
  }

  const evidence = [
    res.stdout,
    JSON.stringify(
      {
        mode: isConnected ? 'connected' : isAll ? 'all' : 'listening',
        totalSockets: socketCount,
        tcpListenCount,
        tcpEstablishedCount,
        udpUnconnectedCount,
        loopbackCount,
        wildcardCount,
        interfaceCount,
        sockets: socketRecords,
        reachabilityGuidance:
          'External reachability for wildcard (0.0.0.0 / [::]) and interface-bound sockets depends on host firewall (firewalld/nftables) and network routing rules.'
      },
      null,
      2
    )
  ];

  return {
    toolId: 'ss',
    status: res.ok ? 'success' : 'failed',
    summary,
    output: res.stdout || res.stderr,
    durationMs,
    evidence,
    warnings: res.overflow ? ['Output exceeded maximum 32KB buffer.'] : [],
    errors: [],
    permissionLimited: false,
    exitCode: res.code
  };
}

// 3. systemctl
export async function runSystemctl(
  args: {
    mode?: 'list' | 'failed' | 'status';
    service?: string;
  } = {},
  ctx: ExecutionContext = {}
): Promise<ToolRunOutput> {
  const started = Date.now();
  const mode = args.mode ?? 'list';
  const cmdArgs: string[] = [];

  if (mode === 'failed') {
    cmdArgs.push('--failed', '--type=service', '--no-pager');
  } else if (mode === 'status') {
    const service = (args.service ?? '').trim();
    if (!service || !SERVICE_NAME_REGEX.test(service)) {
      return {
        toolId: 'systemctl',
        status: 'failed',
        summary: 'Invalid service name format.',
        output: '',
        durationMs: Date.now() - started,
        evidence: [],
        warnings: [],
        errors: ['Service name must contain only alphanumeric characters, dots, dashes, and underscores.'],
        permissionLimited: false
      };
    }
    cmdArgs.push('status', service, '--no-pager');
  } else {
    cmdArgs.push('list-units', '--type=service', '--no-pager', '--all');
  }

  const binary = ctx.customBinary ?? 'systemctl';
  const res = await executeCommand(binary, cmdArgs, {
    timeoutMs: 15_000,
    maxBytes: 32_000,
    signal: ctx.signal,
    customEnv: ctx.customEnv
  });

  const durationMs = Date.now() - started;

  if (res.unavailable) {
    return {
      toolId: 'systemctl',
      status: 'unavailable',
      summary: 'systemctl is not installed or system does not run systemd.',
      output: '',
      durationMs,
      evidence: [],
      warnings: [],
      errors: ['systemctl executable not found.'],
      permissionLimited: false
    };
  }

  if (res.timedOut) {
    return {
      toolId: 'systemctl',
      status: 'timeout',
      summary: 'systemctl query timed out.',
      output: '',
      durationMs,
      evidence: [],
      warnings: [],
      errors: ['Execution exceeded 15-second timeout.'],
      permissionLimited: false
    };
  }

  const summary =
    mode === 'failed'
      ? (res.stdout.includes('0 loaded units listed')
          ? 'No failed systemd services found.'
          : 'Failed systemd services detected.')
      : mode === 'status'
        ? `Service status for ${args.service}`
        : 'Systemd service list retrieved.';

  return {
    toolId: 'systemctl',
    status: res.ok || res.code === 3 ? 'success' : 'failed',
    summary,
    output: res.stdout || res.stderr,
    durationMs,
    evidence: [res.stdout],
    warnings: res.overflow ? ['Output truncated at 32KB.'] : [],
    errors: res.ok || res.code === 3 ? [] : [res.stderr || 'systemctl command failed.'],
    permissionLimited: res.permissionDenied,
    exitCode: res.code,
    scope: args.service
  };
}

// 4. ufw (Uncomplicated Firewall)
export async function runUfw(
  args: { statusOnly?: boolean; privileged?: boolean } = {},
  ctx: ExecutionContext = {}
): Promise<ToolRunOutput> {
  const started = Date.now();
  const binary = ctx.customBinary ?? 'ufw';
  const res = await executeCommand(binary, ['status', 'verbose'], {
    timeoutMs: 10_000,
    maxBytes: 16_000,
    signal: ctx.signal,
    customEnv: ctx.customEnv
  });

  const durationMs = Date.now() - started;

  if (res.unavailable) {
    return {
      toolId: 'ufw',
      status: 'unavailable',
      summary: 'UFW is not installed (common on Fedora/RHEL which use firewalld/nftables).',
      output: '',
      durationMs,
      evidence: [],
      warnings: ['UFW is missing on this distribution. Consider using firewalld or nftables.'],
      errors: ['ufw executable not found.'],
      permissionLimited: false
    };
  }

  if (res.permissionDenied || /need to be root|permission denied/i.test(res.stderr + res.stdout)) {
    if (ctx.approvalHandler && args.privileged) {
      const auth = await ctx.approvalHandler(
        '[Kraken Permission Request] Querying verbose UFW status requires root privileges.\n' +
        'Operation: ufw status verbose\n' +
        'Executable: /usr/sbin/ufw\n' +
        'Scope: firewall status\n' +
        'Reason: Reading packet filtering rules requires superuser access.\n' +
        'Do you authorize executing this operation with elevation?'
      );
      if (auth) {
        const privRes = await executePrivilegedOperation('ufw:status', {}, {
          authorized: true,
          signal: ctx.signal,
          customEnv: ctx.customEnv
        });
        if (privRes.ok) {
          return {
            toolId: 'ufw',
            status: 'success',
            summary: 'UFW firewall status retrieved (elevated).',
            output: privRes.stdout,
            durationMs: Date.now() - started,
            evidence: [privRes.stdout],
            warnings: [],
            errors: [],
            permissionLimited: false,
            exitCode: privRes.code
          };
        }
      }
    }

    return {
      toolId: 'ufw',
      status: 'permission_error',
      summary: 'Querying UFW status requires root privileges.',
      output: res.stderr || res.stdout,
      durationMs,
      evidence: [],
      warnings: ['Run with root privileges to view UFW rules.'],
      errors: ['Permission denied.'],
      permissionLimited: true
    };
  }

  const isInactive = /status:\s*inactive/i.test(res.stdout);
  const summary = isInactive
    ? 'UFW is installed but inactive (not the active host firewall).'
    : res.ok
      ? 'UFW firewall status retrieved.'
      : 'Failed to query UFW.';

  return {
    toolId: 'ufw',
    status: res.ok ? 'success' : 'failed',
    summary,
    output: res.stdout || res.stderr,
    durationMs,
    evidence: [res.stdout],
    warnings: isInactive ? ['UFW is installed but inactive on this host.'] : [],
    errors: res.ok ? [] : [res.stderr],
    permissionLimited: false,
    exitCode: res.code
  };
}

// 5. nftables
export async function runNftables(
  args: { privileged?: boolean } = {},
  ctx: ExecutionContext = {}
): Promise<ToolRunOutput> {
  const started = Date.now();
  const binary = ctx.customBinary ?? 'nft';

  const res = await executeCommand(binary, ['list', 'tables'], {
    timeoutMs: 10_000,
    maxBytes: 32_000,
    signal: ctx.signal,
    customEnv: ctx.customEnv
  });

  const durationMs = Date.now() - started;

  if (res.unavailable) {
    return {
      toolId: 'nftables',
      status: 'unavailable',
      summary: 'nftables executable (nft) is not installed.',
      output: '',
      durationMs,
      evidence: [],
      warnings: [],
      errors: ['nft executable not found.'],
      permissionLimited: false
    };
  }

  if (res.permissionDenied || /permission denied|operation not permitted/i.test(res.stderr)) {
    if (ctx.approvalHandler && args.privileged) {
      const auth = await ctx.approvalHandler(
        '[Kraken Permission Request] Reading kernel nftables rulesets requires root or CAP_NET_ADMIN.\n' +
        'Operation: nft list ruleset\n' +
        'Executable: /usr/sbin/nft\n' +
        'Scope: kernel packet filtering\n' +
        'Reason: Listing kernel tables and chains requires superuser access.\n' +
        'Do you authorize executing this operation with elevation?'
      );
      if (auth) {
        const privRes = await executePrivilegedOperation('nftables:list', {}, {
          authorized: true,
          signal: ctx.signal,
          customEnv: ctx.customEnv
        });
        if (privRes.ok) {
          return {
            toolId: 'nftables',
            status: 'success',
            summary: 'nftables ruleset retrieved (elevated).',
            output: privRes.stdout,
            durationMs: Date.now() - started,
            evidence: [privRes.stdout],
            warnings: [],
            errors: [],
            permissionLimited: false,
            exitCode: privRes.code
          };
        }
      }
    }

    return {
      toolId: 'nftables',
      status: 'permission_error',
      summary: 'Reading nftables rulesets requires root or CAP_NET_ADMIN privileges.',
      output: res.stderr,
      durationMs,
      evidence: [],
      warnings: ['Unprivileged users cannot list kernel packet filtering rulesets.'],
      errors: ['Permission denied.'],
      permissionLimited: true
    };
  }

  let fullRuleset = res.stdout;
  if (res.ok) {
    const rulesetRes = await executeCommand(binary, ['list', 'ruleset'], {
      timeoutMs: 10_000,
      maxBytes: 32_000,
      signal: ctx.signal,
      customEnv: ctx.customEnv
    });
    if (rulesetRes.ok) {
      fullRuleset = rulesetRes.stdout;
    }
  }

  return {
    toolId: 'nftables',
    status: res.ok ? 'success' : 'failed',
    summary: res.ok ? 'nftables ruleset retrieved.' : 'nftables check failed.',
    output: fullRuleset || res.stderr,
    durationMs: Date.now() - started,
    evidence: [fullRuleset],
    warnings: [],
    errors: res.ok ? [] : [res.stderr],
    permissionLimited: false,
    exitCode: res.code
  };
}

export interface FirewallDetectorResult {
  activeManager: 'firewalld' | 'ufw' | 'nftables' | 'none';
  firewalld: { installed: boolean; running: boolean; permissionLimited: boolean; status: string };
  ufw: { installed: boolean; running: boolean; permissionLimited: boolean; status: string };
  nftables: { installed: boolean; running: boolean; permissionLimited: boolean; status: string };
}

export async function detectFirewallStatus(ctx: ExecutionContext = {}): Promise<FirewallDetectorResult> {
  const result: FirewallDetectorResult = {
    activeManager: 'none',
    firewalld: { installed: false, running: false, permissionLimited: false, status: 'missing' },
    ufw: { installed: false, running: false, permissionLimited: false, status: 'missing' },
    nftables: { installed: false, running: false, permissionLimited: false, status: 'missing' }
  };

  // 1. Check firewalld (default on Fedora / RHEL)
  const fwBinary = ctx.customBinary ?? 'firewall-cmd';
  const fwState = await executeCommand(fwBinary, ['--state'], {
    timeoutMs: 3_000,
    maxBytes: 1_000,
    signal: ctx.signal,
    customEnv: ctx.customEnv
  });
  if (!fwState.unavailable) {
    result.firewalld.installed = true;
    const out = (fwState.stdout + fwState.stderr).toLowerCase();
    if (out.includes('running')) {
      result.firewalld.running = true;
      result.firewalld.status = 'running';
      result.activeManager = 'firewalld';
    } else if (fwState.permissionDenied || /permission denied|requires root|failed to connect/i.test(out)) {
      result.firewalld.permissionLimited = true;
      result.firewalld.status = 'permission_limited';
    } else {
      result.firewalld.status = 'inactive';
    }
  } else {
    // Check systemctl for firewalld
    const sysFw = await executeCommand('systemctl', ['is-active', 'firewalld'], {
      timeoutMs: 2_000,
      maxBytes: 500,
      signal: ctx.signal,
      customEnv: ctx.customEnv
    });
    if (sysFw.ok && sysFw.stdout.trim() === 'active') {
      result.firewalld.installed = true;
      result.firewalld.running = true;
      result.firewalld.status = 'running';
      result.activeManager = 'firewalld';
    }
  }

  // 2. Check UFW (default on Debian / Ubuntu)
  const ufwRes = await executeCommand('ufw', ['status'], {
    timeoutMs: 3_000,
    maxBytes: 2_000,
    signal: ctx.signal,
    customEnv: ctx.customEnv
  });
  if (!ufwRes.unavailable) {
    result.ufw.installed = true;
    const out = (ufwRes.stdout + ufwRes.stderr).toLowerCase();
    if (out.includes('status: active')) {
      result.ufw.running = true;
      result.ufw.status = 'running';
      if (result.activeManager === 'none') {
        result.activeManager = 'ufw';
      }
    } else if (out.includes('status: inactive') || out.includes('inactive')) {
      result.ufw.running = false;
      result.ufw.status = 'inactive';
    } else if (ufwRes.permissionDenied || /need to be root|permission denied/i.test(out)) {
      // If firewalld is already detected active (Fedora/RHEL), UFW package is installed but not active
      if (result.firewalld.running) {
        result.ufw.running = false;
        result.ufw.status = 'inactive';
      } else {
        result.ufw.permissionLimited = true;
        result.ufw.status = 'permission_limited';
      }
    } else {
      result.ufw.status = 'inactive';
    }
  }

  // 3. Check nftables (core backend on modern Linux / Fedora)
  const nftRes = await executeCommand('nft', ['--version'], {
    timeoutMs: 3_000,
    maxBytes: 1_000,
    signal: ctx.signal,
    customEnv: ctx.customEnv
  });
  if (!nftRes.unavailable) {
    result.nftables.installed = true;
    const nftProbe = await executeCommand('nft', ['list', 'tables'], {
      timeoutMs: 3_000,
      maxBytes: 4_000,
      signal: ctx.signal,
      customEnv: ctx.customEnv
    });
    if (nftProbe.permissionDenied || /permission denied|operation not permitted/i.test(nftProbe.stderr)) {
      result.nftables.permissionLimited = true;
      result.nftables.status = 'permission_limited';
    } else if (nftProbe.ok) {
      result.nftables.running = true;
      result.nftables.status = 'running';
      if (result.activeManager === 'none') {
        result.activeManager = 'nftables';
      }
    } else {
      result.nftables.status = 'inactive';
    }
  }

  return result;
}

export async function runFirewalld(
  args: { zone?: string | undefined } = {},
  ctx: ExecutionContext = {}
): Promise<ToolRunOutput> {
  const started = Date.now();
  const binary = ctx.customBinary ?? 'firewall-cmd';
  const stateRes = await executeCommand(binary, ['--state'], {
    timeoutMs: 5_000,
    maxBytes: 2_000,
    signal: ctx.signal,
    customEnv: ctx.customEnv
  });

  const durationMs = Date.now() - started;

  if (stateRes.unavailable) {
    return {
      toolId: 'nftables',
      status: 'unavailable',
      summary: 'firewall-cmd executable is not installed.',
      output: '',
      durationMs,
      evidence: [],
      warnings: [],
      errors: ['firewall-cmd not found in PATH.'],
      permissionLimited: false
    };
  }

  const isRunning = stateRes.stdout.trim().toLowerCase() === 'running';
  if (!isRunning) {
    return {
      toolId: 'nftables',
      status: 'success',
      summary: 'firewalld is installed but not currently running.',
      output: stateRes.stdout || stateRes.stderr,
      durationMs,
      evidence: [stateRes.stdout || stateRes.stderr],
      warnings: ['firewalld daemon is inactive or DBus socket is unavailable.'],
      errors: [],
      permissionLimited: stateRes.permissionDenied
    };
  }

  // Read-only inspection of active zone
  const listArgs = args.zone ? ['--zone=' + args.zone, '--list-all'] : ['--list-all'];
  const listRes = await executeCommand(binary, listArgs, {
    timeoutMs: 10_000,
    maxBytes: 16_000,
    signal: ctx.signal,
    customEnv: ctx.customEnv
  });

  return {
    toolId: 'nftables',
    status: listRes.ok ? 'success' : 'failed',
    summary: listRes.ok ? 'firewalld configuration retrieved (read-only).' : 'Failed to query firewalld configuration.',
    output: listRes.stdout || listRes.stderr,
    durationMs: Date.now() - started,
    evidence: [listRes.stdout],
    warnings: [],
    errors: listRes.ok ? [] : [listRes.stderr],
    permissionLimited: listRes.permissionDenied,
    exitCode: listRes.code
  };
}

export async function runFirewall(
  args: { manager?: 'firewalld' | 'ufw' | 'nftables' | 'auto' | undefined } = {},
  ctx: ExecutionContext = {}
): Promise<ToolRunOutput> {
  const started = Date.now();
  const detection = await detectFirewallStatus(ctx);

  if (args.manager === 'ufw') return runUfw({}, ctx);
  if (args.manager === 'nftables') return runNftables({}, ctx);
  if (args.manager === 'firewalld') return runFirewalld({}, ctx);

  if (detection.activeManager === 'firewalld') {
    const res = await runFirewalld({}, ctx);
    res.summary = `[Active manager: firewalld] ${res.summary}`;
    return res;
  }

  if (detection.activeManager === 'ufw') {
    const res = await runUfw({}, ctx);
    res.summary = `[Active manager: UFW] ${res.summary}`;
    return res;
  }

  if (detection.activeManager === 'nftables') {
    const res = await runNftables({}, ctx);
    res.summary = `[Active manager: raw nftables] ${res.summary}`;
    return res;
  }

  const summary = [
    'No active firewall daemon running.',
    `firewalld: ${detection.firewalld.status}`,
    `ufw: ${detection.ufw.status}`,
    `nftables: ${detection.nftables.status}`
  ].join(' | ');

  return {
    toolId: 'nftables',
    status: 'success',
    summary,
    output: summary,
    durationMs: Date.now() - started,
    evidence: [JSON.stringify(detection)],
    warnings: ['No active firewall manager detected. Host may be relying on kernel defaults or external network security groups.'],
    errors: [],
    permissionLimited: detection.firewalld.permissionLimited || detection.ufw.permissionLimited || detection.nftables.permissionLimited
  };
}

// 6. journalctl
export async function runJournalctl(
  args: {
    service?: string;
    lines?: number;
    priority?: string;
    since?: string;
  } = {},
  ctx: ExecutionContext = {}
): Promise<ToolRunOutput> {
  const started = Date.now();
  const lines = Math.max(1, Math.min(500, args.lines ?? 50));
  const cmdArgs: string[] = ['-n', String(lines), '--no-pager'];

  if (args.service) {
    const svc = args.service.trim();
    if (!SERVICE_NAME_REGEX.test(svc)) {
      return {
        toolId: 'journalctl',
        status: 'failed',
        summary: 'Invalid service name format for journalctl.',
        output: '',
        durationMs: Date.now() - started,
        evidence: [],
        warnings: [],
        errors: ['Service name contains invalid characters.'],
        permissionLimited: false
      };
    }
    cmdArgs.push('-u', svc);
  }

  if (args.priority) {
    const prio = args.priority.toLowerCase().trim();
    if (PRIORITY_SET.has(prio)) {
      cmdArgs.push('-p', prio);
    }
  }

  if (args.since) {
    const cleanSince = args.since.replace(/[\0\r\n]/g, '').trim().slice(0, 64);
    if (cleanSince) {
      cmdArgs.push('--since', cleanSince);
    }
  }

  const binary = ctx.customBinary ?? 'journalctl';
  const res = await executeCommand(binary, cmdArgs, {
    timeoutMs: 15_000,
    maxBytes: 32_000,
    signal: ctx.signal,
    customEnv: ctx.customEnv
  });

  const durationMs = Date.now() - started;

  if (res.unavailable) {
    return {
      toolId: 'journalctl',
      status: 'unavailable',
      summary: 'journalctl is not installed.',
      output: '',
      durationMs,
      evidence: [],
      warnings: [],
      errors: ['journalctl executable not found.'],
      permissionLimited: false
    };
  }

  if (res.timedOut) {
    return {
      toolId: 'journalctl',
      status: 'timeout',
      summary: 'journalctl query timed out.',
      output: '',
      durationMs,
      evidence: [],
      warnings: [],
      errors: ['Execution timed out.'],
      permissionLimited: false
    };
  }

  const limited = res.permissionDenied || /not seeing messages from other users/i.test(res.stderr);
  const logCount = res.stdout.trim().split('\n').filter(Boolean).length;

  return {
    toolId: 'journalctl',
    status: res.ok ? 'success' : 'failed',
    summary: `Retrieved ${logCount} journal log entries.`,
    output: res.stdout || res.stderr,
    durationMs,
    evidence: [res.stdout],
    warnings: limited ? ['Journal log output may be filtered for unprivileged users.'] : [],
    errors: res.ok ? [] : [res.stderr],
    permissionLimited: limited,
    exitCode: res.code,
    scope: args.service
  };
}

// 7. lynis (Security Auditing) — Requires Approval
export async function runLynis(
  args: { auditMode?: 'system' | 'quick' } = {},
  ctx: ExecutionContext = {}
): Promise<ToolRunOutput> {
  const started = Date.now();
  const approved = await checkApproval('Lynis security audit', 'local system', ctx);
  if (!approved) {
    return {
      toolId: 'lynis',
      status: 'cancelled',
      summary: 'Lynis security audit was cancelled by user.',
      output: '',
      durationMs: Date.now() - started,
      evidence: [],
      warnings: ['Operation cancelled before execution.'],
      errors: [],
      permissionLimited: false
    };
  }

  const binary = ctx.customBinary ?? 'lynis';
  const res = await executeCommand(binary, ['audit', 'system', '--quick', '--no-colors'], {
    timeoutMs: 120_000,
    maxBytes: 32_000,
    signal: ctx.signal,
    customEnv: ctx.customEnv
  });

  const durationMs = Date.now() - started;

  if (res.unavailable) {
    return {
      toolId: 'lynis',
      status: 'unavailable',
      summary: 'Lynis executable is not installed.',
      output: '',
      durationMs,
      evidence: [],
      warnings: [],
      errors: ['lynis command not found.'],
      permissionLimited: false
    };
  }

  if (res.timedOut) {
    return {
      toolId: 'lynis',
      status: 'timeout',
      summary: 'Lynis audit timed out before completion.',
      output: res.stdout,
      durationMs,
      evidence: [],
      warnings: [],
      errors: ['Lynis exceeded the 120-second timeout.'],
      permissionLimited: false
    };
  }

  const output = res.stdout + '\n' + res.stderr;
  const indexMatch = /Hardening index\s*:\s*(\d+)/i.exec(output);
  const hardeningScore = indexMatch ? parseInt(indexMatch[1]!, 10) : null;
  const testsPerformedMatch = /Tests performed\s*:\s*(\d+)/i.exec(output);

  // Check if non-privileged mode was used or tests were skipped
  const isUnprivileged =
    /without root privileges|running as non-root|non-privileged/i.test(output) ||
    (typeof process.getuid === 'function' && process.getuid() !== 0 && !ctx.customEnv);

  const testsSkippedMatch = /Tests skipped\s*:\s*([1-9]\d*)/i.exec(output);
  const testsSkipped = testsSkippedMatch ? parseInt(testsSkippedMatch[1]!, 10) : 0;

  // Extract individual subtest warnings from output
  const extractedWarnings: string[] = [];
  for (const line of output.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (/^warning\s*:/i.test(trimmed) || /\[!\]\s*warning/i.test(trimmed)) {
      extractedWarnings.push(trimmed);
    }
  }

  // Audit completed if hardening index is present or tests were performed
  const auditCompleted = hardeningScore !== null || Boolean(testsPerformedMatch);

  let summary: string;
  let status: ToolRunOutput['status'];
  const warnings: string[] = [];
  const errors: string[] = [];

  if (res.overflow) {
    warnings.push('Lynis output was truncated at 32KB.');
  }

  if (auditCompleted) {
    status = 'success';
    const scoreStr = hardeningScore !== null ? `Hardening index: ${hardeningScore}/100.` : '';
    if (isUnprivileged || testsSkipped > 0) {
      const skipNote = testsSkipped > 0 ? ` (${testsSkipped} tests skipped due to non-root privileges)` : ' (non-privileged mode; some checks skipped)';
      summary = `Lynis non-privileged audit completed${skipNote}. ${scoreStr}`.trim();
      warnings.push('Lynis ran in non-privileged mode without root privileges; some system tests were skipped.');
    } else {
      summary = `Lynis audit completed. ${scoreStr}`.trim();
    }
    if (extractedWarnings.length > 0) {
      warnings.push(...extractedWarnings.slice(0, 10));
    }
  } else if (res.permissionDenied) {
    status = 'permission_error';
    summary = 'Permission denied running Lynis audit.';
    errors.push(res.stderr || 'Insufficient privileges to execute Lynis.');
  } else {
    status = 'failed';
    summary = `Lynis audit failed to complete (exit code ${res.code ?? 'unknown'}).`;
    if (res.stderr) errors.push(res.stderr.trim());
  }

  const evidence: string[] = [res.stdout];
  if (testsSkipped > 0 || isUnprivileged) {
    evidence.push(
      `[Incomplete Evidence] Non-privileged audit: ${testsSkipped > 0 ? testsSkipped : 'some'} checks were skipped due to unprivileged execution. Partial audit cannot be presented as a complete system verification.`
    );
  }
  if (res.overflow) {
    evidence.push('[Incomplete Evidence] Lynis audit output was truncated at 32KB buffer limit.');
  }

  return {
    toolId: 'lynis',
    status,
    summary,
    output: res.stdout || res.stderr,
    durationMs,
    evidence,
    warnings,
    errors,
    permissionLimited: isUnprivileged || res.permissionDenied,
    exitCode: res.code
  };
}

// 8. clamav (ClamAV Malware Scanner) — Requires Approval
export async function runClamav(
  args: { path?: string | undefined; recursive?: boolean | undefined; timeoutMs?: number | undefined } = {},
  ctx: ExecutionContext = {}
): Promise<ToolRunOutput> {
  const started = Date.now();
  const scanPath = resolveScanPath(args.path);
  const timeoutMs = resolveClamavTimeout(args.timeoutMs ?? ctx.timeoutMs);

  // Validate path
  if (scanPath.startsWith('-') || scanPath.includes('\0')) {
    return {
      toolId: 'clamav',
      status: 'failed',
      summary: 'Invalid scan path: path cannot start with "-" or contain null bytes.',
      output: '',
      durationMs: Date.now() - started,
      evidence: [],
      warnings: [],
      errors: ['Path validation failed.'],
      permissionLimited: false,
      scope: scanPath
    };
  }

  if (!fs.existsSync(scanPath)) {
    return {
      toolId: 'clamav',
      status: 'failed',
      summary: `Scan path does not exist: ${scanPath}`,
      output: '',
      durationMs: Date.now() - started,
      evidence: [],
      warnings: [],
      errors: [`Path not found: ${scanPath}`],
      permissionLimited: false,
      scope: scanPath
    };
  }

  try {
    fs.accessSync(scanPath, fs.constants.R_OK);
  } catch {
    return {
      toolId: 'clamav',
      status: 'permission_error',
      summary: `Cannot read scan path: ${scanPath} — permission denied.`,
      output: '',
      durationMs: Date.now() - started,
      evidence: [],
      warnings: [],
      errors: [`Permission denied reading: ${scanPath}`],
      permissionLimited: true,
      scope: scanPath
    };
  }

  const approved = await checkApproval('ClamAV malware scanner', scanPath, ctx);
  if (!approved) {
    return {
      toolId: 'clamav',
      status: 'cancelled',
      summary: `ClamAV scan of "${scanPath}" was cancelled by user.`,
      output: '',
      durationMs: Date.now() - started,
      evidence: [],
      warnings: ['Operation cancelled by user.'],
      errors: [],
      permissionLimited: false,
      scope: scanPath
    };
  }

  // Pre-check for virus database files on real system
  if (!hasClamavDatabase() && !ctx.customEnv) {
    return {
      toolId: 'clamav',
      status: 'unavailable',
      summary: 'ClamAV database unavailable: No signature database files found in /var/lib/clamav. Run freshclam to download virus definitions before scanning.',
      output: 'LibClamAV Error: cli_loaddbdir: No supported database files found in /var/lib/clamav',
      durationMs: Date.now() - started,
      evidence: [],
      warnings: ['Virus signature database is missing or empty.'],
      errors: ['ClamAV virus database is missing or unreadable. Run freshclam as root to download signatures.'],
      permissionLimited: false,
      scope: scanPath
    };
  }

  const binary = ctx.customBinary ?? 'clamscan';
  const clamArgs = ['--infected', '--no-summary=no'];
  if (args.recursive !== false) {
    clamArgs.push('-r');
  }
  clamArgs.push(scanPath);

  const res = await executeCommand(binary, clamArgs, {
    timeoutMs,
    maxBytes: 64_000,
    signal: ctx.signal,
    customEnv: ctx.customEnv
  });

  const durationMs = Date.now() - started;

  if (res.unavailable) {
    return {
      toolId: 'clamav',
      status: 'unavailable',
      summary: 'ClamAV (clamscan) is not installed.',
      output: '',
      durationMs,
      evidence: [],
      warnings: [],
      errors: ['clamscan executable not found.'],
      permissionLimited: false,
      scope: scanPath
    };
  }

  if (res.aborted) {
    const partialOutput = (res.stdout + '\n' + res.stderr).trim();
    const partialReport = parseClamavOutput(partialOutput);
    return {
      toolId: 'clamav',
      status: 'cancelled',
      summary: `ClamAV scan of "${scanPath}" was cancelled by user signal (Ctrl+C).`,
      output: partialOutput || res.stdout || 'Scan was cancelled before producing output.',
      durationMs,
      evidence: [
        res.stdout,
        JSON.stringify({
          cancelled: true,
          partialReport,
          partialOutputCaptured: res.stdout.length > 0,
          scannedDirectories: partialReport.scannedDirectories ?? 0,
          scannedFiles: partialReport.scannedFiles ?? 0,
          infectedFiles: partialReport.infectedFiles ?? 0,
          scanErrors: partialReport.scanErrors ?? 0,
          unreadableFiles: partialReport.errors
        })
      ],
      warnings: ['Scan was cancelled by user before completion. Results are incomplete.'],
      errors: [],
      permissionLimited: false,
      exitCode: res.code,
      scope: scanPath
    };
  }

  if (res.timedOut) {
    const partialOutput = (res.stdout + '\n' + res.stderr).trim();
    const partialReport = parseClamavOutput(partialOutput);
    const timeoutSeconds = Math.round(timeoutMs / 1000);
    const summary = `ClamAV scan of "${scanPath}" timed out after ${timeoutSeconds}s: scan was incomplete and terminated prematurely.`;

    const warnings = [
      `Scan timed out after ${timeoutSeconds}s before completion. Results are incomplete.`,
      'Do NOT treat this result as clean: the target filesystem was only partially scanned.'
    ];

    if (partialReport.infections.length > 0) {
      warnings.push(`Infected files detected before timeout (${partialReport.infections.length}): ${partialReport.infections.join(', ')}`);
    }

    if (partialReport.scannedFiles && partialReport.scannedFiles > 0) {
      warnings.push(`Files scanned before timeout: ${partialReport.scannedFiles}`);
    }

    if (partialReport.scannedDirectories && partialReport.scannedDirectories > 0) {
      warnings.push(`Directories scanned before timeout: ${partialReport.scannedDirectories}`);
    }

    if (partialReport.scanErrors && partialReport.scanErrors > 0) {
      warnings.push(`Errors encountered before timeout: ${partialReport.scanErrors}`);
    }

    return {
      toolId: 'clamav',
      status: 'timeout',
      summary,
      output: partialOutput || res.stdout || 'Scan terminated due to timeout before any output was received.',
      durationMs,
      evidence: [
        res.stdout,
        JSON.stringify({
          timeoutMs,
          incomplete: true,
          report: partialReport,
          partialOutputCaptured: res.stdout.length > 0,
          scannedDirectories: partialReport.scannedDirectories ?? 0,
          scannedFiles: partialReport.scannedFiles ?? 0,
          infectedFiles: partialReport.infectedFiles ?? 0,
          scanErrors: partialReport.scanErrors ?? 0,
          unreadableFiles: partialReport.errors,
          exitStatus: res.code
        })
      ],
      warnings,
      errors: [`ClamAV scan exceeded timeout limit of ${timeoutSeconds}s and was terminated.`],
      permissionLimited: false,
      exitCode: res.code,
      scope: scanPath
    };
  }

  const fullOutput = (res.stdout + '\n' + res.stderr).trim();
  const isDbMissing = /no (?:supported )?database files found|cli_loaddbdir|no virus database found/i.test(fullOutput);

  if (isDbMissing) {
    return {
      toolId: 'clamav',
      status: 'unavailable',
      summary: 'ClamAV database unavailable: No signature database files found in /var/lib/clamav. Run freshclam to download virus definitions before scanning.',
      output: res.stdout || res.stderr,
      durationMs,
      evidence: [fullOutput],
      warnings: ['Virus signature database is missing or unreadable.'],
      errors: ['ClamAV virus database is missing or unreadable. Run freshclam as root to download signatures.'],
      permissionLimited: false,
      exitCode: res.code,
      scope: scanPath
    };
  }

  // Parse structured scan report
  const report = parseClamavOutput(fullOutput);
  const scannedFiles = report.scannedFiles ?? 0;
  const infectedFiles = report.infectedFiles ?? 0;
  const hasUnreadableErrors = (report.scanErrors ?? 0) > 0 ||
    /can't access|permission denied|can't open|access denied/i.test(fullOutput);

  // Status classification
  let status: ToolRunStatus;
  let summary: string;
  const warnings: string[] = [];
  const errors: string[] = [];

  if (res.permissionDenied && scannedFiles === 0) {
    status = 'permission_error';
    summary = `ClamAV scan of ${scanPath}: permission denied — no files could be scanned.`;
    errors.push('Permission denied accessing scan target.');
  } else if (scannedFiles === 0 && (hasUnreadableErrors || res.code === 2)) {
    status = 'failed';
    summary = `ClamAV scan of ${scanPath}: failed — 0 files scanned with errors.`;
    errors.push(res.stderr || 'Scan failed: no files could be read.');
  } else if (scannedFiles === 0) {
    // Empty directory, no errors — note 0 files but don't claim clean
    status = 'success';
    summary = `ClamAV scan of ${scanPath}: completed — 0 files scanned (directory may be empty).`;
    warnings.push('Zero files were scanned. The target may be an empty directory.');
  } else if (hasUnreadableErrors) {
    status = 'partial';
    summary = infectedFiles > 0
      ? `ClamAV PARTIAL scan of ${scanPath}: ${infectedFiles} infected file(s) found, but some files could not be read.`
      : `ClamAV PARTIAL scan of ${scanPath}: ${scannedFiles} files scanned, some files could not be read.`;
    warnings.push('Some files were unreadable due to permission errors — scan is incomplete.');
    if (infectedFiles > 0) warnings.push('Infected files found! Check output.');
  } else if (infectedFiles > 0) {
    status = 'success';
    summary = `ClamAV scan of ${scanPath}: infected files detected — ${infectedFiles} infected file(s) detected in ${scannedFiles} files scanned.`;
    warnings.push('Infected files found! Check output.');
  } else {
    status = 'success';
    summary = `ClamAV scan of ${scanPath}: no malware detected in ${scannedFiles} files scanned.`;
  }

  if (res.code === 2 && status !== 'failed' && status !== 'partial') {
    errors.push(res.stderr || 'Some errors occurred during scan.');
  }

  return {
    toolId: 'clamav',
    status,
    summary,
    output: res.stdout || res.stderr,
    durationMs,
    evidence: [res.stdout, JSON.stringify(report)],
    warnings,
    errors,
    permissionLimited: res.permissionDenied || hasUnreadableErrors,
    exitCode: res.code,
    scope: scanPath
  };
}


// 9. auditd (Kernel Audit System)
//
// Two DISTINCT checks are modelled separately and never conflated:
//   - service: `systemctl is-active auditd`  (unprivileged, reports the systemd unit state only)
//   - kernel:  `auditctl -s`                 (privileged: needs CAP_AUDIT_CONTROL / root)
// A service state is NOT evidence that the kernel audit subsystem was verified.

export type AuditdScope = 'kernel' | 'service' | 'full';

export interface AuditdServiceCheck {
  outcome: 'ok' | 'unavailable' | 'inconclusive' | 'cancelled';
  /** systemd active state, only present when it was positively determined. */
  state?: string | undefined;
}

export interface AuditdKernelCheck {
  outcome: 'ok' | 'permission_denied' | 'unavailable' | 'failed' | 'timeout' | 'cancelled' | 'skipped';
  output?: string | undefined;
  error?: string | undefined;
  elevated?: boolean | undefined;
  exitCode?: number | null | undefined;
}

const SYSTEMD_ACTIVE_STATES = new Set([
  'active',
  'inactive',
  'failed',
  'activating',
  'deactivating',
  'reloading',
  'maintenance'
]);

const AUDITD_PERMISSION_TEXT = /must be root|permission denied|operation not permitted|not permitted|requires root|password is required|not in the sudoers/i;

const AUDITD_KERNEL_DENIED_NOTE =
  'Kernel audit status (auditctl -s) was NOT verified: querying the kernel audit subsystem requires root privileges or CAP_AUDIT_CONTROL and access was denied.';

/**
 * Pure composition of the two audit checks into one honest tool result.
 *
 * Rules:
 *  - Only the checks REQUESTED by `scope` count toward the outcome.
 *  - `success`  → every requested check succeeded.
 *  - `partial`  → more than one check was requested, and some (but not all) produced real evidence.
 *  - Otherwise  → the failure of the primary requested check decides: permission_error / unavailable /
 *                 timeout / failed. Valid service evidence obtained along the way is still returned.
 *  - A denied kernel query is never reported as a verified audit status.
 */
export function composeAuditdResult(
  scope: AuditdScope,
  service: AuditdServiceCheck,
  kernel: AuditdKernelCheck,
  durationMs: number
): ToolRunOutput {
  const wantService = scope === 'service' || scope === 'full';
  const wantKernel = scope === 'kernel' || scope === 'full';

  const serviceLine =
    service.outcome === 'ok' && service.state ? `auditd system service is ${service.state}.` : '';
  const serviceObtained = service.outcome === 'ok' && Boolean(serviceLine);
  const kernelObtained = kernel.outcome === 'ok';

  const base = {
    toolId: 'auditd' as const,
    durationMs
  };

  // Evidence: only real observations. Never a denial note, never a claim of verification.
  const evidence: string[] = [];
  if (serviceObtained) evidence.push(`[service] ${serviceLine}`);
  if (kernelObtained && kernel.output) evidence.push(`[kernel] ${kernel.output}`);

  const warnings: string[] = [];
  const errors: string[] = [];
  const outputLines: string[] = [];
  if (serviceObtained) {
    outputLines.push(`Service status (unprivileged systemctl check): ${serviceLine}`);
  } else if (wantService) {
    outputLines.push(
      service.outcome === 'unavailable'
        ? 'Service status: could not be determined (systemctl is not available).'
        : 'Service status: could not be determined (systemctl returned no recognizable state).'
    );
  }
  if (kernelObtained) {
    outputLines.push(`Kernel audit status${kernel.elevated ? ' (elevated, user-approved)' : ''}:\n${kernel.output ?? ''}`.trimEnd());
  } else if (kernel.outcome === 'permission_denied') {
    outputLines.push(AUDITD_KERNEL_DENIED_NOTE);
    warnings.push(AUDITD_KERNEL_DENIED_NOTE);
  } else if (kernel.outcome !== 'skipped') {
    outputLines.push(`Kernel audit status: not obtained (${kernel.outcome}${kernel.error ? `: ${kernel.error}` : ''}).`);
  }
  if (serviceObtained && kernel.outcome === 'permission_denied') {
    warnings.push('The auditd service state above does not verify the kernel audit subsystem.');
  }
  if (serviceObtained && service.state !== 'active' && kernelObtained) {
    warnings.push(`auditd service reports "${service.state}" although the kernel audit subsystem responded.`);
  }
  if (serviceObtained && service.state !== 'active' && !kernelObtained && wantService && !wantKernel) {
    warnings.push(`auditd service is not running (state: ${service.state}).`);
  }
  const output = outputLines.join('\n');

  // Cancellation always wins and never reports success.
  if (kernel.outcome === 'cancelled' || service.outcome === 'cancelled') {
    return {
      ...base,
      status: 'cancelled',
      summary: 'auditd check was cancelled.',
      output,
      evidence,
      warnings: ['Operation cancelled before completion.', ...warnings],
      errors: [],
      permissionLimited: false
    };
  }

  const requested: boolean[] = [];
  if (wantService) requested.push(serviceObtained);
  if (wantKernel) requested.push(kernelObtained);
  const okCount = requested.filter(Boolean).length;
  const permissionLimited = kernel.outcome === 'permission_denied' && wantKernel;

  // All requested checks produced evidence
  if (okCount === requested.length) {
    let summary: string;
    if (scope === 'service') {
      summary = `${serviceLine} (service state only; kernel audit subsystem not queried).`;
    } else if (scope === 'full') {
      summary = `Linux audit system status retrieved (kernel query${kernel.elevated ? ', elevated' : ''} and service check). ${serviceLine}`;
    } else {
      summary = `Linux audit system status retrieved${kernel.elevated ? ' (elevated)' : ''}.`;
    }
    return {
      ...base,
      status: 'success',
      summary,
      output,
      evidence,
      warnings,
      errors: [],
      permissionLimited: false,
      ...(kernel.exitCode !== undefined ? { exitCode: kernel.exitCode } : {})
    };
  }

  // Some, but not all, requested checks produced evidence → genuinely partial
  if (okCount > 0) {
    const missing: string[] = [];
    if (wantKernel && !kernelObtained) {
      missing.push(
        kernel.outcome === 'permission_denied'
          ? 'kernel audit status was denied (requires root or CAP_AUDIT_CONTROL)'
          : `kernel audit status was not obtained (${kernel.outcome})`
      );
    }
    if (wantService && !serviceObtained) missing.push('service state could not be determined');
    return {
      ...base,
      status: 'partial',
      summary: `Partial auditd result: ${missing.join('; ')}. ${serviceObtained ? serviceLine : 'Kernel audit status retrieved.'}`.trim(),
      output,
      evidence,
      warnings,
      errors: kernel.outcome === 'permission_denied' ? ['Permission denied for kernel audit status.'] : kernel.error ? [kernel.error] : [],
      permissionLimited
    };
  }

  // No requested check produced evidence: classify by the primary requested check.
  if (wantKernel) {
    switch (kernel.outcome) {
      case 'permission_denied':
        return {
          ...base,
          status: 'permission_error',
          summary:
            'Querying the kernel audit status (auditctl -s) requires root privileges or CAP_AUDIT_CONTROL; access was denied and audit status was not verified.',
          output,
          evidence,
          warnings,
          errors: ['Permission denied for kernel audit status.'],
          permissionLimited: true
        };
      case 'unavailable':
        return {
          ...base,
          status: 'unavailable',
          summary: 'auditctl is not installed.',
          output,
          evidence,
          warnings,
          errors: ['auditctl command not found.'],
          permissionLimited: false
        };
      case 'timeout':
        return {
          ...base,
          status: 'timeout',
          summary: 'Timed out querying the kernel audit status (auditctl -s).',
          output,
          evidence,
          warnings,
          errors: ['Execution timeout.'],
          permissionLimited: false
        };
      default:
        return {
          ...base,
          status: 'failed',
          summary: 'Failed to query auditctl.',
          output: kernel.output || kernel.error || output,
          evidence,
          warnings,
          errors: [kernel.error ?? 'auditctl failed.'],
          permissionLimited: false,
          ...(kernel.exitCode !== undefined ? { exitCode: kernel.exitCode } : {})
        };
    }
  }

  // scope === 'service' and the state could not be determined
  return {
    ...base,
    status: service.outcome === 'unavailable' ? 'unavailable' : 'failed',
    summary:
      service.outcome === 'unavailable'
        ? 'systemctl is not available; auditd service state could not be determined.'
        : 'Could not determine the auditd service state.',
    output,
    evidence,
    warnings,
    errors: ['auditd service state not determined.'],
    permissionLimited: false
  };
}

export async function runAuditd(
  args: { lines?: number; privileged?: boolean; scope?: AuditdScope } = {},
  ctx: ExecutionContext = {}
): Promise<ToolRunOutput> {
  const started = Date.now();
  const binary = ctx.customBinary ?? 'auditctl';
  const scope: AuditdScope = args.scope ?? 'kernel';
  const wantKernel = scope === 'kernel' || scope === 'full';

  // 1. Unprivileged service state (always cheap and safe; kept as separate evidence)
  let service: AuditdServiceCheck = { outcome: 'unavailable' };
  try {
    const svcRes = await executeCommand('systemctl', ['is-active', 'auditd'], {
      timeoutMs: 3_000,
      maxBytes: 1_000,
      signal: ctx.signal,
      customEnv: ctx.customEnv
    });
    if (svcRes.aborted || ctx.signal?.aborted) {
      service = { outcome: 'cancelled' };
    } else if (svcRes.unavailable) {
      service = { outcome: 'unavailable' };
    } else {
      // Only a recognised systemd state counts. Empty/garbled output (e.g. "System has not been
      // booted with systemd") must NOT be reported as "inactive".
      const state = svcRes.stdout.trim().split('\n')[0]?.trim().toLowerCase() ?? '';
      service = SYSTEMD_ACTIVE_STATES.has(state) ? { outcome: 'ok', state } : { outcome: 'inconclusive' };
    }
  } catch {
    service = { outcome: 'inconclusive' };
  }

  if (service.outcome === 'cancelled') {
    return composeAuditdResult(scope, service, { outcome: 'cancelled' }, Date.now() - started);
  }

  // Service-only request: the privileged kernel query is never attempted.
  if (!wantKernel) {
    return composeAuditdResult(scope, service, { outcome: 'skipped' }, Date.now() - started);
  }

  // 2. Privileged kernel audit status via auditctl (first attempt is unprivileged and read-only)
  const res = await executeCommand(binary, ['-s'], {
    timeoutMs: boundTimeout(10_000, ctx.timeoutMs),
    maxBytes: 32_000,
    signal: ctx.signal,
    customEnv: ctx.customEnv
  });

  let kernel: AuditdKernelCheck;
  if (res.aborted || ctx.signal?.aborted) {
    kernel = { outcome: 'cancelled' };
  } else if (res.unavailable) {
    kernel = { outcome: 'unavailable' };
  } else if (res.timedOut) {
    kernel = { outcome: 'timeout' };
  } else if (res.permissionDenied || /must be root/i.test(res.stdout) || /must be root/i.test(res.stderr)) {
    kernel = { outcome: 'permission_denied', error: res.stderr || undefined };

    // Optional, explicitly-approved elevation of this ONE registered operation. Never automatic.
    if (ctx.approvalHandler && args.privileged) {
      const auth = await ctx.approvalHandler(
        '[Kraken Permission Request] Querying kernel audit subsystem status requires CAP_AUDIT_CONTROL or root.\n' +
          'Operation: auditctl -s\n' +
          'Executable: /usr/sbin/auditctl\n' +
          'Scope: kernel audit status\n' +
          'Reason: Netlink audit socket queries require superuser capabilities.\n' +
          'Do you authorize executing this operation with elevation?'
      );
      if (auth) {
        const privRes = await executePrivilegedOperation('auditd:status', {}, {
          authorized: true,
          signal: ctx.signal,
          customEnv: ctx.customEnv,
          ...(ctx.privilegedExecutor ? { privilegedExecutor: ctx.privilegedExecutor } : {})
        });
        if (privRes.aborted || ctx.signal?.aborted) {
          kernel = { outcome: 'cancelled' };
        } else if (privRes.ok) {
          kernel = { outcome: 'ok', output: privRes.stdout, elevated: true, exitCode: privRes.code };
        } else if (privRes.permissionDenied || AUDITD_PERMISSION_TEXT.test(privRes.stderr)) {
          kernel = { outcome: 'permission_denied', error: privRes.stderr || undefined };
        } else if (privRes.unavailable) {
          kernel = { outcome: 'permission_denied', error: 'Privileged execution helper is not available.' };
        } else {
          kernel = { outcome: 'failed', error: privRes.stderr || 'Privileged auditctl failed.', exitCode: privRes.code };
        }
      }
    }
  } else if (res.ok) {
    kernel = { outcome: 'ok', output: res.stdout, exitCode: res.code };
  } else {
    kernel = { outcome: 'failed', output: res.stdout, error: res.stderr, exitCode: res.code };
  }

  return composeAuditdResult(scope, service, kernel, Date.now() - started);
}

// 10. tshark (Protocol Analyzer) — Requires Approval
//
// Two modes with DIFFERENT privilege models:
//   - offline: `tshark -r <file>` analyses an existing capture. Needs only read access to the file;
//              it never requires (and never performs) a capture-privilege preflight.
//   - live:    delegated to runTsharkLiveCapture(), which performs the permission preflight, requires
//              explicit approval, and bounds duration (1–300s) and output.
export async function runTshark(
  args: {
    captureFile?: string | undefined;
    durationSeconds?: number | undefined;
    interface?: string | undefined;
    mode?: 'offline' | 'live' | undefined;
    outputPath?: string | undefined;
    reportPath?: string | undefined;
  } = {},
  ctx: ExecutionContext = {}
): Promise<ToolRunOutput> {
  const hasCaptureFile = typeof args.captureFile === 'string' && args.captureFile.trim().length > 0;

  // Explicit 'live', or no mode and no capture file (the documented default) → live capture.
  if (args.mode === 'live' || (args.mode === undefined && !hasCaptureFile)) {
    return runTsharkLiveCapture(args, ctx);
  }

  const started = Date.now();

  // Explicit 'offline' without a file must never silently fall through to a live capture.
  if (!hasCaptureFile) {
    return {
      toolId: 'tshark',
      status: 'failed',
      summary: 'Offline tshark analysis requires a captureFile (PCAP/PCAPNG path).',
      output: '',
      durationMs: Date.now() - started,
      evidence: [],
      warnings: ['No live capture was started: mode "offline" requires an existing capture file.'],
      errors: ['Missing captureFile for offline analysis.'],
      permissionLimited: false
    };
  }

  const file = args.captureFile!.trim();
  const scope = file;

  // Privacy protection: prohibit hex payload dumping flags
  if (file.startsWith('-') || file.includes('\0') || /\b-[xX]\b|--hexdump/i.test(file)) {
    return {
      toolId: 'tshark',
      status: 'failed',
      summary: 'Invalid capture file argument: payload dumping flags (-x, --hexdump) and option prefixes are forbidden for privacy.',
      output: '',
      durationMs: Date.now() - started,
      evidence: [],
      warnings: ['Packet payload dumping is forbidden.'],
      errors: ['Invalid or prohibited capture file path.'],
      permissionLimited: false,
      scope: file
    };
  }

  const approved = await checkApproval('tshark packet analysis (header & summary statistics only)', scope, ctx);
  if (!approved) {
    return {
      toolId: 'tshark',
      status: 'cancelled',
      summary: 'tshark packet analysis was cancelled by user.',
      output: '',
      durationMs: Date.now() - started,
      evidence: [],
      warnings: ['Operation cancelled by user.'],
      errors: [],
      permissionLimited: false,
      scope
    };
  }

  const binary = ctx.customBinary ?? 'tshark';
  // Bounded: at most 50 packets, 30s, 32KB of output.
  const cmdArgs = ['-r', file, '-c', '50', '-q', '-z', 'io,phs'];

  const offlineTimeoutMs = boundTimeout(30_000, ctx.timeoutMs);
  const res = await executeCommand(binary, cmdArgs, {
    timeoutMs: offlineTimeoutMs,
    maxBytes: 32_000,
    signal: ctx.signal,
    customEnv: ctx.customEnv
  });

  const durationMs = Date.now() - started;

  if (res.aborted || ctx.signal?.aborted) {
    return {
      toolId: 'tshark',
      status: 'cancelled',
      summary: 'tshark packet analysis was cancelled.',
      output: '',
      durationMs,
      evidence: [],
      warnings: ['Analysis process was aborted by user signal.'],
      errors: [],
      permissionLimited: false,
      scope
    };
  }

  if (res.unavailable) {
    return {
      toolId: 'tshark',
      status: 'unavailable',
      summary: 'tshark executable is not installed.',
      output: '',
      durationMs,
      evidence: [],
      warnings: [],
      errors: ['tshark command not found.'],
      permissionLimited: false,
      scope
    };
  }

  if (res.timedOut) {
    return {
      toolId: 'tshark',
      status: 'timeout',
      summary: `tshark offline analysis timed out after ${Math.round(offlineTimeoutMs / 1000)} seconds.`,
      output: sanitizeTsharkOutput(res.stderr),
      durationMs,
      evidence: [],
      warnings: ['Analysis process exceeded the timeout threshold.'],
      errors: ['Execution timeout during offline analysis.'],
      permissionLimited: false,
      scope
    };
  }

  if (res.permissionDenied) {
    return {
      toolId: 'tshark',
      status: 'permission_error',
      summary: `Permission denied reading capture file "${file}".`,
      output: sanitizeTsharkOutput(res.stderr),
      durationMs,
      evidence: [],
      warnings: ['Offline analysis needs only read access to the capture file; it does not require capture privileges.'],
      errors: ['Permission denied.'],
      permissionLimited: true,
      scope
    };
  }

  // Filter out any potential payload hex dumps for privacy (stdout AND stderr)
  const sanitizedOutput = sanitizeTsharkOutput(res.stdout);
  const sanitizedStderr = sanitizeTsharkOutput(res.stderr);

  // Output hit the 32KB bound: what was captured is real but incomplete → partial, never "success".
  if (res.overflow) {
    return {
      toolId: 'tshark',
      status: 'partial',
      summary: 'tshark analysis output was truncated at 32KB.',
      output: sanitizedOutput,
      durationMs,
      evidence: [sanitizedOutput],
      warnings: ['Output was truncated at 32KB.'],
      errors: [],
      permissionLimited: false,
      exitCode: res.code,
      scope
    };
  }

  return {
    toolId: 'tshark',
    status: res.ok ? 'success' : 'failed',
    summary: res.ok ? 'tshark analysis completed.' : 'tshark failed.',
    output: sanitizedOutput || sanitizedStderr,
    durationMs,
    evidence: [sanitizedOutput],
    warnings: [],
    errors: res.ok ? [] : [sanitizedStderr],
    permissionLimited: false,
    exitCode: res.code,
    scope
  };
}

// 11. rkhunter (Rootkit Hunter) — Requires Approval
export async function runRkhunter(
  args: { checkMode?: 'check' | 'rwo'; options?: string[] } = {},
  ctx: ExecutionContext = {}
): Promise<ToolRunOutput> {
  const started = Date.now();
  const approved = await checkApproval('Rootkit Hunter', 'local system', ctx);
  if (!approved) {
    return {
      toolId: 'rkhunter',
      status: 'cancelled',
      summary: 'rkhunter scan was cancelled by user.',
      output: '',
      durationMs: Date.now() - started,
      evidence: [],
      warnings: ['Operation cancelled by user.'],
      errors: [],
      permissionLimited: false
    };
  }

  // Reject unsupported flags such as --quick which causes "Invalid option specified: --quick"
  const rawOpts = args.options ?? [];
  if (rawOpts.some((opt) => opt === '--quick' || opt.includes('quick'))) {
    return {
      toolId: 'rkhunter',
      status: 'failed',
      summary: 'rkhunter does not support the "--quick" option. Supported flags are --check, --sk, --nocolors, and --rwo.',
      output: '',
      durationMs: Date.now() - started,
      evidence: [],
      warnings: ['Invalid flag specified for rkhunter.'],
      errors: ['Option "--quick" is invalid for rkhunter.'],
      permissionLimited: false
    };
  }

  // Detect insufficient privileges before launching the scan where possible
  const isLinux = process.platform === 'linux';
  const isNonRoot = typeof process.getuid === 'function' && process.getuid() !== 0;
  if (isLinux && isNonRoot && !ctx.customEnv && !ctx.customBinary) {
    if (ctx.approvalHandler) {
      const auth = await ctx.approvalHandler(
        '[Kraken Permission Request] rkhunter requires root superuser privileges to inspect system files and memory.\n' +
        'Operation: rkhunter --check --sk --nocolors --rwo\n' +
        'Executable: /usr/bin/rkhunter\n' +
        'Scope: local system\n' +
        'Reason: Rootkit inspection requires superuser capabilities.\n' +
        'Do you authorize executing this operation with elevation?'
      );
      if (auth) {
        const privRes = await executePrivilegedOperation('rkhunter:check', {}, {
          authorized: true,
          signal: ctx.signal,
          customEnv: ctx.customEnv
        });
        const durationMs = Date.now() - started;
        return {
          toolId: 'rkhunter',
          status: privRes.ok ? 'success' : 'failed',
          summary: privRes.ok ? 'rkhunter system scan completed (elevated).' : 'rkhunter scan failed.',
          output: privRes.stdout || privRes.stderr,
          durationMs,
          evidence: [privRes.stdout],
          warnings: [],
          errors: privRes.ok ? [] : [privRes.stderr],
          permissionLimited: false,
          exitCode: privRes.code
        };
      }
    }

    return {
      toolId: 'rkhunter',
      status: 'permission_error',
      summary: 'rkhunter requires root privileges to perform system checks. Run the CLI as root or configure sudo permissions if auditing is required.',
      output: 'You must be the root user to run this program.',
      durationMs: Date.now() - started,
      evidence: [],
      warnings: ['rkhunter requires superuser access to inspect kernel and system binaries.'],
      errors: ['Root privileges are required to run rkhunter.'],
      permissionLimited: true
    };
  }

  const binary = ctx.customBinary ?? 'rkhunter';
  // Use valid flags: --check, --sk (skip keypress), --nocolors, --rwo (report warnings only)
  const cmdArgs = ['--check', '--sk', '--nocolors', '--rwo'];

  const res = await executeCommand(binary, cmdArgs, {
    timeoutMs: 60_000,
    maxBytes: 32_000,
    signal: ctx.signal,
    customEnv: ctx.customEnv
  });

  const durationMs = Date.now() - started;

  if (res.unavailable) {
    return {
      toolId: 'rkhunter',
      status: 'unavailable',
      summary: 'rkhunter executable is not installed.',
      output: '',
      durationMs,
      evidence: [],
      warnings: [],
      errors: ['rkhunter command not found.'],
      permissionLimited: false
    };
  }

  const output = res.stdout + '\n' + res.stderr;

  const isPermissionDenied =
    res.permissionDenied ||
    /you must be (?:the )?root(?: user)?|root privileges are required|need to be root/i.test(output);
  if (isPermissionDenied) {
    return {
      toolId: 'rkhunter',
      status: 'permission_error',
      summary: 'rkhunter requires root privileges to scan the system.',
      output: res.stdout || res.stderr,
      durationMs,
      evidence: [],
      warnings: ['Operation requires root privileges.'],
      errors: ['Root privileges are required to run rkhunter.'],
      permissionLimited: true,
      exitCode: res.code
    };
  }

  if (res.timedOut) {
    return {
      toolId: 'rkhunter',
      status: 'timeout',
      summary: 'rkhunter scan timed out.',
      output: res.stdout,
      durationMs,
      evidence: [],
      warnings: [],
      errors: ['rkhunter scan exceeded 60 seconds.'],
      permissionLimited: false
    };
  }

  const isInvalidOption = /invalid option specified|unrecognized option/i.test(output);
  if (isInvalidOption) {
    return {
      toolId: 'rkhunter',
      status: 'failed',
      summary: `rkhunter command syntax error: ${res.stderr.trim() || res.stdout.trim()}`,
      output: res.stdout || res.stderr,
      durationMs,
      evidence: [],
      warnings: [],
      errors: [res.stderr.trim() || 'Invalid option specified.'],
      permissionLimited: false,
      exitCode: res.code
    };
  }

  // Parse findings: distinguish configuration alerts from rootkit infections
  const lines = output.split('\n');
  const rootkitAlerts: string[] = [];
  const configWarnings: string[] = [];

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (/(?:suspected\s+rootkits?:\s*0|none\s+found|not\s+found|0\s+warnings)/i.test(trimmed)) {
      continue;
    }
    if (/suspected\s+rootkits?:\s*[1-9]\d*/i.test(trimmed)) {
      rootkitAlerts.push(trimmed);
      continue;
    }
    if (/warning/i.test(trimmed)) {
      if (/rootkit|trojan|worm|malware|infected/i.test(trimmed)) {
        rootkitAlerts.push(trimmed);
      } else {
        configWarnings.push(trimmed);
      }
    }
  }

  let summary: string;
  const warningsList: string[] = [];

  if (rootkitAlerts.length > 0) {
    summary = `rkhunter ALERT: ${rootkitAlerts.length} potential rootkit/malware indicator(s) detected!`;
    warningsList.push(...rootkitAlerts);
  } else if (configWarnings.length > 0) {
    summary = `rkhunter scan completed: ${configWarnings.length} system configuration warning(s) reported (no rootkits detected).`;
    warningsList.push(...configWarnings.slice(0, 10));
  } else if (res.ok || res.code === 0) {
    summary = 'rkhunter check completed cleanly: no warnings or rootkits found.';
  } else {
    summary = `rkhunter check exited with status ${res.code}.`;
  }

  return {
    toolId: 'rkhunter',
    status: res.ok || res.code === 0 ? 'success' : 'failed',
    summary,
    output: res.stdout || res.stderr,
    durationMs,
    evidence: [res.stdout],
    warnings: warningsList,
    errors: res.ok || res.code === 0 ? [] : [res.stderr || 'rkhunter exited with non-zero status.'],
    permissionLimited: res.permissionDenied,
    exitCode: res.code
  };
}

// 12. Nmap TCP scan — Requires Approval + Private Target Restriction
export async function runNmapTcp(
  args: { target: string },
  ctx: ExecutionContext = {}
): Promise<ToolRunOutput> {
  const started = Date.now();
  const target = (args.target ?? '').trim();

  if (!isAllowedIPv4(target)) {
    return {
      toolId: 'nmap-tcp',
      status: 'failed',
      summary: 'Target rejected: only localhost or RFC1918 private IPv4 addresses are permitted.',
      output: '',
      durationMs: Date.now() - started,
      evidence: [],
      warnings: [],
      errors: ['Target outside authorized private scope.'],
      permissionLimited: false,
      scope: target
    };
  }

  const approved = await checkApproval('Nmap TCP port scan (20 common ports)', target, ctx);
  if (!approved) {
    return {
      toolId: 'nmap-tcp',
      status: 'cancelled',
      summary: `Nmap TCP scan of ${target} was cancelled by user.`,
      output: '',
      durationMs: Date.now() - started,
      evidence: [],
      warnings: ['Scan cancelled by user.'],
      errors: [],
      permissionLimited: false,
      scope: target
    };
  }

  const binary = ctx.customBinary ?? 'nmap';
  const res = await executeCommand(binary, ['-sT', '-T3', '--top-ports', '20', '-oX', '-', target], {
    timeoutMs: 30_000,
    maxBytes: 12_000,
    signal: ctx.signal,
    customEnv: ctx.customEnv
  });

  const durationMs = Date.now() - started;

  if (res.unavailable) {
    return {
      toolId: 'nmap-tcp',
      status: 'unavailable',
      summary: 'Nmap executable is not installed.',
      output: '',
      durationMs,
      evidence: [],
      warnings: [],
      errors: ['nmap command not found.'],
      permissionLimited: false,
      scope: target
    };
  }

  if (res.timedOut) {
    return {
      toolId: 'nmap-tcp',
      status: 'timeout',
      summary: 'Nmap TCP scan timed out.',
      output: '',
      durationMs,
      evidence: [],
      warnings: [],
      errors: ['Nmap exceeded 30-second timeout.'],
      permissionLimited: false,
      scope: target
    };
  }

  if (res.permissionDenied) {
    return {
      toolId: 'nmap-tcp',
      status: 'permission_error',
      summary: 'Nmap permission denied.',
      output: res.stderr,
      durationMs,
      evidence: [],
      warnings: [],
      errors: ['Permission error running Nmap.'],
      permissionLimited: true,
      scope: target
    };
  }

  try {
    const parsed = parseNmapXml(res.stdout);
    const summary = `Nmap TCP scan on ${target} completed.\n${parsed.summary}`;
    return {
      toolId: 'nmap-tcp',
      status: 'success',
      summary,
      output: parsed.summary,
      durationMs,
      evidence: [res.stdout],
      warnings: res.overflow ? ['Output truncated at 12KB.'] : [],
      errors: [],
      permissionLimited: false,
      exitCode: res.code,
      scope: target
    };
  } catch (err) {
    return {
      toolId: 'nmap-tcp',
      status: 'failed',
      summary: 'Could not parse Nmap XML output.',
      output: res.stdout || res.stderr,
      durationMs,
      evidence: [],
      warnings: [],
      errors: [err instanceof Error ? err.message : 'XML parse error'],
      permissionLimited: false,
      scope: target
    };
  }
}

// 13. Nmap Service Detection — Requires Approval + Private Target Restriction
export async function runNmapService(
  args: { target: string },
  ctx: ExecutionContext = {}
): Promise<ToolRunOutput> {
  const started = Date.now();
  const target = (args.target ?? '').trim();

  if (!isAllowedIPv4(target)) {
    return {
      toolId: 'nmap-service',
      status: 'failed',
      summary: 'Target rejected: only localhost or RFC1918 private IPv4 addresses are permitted.',
      output: '',
      durationMs: Date.now() - started,
      evidence: [],
      warnings: [],
      errors: ['Target outside authorized private scope.'],
      permissionLimited: false,
      scope: target
    };
  }

  const approved = await checkApproval('Nmap service detection (20 common ports)', target, ctx);
  if (!approved) {
    return {
      toolId: 'nmap-service',
      status: 'cancelled',
      summary: `Nmap service detection on ${target} was cancelled by user.`,
      output: '',
      durationMs: Date.now() - started,
      evidence: [],
      warnings: ['Scan cancelled by user.'],
      errors: [],
      permissionLimited: false,
      scope: target
    };
  }

  const binary = ctx.customBinary ?? 'nmap';
  const res = await executeCommand(binary, ['-sT', '-sV', '-T3', '--top-ports', '20', '-oX', '-', target], {
    timeoutMs: 60_000,
    maxBytes: 12_000,
    signal: ctx.signal,
    customEnv: ctx.customEnv
  });

  const durationMs = Date.now() - started;

  if (res.unavailable) {
    return {
      toolId: 'nmap-service',
      status: 'unavailable',
      summary: 'Nmap executable is not installed.',
      output: '',
      durationMs,
      evidence: [],
      warnings: [],
      errors: ['nmap command not found.'],
      permissionLimited: false,
      scope: target
    };
  }

  if (res.timedOut) {
    return {
      toolId: 'nmap-service',
      status: 'timeout',
      summary: 'Nmap service scan timed out.',
      output: '',
      durationMs,
      evidence: [],
      warnings: [],
      errors: ['Nmap exceeded 60-second timeout.'],
      permissionLimited: false,
      scope: target
    };
  }

  if (res.permissionDenied) {
    return {
      toolId: 'nmap-service',
      status: 'permission_error',
      summary: 'Nmap permission denied.',
      output: res.stderr,
      durationMs,
      evidence: [],
      warnings: [],
      errors: ['Permission error running Nmap.'],
      permissionLimited: true,
      scope: target
    };
  }

  try {
    const parsed = parseNmapXml(res.stdout);
    const summary = `Nmap service detection on ${target} completed.\n${parsed.summary}`;
    return {
      toolId: 'nmap-service',
      status: 'success',
      summary,
      output: parsed.summary,
      durationMs,
      evidence: [res.stdout],
      warnings: res.overflow ? ['Output truncated at 12KB.'] : [],
      errors: [],
      permissionLimited: false,
      exitCode: res.code,
      scope: target
    };
  } catch (err) {
    return {
      toolId: 'nmap-service',
      status: 'failed',
      summary: 'Could not parse Nmap XML output.',
      output: res.stdout || res.stderr,
      durationMs,
      evidence: [],
      warnings: [],
      errors: [err instanceof Error ? err.message : 'XML parse error'],
      permissionLimited: false,
      scope: target
    };
  }
}

// 14. Nmap Discovery Scan — dynamic network detection, explicit approval, scope-validated target
const DISCOVERY_XML_MAX_BYTES = 512 * 1024;
const DISCOVERY_MAX_LISTED_HOSTS = 256;

/** Extract hosts from possibly truncated Nmap XML (timeout / output overflow): only fully closed <host> blocks count. */
export function parsePartialNmapHosts(xml: string): DiscoveredHostLike[] {
  const blocks = [...xml.matchAll(/<host\b[^>]*>[\s\S]*?<\/host>/g)].map((m) => m[0]);
  if (blocks.length === 0) return [];
  try {
    return parseNmapXml(`<nmaprun>${blocks.join('')}</nmaprun>`).discoveredHosts;
  } catch {
    return [];
  }
}
type DiscoveredHostLike = ReturnType<typeof parseNmapXml>['discoveredHosts'][number];

async function enrichDiscoveredHosts(hosts: DiscoveredHostLike[]): Promise<DiscoveredHostLike[]> {
  let enriched = hosts;
  try {
    const neighRes = await executeCommand('ip', ['neigh', 'show'], { timeoutMs: 3_000, maxBytes: 32_768 });
    if (neighRes.ok && neighRes.stdout) {
      const neighborMap = parseNeighborTable(neighRes.stdout);
      if (neighborMap.size > 0) enriched = enrichWithNeighborTable(enriched, neighborMap);
    }
  } catch {
    /* non-fatal */
  }
  return enriched;
}

function formatHostLines(hosts: DiscoveredHostLike[]): string[] {
  const lines = hosts.slice(0, DISCOVERY_MAX_LISTED_HOSTS).map((h) => {
    let line = `  - ${h.ipv4}`;
    if (h.hostname) line += ` (${h.hostname})`;
    if (h.mac) {
      const src = h.macSource && h.macSource !== 'unavailable' ? ` (${h.macSource})` : '';
      line += ` [MAC: ${h.mac}${src}${h.vendor ? ` - ${h.vendor}` : ''}]`;
    }
    return line;
  });
  if (hosts.length > DISCOVERY_MAX_LISTED_HOSTS) lines.push(`  … and ${hosts.length - DISCOVERY_MAX_LISTED_HOSTS} more host(s) not listed.`);
  return lines;
}

export async function runNmapDiscovery(
  args: { target?: string },
  ctx: ExecutionContext = {}
): Promise<ToolRunOutput> {
  const started = Date.now();
  const requested = typeof args.target === 'string' && args.target.trim() !== '' ? args.target.trim() : undefined;

  const fail = (
    summary: string,
    errors: string[],
    scope: string,
    extra: Partial<ToolRunOutput> = {}
  ): ToolRunOutput => ({
    toolId: 'nmap-discovery',
    status: 'failed',
    summary,
    output: '',
    durationMs: Date.now() - started,
    evidence: [],
    warnings: [],
    errors,
    permissionLimited: false,
    scope,
    ...extra
  });

  // 1. Detect the current network fresh (never cached, never hardcoded). Detection only PROPOSES a scope.
  const detection = await Promise.resolve((ctx.networkDetector ?? (() => detectLocalNetwork()))());
  const detected = detection.status === 'detected' ? detection.network : null;
  const scopes: Cidr[] = [];
  if (detected) {
    const c = parseCidr(detected.subnet);
    if (c) scopes.push(c);
  }
  for (const extra of getConfiguredExtraScopes()) {
    if (!scopes.some((s) => s.cidr === extra.cidr)) scopes.push(extra);
  }

  // 2. Resolve + validate the target against the approved scope.
  let targetCidr: Cidr | null = null;
  if (requested !== undefined) {
    const validation = validateDiscoveryTarget(requested, scopes);
    if (!validation.ok) {
      const pinned = `discovery is strictly pinned to the detected local network${scopes.length ? ` (${scopes.map((s) => s.cidr).join(', ')})` : ''}`;
      return fail(
        `Target rejected: ${pinned}. ${validation.message}`,
        [validation.message, detected ? '' : (detection.status !== 'detected' ? detection.reason : '')].filter(Boolean),
        requested
      );
    }
    targetCidr = validation.target;
  } else if (detected) {
    targetCidr = parseCidr(detected.scanRange);
  }

  if (!targetCidr) {
    // No target requested and nothing detected: this is "no usable network", not a scan failure.
    const reason = detection.status === 'detected' ? 'No scan range could be determined.' : detection.reason;
    const label =
      detection.status === 'ambiguous'
        ? 'Network ambiguous'
        : detection.status === 'not_private'
          ? 'Network not eligible'
          : 'Network unreachable';
    return fail(`${label}: ${reason}`, [reason], requested ?? 'none');
  }
  const target = targetCidr.cidr;

  // 3. Reachability pre-check: an interface whose connected route is missing cannot reach its own subnet.
  if (detected && detected.connectedRoutePresent === false && scopes[0] && cidrContains(scopes[0], targetCidr)) {
    const msg = `No connected route for ${detected.subnet} on ${detected.interface}; the network is not reachable.`;
    return fail(`Network unreachable: ${msg}`, [msg], target, {
      evidence: [JSON.stringify({ outcome: 'network_unreachable', interface: detected.interface, ip: detected.ip, subnet: detected.subnet, scanRange: target })]
    });
  }

  // 4. Explicit approval, showing exactly what was detected. A pre-granted approval (ctx.approved) must still match
  // the network the user was last shown, so switching Wi-Fi between proposal and approval cannot redirect a scan.
  const detailLines: string[] = detected
    ? [
        `Detected interface: ${detected.interface}`,
        `Detected IP: ${detected.ip}`,
        `Detected subnet: ${detected.subnet}`,
        ...(detected.gateway ? [`Default gateway: ${detected.gateway}`] : []),
        `Proposed scan range: ${target}`,
        ...detected.warnings,
        'Confirm that you are authorized to scan this network before proceeding.'
      ]
    : [
        `Scan range: ${target} (operator-configured; no matching attached network detected)`,
        'Confirm that you are authorized to scan this network before proceeding.'
      ];

  const prior = getActiveDiscoveryProposal();
  if (ctx.approved === true && prior && detected && prior.subnet !== detected.subnet) {
    clearDiscoveryProposal();
    const msg = `The network changed since approval was requested (was ${prior.subnet} on ${prior.interface}, now ${detected.subnet} on ${detected.interface}). Re-run discovery and confirm the new network.`;
    return {
      ...fail(`Approval no longer valid: ${msg}`, [msg], target),
      status: 'cancelled'
    };
  }
  if (ctx.approved !== true) {
    recordDiscoveryProposal({ interface: detected?.interface ?? 'n/a', ip: detected?.ip ?? 'n/a', subnet: detected?.subnet ?? target, target });
  }

  const approved = await checkApproval('Nmap network discovery (-sn)', target, ctx, detailLines);
  if (!approved) {
    return {
      toolId: 'nmap-discovery',
      status: 'cancelled',
      summary: `Network discovery on ${target} was cancelled by user.`,
      output: '',
      durationMs: Date.now() - started,
      evidence: [],
      warnings: ['Discovery cancelled by user.'],
      errors: [],
      permissionLimited: false,
      scope: target
    };
  }
  clearDiscoveryProposal();

  // 5. Run Nmap with a configurable, bounded timeout. A context override may only SHORTEN the built-in value.
  const hostCount = scannableHostCount(targetCidr.prefix);
  const timeoutMs = Math.max(MIN_DISCOVERY_TIMEOUT_MS, boundTimeout(resolveDiscoveryTimeoutMs(hostCount), ctx.timeoutMs));
  const timeoutLabel = `${Math.round(timeoutMs / 1000)}s`;
  const context = {
    interface: detected?.interface ?? null,
    ip: detected?.ip ?? null,
    subnet: detected?.subnet ?? null,
    scanRange: target,
    timeoutMs
  };

  const binary = ctx.customBinary ?? 'nmap';
  const res = await executeCommand(binary, ['-sn', '-T3', '-oX', '-', target], {
    timeoutMs,
    maxBytes: DISCOVERY_XML_MAX_BYTES,
    signal: ctx.signal,
    customEnv: ctx.customEnv
  });

  const durationMs = Date.now() - started;
  const base = { toolId: 'nmap-discovery' as const, durationMs, scope: target };

  if (res.unavailable) {
    return { ...base, status: 'unavailable', summary: 'Nmap executable is not installed.', output: '', evidence: [], warnings: [], errors: ['nmap command not found.'], permissionLimited: false };
  }

  // 5a0. Aborted by the caller (signal): not a success, not a timeout. Keep whatever complete hosts were seen.
  if (res.aborted) {
    const partialHosts = await enrichDiscoveredHosts(parsePartialNmapHosts(res.stdout));
    const summary = `Network discovery on ${target} was aborted before completion — scan incomplete${partialHosts.length ? `; ${partialHosts.length} host(s) had responded` : ''}.`;
    return {
      ...base,
      status: 'cancelled',
      summary,
      output: partialHosts.length ? `${summary}\n${formatHostLines(partialHosts).join('\n')}` : summary,
      evidence: [JSON.stringify({ ...context, outcome: 'aborted', partial: true, hosts: partialHosts })],
      warnings: ['Results are partial and must not be treated as a complete inventory.'],
      errors: [],
      permissionLimited: false
    };
  }

  // 5a. Timeout: NEVER a success. Report whatever complete host records were emitted before the deadline.
  if (res.timedOut) {
    const partialHosts = await enrichDiscoveredHosts(parsePartialNmapHosts(res.stdout));
    const summary = partialHosts.length
      ? `Nmap discovery TIMED OUT after ${timeoutLabel} — scan incomplete. Partial result: ${partialHosts.length} host(s) responded before the timeout; others may exist.`
      : `Nmap discovery TIMED OUT after ${timeoutLabel} with no hosts found — scan incomplete, the network may be slow, filtered or unreachable.`;
    return {
      ...base,
      status: 'timeout',
      summary,
      output: partialHosts.length ? `${summary}\n${formatHostLines(partialHosts).join('\n')}` : summary,
      evidence: [JSON.stringify({ ...context, outcome: 'timeout', partial: true, hosts: partialHosts })],
      warnings: ['Results are partial and must not be treated as a complete inventory. Increase KRAKEN_DISCOVERY_TIMEOUT_MS or scan a smaller range.'],
      errors: [`Nmap discovery exceeded the ${timeoutLabel} timeout.`],
      permissionLimited: false
    };
  }

  const combined = `${res.stderr}\n${res.permissionDenied || res.ok ? '' : res.stdout.slice(0, 2_000)}`;
  const failureKind = classifyNmapFailure(combined);

  // 5b. Permission error.
  if (res.permissionDenied || (!res.ok && failureKind === 'permission')) {
    return {
      ...base,
      status: 'permission_error',
      summary: `Nmap permission error: ${res.stderr.trim() || 'Access denied.'}`,
      output: res.stderr,
      evidence: [JSON.stringify({ ...context, outcome: 'permission_error' })],
      warnings: [],
      errors: ['Permission error running Nmap discovery.'],
      permissionLimited: true
    };
  }

  // 5c. Unreachable network (reported by Nmap/OS rather than a timeout).
  if (!res.ok && failureKind === 'unreachable') {
    const msg = res.stderr.trim().split('\n')[0] || 'Network is unreachable.';
    return {
      ...base,
      status: 'failed',
      summary: `Network unreachable: Nmap could not reach ${target} (${msg}).`,
      output: res.stderr,
      evidence: [JSON.stringify({ ...context, outcome: 'network_unreachable' })],
      warnings: [],
      errors: [msg],
      permissionLimited: false,
      exitCode: res.code
    };
  }

  // 5d. Parse. Output overflow truncates the XML: report it as partial, never as complete.
  let parsedHosts: DiscoveredHostLike[] | null = null;
  let parseError: string | null = null;
  try {
    parsedHosts = parseNmapXml(res.stdout).discoveredHosts;
  } catch (err) {
    parseError = err instanceof Error ? err.message : 'XML parse error';
  }

  if (res.overflow || (parsedHosts === null && res.stdout.includes('<host'))) {
    const partialHosts = await enrichDiscoveredHosts(parsedHosts ?? parsePartialNmapHosts(res.stdout));
    const summary = `Nmap discovery output was truncated — partial result: ${partialHosts.length} host(s) parsed from incomplete output.`;
    return {
      ...base,
      status: 'partial',
      summary,
      output: `${summary}\n${formatHostLines(partialHosts).join('\n')}`,
      evidence: [JSON.stringify({ ...context, outcome: 'partial', partial: true, hosts: partialHosts })],
      warnings: [`Output exceeded ${Math.round(DISCOVERY_XML_MAX_BYTES / 1024)}KB and was truncated; results are incomplete.`],
      errors: [],
      permissionLimited: false,
      exitCode: res.code
    };
  }

  if (parsedHosts === null || !res.ok) {
    const stderrLine = res.stderr.trim().split('\n')[0];
    return {
      ...base,
      status: 'failed',
      summary: parsedHosts === null ? 'Could not parse Nmap discovery output.' : `Nmap discovery exited with code ${res.code ?? 'unknown'}.`,
      output: res.stdout || res.stderr,
      evidence: [JSON.stringify({ ...context, outcome: 'failed' })],
      warnings: [],
      errors: [parseError ?? stderrLine ?? `Nmap exited with code ${res.code ?? 'unknown'}.`],
      permissionLimited: false,
      exitCode: res.code
    };
  }

  // 5e. Genuine success: Nmap finished, exited 0 and emitted complete XML.
  const enrichedHosts = await enrichDiscoveredHosts(parsedHosts);
  const summary = `Discovered ${enrichedHosts.length} responding host(s) on ${target}.`;
  const hostLines = formatHostLines(enrichedHosts);
  const warnings = detected?.warnings.filter((w) => !w.startsWith('Detected subnet')) ?? [];
  if (enrichedHosts.length === 0) warnings.push('No hosts responded; devices that block ping probes will not appear.');
  return {
    ...base,
    status: 'success',
    summary,
    output: hostLines.length > 0 ? `${summary}\n${hostLines.join('\n')}` : summary,
    evidence: [JSON.stringify({ ...context, outcome: 'success', partial: false, hosts: enrichedHosts })],
    warnings,
    errors: [],
    permissionLimited: false,
    exitCode: res.code
  };
}

// Master dispatch runner
export async function executeTool(
  toolId: ToolId,
  args: Record<string, unknown> = {},
  ctx: ExecutionContext = {}
): Promise<ToolRunOutput> {
  switch (toolId) {
    case 'calculator':
      return runCalculator(args as { expression?: string; a?: number; b?: number }, ctx);
    case 'ss':
      return runSs(args, ctx);
    case 'systemctl':
      return runSystemctl(args, ctx);
    case 'ufw':
      return runUfw(args, ctx);
    case 'nftables':
      return runNftables(args, ctx);
    case 'journalctl':
      return runJournalctl(args, ctx);
    case 'lynis':
      return runLynis(args, ctx);
    case 'clamav':
      return runClamav(args, ctx);
    case 'auditd':
      return runAuditd(args, ctx);
    case 'tshark':
      return runTshark(args, ctx);
    case 'rkhunter':
      return runRkhunter(args, ctx);
    case 'nmap-tcp':
      return runNmapTcp(args as { target: string }, ctx);
    case 'nmap-service':
      return runNmapService(args as { target: string }, ctx);
    case 'nmap-discovery':
      return runNmapDiscovery(args as { target?: string }, ctx);
    default:
      return {
        toolId,
        status: 'failed',
        summary: `Unknown or unhandled tool: ${toolId}`,
        output: '',
        durationMs: 0,
        evidence: [],
        warnings: [],
        errors: [`Tool ${toolId} is not recognized.`],
        permissionLimited: false
      };
  }
}
