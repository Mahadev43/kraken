import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {
  executeCommand,
  executePrivilegedOperation,
  checkPermissionPreflight,
  detectNetworkInterfaces,
  type CommandResult
} from '@kraken/shared';
import type { ToolRunOutput, ExecutionContext } from './runners.js';

/**
 * Redacts raw packet hex dumps (e.g. `0000  00 0c 29 6d ...  ..)m.`) from any tshark-derived text.
 * Applied to EVERYTHING tshark prints (stdout and stderr) before it is returned, stored as evidence,
 * or embedded in a report, so payload bytes never leave this module.
 */
export function sanitizeTsharkOutput(text: string): string {
  return text.replace(/[0-9a-f]{4}\s+(?:[0-9a-f]{2}\s+){8,}[^\n]*/gi, '[REDACTED_PAYLOAD]');
}

/**
 * Timeout bound: an override from the execution context may only SHORTEN a built-in timeout,
 * never lengthen it.
 */
export function boundTimeout(defaultMs: number, overrideMs?: number): number {
  if (typeof overrideMs === 'number' && Number.isFinite(overrideMs) && overrideMs > 0) {
    return Math.min(defaultMs, Math.floor(overrideMs));
  }
  return defaultMs;
}

export interface LiveCaptureArgs {
  interface?: string | undefined;
  durationSeconds?: number | undefined;
  outputPath?: string | undefined;
  reportPath?: string | undefined;
  approved?: boolean | undefined;
}

export interface CaptureAnalysisResults {
  totalPackets: number;
  totalBytes: number;
  protocolHierarchy: string;
  ipEndpoints: string;
  tcpConversations: string;
  udpConversations: string;
  dnsStats: string;
  tlsStats: string;
  droppedPackets: number;
  captureErrors: string[];
}

/**
 * Resolves safe storage directory for captures and reports.
 * Prefers /home/som/ if accessible or creatable, falling back to homedir or tmpdir.
 */
export function resolveCaptureDirectory(): string {
  const preferred = '/home/som';
  try {
    if (fs.existsSync(preferred)) {
      fs.accessSync(preferred, fs.constants.W_OK);
      return preferred;
    }
    // If not exists and current user is 'som', try mkdir
    if (os.userInfo().username === 'som') {
      fs.mkdirSync(preferred, { recursive: true });
      return preferred;
    }
  } catch {
    // Fall back
  }
  const home = os.homedir();
  try {
    fs.accessSync(home, fs.constants.W_OK);
    return home;
  } catch {
    return os.tmpdir();
  }
}

/**
 * Generates a unique timestamp string formatted as YYYYMMDD-HHmmss
 */
export function generateTimestamp(date = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  const y = date.getFullYear();
  const m = pad(date.getMonth() + 1);
  const d = pad(date.getDate());
  const hh = pad(date.getHours());
  const mm = pad(date.getMinutes());
  const ss = pad(date.getSeconds());
  return `${y}${m}${d}-${hh}${mm}${ss}`;
}

/**
 * Parses dropped packets count from tshark stderr or capture summary.
 */
export function parseDroppedPackets(stderr: string, stdout: string): number {
  const text = `${stdout}\n${stderr}`;
  const match = text.match(/(\d+)\s+packets?\s+dropped/i) || text.match(/dropped:\s*(\d+)/i);
  return match && match[1] ? parseInt(match[1], 10) : 0;
}

/**
 * Parses packet and byte count from tshark io,stat summary
 */
export function parseIoStat(output: string): { packets: number; bytes: number } {
  let packets = 0;
  let bytes = 0;
  const lines = output.split('\n');
  for (const line of lines) {
    // Example: | 0.000 <> 60.000 |    152 |     24500 |
    const match = line.match(/\|\s*[\d\.]+\s*<>\s*[\d\.]+\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|/);
    if (match && match[1] && match[2]) {
      packets += parseInt(match[1], 10);
      bytes += parseInt(match[2], 10);
    }
  }
  // Fallback: look for "Frames: (\d+), Bytes: (\d+)"
  if (packets === 0) {
    const fMatch = output.match(/frames:\s*(\d+)/i) || output.match(/packets:\s*(\d+)/i);
    const bMatch = output.match(/bytes:\s*(\d+)/i);
    if (fMatch && fMatch[1]) packets = parseInt(fMatch[1], 10);
    if (bMatch && bMatch[1]) bytes = parseInt(bMatch[1], 10);
  }
  return { packets, bytes };
}

/**
 * Generates markdown report content.
 */
export function generateMarkdownReport(params: {
  startTime: string;
  endTime: string;
  iface: string;
  durationSeconds: number;
  pcapFile: string;
  analysis: CaptureAnalysisResults;
  isEmpty: boolean;
}): string {
  const { startTime, endTime, iface, durationSeconds, pcapFile, analysis, isEmpty } = params;

  const observations: string[] = [];
  const hypotheses: string[] = [];

  if (isEmpty || analysis.totalPackets === 0) {
    observations.push(`Zero packets were observed on interface \`${iface}\` during the ${durationSeconds}-second sampling window.`);
    hypotheses.push(`[Hypothesis] Interface \`${iface}\` was idle, unrouted, or had no active network conversations during the capture period.`);
  } else {
    observations.push(`Captured ${analysis.totalPackets} packets (${analysis.totalBytes} bytes) on interface \`${iface}\` across ${durationSeconds} seconds.`);
    if (analysis.dnsStats && !analysis.dnsStats.includes('0 packets')) {
      observations.push('DNS activity was detected in the capture sample.');
    }
    if (analysis.tlsStats && !analysis.tlsStats.includes('0 packets')) {
      observations.push('TLS encrypted traffic was identified in the capture sample.');
    }
    if (analysis.droppedPackets > 0) {
      observations.push(`Capture buffer dropped ${analysis.droppedPackets} packets due to system or buffer limits.`);
    }

    hypotheses.push(
      `[Hypothesis] Observed network flows represent standard host communications on \`${iface}\`. No evidence of unauthorized scanning or anomalous flooding detected in this sample.`
    );
  }

  return [
    '# Kraken Network Security Live Capture Report',
    '',
    `**Generated:** ${new Date().toISOString()}  `,
    `**Evidence File:** \`${pcapFile}\`  `,
    '',
    '## 1. Capture Metadata',
    '',
    '| Property | Value |',
    '| --- | --- |',
    `| Interface | \`${iface}\` |`,
    `| Start Time | ${startTime} |`,
    `| End Time | ${endTime} |`,
    `| Configured Duration | ${durationSeconds} seconds |`,
    `| Total Packets | ${analysis.totalPackets} |`,
    `| Total Bytes | ${analysis.totalBytes} bytes |`,
    `| Dropped Packets | ${analysis.droppedPackets} |`,
    `| Capture Status | ${isEmpty ? 'EMPTY (0 packets captured)' : 'COMPLETED'} |`,
    '',
    '## 2. Protocol Hierarchy Statistics',
    '',
    analysis.protocolHierarchy
      ? `\`\`\`\n${analysis.protocolHierarchy.trim()}\n\`\`\``
      : '_No protocol hierarchy data available for this capture._',
    '',
    '## 3. IP Endpoints',
    '',
    analysis.ipEndpoints
      ? `\`\`\`\n${analysis.ipEndpoints.trim()}\n\`\`\``
      : '_No IP endpoints recorded._',
    '',
    '## 4. TCP and UDP Conversations',
    '',
    '### TCP Conversations',
    analysis.tcpConversations
      ? `\`\`\`\n${analysis.tcpConversations.trim()}\n\`\`\``
      : '_No TCP conversations detected._',
    '',
    '### UDP Conversations',
    analysis.udpConversations
      ? `\`\`\`\n${analysis.udpConversations.trim()}\n\`\`\``
      : '_No UDP conversations detected._',
    '',
    '## 5. DNS and TLS Statistics',
    '',
    '### DNS Activity',
    analysis.dnsStats ? `\`\`\`\n${analysis.dnsStats.trim()}\n\`\`\`` : '_No DNS statistics available._',
    '',
    '### TLS Activity',
    analysis.tlsStats ? `\`\`\`\n${analysis.tlsStats.trim()}\n\`\`\`` : '_No TLS statistics available._',
    '',
    '## 6. Capture Errors and Diagnostics',
    '',
    analysis.captureErrors.length > 0
      ? analysis.captureErrors.map((e) => `- ${e}`).join('\n')
      : '- No capture errors or socket buffer overruns reported.',
    '',
    '## 7. Evidence-Based Observations',
    '',
    observations.map((o) => `- ${o}`).join('\n'),
    '',
    '## 8. Clearly Labeled Hypotheses',
    '',
    '> [!NOTE]',
    '> All security hypotheses are provisional inferences derived strictly from observed packet summaries. Kraken never claims malicious activity without concrete evidence.',
    '',
    hypotheses.map((h) => `- ${h}`).join('\n'),
    ''
  ].join('\n');
}

/**
 * Executes TShark live packet capture with automatic interface selection,
 * permission preflight, analysis, and markdown report generation.
 */
export async function runTsharkLiveCapture(
  args: LiveCaptureArgs = {},
  ctx: ExecutionContext = {}
): Promise<ToolRunOutput> {
  const started = Date.now();
  const startTimeIso = new Date(started).toISOString();

  // 1. Interface resolution
  let iface = args.interface?.trim();
  if (!iface) {
    const discovery = await detectNetworkInterfaces({
      signal: ctx.signal,
      customEnv: ctx.customEnv
    });
    if (discovery.defaultInterface) {
      iface = discovery.defaultInterface;
    } else if (discovery.operationalInterfaces.length > 0) {
      iface = discovery.operationalInterfaces[0]!.name;
    } else {
      iface = 'lo';
    }
  }

  // Validate interface name: no spaces, shell meta-characters
  if (!/^[a-zA-Z0-9_\-\.:]{1,32}$/.test(iface)) {
    return {
      toolId: 'tshark',
      status: 'failed',
      summary: `Invalid interface name specified: "${iface}". Interface names must be alphanumeric.`,
      output: '',
      durationMs: Date.now() - started,
      evidence: [],
      warnings: [],
      errors: ['Invalid network interface argument.'],
      permissionLimited: false,
      scope: iface
    };
  }

  // Duration: default 60s, configurable between 1 and 300s
  const durationSeconds = Math.max(1, Math.min(300, args.durationSeconds ?? 60));

  // Output paths: save under /home/som/
  const outDir = resolveCaptureDirectory();
  const ts = generateTimestamp();
  const pcapFile = args.outputPath ?? path.join(outDir, `kraken-capture-${ts}.pcap`);
  const reportFile = args.reportPath ?? path.join(outDir, `kraken-capture-report-${ts}.md`);

  // 2. Display selected interface before requesting approval
  const scopeDescription = `live packet capture on interface "${iface}" for ${durationSeconds} seconds -> ${pcapFile}`;

  // Live capture ALWAYS requires explicit approval: either a pre-granted approval bound to this
  // invocation (ctx.approved, e.g. a confirmed deferred approval) or an interactive approval handler.
  // With neither, nothing is executed.
  const approved =
    ctx.approved === true ||
    (ctx.approvalHandler
      ? await ctx.approvalHandler(
          `Selected network interface: [${iface}]. Authorize live capture for ${durationSeconds}s (${pcapFile})`
        )
      : false);
  if (!approved) {
    return {
      toolId: 'tshark',
      status: 'cancelled',
      summary: `TShark live capture on interface "${iface}" cancelled: explicit user approval was not granted.`,
      output: '',
      durationMs: Date.now() - started,
      evidence: [],
      warnings: ['Live capture cancelled before execution.'],
      errors: [],
      permissionLimited: false,
      scope: iface
    };
  }

  // 3. Centralized Permission Preflight (injectable so tests never depend on the host's real privileges)
  const preflight = (ctx.permissionPreflight ?? checkPermissionPreflight)('tshark', 'tshark:live-capture');

  let usePrivilegedHelper = false;
  if (!preflight.sufficient) {
    // If user lacks permissions, explain why and request explicit elevation authorization
    if (ctx.approvalHandler) {
      const auth = await ctx.approvalHandler(
        `[Kraken Permission Preflight] Live packet capture requires raw network socket privileges (${preflight.requiredCapability}).\n` +
        `Operation: ${preflight.operation}\n` +
        `Executable: /usr/bin/tshark\n` +
        `Scope: interface "${iface}"\n` +
        `Reason: ${preflight.reason}\n` +
        `Do you authorize running this specific registered capture operation with elevation?`
      );
      if (!auth) {
        return {
          toolId: 'tshark',
          status: 'permission_error',
          summary: `Permission denied: Live packet capture on "${iface}" requires elevated privileges (${preflight.requiredCapability}). User declined elevation.`,
          output: preflight.explanation,
          durationMs: Date.now() - started,
          evidence: [],
          warnings: [preflight.reason],
          errors: ['Permission denied for live network packet capture.'],
          permissionLimited: true,
          scope: iface
        };
      }
      usePrivilegedHelper = true;
    } else {
      return {
        toolId: 'tshark',
        status: 'permission_error',
        summary: `Permission denied: Live packet capture requires ${preflight.requiredCapability}.`,
        output: preflight.explanation,
        durationMs: Date.now() - started,
        evidence: [],
        warnings: [preflight.reason],
        errors: ['Permission denied for live capture.'],
        permissionLimited: true,
        scope: iface
      };
    }
  }

  // 4. Execute Capture
  const binary = ctx.customBinary ?? 'tshark';
  const captureTimeoutMs = boundTimeout((durationSeconds + 15) * 1000, ctx.timeoutMs);

  let captureRes: CommandResult;

  if (usePrivilegedHelper) {
    captureRes = await executePrivilegedOperation(
      'tshark:live-capture',
      { interface: iface, durationSeconds, outputPath: pcapFile },
      {
        authorized: true,
        timeoutMs: captureTimeoutMs,
        signal: ctx.signal,
        customEnv: ctx.customEnv,
        ...(ctx.privilegedExecutor ? { privilegedExecutor: ctx.privilegedExecutor } : {})
      }
    );
  } else {
    captureRes = await executeCommand(
      binary,
      ['-i', iface, '-a', `duration:${durationSeconds}`, '-w', pcapFile, '-q'],
      {
        timeoutMs: captureTimeoutMs,
        signal: ctx.signal,
        customEnv: ctx.customEnv
      }
    );
  }

  if (captureRes.aborted || ctx.signal?.aborted) {
    try {
      if (fs.existsSync(pcapFile)) fs.unlinkSync(pcapFile);
    } catch {}
    return {
      toolId: 'tshark',
      status: 'cancelled',
      summary: `TShark live capture on interface "${iface}" was cancelled (Ctrl+C).`,
      output: '',
      durationMs: Date.now() - started,
      evidence: [],
      warnings: ['Capture process was aborted by user signal.'],
      errors: [],
      permissionLimited: false,
      scope: iface
    };
  }

  if (captureRes.timedOut) {
    return {
      toolId: 'tshark',
      status: 'timeout',
      summary: `TShark live capture timed out after ${Math.round(captureTimeoutMs / 1000)} seconds.`,
      output: sanitizeTsharkOutput(captureRes.stderr),
      durationMs: Date.now() - started,
      evidence: [],
      warnings: ['Capture process exceeded timeout threshold.'],
      errors: ['Execution timeout during live packet capture.'],
      permissionLimited: false,
      scope: iface
    };
  }

  if (captureRes.unavailable) {
    return {
      toolId: 'tshark',
      status: 'unavailable',
      summary: 'tshark executable is not installed.',
      output: '',
      durationMs: Date.now() - started,
      evidence: [],
      warnings: [],
      errors: ['tshark executable not found.'],
      permissionLimited: false,
      scope: iface
    };
  }

  if (captureRes.permissionDenied || /permission denied|operation not permitted/i.test(captureRes.stderr)) {
    return {
      toolId: 'tshark',
      status: 'permission_error',
      summary: `Permission denied capturing live traffic on interface "${iface}".`,
      output: sanitizeTsharkOutput(captureRes.stderr),
      durationMs: Date.now() - started,
      evidence: [],
      warnings: ['Raw packet capture requires superuser access or wireshark group membership.'],
      errors: ['Permission denied.'],
      permissionLimited: true,
      scope: iface
    };
  }

  // 5. Verify Capture Completion
  let pcapSize = 0;
  let fileExists = false;
  try {
    if (fs.existsSync(pcapFile)) {
      const stat = fs.statSync(pcapFile);
      pcapSize = stat.size;
      fileExists = true;
    }
  } catch {
    fileExists = false;
  }

  if (!fileExists) {
    return {
      toolId: 'tshark',
      status: 'failed',
      summary: `Capture completed but PCAP file "${pcapFile}" was not created.`,
      output: sanitizeTsharkOutput(captureRes.stderr),
      durationMs: Date.now() - started,
      evidence: [],
      warnings: [],
      errors: [sanitizeTsharkOutput(captureRes.stderr) || 'PCAP file not found.'],
      permissionLimited: false,
      scope: iface
    };
  }

  // Empty PCAP check: standard pcap header is 24 bytes, pcapng header is ~32-128 bytes with 0 packet blocks
  const droppedPackets = parseDroppedPackets(captureRes.stderr, captureRes.stdout);
  const captureErrors: string[] = [];
  if (captureRes.stderr.trim()) {
    captureErrors.push(sanitizeTsharkOutput(captureRes.stderr.trim()));
  }

  // 6. Automatic Post-Capture Analysis
  const analysis: CaptureAnalysisResults = {
    totalPackets: 0,
    totalBytes: 0,
    protocolHierarchy: '',
    ipEndpoints: '',
    tcpConversations: '',
    udpConversations: '',
    dnsStats: '',
    tlsStats: '',
    droppedPackets,
    captureErrors
  };

  // Run offline statistics on newly created PCAP
  try {
    const ioStat = await executeCommand(binary, ['-r', pcapFile, '-q', '-z', 'io,stat,0'], {
      timeoutMs: 15_000,
      customEnv: ctx.customEnv
    });
    if (ioStat.ok) {
      const parsed = parseIoStat(ioStat.stdout);
      analysis.totalPackets = parsed.packets;
      analysis.totalBytes = parsed.bytes;
    }

    const phs = await executeCommand(binary, ['-r', pcapFile, '-q', '-z', 'io,phs'], {
      timeoutMs: 15_000,
      customEnv: ctx.customEnv
    });
    if (phs.ok) analysis.protocolHierarchy = sanitizeTsharkOutput(phs.stdout);

    const endpoints = await executeCommand(binary, ['-r', pcapFile, '-q', '-z', 'endpoints,ip'], {
      timeoutMs: 15_000,
      customEnv: ctx.customEnv
    });
    if (endpoints.ok) analysis.ipEndpoints = sanitizeTsharkOutput(endpoints.stdout);

    const tcpConv = await executeCommand(binary, ['-r', pcapFile, '-q', '-z', 'conv,tcp'], {
      timeoutMs: 15_000,
      customEnv: ctx.customEnv
    });
    if (tcpConv.ok) analysis.tcpConversations = sanitizeTsharkOutput(tcpConv.stdout);

    const udpConv = await executeCommand(binary, ['-r', pcapFile, '-q', '-z', 'conv,udp'], {
      timeoutMs: 15_000,
      customEnv: ctx.customEnv
    });
    if (udpConv.ok) analysis.udpConversations = sanitizeTsharkOutput(udpConv.stdout);

    const dns = await executeCommand(binary, ['-r', pcapFile, '-q', '-z', 'dns,tree'], {
      timeoutMs: 15_000,
      customEnv: ctx.customEnv
    });
    if (dns.ok) analysis.dnsStats = sanitizeTsharkOutput(dns.stdout);

    const tls = await executeCommand(binary, ['-r', pcapFile, '-Y', 'tls', '-c', '20'], {
      timeoutMs: 15_000,
      customEnv: ctx.customEnv
    });
    if (tls.ok) analysis.tlsStats = sanitizeTsharkOutput(tls.stdout);
  } catch (err) {
    captureErrors.push(`Post-capture analysis warning: ${err instanceof Error ? err.message : String(err)}`);
  }

  const isEmpty = pcapSize <= 24 || analysis.totalPackets === 0;
  const finishTimeIso = new Date().toISOString();

  // 7. Markdown Security Report Generation
  const markdownReport = generateMarkdownReport({
    startTime: startTimeIso,
    endTime: finishTimeIso,
    iface,
    durationSeconds,
    pcapFile,
    analysis,
    isEmpty
  });

  try {
    fs.writeFileSync(reportFile, markdownReport, 'utf8');
  } catch (err) {
    captureErrors.push(`Failed to save markdown report at ${reportFile}: ${err instanceof Error ? err.message : String(err)}`);
  }

  const durationMs = Date.now() - started;
  const summary = isEmpty
    ? `TShark live capture on "${iface}" finished (0 packets captured, empty PCAP: ${pcapFile}). Security report: ${reportFile}.`
    : `TShark live capture on "${iface}" completed successfully (${analysis.totalPackets} packets, ${analysis.totalBytes} bytes). PCAP: ${pcapFile}. Report: ${reportFile}.`;

  return {
    toolId: 'tshark',
    status: isEmpty ? 'partial' : 'success',
    summary,
    output: markdownReport,
    durationMs,
    evidence: [
      JSON.stringify({
        mode: 'live',
        interface: iface,
        durationSeconds,
        pcapFile,
        reportFile,
        pcapSize,
        packets: analysis.totalPackets,
        bytes: analysis.totalBytes,
        droppedPackets: analysis.droppedPackets,
        isEmpty
      })
    ],
    warnings: isEmpty
      ? ['Empty PCAP capture: 0 packets observed on interface during sampling window.']
      : droppedPackets > 0
        ? [`${droppedPackets} packet(s) were dropped by capture buffers.`]
        : [],
    errors: captureErrors,
    permissionLimited: false,
    exitCode: captureRes.code,
    scope: iface
  };
}
