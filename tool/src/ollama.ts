import {
  executeTool,
  type ExecutionContext,
  type ToolRunOutput
} from './tools/runners.js';
import { historyStore } from './history.js';
import { ToolCallGuard } from './safety.js';
import { colors, formatToolResult } from './ui.js';
import type { ToolId } from '@kraken/shared';
import { createPendingApproval, type PendingApproval } from './approval.js';

const OLLAMA_BASE_URL = (process.env.OLLAMA_URL ?? 'http://127.0.0.1:11434').replace(/\/$/, '');
const API = `${OLLAMA_BASE_URL}/api/chat`;
const MODEL = process.env.OLLAMA_MODEL ?? 'qwen2.5:7b';

export type ToolCall = {
  function: {
    name: string;
    arguments: Record<string, unknown>;
  };
};

export type ChatMessage = {
  role: string;
  content?: string;
  tool_name?: string;
  tool_calls?: ToolCall[];
  [key: string]: unknown;
};

// Ollama function calling declarations for Kraken tools
export const ollamaTools = [
  {
    type: 'function',
    function: {
      name: 'calculator',
      description: 'Evaluate arithmetic expressions using numbers, +, -, *, /, and parentheses.',
      parameters: {
        type: 'object',
        properties: { expression: { type: 'string', maxLength: 200 } },
        required: ['expression'],
        additionalProperties: false
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'network_scan',
      description: 'Scan top 20 TCP ports of one private IPv4 address or localhost. Requires approval.',
      parameters: {
        type: 'object',
        properties: { target: { type: 'string', description: 'Private IPv4 address or localhost' } },
        required: ['target'],
        additionalProperties: false
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'service_scan',
      description: 'Detect services and versions on common TCP ports of private IPv4 address or localhost. Requires approval.',
      parameters: {
        type: 'object',
        properties: { target: { type: 'string', description: 'Private IPv4 address or localhost' } },
        required: ['target'],
        additionalProperties: false
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'network_discovery',
      description:
        'Discover responding devices on the current local network. The interface, IP and subnet are detected automatically and shown to the user for explicit authorization before anything is scanned. Omit target to use the detected network; never invent a subnet. Requires approval.',
      parameters: {
        type: 'object',
        properties: {
          target: { type: 'string', description: 'Optional. Only an address or CIDR inside the detected local network is accepted.' }
        },
        additionalProperties: false
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'ss',
      description:
        'Inspect network sockets and connections on the local host. ' +
        'For "active network connections" or "current connections", set state="connected" (or listeningOnly=false). ' +
        'For "listening ports" or "open ports", set state="listening" (or listeningOnly=true). ' +
        'For "TCP connections", set tcpOnly=true.',
      parameters: {
        type: 'object',
        properties: {
          state: {
            type: 'string',
            enum: ['listening', 'connected', 'all'],
            description:
              'Filter by socket state: "listening" for open/listening server ports, "connected" for active established outbound/inbound connections, "all" for all sockets.'
          },
          listeningOnly: { type: 'boolean', default: true },
          tcpOnly: { type: 'boolean', default: false },
          udpOnly: { type: 'boolean', default: false },
          includeProcess: { type: 'boolean', default: false }
        },
        additionalProperties: false
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'systemctl',
      description: 'Inspect systemd services in read-only mode, check failed services, or query service status.',
      parameters: {
        type: 'object',
        properties: {
          mode: { type: 'string', enum: ['list', 'failed', 'status'], default: 'list' },
          service: { type: 'string', maxLength: 128 }
        },
        additionalProperties: false
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'ufw',
      description: 'Inspect Uncomplicated Firewall (UFW) status and rules in read-only mode.',
      parameters: {
        type: 'object',
        properties: { statusOnly: { type: 'boolean', default: true } },
        additionalProperties: false
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'nftables',
      description: 'Inspect Linux nftables packet filtering rulesets in read-only mode.',
      parameters: {
        type: 'object',
        properties: {},
        additionalProperties: false
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'journalctl',
      description: 'Inspect system and service logs with bounded line limits and priority filtering.',
      parameters: {
        type: 'object',
        properties: {
          service: { type: 'string', maxLength: 128 },
          lines: { type: 'number', minimum: 1, maximum: 500, default: 50 },
          priority: { type: 'string', enum: ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug'] },
          since: { type: 'string', maxLength: 64 }
        },
        additionalProperties: false
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'lynis',
      description: 'Run Lynis security and system hardening audit. Requires approval.',
      parameters: {
        type: 'object',
        properties: { auditMode: { type: 'string', enum: ['system', 'quick'], default: 'system' } },
        additionalProperties: false
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'clamav',
      description: 'Scan an approved directory or file for malware with ClamAV clamscan. Use path="~" for the user home directory. Requires approval.',
      parameters: {
        type: 'object',
        properties: {
          path: { type: 'string', maxLength: 512, default: '~', description: 'Path to scan. Use "~" for home directory.' },
          recursive: { type: 'boolean', default: true, description: 'Recursively scan subdirectories.' },
          timeoutMs: { type: 'number', minimum: 1000, maximum: 5400000, default: 3600000, description: 'Scan timeout in milliseconds (default 3600000ms / 60m, max 5400000ms / 90m).' }
        },
        additionalProperties: false
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'auditd',
      description: 'Inspect Linux kernel audit subsystem status.',
      parameters: {
        type: 'object',
        properties: {
          lines: { type: 'number', default: 50 },
          scope: {
            type: 'string',
            enum: ['kernel', 'service', 'full'],
            default: 'kernel',
            description: 'kernel = privileged kernel audit status; service = unprivileged auditd service state only; full = both, reported separately'
          }
        },
        additionalProperties: false
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'tshark',
      description: 'Analyze network capture files or run live packet capture with summary statistics. Requires approval.',
      parameters: {
        type: 'object',
        properties: {
          captureFile: { type: 'string', maxLength: 512, description: 'Path to existing PCAP file for offline analysis' },
          durationSeconds: { type: 'number', minimum: 1, maximum: 300, default: 60, description: 'Duration in seconds for live capture' },
          interface: { type: 'string', maxLength: 64, description: 'Network interface to capture from' },
          mode: { type: 'string', enum: ['offline', 'live'], default: 'live' }
        },
        additionalProperties: false
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'rkhunter',
      description: 'Run Rootkit Hunter system check for known rootkits. Requires approval.',
      parameters: {
        type: 'object',
        properties: { checkMode: { type: 'string', enum: ['check', 'quick'], default: 'quick' } },
        additionalProperties: false
      }
    }
  }
];

// Map Ollama function names to Kraken ToolId
const FUNCTION_TO_TOOL_ID: Record<string, ToolId> = {
  calculator: 'calculator',
  network_scan: 'nmap-tcp',
  service_scan: 'nmap-service',
  network_discovery: 'nmap-discovery',
  ss: 'ss',
  systemctl: 'systemctl',
  ufw: 'ufw',
  nftables: 'nftables',
  journalctl: 'journalctl',
  lynis: 'lynis',
  clamav: 'clamav',
  auditd: 'auditd',
  tshark: 'tshark',
  rkhunter: 'rkhunter'
};

export async function chatOllama(messages: ChatMessage[], signal?: AbortSignal) {
  const res = await fetch(API, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      model: MODEL,
      stream: false,
      messages,
      tools: ollamaTools
    }),
    signal: signal ?? AbortSignal.timeout(60_000)
  });

  if (!res.ok) {
    throw new Error(`Ollama HTTP ${res.status}: ${await res.text()}`);
  }

  return (await res.json()) as { message: ChatMessage };
}

export async function runOllamaAgent(
  prompt: string,
  ctx: ExecutionContext = {},
  onPendingApproval?: (pending: PendingApproval) => void
): Promise<string> {
  const messages: ChatMessage[] = [
    {
      role: 'system',
      content:
        'You are Kraken, an expert local AI cybersecurity assistant. ' +
        'Answer general security questions, conceptual comparisons, educational explanations, and advice directly in text without invoking any tool. ' +
        'Specifically, if the user asks to explain the difference between listening and established connections, or asks conceptual questions, answer directly in markdown and DO NOT call ss or any other tool. ' +
        'When the user requests an actual diagnostic or inspection, call the appropriate registered tool: ' +
        '- ss: inspect listening network sockets or active connections. ' +
        'For "listening ports", "open ports", or "services listening", pass state="listening" and listeningOnly=true. ' +
        'For "established TCP connections", pass state="connected", tcpOnly=true, listeningOnly=false. ' +
        'For "active network connections" or "current connections", pass state="connected", listeningOnly=false. NEVER request listening-only sockets for active network connections. ' +
        'Socket interpretation rules: ' +
        '127.0.0.1 and ::1 are loopback only (strictly local to the host). ' +
        '0.0.0.0 and [::] are wildcard bindings listening on all network interfaces on the host (never describe 0.0.0.0 as loopback-only). ' +
        'External reachability of wildcard (0.0.0.0/[::]) or interface-bound sockets depends on host firewall (firewalld/nftables/ufw) and network routing rules. A wildcard binding alone does not prove external reachability. ' +
        'UDP unconnected sockets (UNCONN) are connectionless and must not be described as TCP listening connections. ' +
        '- systemctl: inspect systemd services, list services, check failed units ' +
        '- ufw or nftables: inspect firewall configuration ' +
        '- journalctl: inspect system/service logs ' +
        '- auditd: check kernel audit status ' +
        '- calculator: evaluate arithmetic expressions ' +
        '- network_scan: TCP scan on private IPv4 / localhost ' +
        '- service_scan: service version detection on private IPv4 / localhost ' +
        '- network_discovery: discover responding devices on the current local network (auto-detected; call with no target and never guess a subnet). If the result is timeout or partial, say the scan was INCOMPLETE and report the partial hosts as such. ' +
        '- lynis: security hardening audit ' +
        '- clamav: scan files for malware. For "scan my home directory", use path="~" recursive=true. For "scan my system", ask the user to clarify scope — never crawl root "/". Never invent filesystem paths. ' +
        '- tshark: protocol analysis or live network packet capture. ' +
        'Never invent or hallucinate scan results. Ground your conclusions strictly on real evidence returned from tool calls. ' +
        'If a tool fails, returns permission_error, or is unavailable, you must clearly and truthfully explain the actual structured tool result, error messages, and permission limitations returned by the tool. Never invent a reason, never claim success on errors, and do not ask to execute an unrelated operation. ' +
        'Never attempt to execute arbitrary shell commands.'
    },
    { role: 'user', content: prompt }
  ];

  const callGuard = new ToolCallGuard(4);
  const executedResults: ToolRunOutput[] = [];

  for (let round = 0; round < 3; round++) {
    let response: { message: ChatMessage };
    try {
      response = await chatOllama(messages, ctx.signal);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (executedResults.length > 0) {
        const formattedResults = executedResults.map((r) => formatToolResult(r)).join('\n\n');
        const deterministicSummaries = executedResults
          .map((r) => `  • [${r.toolId}] ${r.status.toUpperCase()}: ${r.summary}`)
          .join('\n');
        return (
          `${formattedResults}\n\n` +
          `${colors.yellow}[Kraken Warning] Ollama became unreachable (${msg}) during response synthesis.${colors.reset}\n` +
          `${colors.bold}Deterministic Execution Summary:${colors.reset}\n${deterministicSummaries}`
        );
      }
      return (
        `${colors.yellow}[Kraken] Ollama service is unreachable (${msg}).${colors.reset}\n` +
        `You can use deterministic CLI commands (e.g. 'help', 'tools', 'ss', 'firewall', 'services', 'calculator <expr>', 'nmap tcp localhost').`
      );
    }

    const msg = response.message;
    messages.push(msg);

    if (!msg.tool_calls || msg.tool_calls.length === 0) {
      return msg.content ?? '(No response text from AI.)';
    }

    for (const call of msg.tool_calls) {
      const funcName = call.function.name;
      const toolId = FUNCTION_TO_TOOL_ID[funcName];

      if (!toolId) {
        messages.push({
          role: 'tool',
          tool_name: funcName,
          content: `Error: Tool "${funcName}" is not registered or allowed.`
        });
        continue;
      }

      const args = call.function.arguments ?? {};
      const signature = `${funcName}:${JSON.stringify(args, Object.keys(args).sort())}`;

      if (!callGuard.claim(signature)) {
        messages.push({
          role: 'tool',
          tool_name: funcName,
          content: 'Tool call suppressed: maximum tool-call limit reached or duplicated call. Answer with existing evidence.'
        });
        continue;
      }

      console.log(`${colors.cyan}[AI requested tool]${colors.reset} ${funcName} with arguments: ${JSON.stringify(args)}`);

      let runResult: ToolRunOutput;

      // ── Deferred approval ─────────────────────────────────────────────────
      // When onPendingApproval is provided (interactive CLI path), replace the
      // approval handler with a deferred one. Instead of prompting inline, it
      // records that approval was requested and returns false so the runner
      // returns 'cancelled'. We then distinguish this from a real user cancel
      // by checking the deferredApprovalTriggered flag.
      let deferredApprovalTriggered = false;
      let deferredScope = '';

      const effectiveCtx: ExecutionContext = onPendingApproval
        ? {
            ...ctx,
            // Override approval handler for this tool call only
            approvalHandler: async (promptMsg: string) => {
              deferredApprovalTriggered = true;
              deferredScope = promptMsg;
              return false; // approval deferred — runner will return cancelled
            }
          }
        : ctx;
      // ──────────────────────────────────────────────────────────────────────

      try {
        runResult = await executeTool(toolId, args, effectiveCtx);
        historyStore.recordExecution(runResult);
        executedResults.push(runResult);
      } catch (err) {
        const errorMsg = err instanceof Error ? err.message : String(err);
        runResult = {
          toolId,
          status: 'failed',
          summary: `Tool execution failed: ${errorMsg}`,
          output: errorMsg,
          durationMs: 0,
          evidence: [],
          warnings: [],
          errors: [errorMsg],
          permissionLimited: false
        };
        executedResults.push(runResult);
      }

      // ── Handle deferred approval outcome ──────────────────────────────────
      // deferredApprovalTriggered: approval was needed, not yet answered.
      // This is DISTINCT from a real user cancellation during execution.
      if (deferredApprovalTriggered && runResult.status === 'cancelled' && onPendingApproval) {
        const pending = createPendingApproval(toolId, funcName, args, deferredScope);
        onPendingApproval(pending);
        return (
          `${colors.yellow}[Kraken] Approval required to run ${colors.bold}${funcName}${colors.reset}${colors.yellow}.${colors.reset}\n` +
          `  Tool:   ${funcName}\n` +
          `  Scope:  ${pending.scope}\n` +
          `  Args:   ${JSON.stringify(args)}\n\n` +
          `Type ${colors.bold}'yes'${colors.reset} to approve, ${colors.bold}'no'${colors.reset} to cancel. ` +
          `Approval expires in 5 minutes.`
        );
      }
      // ──────────────────────────────────────────────────────────────────────

      console.log(`${colors.cyan}[AI tool result]${colors.reset} ${funcName}: ${runResult.status} (${runResult.durationMs}ms)`);

      const toolContent =
        runResult.status === 'cancelled'
          ? 'Tool execution was cancelled by the user. Do not claim this operation succeeded.'
          : runResult.status === 'permission_error'
            ? `Permission error executing ${funcName}: ${runResult.summary}. Errors: ${runResult.errors.join('; ') || 'Permission denied.'}. Required privileges: ${runResult.warnings.join('; ') || 'elevated permissions required'}. Explain this exact permission limitation without inventing causes or claiming success.`
            : runResult.status === 'unavailable'
              ? `Tool unavailable: ${funcName} is not installed or available on this host (${runResult.summary}). Explain that this tool is missing.`
              : runResult.status === 'failed'
                ? `Tool execution failed: ${runResult.summary}. Errors: ${runResult.errors.join('; ') || 'Execution error.'}. Explain this exact failure to the user without inventing a reason or asking for an unrelated operation.`
                : runResult.output || runResult.summary || 'Operation finished without output.';

      messages.push({
        role: 'tool',
        tool_name: funcName,
        content: toolContent
      });
    }
  }

  return 'Maximum tool-call rounds completed.';
}

