import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { spawn } from 'node:child_process';
import type { Interface } from 'node:readline/promises';
import {
  parseNmapXml,
  parseNeighborTable,
  enrichWithNeighborTable,
  registry
} from '@kraken/shared';
import {
  APPROVED_SUBNET,
  executeTool,
  type ExecutionContext
} from './tools/runners.js';
import { isCommand, routeCommand, checkOllamaHealth } from './router.js';
import { runOllamaAgent } from './ollama.js';
import { historyStore } from './history.js';
import { colors, formatToolResult } from './ui.js';
import {
  createPendingApproval,
  isPendingApprovalExpired,
  CONFIRM_WORDS,
  REJECT_WORDS,
  type PendingApproval
} from './approval.js';

const OLLAMA_BASE_URL = (process.env.OLLAMA_URL ?? 'http://127.0.0.1:11434').replace(/\/$/, '');
const MODEL = process.env.OLLAMA_MODEL ?? 'qwen2.5:7b';

// ──────────────────────────────────────────────────────────────────────────
// Backward-compatible exports required by existing test suites (discovery.test.ts)
// ──────────────────────────────────────────────────────────────────────────

export async function runNeighborLookup(): Promise<Map<string, string>> {
  const MAX_STDOUT = 32_768;
  const TIMEOUT_MS = 3_000;
  return new Promise<Map<string, string>>((resolvePromise) => {
    let stdout = '';
    let finished = false;
    let proc: ReturnType<typeof spawn>;
    let timer: ReturnType<typeof setTimeout>;

    const finish = (output: string) => {
      if (finished) return;
      finished = true;
      if (timer) clearTimeout(timer);
      try {
        resolvePromise(parseNeighborTable(output));
      } catch {
        resolvePromise(new Map());
      }
    };

    try {
      proc = spawn('ip', ['neigh', 'show'], { shell: false, stdio: ['ignore', 'pipe', 'pipe'] });
    } catch {
      resolvePromise(new Map());
      return;
    }

    timer = setTimeout(() => {
      proc.kill('SIGTERM');
      const killer = setTimeout(() => proc.kill('SIGKILL'), 500);
      killer.unref();
      finish(stdout);
    }, TIMEOUT_MS);

    proc.stdout!.on('data', (chunk: Buffer) => {
      if (Buffer.byteLength(stdout) + chunk.length > MAX_STDOUT) {
        proc.kill('SIGTERM');
        const killer = setTimeout(() => proc.kill('SIGKILL'), 500);
        killer.unref();
        finish(stdout);
      } else {
        stdout += chunk.toString('utf8');
      }
    });

    proc.stderr!.on('data', () => {
      /* discard */
    });
    proc.on('error', () => {
      finish('');
    });
    proc.on('close', () => {
      finish(stdout);
    });
  });
}

export async function runNmap(
  args: string[],
  timeoutMs: number,
  customBinary = 'nmap'
): Promise<string> {
  const isDiscovery = args.includes('-sn');
  let target: string | undefined;
  for (let j = 0; j < args.length; j++) {
    const arg = args[j];
    if (!arg || arg.startsWith('-')) continue;
    const prev = args[j - 1];
    if (prev && ['-oX', '-oN', '-oG', '-oS', '-oA', '-iL'].includes(prev)) continue;
    target = arg;
    break;
  }

  if (isDiscovery) {
    if (!target || target !== APPROVED_SUBNET) {
      return JSON.stringify(
        {
          status: 'permission_error',
          subnet: target ?? 'unknown',
          error: `Rejected: discovery target is restricted to configured approved subnet ${APPROVED_SUBNET}.`
        },
        null,
        2
      );
    }
  }

  return await new Promise<string>((resolvePromise) => {
    let stdout = '';
    let stderr = '';
    let finished = false;
    let proc: ReturnType<typeof spawn>;
    let timer: ReturnType<typeof setTimeout>;

    const finish = (result: string) => {
      if (finished) return;
      finished = true;
      if (timer) clearTimeout(timer);
      resolvePromise(result.slice(0, 12_000));
    };

    const isPermissionError = (text: string) =>
      /permission denied|operation not permitted|requires root privileges|root privileges are required|you don't have permission|failed to open device|eacces|eperm/i.test(
        text
      );

    try {
      proc = spawn(customBinary, args, { shell: false, stdio: ['ignore', 'pipe', 'pipe'] });
    } catch (e) {
      const msg = e instanceof Error ? e.message : 'Operating-system error';
      const isPerm =
        (e as NodeJS.ErrnoException).code === 'EACCES' ||
        (e as NodeJS.ErrnoException).code === 'EPERM' ||
        isPermissionError(msg);
      if (isDiscovery) {
        finish(
          JSON.stringify(
            {
              status: isPerm ? 'permission_error' : 'execution_failure',
              subnet: target ?? APPROVED_SUBNET,
              error: isPerm ? `Permission denied executing Nmap: ${msg}` : `Could not start Nmap: ${msg}`
            },
            null,
            2
          )
        );
      } else {
        finish(`ERROR: Could not start Nmap (${isPerm ? 'permission error' : 'verify it is installed and accessible'}).`);
      }
      return;
    }

    const stopProcess = () => {
      proc.kill('SIGTERM');
      const killer = setTimeout(() => proc.kill('SIGKILL'), 1000);
      killer.unref();
    };

    timer = setTimeout(() => {
      stopProcess();
      if (isDiscovery) {
        finish(
          JSON.stringify(
            {
              status: 'timeout',
              subnet: target ?? APPROVED_SUBNET,
              error: 'Nmap timed out; results are incomplete and must not be treated as a successful scan.'
            },
            null,
            2
          )
        );
      } else {
        finish('ERROR: Nmap timed out; results are incomplete and must not be treated as a successful scan.');
      }
    }, timeoutMs);

    proc.stdout!.on('data', (chunk) => {
      if (Buffer.byteLength(stdout) + chunk.length > 12_000) {
        stopProcess();
        if (isDiscovery) {
          finish(
            JSON.stringify(
              {
                status: 'execution_failure',
                subnet: target ?? APPROVED_SUBNET,
                error: 'Nmap output exceeded the 12000-byte limit; results are incomplete.'
              },
              null,
              2
            )
          );
        } else {
          finish('ERROR: Nmap output exceeded the 12000-byte limit; results are incomplete.');
        }
      } else {
        stdout += chunk.toString('utf8');
      }
    });

    proc.stderr!.on('data', (chunk) => {
      if (Buffer.byteLength(stderr) < 3000) {
        stderr += chunk.toString('utf8').slice(0, 3000);
      }
    });

    proc.on('error', (error: NodeJS.ErrnoException) => {
      const isPerm = error.code === 'EACCES' || error.code === 'EPERM' || isPermissionError(error.message);
      if (isDiscovery) {
        finish(
          JSON.stringify(
            {
              status: isPerm ? 'permission_error' : 'execution_failure',
              subnet: target ?? APPROVED_SUBNET,
              error: isPerm
                ? `Permission denied starting Nmap: ${error.message}`
                : `Nmap could not start (${error.code === 'ENOENT' ? 'not installed' : 'operating-system error'}).`
            },
            null,
            2
          )
        );
      } else {
        finish(
          `ERROR: Nmap could not start (${isPerm ? 'permission error' : error.code === 'ENOENT' ? 'not installed' : 'operating-system error'}).`
        );
      }
    });

    proc.on('close', (code) => {
      if (finished) return;
      const permErr = isPermissionError(stderr);
      if (code !== 0) {
        if (isDiscovery) {
          if (permErr) {
            finish(
              JSON.stringify(
                {
                  status: 'permission_error',
                  subnet: target ?? APPROVED_SUBNET,
                  error: `Nmap permission error: ${stderr.trim() || 'Operation requires elevated privileges or access was denied.'}`,
                  exitCode: code,
                  stderr: stderr.trim()
                },
                null,
                2
              )
            );
          } else {
            finish(
              JSON.stringify(
                {
                  status: 'execution_failure',
                  subnet: target ?? APPROVED_SUBNET,
                  error: `Nmap exited with code ${code}. ${stderr.trim()}`.trim(),
                  exitCode: code,
                  stderr: stderr.trim()
                },
                null,
                2
              )
            );
          }
        } else {
          finish(`ERROR: Nmap exited with code ${code}. ${stderr.trim()}`);
        }
        return;
      }

      if (permErr && !stdout.includes('<nmaprun')) {
        if (isDiscovery) {
          finish(
            JSON.stringify(
              {
                status: 'permission_error',
                subnet: target ?? APPROVED_SUBNET,
                error: `Nmap permission error: ${stderr.trim()}`,
                exitCode: code,
                stderr: stderr.trim()
              },
              null,
              2
            )
          );
        } else {
          finish(`ERROR: Nmap permission error: ${stderr.trim()}`);
        }
        return;
      }

      try {
        const parsed = parseNmapXml(stdout);
        if (isDiscovery) {
          finish(
            JSON.stringify(
              {
                status: 'success',
                subnet: target ?? APPROVED_SUBNET,
                hostsDiscovered: parsed.discoveredHosts.length,
                hosts: parsed.discoveredHosts
              },
              null,
              2
            )
          );
        } else {
          finish(`Nmap completed successfully. Actual parsed port states:
${parsed.summary}
Evidence: parsed from Nmap XML output.`);
        }
      } catch (error) {
        if (isDiscovery) {
          finish(
            JSON.stringify(
              {
                status: 'parse_error',
                subnet: target ?? APPROVED_SUBNET,
                error: error instanceof Error ? error.message : 'Could not parse Nmap output'
              },
              null,
              2
            )
          );
        } else {
          finish(`ERROR: ${error instanceof Error ? error.message : 'Could not parse Nmap output'}`);
        }
      }
    });
  });
}

export function formatDiscoveryResult(rawResult: string): string {
  try {
    const data = JSON.parse(rawResult);
    if (data.status === 'success' && Array.isArray(data.hosts)) {
      if (data.hosts.length === 0) {
        return `[Tool result] Network discovery completed: 0 hosts discovered on ${data.subnet}.`;
      }
      const lines = [
        `[Tool result] Network discovery completed on ${data.subnet}: ${data.hostsDiscovered ?? data.hosts.length} host(s) found.`
      ];
      for (const host of data.hosts) {
        let line = `  - ${host.ipv4}`;
        if (host.hostname) line += ` (${host.hostname})`;
        if (host.mac) {
          const source = host.macSource && host.macSource !== 'unavailable' ? ` (${host.macSource})` : '';
          line += ` [MAC: ${host.mac}${source}${host.vendor ? ` - ${host.vendor}` : ''}]`;
        }
        lines.push(line);
      }
      return lines.join('\n');
    } else if (data.status) {
      return `[Tool result] Network discovery ${data.status}: ${data.error ?? 'Failed'}`;
    }
  } catch {
    /* not JSON */
  }
  return `[Tool result] ${rawResult}`;
}

// ──────────────────────────────────────────────────────────────────────────
// Main Interactive CLI Loop
// ──────────────────────────────────────────────────────────────────────────

async function main() {
  const readline = await import('node:readline/promises');
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout
  });

  const [ollama, metadata] = await Promise.all([
    checkOllamaHealth(OLLAMA_BASE_URL, MODEL),
    registry.getAllMetadata()
  ]);

  const readyCount = metadata.filter((m) => m.installed && m.available && m.usable && !m.permissionLimited).length;

  console.log(`\n${colors.bold}${colors.cyan}═══════════════════════════════════════════════════════════════════════${colors.reset}`);
  console.log(`${colors.bold}${colors.cyan}  Kraken AI Cybersecurity Assistant — Phase 3.2 CLI${colors.reset}`);
  console.log(`${colors.bold}${colors.cyan}═══════════════════════════════════════════════════════════════════════${colors.reset}`);
  console.log(`  Model:           ${MODEL} [${ollama.status === 'available' ? colors.green + 'ONLINE' + colors.reset : colors.yellow + 'OFFLINE (Fallback to CLI commands)' + colors.reset}]`);
  console.log(`  Security Tools:  ${readyCount}/${metadata.length} ready (Type 'tools' to list)`);
  console.log(`  Approved Subnet: ${APPROVED_SUBNET}`);
  console.log(`  History:         SQLite database integrated (Type 'history')`);
  console.log(`\n  Type ${colors.bold}'help'${colors.reset} for commands, or ask a cybersecurity question in natural language.`);
  console.log(`  Type ${colors.bold}'exit'${colors.reset} or press Ctrl+C to quit.\n`);

  let activeAbortController: AbortController | null = null;

  // ── Pending approval state ───────────────────────────────────────────────
  // Stores a tool call that requires user approval before it can execute.
  // Only set by the Ollama agent path (not the direct CLI router path).
  // Cleared on: confirmation, rejection, expiry, or any unrelated command.
  const approvalState: { pending: PendingApproval | null } = { pending: null };

  /** Callback passed to runOllamaAgent — captures a deferred approval. */
  const capturePendingApproval = (pending: PendingApproval): void => {
    approvalState.pending = pending;
  };
  // ────────────────────────────────────────────────────────────────────────

  // Inline approval handler used by direct CLI router commands (not Ollama).
  // These run synchronously within routeCommand and need an immediate answer.
  const approvalHandler = async (promptMsg: string): Promise<boolean> => {
    try {
      const answer = (await rl.question(`${colors.yellow}[Kraken Security] ${promptMsg} (y/n): ${colors.reset}`))
        .trim()
        .toLowerCase();
      return answer === 'y' || answer === 'yes' || answer === 'approve';
    } catch {
      return false;
    }
  };

  // Handle Ctrl+C gracefully
  process.on('SIGINT', () => {
    if (activeAbortController) {
      console.log(`\n${colors.yellow}[Kraken] Active operation cancelled (Ctrl+C).${colors.reset}`);
      activeAbortController.abort();
      activeAbortController = null;
    } else {
      console.log(`\n${colors.cyan}[Kraken] Goodbye! Stay safe.${colors.reset}`);
      historyStore.close();
      rl.close();
      process.exit(0);
    }
  });

  try {
    while (true) {
      let prompt: string;
      try {
        prompt = (await rl.question(`${colors.bold}Kraken > ${colors.reset}`)).trim();
      } catch {
        break;
      }

      if (!prompt) continue;

      const lower = prompt.toLowerCase();

      // ── Pending approval gate ────────────────────────────────────────────
      // Checked BEFORE isCommand() so that 'yes'/'no' are never routed as
      // unknown commands when an approval is waiting.
      if (approvalState.pending !== null) {
        const currentPending = approvalState.pending;
        // Expiry check
        if (isPendingApprovalExpired(currentPending)) {
          console.log(
            `${colors.yellow}[Kraken] The pending approval for ${colors.bold}${currentPending.functionName}${colors.reset}${colors.yellow} has expired (5-minute limit). Please re-request.${colors.reset}\n`
          );
          approvalState.pending = null;
          // Fall through to handle the user's input as a normal command
        } else if (CONFIRM_WORDS.has(lower)) {
          // ── Approve ─────────────────────────────────────────────────────
          const approved = currentPending;
          approvalState.pending = null; // Clear BEFORE execution — single-use

          console.log(
            `\n${colors.green}[Kraken] Approval accepted. Executing ${colors.bold}${approved.functionName}${colors.reset}${colors.green}...${colors.reset}\n`
          );

          activeAbortController = new AbortController();
          try {
            // Re-validate: all security checks (subnet allowlist, Zod validation,
            // path restrictions) are re-run inside executeTool with approved:true.
            // Args come from the frozen PendingApproval — never from user input.
            const runResult = await executeTool(approved.toolId, approved.args, {
              approved: true,
              signal: activeAbortController.signal
            });
            historyStore.recordExecution(runResult);
            console.log(formatToolResult(runResult), '\n');
          } catch (err) {
            if (activeAbortController.signal.aborted) {
              console.log(`${colors.yellow}[Kraken] Approved tool execution cancelled (Ctrl+C).${colors.reset}\n`);
            } else {
              console.error(`${colors.red}Error:${colors.reset}`, err instanceof Error ? err.message : err, '\n');
            }
          } finally {
            activeAbortController = null;
          }
          continue;
          // ────────────────────────────────────────────────────────────────
        } else if (REJECT_WORDS.has(lower)) {
          // ── Reject ──────────────────────────────────────────────────────
          console.log(
            `${colors.yellow}[Kraken] Approval rejected. ${colors.bold}${currentPending.functionName}${colors.reset}${colors.yellow} will not run.${colors.reset}\n`
          );
          approvalState.pending = null;
          continue;
          // ────────────────────────────────────────────────────────────────
        } else {
          // Any other command invalidates the pending approval (req 8).
          console.log(
            `${colors.dim}[Kraken] Pending approval for ${currentPending.functionName} cancelled — new command entered.${colors.reset}`
          );
          approvalState.pending = null;
          // Fall through to handle the new command normally
        }
      }

      // ── No pending approval: handle 'yes' as unknown command (req 10) ──
      // CONFIRM_WORDS already fall through here when pendingApproval is null.
      // isCommand('yes') returns true (single word, not a NL starter), so
      // routeCommand will produce "Unknown command: yes" — the correct behavior.
      // ────────────────────────────────────────────────────────────────────

      activeAbortController = new AbortController();
      const execContext: ExecutionContext = {
        approvalHandler,
        signal: activeAbortController.signal
      };

      try {
        if (isCommand(prompt)) {
          const routeRes = await routeCommand(prompt, execContext);
          if (routeRes.exit) {
            console.log(routeRes.output);
            break;
          }
          if (routeRes.output) {
            console.log(routeRes.output, '\n');
          }
        } else {
          // Natural language request dispatched to Ollama
          console.log(`${colors.dim}[Kraken thinking...]${colors.reset}`);
          const aiResponse = await runOllamaAgent(prompt, execContext, capturePendingApproval);
          console.log(`\n${aiResponse}\n`);
        }
      } catch (err) {
        if (activeAbortController.signal.aborted) {
          console.log(`${colors.yellow}Operation aborted.${colors.reset}\n`);
        } else {
          console.error(`${colors.red}Error:${colors.reset}`, err instanceof Error ? err.message : err, '\n');
        }
      } finally {
        activeAbortController = null;
      }
    }
  } finally {
    historyStore.close();
    rl.close();
  }
}


if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  main().catch(console.error);
}
