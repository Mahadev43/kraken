import { spawn, type ChildProcessByStdio } from 'node:child_process';
import type { Readable } from 'node:stream';

export const ALLOWED_EXECUTABLES = new Set([
  'nmap',
  'ip',
  'ss',
  'systemctl',
  'ufw',
  'firewall-cmd',
  'nft',
  'journalctl',
  'lynis',
  'clamscan',
  'freshclam',
  'auditctl',
  'tshark',
  'rkhunter'
]);

export interface CommandOptions {
  timeoutMs?: number | undefined;
  maxBytes?: number | undefined;
  maxStderrBytes?: number | undefined;
  customEnv?: Record<string, string> | undefined;
  signal?: AbortSignal | undefined;
}

export interface CommandResult {
  ok: boolean;
  code: number | null;
  stdout: string;
  stderr: string;
  durationMs: number;
  timedOut: boolean;
  overflow: boolean;
  unavailable: boolean;
  permissionDenied: boolean;
  aborted?: boolean;
}

const PERMISSION_ERROR_REGEX =
  /permission denied|operation not permitted|requires root privileges|root privileges are required|you don't have permission|failed to open device|eacces|eperm|you must be (?:the )?root(?: user)?|need to be root/i;

export function validateArgument(arg: unknown): string {
  if (typeof arg !== 'string') {
    throw new Error('Command argument must be a string.');
  }
  if (arg.length > 512) {
    throw new Error('Command argument exceeds maximum permitted length (512 characters).');
  }
  if (arg.includes('\0')) {
    throw new Error('Command argument contains illegal null byte.');
  }
  return arg;
}

export function executeCommand(
  executable: string,
  args: string[] = [],
  options: CommandOptions = {}
): Promise<CommandResult> {
  const timeoutMs = options.timeoutMs ?? 15_000;
  const maxBytes = options.maxBytes ?? 32_000;
  const maxStderrBytes = options.maxStderrBytes ?? 4_000;
  const signal = options.signal;

  return new Promise<CommandResult>((resolvePromise) => {
    const started = Date.now();
    let stdout = '';
    let stderr = '';
    let settled = false;
    let timedOut = false;
    let overflow = false;
    let aborted = false;
    let timeoutTimer: NodeJS.Timeout | undefined;
    let killTimer: NodeJS.Timeout | undefined;
    let child: ChildProcessByStdio<null, Readable, Readable>;

    const cleanupTimers = () => {
      if (timeoutTimer) {
        clearTimeout(timeoutTimer);
        timeoutTimer = undefined;
      }
      if (killTimer) {
        clearTimeout(killTimer);
        killTimer = undefined;
      }
    };

    const finish = (
      code: number | null,
      unavailable = false,
      permissionDenied = false
    ) => {
      if (settled) return;
      settled = true;
      cleanupTimers();

      const permDetected =
        permissionDenied ||
        PERMISSION_ERROR_REGEX.test(stderr) ||
        PERMISSION_ERROR_REGEX.test(stdout);

      resolvePromise({
        ok: code === 0 && !timedOut && !overflow && !unavailable && !permDetected && !aborted,
        code,
        stdout: stdout.slice(0, maxBytes),
        stderr: stderr.slice(0, maxStderrBytes),
        durationMs: Date.now() - started,
        timedOut,
        overflow,
        unavailable,
        permissionDenied: permDetected,
        aborted
      });
    };

    // Check if signal is already aborted
    if (signal?.aborted) {
      finish(null, false, false);
      return;
    }

    // 1. Check binary allowlist
    if (!ALLOWED_EXECUTABLES.has(executable)) {
      finish(null, true, false);
      return;
    }

    // 2. Validate all arguments strictly
    let safeArgs: string[];
    try {
      safeArgs = args.map(validateArgument);
    } catch (validationErr) {
      stderr = validationErr instanceof Error ? validationErr.message : 'Invalid command arguments';
      finish(null, false, false);
      return;
    }

    // 3. Controlled execution environment
    const executionEnv = {
      PATH: process.env.PATH ?? '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
      HOME: process.env.HOME ?? '/tmp',
      USER: process.env.USER ?? 'kraken',
      TMPDIR: process.env.TMPDIR ?? '/tmp',
      LANG: 'C',
      LC_ALL: 'C',
      ...(options.customEnv ?? {})
    };

    try {
      child = spawn(executable, safeArgs, {
        shell: false,
        env: executionEnv,
        stdio: ['ignore', 'pipe', 'pipe']
      });
    } catch (e) {
      const msg = e instanceof Error ? e.message : 'Process spawn failed';
      const isMissing = /ENOENT/.test(msg);
      const isPerm = /EACCES|EPERM/.test(msg);
      finish(null, isMissing, isPerm);
      return;
    }

    // Escalation termination helper
    const terminateChild = () => {
      try {
        child.kill('SIGTERM');
      } catch {
        /* ignore */
      }
      if (!killTimer) {
        killTimer = setTimeout(() => {
          try {
            child.kill('SIGKILL');
          } catch {
            /* ignore */
          }
        }, 1000);
        killTimer.unref();
      }
    };

    // AbortSignal listener
    if (signal) {
      const onAbort = () => {
        aborted = true;
        terminateChild();
        finish(null, false, false);
      };
      signal.addEventListener('abort', onAbort, { once: true });
    }

    // Timeout timer
    timeoutTimer = setTimeout(() => {
      timedOut = true;
      terminateChild();
      finish(null, false, false);
    }, timeoutMs);

    child.stdout.on('data', (chunk: Buffer) => {
      if (Buffer.byteLength(stdout) + chunk.length > maxBytes) {
        const remaining = Math.max(0, maxBytes - Buffer.byteLength(stdout));
        if (remaining > 0) stdout += chunk.toString('utf8', 0, remaining);
        overflow = true;
        terminateChild();
      } else {
        stdout += chunk.toString('utf8');
      }
    });

    child.stderr.on('data', (chunk: Buffer) => {
      const remaining = maxStderrBytes - Buffer.byteLength(stderr);
      if (remaining > 0) {
        stderr += chunk.toString('utf8', 0, remaining);
      }
    });

    child.on('error', (e: NodeJS.ErrnoException) => {
      const isMissing = e.code === 'ENOENT';
      const isPerm = e.code === 'EACCES' || e.code === 'EPERM';
      if (!stderr) {
        stderr = isMissing
          ? `Executable "${executable}" is not installed or not in PATH.`
          : isPerm
            ? `Permission denied attempting to run "${executable}".`
            : (e.message ?? 'Process execution error.');
      }
      finish(null, isMissing, isPerm);
    });

    child.on('close', (code) => {
      finish(code, false, false);
    });
  });
}
