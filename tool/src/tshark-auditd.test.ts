/**
 * Phase 3.4 regression coverage: TShark permission handling and auditd classification.
 *
 * Every test mocks BOTH the permission preflight and the subprocess explicitly, so results never
 * depend on the developer machine's real capture permissions, group membership, systemd state or
 * installed tools.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, chmodSync, rmSync, existsSync, readFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { CommandResult, PermissionPreflightResult } from '@kraken/shared';
import { runTshark, runAuditd, composeAuditdResult, type ExecutionContext } from './tools/runners.js';
import { sanitizeTsharkOutput, boundTimeout } from './tools/capture.js';

// ──────────────────────────────────────────────────────────────────────────
// Helpers
// ──────────────────────────────────────────────────────────────────────────

interface Sandbox {
  dir: string;
  /** PATH containing ONLY the mock binaries (plus /bin:/usr/bin for coreutils used by scripts). */
  env: Record<string, string>;
  /** Mock binaries append their argv here, one invocation per line. */
  log: string;
  invocations: () => string[];
  cleanup: () => void;
}

function sandbox(bins: Record<string, string>, opts: { isolatedPath?: boolean } = {}): Sandbox {
  const dir = mkdtempSync(join(tmpdir(), 'kraken-p34-'));
  const binDir = join(dir, 'bin');
  mkdirSync(binDir);
  const log = join(dir, 'invocations.log');
  writeFileSync(log, '');
  for (const [name, body] of Object.entries(bins)) {
    const p = join(binDir, name);
    writeFileSync(p, `#!/bin/sh\necho "${name} $*" >> "${log}"\n${body}\n`);
    chmodSync(p, 0o755);
  }
  return {
    dir,
    env: { PATH: opts.isolatedPath ? binDir : `${binDir}:/usr/bin:/bin` },
    log,
    invocations: () => readFileSync(log, 'utf8').split('\n').filter(Boolean),
    cleanup: () => rmSync(dir, { recursive: true, force: true })
  };
}

function preflight(sufficient: boolean): NonNullable<ExecutionContext['permissionPreflight']> {
  return (toolId, op): PermissionPreflightResult => ({
    sufficient,
    toolId,
    operation: op ?? 'tshark:live-capture',
    executable: 'tshark',
    requiredPrivilege: sufficient ? 'none' : 'wireshark_group',
    requiredCapability: sufficient ? 'mock: sufficient' : 'mock: CAP_NET_RAW / wireshark group',
    reason: 'mocked preflight',
    canRunUnprivileged: false,
    status: sufficient ? 'sufficient' : 'permission_required',
    explanation: sufficient ? 'mock: sufficient privileges' : 'mock: live capture requires elevated privileges'
  });
}

/** Preflight that fails the test if it is ever consulted. */
const preflightMustNotRun: NonNullable<ExecutionContext['permissionPreflight']> = () => {
  throw new Error('permission preflight must not be consulted for this operation');
};

/** Mock tshark: `-w <file>` creates a pcap; `-r <file>` prints a stats table and a raw hex dump line. */
const FAKE_TSHARK = [
  'prev=""; out=""; reading=0',
  'for a in "$@"; do',
  '  [ "$prev" = "-w" ] && out="$a"',
  '  [ "$a" = "-r" ] && reading=1',
  '  prev="$a"',
  'done',
  'if [ -n "$out" ]; then printf \'%0200d\' 0 > "$out"; exit 0; fi',
  'if [ "$reading" = "1" ]; then',
  '  echo "| 0.000 <> 2.000 |     10 |     1000 |"',
  '  echo "0000  00 0c 29 6d 11 22 00 50 56 c0 00 08 08 00 45 00  ..)m.\\".PV.....E."',
  '  exit 0',
  'fi'
].join('\n');

function samplePcap(dir: string): string {
  const p = join(dir, 'sample.pcap');
  writeFileSync(p, Buffer.alloc(64));
  return p;
}

function liveArgs(dir: string, extra: Record<string, unknown> = {}) {
  return {
    mode: 'live' as const,
    interface: 'lo',
    durationSeconds: 2,
    outputPath: join(dir, 'cap.pcap'),
    reportPath: join(dir, 'report.md'),
    ...extra
  };
}

const HEX = '00 0c 29 6d';

// ──────────────────────────────────────────────────────────────────────────
// TShark — offline analysis never needs capture privileges
// ──────────────────────────────────────────────────────────────────────────

test('P3.4-T1: offline PCAP analysis succeeds without capture privileges and never runs the capture preflight', async () => {
  const sb = sandbox({ tshark: FAKE_TSHARK });
  try {
    const pcap = samplePcap(sb.dir);
    const res = await runTshark(
      { captureFile: pcap, mode: 'offline' },
      { approved: true, customEnv: sb.env, permissionPreflight: preflightMustNotRun }
    );
    assert.equal(res.status, 'success');
    assert.match(res.summary, /tshark analysis completed/);
    assert.equal(res.permissionLimited, false);

    // Exactly one bounded, read-only, offline invocation: -r <file> -c 50, no interface, no write.
    const calls = sb.invocations();
    assert.equal(calls.length, 1);
    assert.match(calls[0]!, new RegExp(`^tshark -r ${pcap.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')} -c 50 -q -z io,phs$`));
    assert.ok(!/ -i | -w /.test(calls[0]!));
  } finally {
    sb.cleanup();
  }
});

test('P3.4-T2: offline analysis without captureFile never silently becomes a live capture', async () => {
  const sb = sandbox({ tshark: FAKE_TSHARK });
  try {
    const res = await runTshark({ mode: 'offline' }, { approved: true, customEnv: sb.env, permissionPreflight: preflightMustNotRun });
    assert.equal(res.status, 'failed');
    assert.match(res.summary, /requires a captureFile/);
    assert.equal(sb.invocations().length, 0, 'no process may be spawned');
  } finally {
    sb.cleanup();
  }
});

test('P3.4-T3: offline permission denial reads as a file-read problem, not a capture-privilege problem', async () => {
  const sb = sandbox({ tshark: `echo "tshark: The file \\"x.pcap\\" could not be opened: Permission denied." >&2\nexit 2` });
  try {
    const res = await runTshark({ captureFile: samplePcap(sb.dir), mode: 'offline' }, { approved: true, customEnv: sb.env, permissionPreflight: preflightMustNotRun });
    assert.equal(res.status, 'permission_error');
    assert.equal(res.permissionLimited, true);
    assert.match(res.summary, /reading capture file/);
    assert.ok(!/capturing packets/i.test(res.summary));
  } finally {
    sb.cleanup();
  }
});

// ──────────────────────────────────────────────────────────────────────────
// TShark — live capture: preflight + explicit approval
// ──────────────────────────────────────────────────────────────────────────

test('P3.4-T4: live capture is denied when permissions are insufficient and elevation is declined (zero capture execution)', async () => {
  const sb = sandbox({ tshark: FAKE_TSHARK });
  const prompts: string[] = [];
  let privilegedCalls = 0;
  try {
    const res = await runTshark(liveArgs(sb.dir), {
      customEnv: sb.env,
      permissionPreflight: preflight(false),
      privilegedExecutor: async () => { privilegedCalls++; throw new Error('must not run'); },
      approvalHandler: async (msg) => {
        prompts.push(msg);
        return prompts.length === 1; // approve the capture itself, decline elevation
      }
    });
    assert.equal(res.status, 'permission_error');
    assert.equal(res.permissionLimited, true);
    assert.equal(prompts.length, 2, 'capture approval, then a separate elevation approval');
    assert.match(prompts[1]!, /Permission Preflight/);
    assert.equal(sb.invocations().length, 0, 'tshark must never be spawned');
    assert.equal(privilegedCalls, 0, 'no privileged helper may run without authorization');
    assert.ok(!existsSync(join(sb.dir, 'cap.pcap')));
  } finally {
    sb.cleanup();
  }
});

test('P3.4-T5: live capture with pre-granted approval but insufficient permissions never escalates on its own', async () => {
  const sb = sandbox({ tshark: FAKE_TSHARK });
  let privilegedCalls = 0;
  try {
    const res = await runTshark(liveArgs(sb.dir), {
      approved: true, // approval for the capture exists, but there is no handler to authorize elevation
      customEnv: sb.env,
      permissionPreflight: preflight(false),
      privilegedExecutor: async () => { privilegedCalls++; throw new Error('must not run'); }
    });
    assert.equal(res.status, 'permission_error');
    assert.equal(privilegedCalls, 0);
    assert.equal(sb.invocations().length, 0);
  } finally {
    sb.cleanup();
  }
});

test('P3.4-T6: live capture succeeds with explicitly mocked permission preflight; arguments and report are bounded and sanitized', async () => {
  const sb = sandbox({ tshark: FAKE_TSHARK });
  try {
    const pcapFile = join(sb.dir, 'cap.pcap');
    const reportFile = join(sb.dir, 'report.md');
    const res = await runTshark(liveArgs(sb.dir), {
      approved: true,
      customEnv: sb.env,
      permissionPreflight: preflight(true)
    });
    assert.equal(res.status, 'success');
    assert.equal(res.permissionLimited, false);
    assert.ok(existsSync(pcapFile));
    assert.ok(existsSync(reportFile));

    const calls = sb.invocations();
    assert.equal(calls[0], `tshark -i lo -a duration:2 -w ${pcapFile} -q`);

    // Raw packet hex must not appear in the returned output, evidence or the saved report.
    const report = readFileSync(reportFile, 'utf8');
    for (const text of [res.output, res.evidence.join('\n'), report]) {
      assert.ok(!text.includes(HEX), 'hex payload leaked');
    }
    assert.ok(res.output.includes('[REDACTED_PAYLOAD]'));
  } finally {
    sb.cleanup();
  }
});

test('P3.4-T7: live capture is approval-gated: rejection or absence of approval causes zero execution', async () => {
  const sb = sandbox({ tshark: FAKE_TSHARK });
  let preflightCalls = 0;
  const countingPreflight: NonNullable<ExecutionContext['permissionPreflight']> = (t, o) => { preflightCalls++; return preflight(true)(t, o); };
  try {
    // explicit rejection
    const rejected = await runTshark(liveArgs(sb.dir), { approvalHandler: async () => false, customEnv: sb.env, permissionPreflight: countingPreflight });
    assert.equal(rejected.status, 'cancelled');

    // no approval of any kind (regression: this used to run the capture when privileges were sufficient)
    const unapproved = await runTshark(liveArgs(sb.dir), { customEnv: sb.env, permissionPreflight: countingPreflight });
    assert.equal(unapproved.status, 'cancelled');

    // `approved: false` is not approval
    const explicitFalse = await runTshark(liveArgs(sb.dir), { approved: false, customEnv: sb.env, permissionPreflight: countingPreflight });
    assert.equal(explicitFalse.status, 'cancelled');

    assert.equal(sb.invocations().length, 0, 'tshark must never be spawned');
    assert.equal(preflightCalls, 0, 'nothing is evaluated or executed before approval');
    assert.ok(!existsSync(join(sb.dir, 'cap.pcap')));
  } finally {
    sb.cleanup();
  }
});

test('P3.4-T8: offline analysis rejection causes zero execution', async () => {
  const sb = sandbox({ tshark: FAKE_TSHARK });
  try {
    const res = await runTshark({ captureFile: samplePcap(sb.dir), mode: 'offline' }, { approvalHandler: async () => false, customEnv: sb.env });
    assert.equal(res.status, 'cancelled');
    assert.equal(sb.invocations().length, 0);

    const noApproval = await runTshark({ captureFile: samplePcap(sb.dir), mode: 'offline' }, { customEnv: sb.env });
    assert.equal(noApproval.status, 'cancelled');
    assert.equal(sb.invocations().length, 0);
  } finally {
    sb.cleanup();
  }
});

test('P3.4-T9: elevated live capture only runs the registered operation, after separate explicit authorization', async () => {
  const sb = sandbox({ tshark: FAKE_TSHARK });
  const seen: Array<{ executable: string; args: string[] }> = [];
  try {
    const pcapFile = join(sb.dir, 'cap.pcap');
    const res = await runTshark(liveArgs(sb.dir), {
      customEnv: sb.env,
      permissionPreflight: preflight(false),
      approvalHandler: async () => true, // capture approval AND elevation authorization
      privilegedExecutor: async (executable, args): Promise<CommandResult> => {
        seen.push({ executable, args });
        writeFileSync(pcapFile, Buffer.alloc(200));
        return { ok: true, code: 0, stdout: '', stderr: '', durationMs: 1, timedOut: false, overflow: false, unavailable: false, permissionDenied: false };
      }
    });
    assert.equal(res.status, 'success');
    assert.equal(seen.length, 1);
    assert.deepEqual(seen[0], { executable: 'tshark', args: ['-i', 'lo', '-a', 'duration:2', '-w', pcapFile, '-q'] });
  } finally {
    sb.cleanup();
  }
});

// ──────────────────────────────────────────────────────────────────────────
// TShark — sanitization, bounds, status distinctions, cancellation
// ──────────────────────────────────────────────────────────────────────────

test('P3.4-T10: raw packet hex dumps are redacted from stdout and stderr in offline results', async () => {
  const dump = '0000  00 0c 29 6d 11 22 00 50 56 c0 00 08 08 00 45 00  ..)m.\\".PV.....E.';
  const sb = sandbox({ tshark: `echo "${dump}"\necho "${dump}" >&2\nexit 1` });
  try {
    const res = await runTshark({ captureFile: samplePcap(sb.dir), mode: 'offline' }, { approved: true, customEnv: sb.env });
    assert.equal(res.status, 'failed');
    for (const text of [res.output, res.evidence.join('\n'), res.errors.join('\n')]) {
      assert.ok(!text.includes(HEX), 'hex payload leaked');
    }
    assert.ok(res.output.includes('[REDACTED_PAYLOAD]'));
  } finally {
    sb.cleanup();
  }
  assert.equal(sanitizeTsharkOutput('x\n0010  de ad be ef 00 01 02 03 04 05 06  ......\ny'), 'x\n[REDACTED_PAYLOAD]\ny');
  assert.equal(sanitizeTsharkOutput('Frame 1: 60 bytes'), 'Frame 1: 60 bytes');
});

test('P3.4-T11: duration bounds remain enforced (1–300s) and invoke tshark with the clamped value', async () => {
  const sb = sandbox({ tshark: FAKE_TSHARK });
  try {
    const high = await runTshark(liveArgs(sb.dir, { durationSeconds: 99_999, outputPath: join(sb.dir, 'a.pcap') }), { approved: true, customEnv: sb.env, permissionPreflight: preflight(true), timeoutMs: 20_000 });
    const low = await runTshark(liveArgs(sb.dir, { durationSeconds: 0, outputPath: join(sb.dir, 'b.pcap') }), { approved: true, customEnv: sb.env, permissionPreflight: preflight(true) });
    assert.equal(high.status, 'success');
    assert.equal(low.status, 'success');
    const captureCalls = sb.invocations().filter((c) => / -w /.test(c));
    assert.match(captureCalls[0]!, / -a duration:300 /);
    assert.match(captureCalls[1]!, / -a duration:1 /);
  } finally {
    sb.cleanup();
  }
  assert.equal(boundTimeout(30_000), 30_000);
  assert.equal(boundTimeout(30_000, 5_000), 5_000);
  assert.equal(boundTimeout(30_000, 999_999), 30_000, 'an override may shorten a timeout but never lengthen it');
  assert.equal(boundTimeout(30_000, -1), 30_000);
});

test('P3.4-T12: offline output bound (32KB) is enforced and reported as partial, never success', async () => {
  const sb = sandbox({ tshark: 'i=0; while [ $i -lt 6000 ]; do echo "padding line number $i padding padding"; i=$((i+1)); done' });
  try {
    const res = await runTshark({ captureFile: samplePcap(sb.dir), mode: 'offline' }, { approved: true, customEnv: sb.env });
    assert.equal(res.status, 'partial');
    assert.ok(res.output.length <= 32_000);
    assert.match(res.warnings.join(' '), /truncated/i);
  } finally {
    sb.cleanup();
  }
});

test('P3.4-T13: live capture distinguishes failed, permission_error, partial and timeout', async () => {
  const ctxBase = (sb: Sandbox): ExecutionContext => ({ approved: true, customEnv: sb.env, permissionPreflight: preflight(true) });

  // failed: tshark exits non-zero without a permission problem and produces no pcap
  let sb = sandbox({ tshark: 'echo "tshark: There is no device named \\"zz9\\"" >&2\nexit 2' });
  try {
    const res = await runTshark(liveArgs(sb.dir), ctxBase(sb));
    assert.equal(res.status, 'failed');
    assert.equal(res.permissionLimited, false);
  } finally { sb.cleanup(); }

  // permission_error: the OS denies the capture even though the preflight said sufficient
  sb = sandbox({ tshark: 'echo "tshark: You do not have permission to capture on that device (Operation not permitted)" >&2\nexit 2' });
  try {
    const res = await runTshark(liveArgs(sb.dir), ctxBase(sb));
    assert.equal(res.status, 'permission_error');
    assert.equal(res.permissionLimited, true);
  } finally { sb.cleanup(); }

  // partial: capture ran but observed no packets
  sb = sandbox({ tshark: 'prev=""; out=""; for a in "$@"; do [ "$prev" = "-w" ] && out="$a"; prev="$a"; done\nif [ -n "$out" ]; then printf \'%024d\' 0 > "$out"; exit 0; fi\necho "| 0.000 <> 2.000 |      0 |        0 |"' });
  try {
    const res = await runTshark(liveArgs(sb.dir), ctxBase(sb));
    assert.equal(res.status, 'partial');
  } finally { sb.cleanup(); }

  // timeout: the process outlives the (bound-only) timeout override
  sb = sandbox({ tshark: 'exec sleep 30' });
  try {
    const res = await runTshark(liveArgs(sb.dir), { ...ctxBase(sb), timeoutMs: 300 });
    assert.equal(res.status, 'timeout');
  } finally { sb.cleanup(); }
});

test('P3.4-T14: cancelling a live capture terminates the capture process', async () => {
  const sb = sandbox({ tshark: `echo $$ > "$KRAKEN_PIDFILE"\nexec sleep 30` });
  const pidFile = join(sb.dir, 'tshark.pid');
  const controller = new AbortController();
  try {
    const running = runTshark(liveArgs(sb.dir), {
      approved: true,
      signal: controller.signal,
      customEnv: { ...sb.env, KRAKEN_PIDFILE: pidFile },
      permissionPreflight: preflight(true)
    });

    // wait for the mocked capture process to start
    const deadline = Date.now() + 5_000;
    while (!existsSync(pidFile) || readFileSync(pidFile, 'utf8').trim() === '') {
      assert.ok(Date.now() < deadline, 'mock capture process never started');
      await new Promise((r) => setTimeout(r, 25));
    }
    const pid = Number(readFileSync(pidFile, 'utf8').trim());
    process.kill(pid, 0); // alive

    controller.abort();
    const res = await running;
    assert.equal(res.status, 'cancelled');

    // the process must actually be gone
    let alive = true;
    const killDeadline = Date.now() + 3_000;
    while (alive && Date.now() < killDeadline) {
      try { process.kill(pid, 0); await new Promise((r) => setTimeout(r, 50)); } catch { alive = false; }
    }
    assert.equal(alive, false, 'capture process survived cancellation');

    // no post-capture analysis may run after cancellation, and the partial pcap is not left behind
    assert.equal(sb.invocations().filter((c) => c.startsWith('tshark -r')).length, 0);
    assert.ok(!existsSync(join(sb.dir, 'cap.pcap')));
  } finally {
    sb.cleanup();
  }
});

// ──────────────────────────────────────────────────────────────────────────
// auditd — service state and privileged kernel status are separate
// ──────────────────────────────────────────────────────────────────────────

const SYSTEMCTL_ACTIVE = 'echo active';
const AUDITCTL_DENIED = 'echo "You must be root to run this program." >&2\nexit 4';
const AUDITCTL_OK = 'echo "enabled 1"\necho "failure 1"\necho "pid 812"';

test('P3.4-T15: auditd service status can succeed without privileged kernel access (kernel is never queried)', async () => {
  const sb = sandbox({ systemctl: SYSTEMCTL_ACTIVE, auditctl: AUDITCTL_DENIED });
  try {
    const res = await runAuditd({ scope: 'service' }, { customEnv: sb.env });
    assert.equal(res.status, 'success');
    assert.equal(res.permissionLimited, false);
    assert.match(res.summary, /service is active/);
    assert.match(res.summary, /kernel audit subsystem not queried/);
    assert.ok(!/audit system status retrieved/i.test(res.summary), 'must not claim kernel audit verification');
    assert.equal(sb.invocations().filter((c) => c.startsWith('auditctl')).length, 0, 'auditctl must not run for a service-only request');
  } finally {
    sb.cleanup();
  }
});

test('P3.4-T16: auditd kernel query denied → permission_error, service evidence preserved, no claim of verification', async () => {
  const sb = sandbox({ systemctl: SYSTEMCTL_ACTIVE, auditctl: AUDITCTL_DENIED });
  try {
    for (const args of [{}, { scope: 'kernel' as const }]) {
      const res = await runAuditd(args, { customEnv: sb.env });
      assert.equal(res.status, 'permission_error');
      assert.equal(res.permissionLimited, true);
      assert.match(res.summary, /requires root privileges/);
      assert.match(res.summary, /not verified/);
      // valid unprivileged service evidence is kept, clearly labelled as such
      assert.ok(res.evidence.some((e) => /\[service\].*active/.test(e)));
      assert.match(res.output, /Service status \(unprivileged/);
      assert.match(res.output, /NOT verified/);
      assert.ok(!/audit system status retrieved/i.test(res.summary + res.output));
      assert.ok(res.evidence.every((e) => !/\[kernel\]/.test(e)), 'no kernel evidence may be fabricated');
    }
  } finally {
    sb.cleanup();
  }
});

test('P3.4-T17: an unrecognisable systemctl answer is never reported as "inactive"', async () => {
  const sb = sandbox({ systemctl: 'echo "System has not been booted with systemd as init system" >&2\nexit 1', auditctl: AUDITCTL_DENIED });
  try {
    const res = await runAuditd({}, { customEnv: sb.env });
    assert.equal(res.status, 'permission_error');
    assert.ok(!/inactive/i.test(res.summary + res.output + res.evidence.join(' ')));
    assert.equal(res.evidence.length, 0);

    const svc = await runAuditd({ scope: 'service' }, { customEnv: sb.env });
    assert.equal(svc.status, 'failed');
    assert.ok(!/inactive/i.test(svc.summary + svc.output));
  } finally {
    sb.cleanup();
  }
});

test('P3.4-T18: auditd mixed results are partial ONLY when more than one check was requested and some evidence exists', async () => {
  // full scope: service ok + kernel denied → partial
  let sb = sandbox({ systemctl: SYSTEMCTL_ACTIVE, auditctl: AUDITCTL_DENIED });
  try {
    const res = await runAuditd({ scope: 'full' }, { customEnv: sb.env });
    assert.equal(res.status, 'partial');
    assert.equal(res.permissionLimited, true);
    assert.ok(res.evidence.some((e) => /\[service\]/.test(e)));
    assert.match(res.warnings.join(' '), /does not verify the kernel audit subsystem/);
    assert.match(res.summary, /kernel audit status was denied/);
  } finally { sb.cleanup(); }

  // full scope: service undeterminable + kernel denied → no evidence at all → permission_error, not partial
  sb = sandbox({ systemctl: 'exit 1', auditctl: AUDITCTL_DENIED });
  try {
    const res = await runAuditd({ scope: 'full' }, { customEnv: sb.env });
    assert.equal(res.status, 'permission_error');
  } finally { sb.cleanup(); }

  // full scope: service undeterminable + kernel ok → partial (one requested check is missing)
  sb = sandbox({ systemctl: 'exit 1', auditctl: AUDITCTL_OK });
  try {
    const res = await runAuditd({ scope: 'full' }, { customEnv: sb.env });
    assert.equal(res.status, 'partial');
    assert.ok(res.evidence.some((e) => /\[kernel\]/.test(e)));
  } finally { sb.cleanup(); }

  // full scope: both ok → success
  sb = sandbox({ systemctl: SYSTEMCTL_ACTIVE, auditctl: AUDITCTL_OK });
  try {
    const res = await runAuditd({ scope: 'full' }, { customEnv: sb.env });
    assert.equal(res.status, 'success');
  } finally { sb.cleanup(); }

  // kernel-only request never degrades to partial just because a service state is available
  sb = sandbox({ systemctl: SYSTEMCTL_ACTIVE, auditctl: AUDITCTL_DENIED });
  try {
    assert.equal((await runAuditd({}, { customEnv: sb.env })).status, 'permission_error');
  } finally { sb.cleanup(); }
});

test('P3.4-T19: auditd privileged (elevated) path requires explicit approval and runs only the registered operation', async () => {
  const sb = sandbox({ systemctl: SYSTEMCTL_ACTIVE, auditctl: AUDITCTL_DENIED });
  const seen: Array<{ executable: string; args: string[] }> = [];
  const okExecutor = async (executable: string, args: string[]): Promise<CommandResult> => {
    seen.push({ executable, args });
    return { ok: true, code: 0, stdout: 'enabled 1\nfailure 1\n', stderr: '', durationMs: 1, timedOut: false, overflow: false, unavailable: false, permissionDenied: false };
  };
  try {
    // privileged: true, approved → elevated success, exactly `auditctl -s`
    const prompts: string[] = [];
    const ok = await runAuditd({ privileged: true }, { customEnv: sb.env, privilegedExecutor: okExecutor, approvalHandler: async (m) => { prompts.push(m); return true; } });
    assert.equal(ok.status, 'success');
    assert.match(ok.summary, /elevated/);
    assert.equal(prompts.length, 1);
    assert.deepEqual(seen, [{ executable: 'auditctl', args: ['-s'] }]);

    // approval rejected → permission_error, zero privileged execution
    seen.length = 0;
    const rejected = await runAuditd({ privileged: true }, { customEnv: sb.env, privilegedExecutor: okExecutor, approvalHandler: async () => false });
    assert.equal(rejected.status, 'permission_error');
    assert.equal(seen.length, 0);

    // privileged: true but nobody to approve → no escalation
    const noHandler = await runAuditd({ privileged: true }, { customEnv: sb.env, privilegedExecutor: okExecutor });
    assert.equal(noHandler.status, 'permission_error');
    assert.equal(seen.length, 0);

    // approving does not help if the privileged helper itself is denied (e.g. sudo needs a password)
    const stillDenied = await runAuditd({ privileged: true }, {
      customEnv: sb.env,
      approvalHandler: async () => true,
      privilegedExecutor: async () => ({ ok: false, code: 1, stdout: '', stderr: 'sudo: a password is required', durationMs: 1, timedOut: false, overflow: false, unavailable: false, permissionDenied: true })
    });
    assert.equal(stillDenied.status, 'permission_error');
    assert.ok(!/audit system status retrieved/i.test(stillDenied.summary));
  } finally {
    sb.cleanup();
  }
});

test('P3.4-T20: auditd kernel query success (non-privileged environment that is permitted) reports success', async () => {
  const sb = sandbox({ systemctl: SYSTEMCTL_ACTIVE, auditctl: AUDITCTL_OK });
  try {
    const res = await runAuditd({}, { customEnv: sb.env });
    assert.equal(res.status, 'success');
    assert.match(res.summary, /audit system status retrieved/);
    assert.equal(res.permissionLimited, false);
    assert.ok(res.evidence.some((e) => /\[kernel\].*enabled 1/.test(e)));
  } finally {
    sb.cleanup();
  }
});

test('P3.4-T21: auditd distinguishes unavailable, failed, timeout and cancelled', async () => {
  // unavailable: auditctl absent (PATH holds only the systemctl mock); service evidence preserved
  let sb = sandbox({ systemctl: SYSTEMCTL_ACTIVE }, { isolatedPath: true });
  try {
    const kernel = await runAuditd({}, { customEnv: sb.env });
    assert.equal(kernel.status, 'unavailable');
    assert.ok(kernel.evidence.some((e) => /\[service\]/.test(e)), 'valid service evidence must not be discarded');

    const full = await runAuditd({ scope: 'full' }, { customEnv: sb.env });
    assert.equal(full.status, 'partial');
  } finally { sb.cleanup(); }

  // failed: auditctl runs but errors for a non-permission reason
  sb = sandbox({ systemctl: SYSTEMCTL_ACTIVE, auditctl: 'echo "Error sending status request (Invalid argument)" >&2\nexit 1' });
  try {
    const res = await runAuditd({}, { customEnv: sb.env });
    assert.equal(res.status, 'failed');
    assert.equal(res.permissionLimited, false);
  } finally { sb.cleanup(); }

  // timeout
  sb = sandbox({ systemctl: SYSTEMCTL_ACTIVE, auditctl: 'exec sleep 30' });
  try {
    const res = await runAuditd({}, { customEnv: sb.env, timeoutMs: 300 });
    assert.equal(res.status, 'timeout');
  } finally { sb.cleanup(); }

  // cancelled (already-aborted signal): nothing runs, never success
  sb = sandbox({ systemctl: SYSTEMCTL_ACTIVE, auditctl: AUDITCTL_OK });
  try {
    const controller = new AbortController();
    controller.abort();
    const res = await runAuditd({}, { customEnv: sb.env, signal: controller.signal });
    assert.equal(res.status, 'cancelled');
    assert.equal(sb.invocations().length, 0);
  } finally { sb.cleanup(); }
});

test('P3.4-T22: composeAuditdResult never reports success when the kernel check was not obtained', () => {
  const kernelOutcomes = ['permission_denied', 'unavailable', 'failed', 'timeout'] as const;
  for (const outcome of kernelOutcomes) {
    for (const scope of ['kernel', 'full'] as const) {
      const res = composeAuditdResult(scope, { outcome: 'ok', state: 'active' }, { outcome }, 1);
      assert.notEqual(res.status, 'success', `${scope}/${outcome}`);
    }
  }
});
