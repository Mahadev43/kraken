import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, chmodSync, rmSync, existsSync, mkdirSync } from 'node:fs';
import { tmpdir, homedir } from 'node:os';
import { join } from 'node:path';
import { hasClamavDatabase, registry } from '@kraken/shared';
import {
  classifySocketBinding,
  detectFirewallStatus,
  runFirewalld,
  runFirewall,
  runLynis,
  runClamav,
  runRkhunter,
  runTshark,
  runSs,
  resolveScanPath,
  parseClamavOutput,
  CLAMAV_DEFAULT_TIMEOUT_MS,
  CLAMAV_MAX_TIMEOUT_MS,
  resolveClamavTimeout,
  type SocketRecord
} from './tools/runners.js';
import {
  redactSensitiveData,
  findWorkspaceRoot,
  resolveDbPath,
  HistoryStore
} from './history.js';
import { routeCommand } from './router.js';
import { ollamaTools, runOllamaAgent } from './ollama.js';
import { formatHistoryTable } from './ui.js';

function createMockScript(
  binaryName: string,
  scriptBody: string
): { dir: string; binaryPath: string; customEnv: Record<string, string>; cleanup: () => void } {
  const dir = mkdtempSync(join(tmpdir(), 'kraken-reg-test-'));
  const binaryPath = join(dir, binaryName);
  writeFileSync(binaryPath, `#!/bin/sh\n${scriptBody}\n`);
  chmodSync(binaryPath, 0o755);
  return {
    dir,
    binaryPath,
    customEnv: { PATH: `${dir}:${process.env.PATH ?? ''}` },
    cleanup: () => {
      try {
        rmSync(dir, { recursive: true, force: true });
      } catch {}
    }
  };
}

// ──────────────────────────────────────────────────────────────────────────
// Bug 1: Lynis execution & environment variables (HOME, USER, TMPDIR, LANG)
// ──────────────────────────────────────────────────────────────────────────

test('Regression 1a: executor supplies HOME, USER, TMPDIR, and LANG for executables with "set -u"', async () => {
  // Simulates lynis checking $HOME with "set -u" (unbound variable check)
  const mockLynis = createMockScript(
    'lynis',
    `set -u
if [ -z "$HOME" ]; then
  echo "ERROR: HOME is empty" >&2
  exit 1
fi
if [ -z "$USER" ]; then
  echo "ERROR: USER is empty" >&2
  exit 1
fi
echo "Hardening index : 80 [####################] Tests performed : 120"
exit 0`
  );

  try {
    const res = await runLynis({}, { approved: true, customEnv: mockLynis.customEnv });
    assert.equal(res.status, 'success');
    assert.match(res.summary, /Hardening index: 80\/100/);
    assert.equal(res.errors.length, 0);
  } finally {
    mockLynis.cleanup();
  }
});

test('Regression 1b: Lynis with hardening index 69/100 and exit code 66 is classified as SUCCESS in non-privileged mode', async () => {
  // Simulates Lynis 3.1.7 non-privileged audit: completed with hardening index 69/100, warnings found, exit code 66
  const mockLynis = createMockScript(
    'lynis',
    `echo "[+] Initializing program"
echo "[!] Running Lynis without root privileges. Some tests might be skipped or cannot run."
echo "[+] Audit Results"
echo "  Hardening index : 69 [##############------] Tests performed : 110"
echo "  Tests skipped   : 25"
echo "  Warning: SSH root login permitted"
echo "  Warning: No firewall active"
exit 66`
  );

  try {
    const res = await runLynis({}, { approved: true, customEnv: mockLynis.customEnv });
    assert.equal(res.status, 'success');
    assert.equal(res.permissionLimited, true);
    assert.match(res.summary, /Hardening index: 69\/100/);
    assert.match(res.summary, /non-privileged mode|skipped/i);
    assert.ok(res.warnings.length >= 2);
    assert.equal(res.errors.length, 0);
  } finally {
    mockLynis.cleanup();
  }
});

// ──────────────────────────────────────────────────────────────────────────
// Bug 2: ClamAV readiness detection & missing database handling
// ──────────────────────────────────────────────────────────────────────────

test('Regression 2a: hasClamavDatabase safely inspects signature directories without throwing', () => {
  const result = hasClamavDatabase();
  assert.equal(typeof result, 'boolean');
});

test('Regression 2b: ClamAV reports unavailable when virus definitions are missing in scan output', async () => {
  const mockClam = createMockScript(
    'clamscan',
    `echo "LibClamAV Error: cli_loaddbdir: No supported database files found in /var/lib/clamav" >&2
echo "ERROR: Can't open /var/lib/clamav/main.cvd: No such file or directory" >&2
exit 2`
  );

  try {
    const res = await runClamav({ path: '/tmp' }, { approved: true, customEnv: mockClam.customEnv });
    assert.equal(res.status, 'unavailable');
    assert.match(res.summary, /database unavailable/i);
    assert.ok(res.warnings.some((w) => /signature database is missing/i.test(w)));
  } finally {
    mockClam.cleanup();
  }
});

// ──────────────────────────────────────────────────────────────────────────
// Bug 3: rkhunter command compatibility, permissions & warning classification
// ──────────────────────────────────────────────────────────────────────────

test('Regression 3a: rkhunter uses valid flags (--rwo) and distinguishes config warnings from rootkits', async () => {
  // rkhunter mock returning 2 configuration warnings but 0 suspected rootkits
  const mockRk = createMockScript(
    'rkhunter',
    `# Verify --quick is NOT used
for arg in "$@"; do
  if [ "$arg" = "--quick" ]; then
    echo "rkhunter: unrecognized option '--quick'" >&2
    exit 1
  fi
done
echo "System checks summary"
echo "[11:22:33] Warning: Hidden file found: /etc/.pwd.lock"
echo "[11:22:34] Warning: SSH root login permitted"
echo "Rootkit checks... none found"
echo "Suspected rootkits: 0"
exit 0`
  );

  try {
    const res = await runRkhunter({}, { approved: true, customEnv: mockRk.customEnv });
    assert.equal(res.status, 'success');
    assert.match(res.summary, /2 system configuration warning\(s\) reported/);
    assert.match(res.summary, /no rootkits detected/);
    assert.equal(res.warnings.length >= 2, true);
  } finally {
    mockRk.cleanup();
  }
});

test('Regression 3b: rkhunter handles unrecognized option cleanly if invalid args passed', async () => {
  const mockRk = createMockScript(
    'rkhunter',
    `echo "rkhunter: unrecognized option '--invalid'" >&2
exit 1`
  );

  try {
    const res = await runRkhunter({}, { approved: true, customEnv: mockRk.customEnv });
    assert.equal(res.status, 'failed');
    assert.match(res.summary, /rkhunter command syntax error/i);
  } finally {
    mockRk.cleanup();
  }
});

test('Regression 3c: rkhunter returns permission_error when root privileges are required', async () => {
  const mockRk = createMockScript(
    'rkhunter',
    `echo "You must be the root user to run this program." >&2
exit 1`
  );

  try {
    const res = await runRkhunter({}, { approved: true, customEnv: mockRk.customEnv });
    assert.equal(res.status, 'permission_error');
    assert.equal(res.permissionLimited, true);
    assert.match(res.summary, /root privileges/i);
  } finally {
    mockRk.cleanup();
  }
});

// ──────────────────────────────────────────────────────────────────────────
// Bug 4: Fedora firewall detection (firewalld, nftables, ufw)
// ──────────────────────────────────────────────────────────────────────────

test('Regression 4a: detectFirewallStatus detects firewalld active on Fedora/RHEL', async () => {
  const mockFirewalld = createMockScript(
    'firewall-cmd',
    `if [ "$1" = "--state" ]; then
  echo "running"
  exit 0
fi
echo "public (active)\n  target: default\n  services: ssh dhcpv6-client"
exit 0`
  );

  try {
    const status = await detectFirewallStatus({ customEnv: mockFirewalld.customEnv });
    assert.equal(status.activeManager, 'firewalld');
    assert.equal(status.firewalld.installed, true);
    assert.equal(status.firewalld.running, true);
  } finally {
    mockFirewalld.cleanup();
  }
});

test('Regression 4b: runFirewalld parses active zones and services', async () => {
  const mockFirewalld = createMockScript(
    'firewall-cmd',
    `if [ "$1" = "--state" ]; then
  echo "running"
  exit 0
fi
echo "public (active)"
echo "  target: default"
echo "  services: ssh dhcpv6-client"
echo "  ports: 8080/tcp"
exit 0`
  );

  try {
    const res = await runFirewalld({}, { customEnv: mockFirewalld.customEnv });
    assert.equal(res.status, 'success');
    assert.match(res.summary, /firewalld configuration retrieved/);
    assert.ok(res.output.includes('8080/tcp'));
  } finally {
    mockFirewalld.cleanup();
  }
});

test('Regression 4c: runFirewall automatically delegates to firewalld when active', async () => {
  const mockFirewalld = createMockScript(
    'firewall-cmd',
    `if [ "$1" = "--state" ]; then
  echo "running"
  exit 0
fi
echo "Fedora firewalld active configuration"
exit 0`
  );

  try {
    const res = await runFirewall({}, { customEnv: mockFirewalld.customEnv });
    assert.equal(res.status, 'success');
    assert.match(res.output, /firewalld/);
  } finally {
    mockFirewalld.cleanup();
  }
});

// ──────────────────────────────────────────────────────────────────────────
// Bug 5: Socket address interpretation (loopback vs wildcard vs interface)
// ──────────────────────────────────────────────────────────────────────────

test('Regression 5a: classifySocketBinding accurately categorizes loopback, wildcard, and interface scopes', () => {
  // IPv4 Loopback
  const loop1 = classifySocketBinding('127.0.0.1:8080');
  assert.equal(loop1.scope, 'loopback');
  assert.equal(loop1.address, '127.0.0.1');
  assert.equal(loop1.port, 8080);
  assert.match(loop1.reachability, /loopback only/i);

  // IPv6 Loopback
  const loop2 = classifySocketBinding('[::1]:9000');
  assert.equal(loop2.scope, 'loopback');
  assert.equal(loop2.address, '::1');
  assert.equal(loop2.port, 9000);

  // IPv4 Wildcard
  const wild1 = classifySocketBinding('0.0.0.0:22');
  assert.equal(wild1.scope, 'wildcard');
  assert.equal(wild1.address, '0.0.0.0');
  assert.equal(wild1.port, 22);
  assert.match(wild1.reachability, /wildcard binding/i);

  // IPv4 Wildcard star
  const wild2 = classifySocketBinding('*:443');
  assert.equal(wild2.scope, 'wildcard');
  assert.equal(wild2.port, 443);

  // IPv6 Wildcard
  const wild3 = classifySocketBinding('[::]:80');
  assert.equal(wild3.scope, 'wildcard');
  assert.equal(wild3.address, '::');
  assert.equal(wild3.port, 80);

  // Specific Interface IP
  const iface = classifySocketBinding('192.168.1.100:3306');
  assert.equal(iface.scope, 'interface');
  assert.equal(iface.address, '192.168.1.100');
  assert.equal(iface.port, 3306);
});

test('Regression 5b: runSs distinguishes TCP LISTEN, TCP ESTABLISHED, and UDP UNCONN with reachability guidance', async () => {
  const mockSs = createMockScript(
    'ss',
    `cat << 'EOF'
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port
tcp   LISTEN 0      128    127.0.0.1:3000     0.0.0.0:*
tcp   LISTEN 0      128    [::1]:9090         [::]:*
tcp   LISTEN 0      128    0.0.0.0:80         0.0.0.0:*
tcp   LISTEN 0      128    [::]:443           [::]:*
tcp   LISTEN 0      128    10.0.0.5:22        0.0.0.0:*
udp   UNCONN 0      0      0.0.0.0:68         0.0.0.0:*
EOF`
  );

  try {
    const res = await runSs({}, { customEnv: mockSs.customEnv });
    assert.equal(res.status, 'success');
    // Summary must report 2 loopback, 3 wildcard, 1 interface, 5 TCP LISTEN, 1 UDP UNCONN
    assert.match(res.summary, /2 loopback only/);
    assert.match(res.summary, /3 wildcard bindings/);
    assert.match(res.summary, /1 interface-bound/);
    assert.match(res.summary, /5 TCP LISTEN/);
    assert.match(res.summary, /1 UDP UNCONN/);
    assert.match(res.summary, /UDP sockets are connectionless/);

    // Verify structured evidence
    const parsedEvidence = JSON.parse(res.evidence[1]!);
    assert.equal(parsedEvidence.tcpListenCount, 5);
    assert.equal(parsedEvidence.udpUnconnectedCount, 1);
    assert.equal(parsedEvidence.loopbackCount, 2);
    assert.equal(parsedEvidence.wildcardCount, 3);
    assert.equal(parsedEvidence.interfaceCount, 1);
    assert.ok(parsedEvidence.reachabilityGuidance.includes('firewall'));
  } finally {
    mockSs.cleanup();
  }
});

// ──────────────────────────────────────────────────────────────────────────
// Bug 6: Natural-language network intent mapping (connected vs listening) & Ollama fallback
// ──────────────────────────────────────────────────────────────────────────

test('Regression 6a: routeCommand routes "ss connections" to connected state', async () => {
  const mockSs = createMockScript(
    'ss',
    `cat << 'EOF'
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port
tcp   ESTAB  0      0      192.168.1.15:54321 93.184.216.34:443
EOF`
  );

  try {
    const routed = await routeCommand('ss connections', { customEnv: mockSs.customEnv });
    assert.equal(routed.handled, true);
    assert.match(routed.output, /active connection/i);
    assert.match(routed.output, /1 TCP ESTABLISHED/);
  } finally {
    mockSs.cleanup();
  }
});

test('Regression 6b: routeCommand routes "network connections" to connected state', async () => {
  const mockSs = createMockScript(
    'ss',
    `cat << 'EOF'
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port
tcp   ESTAB  0      0      10.0.0.2:45678     10.0.0.1:22
EOF`
  );

  try {
    const routed = await routeCommand('network connections', { customEnv: mockSs.customEnv });
    assert.equal(routed.handled, true);
    assert.match(routed.output, /active connection/i);
  } finally {
    mockSs.cleanup();
  }
});

test('Regression 6c: Ollama ss schema contains state enum for LLM function calling', () => {
  const ssTool = ollamaTools.find((t) => t.function.name === 'ss');
  assert.ok(ssTool);
  const stateProp = (ssTool.function.parameters.properties as any).state;
  assert.ok(stateProp);
  assert.deepEqual(stateProp.enum, ['listening', 'connected', 'all']);
});

test('Regression 6d: runOllamaAgent preserves executed tool results if Ollama becomes unreachable mid-session', async () => {
  const originalFetch = globalThis.fetch;
  let callCount = 0;

  // Simulate Ollama returning a tool call for calculator in round 0, then failing in round 1
  globalThis.fetch = async () => {
    callCount++;
    if (callCount === 1) {
      return {
        ok: true,
        json: async () => ({
          message: {
            role: 'assistant',
            tool_calls: [
              {
                function: {
                  name: 'calculator',
                  arguments: { expression: '50 * 2' }
                }
              }
            ]
          }
        })
      } as any;
    }
    // Round 1: Ollama dies or connection drops
    throw new Error('ECONNREFUSED 127.0.0.1:11434');
  };

  try {
    const result = await runOllamaAgent('calculate 50 * 2');
    // Result must preserve the executed tool output
    assert.match(result, /calculator/);
    assert.match(result, /100/);
    assert.match(result, /Ollama became unreachable/i);
    assert.match(result, /Deterministic Execution Summary/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

// ──────────────────────────────────────────────────────────────────────────
// Bug 7: SQLite history persistence, initialization error & non-silent unavailable reporting
// ──────────────────────────────────────────────────────────────────────────

test('Regression 7a: findWorkspaceRoot locates repository root and resolveDbPath points to data/kraken.sqlite', () => {
  const root = findWorkspaceRoot();
  assert.ok(existsSync(join(root, 'package.json')));

  const dbPath = resolveDbPath();
  assert.ok(dbPath.endsWith('data/kraken.sqlite'));
});

test('Regression 7b: HistoryStore persists execution records across store restart', () => {
  const testDir = mkdtempSync(join(tmpdir(), 'kraken-hist-test-'));
  const testDb = join(testDir, 'test.sqlite');

  try {
    // Session 1: Create store and insert record
    const store1 = new HistoryStore(testDb);
    const id = store1.recordExecution({
      toolId: 'calculator',
      status: 'success',
      summary: '4',
      output: '4',
      durationMs: 5,
      evidence: ['4'],
      warnings: [],
      errors: [],
      permissionLimited: false
    });
    assert.ok(id > 0);
    store1.close();

    // Session 2: Reopen database from disk and verify record persisted
    const store2 = new HistoryStore(testDb);
    const recent = store2.getHistory(10);
    assert.equal(recent.length, 1);
    assert.equal(recent[0]?.summary, '4');
    assert.equal(recent[0]?.toolId, 'calculator');
    store2.close();
  } finally {
    try {
      rmSync(testDir, { recursive: true, force: true });
    } catch {}
  }
});

test('Regression 7c: redactSensitiveData scrubs secrets and packet hex dumps from history', () => {
  const inputWithSecret = 'API call with Bearer eyJhbGciOiJIUzI1NiJ9.test and password=SuperSecret123!';
  const redacted = redactSensitiveData(inputWithSecret);
  assert.ok(!redacted.includes('SuperSecret123!'));
  assert.ok(redacted.includes('[REDACTED]'));

  // Hex dump packet data
  const inputWithHex = '0000  00 0c 29 6d 11 22 00 50 56 c0 00 08 08 00 45 00  ..)m.".PV.....E.';
  const redactedHex = redactSensitiveData(inputWithHex);
  assert.ok(!redactedHex.includes('00 0c 29 6d 11 22'));
  assert.ok(redactedHex.includes('[REDACTED]'));
});

test('Regression 7d: HistoryStore records initialization failure and reports it via getStatus()', () => {
  // Use invalid path that cannot be created
  const invalidPath = '/dev/null/forbidden/directory/test.sqlite';
  const brokenStore = new HistoryStore(invalidPath);
  assert.ok(brokenStore.initError !== null);

  const status = brokenStore.getStatus();
  assert.equal(status.available, false);
  assert.ok(status.error !== null);
  assert.equal(status.path, invalidPath);
});

test('Regression 7e: formatHistoryTable displays warning banner and does not silently return empty history when DB is unavailable', () => {
  const formatted = formatHistoryTable([], {
    available: false,
    path: '/path/to/missing/kraken.sqlite',
    count: 0,
    error: 'SQLITE_CANTOPEN: unable to open database file'
  });

  assert.match(formatted, /Kraken Warning/);
  assert.match(formatted, /SQLITE_CANTOPEN/);
  assert.match(formatted, /No in-memory execution records/);
  assert.ok(!formatted.includes('No execution records found in history.'));
});

// ──────────────────────────────────────────────────────────────────────────
// Bug 8: Execution status accuracy (SUCCESS vs FAILED vs UNAVAILABLE)
// ──────────────────────────────────────────────────────────────────────────

test('Regression 8: ToolRunOutput distinguishes unavailable, permission_error, failed, and success', async () => {
  // Missing binary -> status: 'unavailable'
  const unavailableRes = await runSs({}, { customEnv: { PATH: '/tmp/empty-test-dir-123' } });
  assert.equal(unavailableRes.status, 'unavailable');
  assert.match(unavailableRes.summary, /not installed/);

  // Permission error -> status: 'permission_error'
  const mockPerm = createMockScript('ss', `echo "ss: Operation not permitted" >&2\nexit 1`);
  try {
    const permRes = await runSs({}, { customEnv: mockPerm.customEnv });
    assert.equal(permRes.status, 'permission_error');
    assert.equal(permRes.permissionLimited, true);
  } finally {
    mockPerm.cleanup();
  }
});

// ──────────────────────────────────────────────────────────────────────────
// Bug 9: Network capture privacy for tshark
// ──────────────────────────────────────────────────────────────────────────

test('Regression 9a: tshark runner rejects packet payload dumping flags in captureFile', async () => {
  // Test rejecting -x flag
  const resX = await runTshark({ captureFile: '-x' }, { approved: true });
  assert.equal(resX.status, 'failed');
  assert.match(resX.summary, /forbidden for privacy/i);

  // Test rejecting --hexdump flag
  const resHex = await runTshark({ captureFile: '--hexdump' }, { approved: true });
  assert.equal(resHex.status, 'failed');
  assert.match(resHex.summary, /forbidden for privacy/i);
});

test('Regression 9b: tshark runner sanitizes any raw packet hex dumps from stdout', async () => {
  const mockTshark = createMockScript(
    'tshark',
    `cat << 'EOF'
Capturing on 'eth0'
0000  00 0c 29 6d 11 22 00 50 56 c0 00 08 08 00 45 00  ..)m.".PV.....E.
10 packets captured
EOF
exit 0`
  );

  // NOTE: runTshark({}) with neither `captureFile` nor `mode` is a LIVE capture by design (the router
  // always passes `mode` explicitly and the Ollama schema defaults mode to 'live'). This regression is
  // about sanitizing offline-analysis stdout, so it supplies a real capture file → offline path, which
  // needs no capture privileges and therefore does not depend on the host's permissions.
  const pcapDir = mkdtempSync(join(tmpdir(), 'kraken-9b-pcap-'));
  const pcap = join(pcapDir, 'sample.pcap');
  writeFileSync(pcap, Buffer.alloc(64));
  try {
    const res = await runTshark({ captureFile: pcap, mode: 'offline' }, { approved: true, customEnv: mockTshark.customEnv });
    assert.equal(res.status, 'success');
    assert.ok(!res.output.includes('00 0c 29 6d'));
    assert.ok(res.output.includes('[REDACTED_PAYLOAD]'));
    assert.ok(!res.evidence.join('\n').includes('00 0c 29 6d'));
  } finally {
    mockTshark.cleanup();
    rmSync(pcapDir, { recursive: true, force: true });
  }
});

// ──────────────────────────────────────────────────────────────────────────
// Bug 10: ClamAV scanning — path resolution, recursive, structured reports
// ──────────────────────────────────────────────────────────────────────────

test('Regression 10a: resolveScanPath resolves ~ to os.homedir()', () => {
  assert.equal(resolveScanPath('~'), homedir());
  assert.equal(resolveScanPath('home'), homedir());
  assert.equal(resolveScanPath('$HOME'), homedir());
  assert.equal(resolveScanPath('~/Documents'), join(homedir(), 'Documents'));
  assert.equal(resolveScanPath('/tmp'), '/tmp');
  assert.equal(resolveScanPath(undefined), '/tmp');
  // Placeholder replacement
  assert.equal(resolveScanPath('/home/your_username/Downloads'), join(homedir(), 'Downloads'));
});

test('Regression 10b: parseClamavOutput extracts structured scan report fields', () => {
  const output = `
----------- SCAN SUMMARY -----------
Known viruses: 8,710,132
Engine version: 1.0.7
Scanned directories: 5
Scanned files: 42
Infected files: 1
Total errors: 2
Data scanned: 12.50 MB
Data read: 8.30 MB
Time: 15.234 sec (0 m 15 s)
Start Date: 2026:10:31 12:00:00
/home/user/test.exe: Win.Test.EICAR_HDB-1 FOUND
`;
  const report = parseClamavOutput(output);
  assert.equal(report.engineVersion, '1.0.7');
  assert.equal(report.knownViruses, 8710132);
  assert.equal(report.scannedDirectories, 5);
  assert.equal(report.scannedFiles, 42);
  assert.equal(report.infectedFiles, 1);
  assert.equal(report.dataScanned, '12.50 MB');
  assert.equal(report.timeTaken, '15.234 sec (0 m 15 s)');
  assert.equal(report.scanErrors, 2);
  assert.equal(report.scanCompleted, true);
  assert.equal(report.infections.length, 1);
  assert.match(report.infections[0]!, /EICAR/);
});

test('Regression 10c: ClamAV scan passes -r flag for recursive scanning by default', async () => {
  const scanDir = mkdtempSync(join(tmpdir(), 'kraken-clam-recurse-'));
  const subDir = join(scanDir, 'subdir');
  mkdirSync(subDir);
  writeFileSync(join(subDir, 'test.txt'), 'hello');

  const mockClam = createMockScript(
    'clamscan',
    `# Verify -r flag is present
HAS_R=false
for arg in "$@"; do
  if [ "$arg" = "-r" ]; then HAS_R=true; fi
done
if [ "$HAS_R" = "false" ]; then
  echo "ERROR: -r flag not passed" >&2
  exit 2
fi
echo "----------- SCAN SUMMARY -----------"
echo "Scanned files: 1"
echo "Infected files: 0"
exit 0`
  );

  try {
    const res = await runClamav({ path: scanDir, recursive: true }, { approved: true, customEnv: mockClam.customEnv });
    assert.equal(res.status, 'success');
    assert.match(res.summary, /no malware detected/);
  } finally {
    mockClam.cleanup();
    rmSync(scanDir, { recursive: true, force: true });
  }
});

test('Regression 10d: ClamAV scan returns failed for non-existent path', async () => {
  const res = await runClamav({ path: '/tmp/kraken_nonexistent_path_12345' }, { approved: true });
  assert.equal(res.status, 'failed');
  assert.match(res.summary, /does not exist/);
  assert.ok(res.errors.some((e) => /not found/i.test(e)));
});

test('Regression 10e: ClamAV scan returns permission_error for unreadable path', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'kraken-clam-perm-'));
  const restrictedDir = join(dir, 'restricted');
  mkdirSync(restrictedDir, { mode: 0o000 });

  try {
    // Only meaningful when not running as root
    if (process.getuid?.() !== 0) {
      const res = await runClamav({ path: restrictedDir }, { approved: true });
      assert.equal(res.status, 'permission_error');
      assert.equal(res.permissionLimited, true);
      assert.match(res.summary, /permission denied/i);
    }
  } finally {
    chmodSync(restrictedDir, 0o755);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Regression 10f: ClamAV handles zero files scanned without claiming clean', async () => {
  const emptyDir = mkdtempSync(join(tmpdir(), 'kraken-clam-empty-'));
  const mockClam = createMockScript(
    'clamscan',
    `echo "----------- SCAN SUMMARY -----------"
echo "Scanned files: 0"
echo "Infected files: 0"
exit 0`
  );

  try {
    const res = await runClamav({ path: emptyDir }, { approved: true, customEnv: mockClam.customEnv });
    assert.equal(res.status, 'success');
    assert.match(res.summary, /0 files scanned/);
    assert.ok(!res.summary.includes('no malware detected'));
    assert.ok(res.warnings.some((w) => /zero files/i.test(w)));
  } finally {
    mockClam.cleanup();
    rmSync(emptyDir, { recursive: true, force: true });
  }
});

test('Regression 10g: ClamAV returns partial status when some files are unreadable', async () => {
  const scanDir = mkdtempSync(join(tmpdir(), 'kraken-clam-partial-'));
  writeFileSync(join(scanDir, 'readable.txt'), 'ok');

  const mockClam = createMockScript(
    'clamscan',
    `echo "/some/path/unreadable.txt: Can't access file ERROR"
echo "----------- SCAN SUMMARY -----------"
echo "Scanned files: 3"
echo "Infected files: 0"
echo "Total errors: 1"
exit 2`
  );

  try {
    const res = await runClamav({ path: scanDir }, { approved: true, customEnv: mockClam.customEnv });
    assert.equal(res.status, 'partial');
    assert.match(res.summary, /PARTIAL scan/);
    assert.ok(res.warnings.some((w) => /unreadable/i.test(w)));
    assert.equal(res.permissionLimited, true);
  } finally {
    mockClam.cleanup();
    rmSync(scanDir, { recursive: true, force: true });
  }
});

test('Regression 10h: ClamAV detects infected files and reports infections in evidence', async () => {
  const scanDir = mkdtempSync(join(tmpdir(), 'kraken-clam-infected-'));
  writeFileSync(join(scanDir, 'eicar.com'), 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR');

  const mockClam = createMockScript(
    'clamscan',
    `echo "${scanDir}/eicar.com: Win.Test.EICAR_HDB-1 FOUND"
echo "----------- SCAN SUMMARY -----------"
echo "Scanned files: 1"
echo "Infected files: 1"
exit 1`
  );

  try {
    const res = await runClamav({ path: scanDir }, { approved: true, customEnv: mockClam.customEnv });
    assert.equal(res.status, 'success');
    assert.match(res.summary, /1 infected file\(s\) detected/);
    assert.ok(res.warnings.some((w) => /infected/i.test(w)));
    // Structured report is in evidence[1]
    const report = JSON.parse(res.evidence[1]!);
    assert.equal(report.infectedFiles, 1);
    assert.equal(report.infections.length, 1);
    assert.match(report.infections[0], /EICAR/);
  } finally {
    mockClam.cleanup();
    rmSync(scanDir, { recursive: true, force: true });
  }
});

test('Regression 10i: ClamAV returns unavailable when database is missing in scan output', async () => {
  const scanDir = mkdtempSync(join(tmpdir(), 'kraken-clam-nodb-'));
  const mockClam = createMockScript(
    'clamscan',
    `echo "LibClamAV Error: cli_loaddbdir: No supported database files found in /var/lib/clamav" >&2
exit 2`
  );

  try {
    const res = await runClamav({ path: scanDir }, { approved: true, customEnv: mockClam.customEnv });
    assert.equal(res.status, 'unavailable');
    assert.match(res.summary, /database unavailable/i);
  } finally {
    mockClam.cleanup();
    rmSync(scanDir, { recursive: true, force: true });
  }
});

test('Regression 10j: ClamAV scan report completion tracking', () => {
  // Incomplete output (no summary)
  const incomplete = parseClamavOutput('Scanning /tmp...\nsome random output');
  assert.equal(incomplete.scanCompleted, false);
  assert.equal(incomplete.scannedFiles, null);

  // Complete output
  const complete = parseClamavOutput('Scanned files: 10\nInfected files: 0');
  assert.equal(complete.scanCompleted, true);
  assert.equal(complete.scannedFiles, 10);
});

// ──────────────────────────────────────────────────────────────────────────
// Bug 11: ClamAV timeout configuration, partial output & long-running scans
// ──────────────────────────────────────────────────────────────────────────

test('Regression 11a: ClamAV default timeout is 3,600,000ms (60m) and maximum configurable timeout is capped at 5,400,000ms (90m)', () => {
  // 1. Verify default timeout constant is 60 minutes (3,600,000ms)
  assert.equal(CLAMAV_DEFAULT_TIMEOUT_MS, 3_600_000);

  // 2. Verify maximum timeout constant is 90 minutes (5,400,000ms)
  assert.equal(CLAMAV_MAX_TIMEOUT_MS, 5_400_000);

  // 3. Shared tool registry defines ClamAV timeout as 3,600,000ms
  const clamavDef = registry.get('clamav');
  assert.ok(clamavDef);
  assert.equal(clamavDef.timeoutMs, 3_600_000);

  // 4. resolveClamavTimeout returns default (3,600,000) when undefined, NaN, or non-positive
  assert.equal(resolveClamavTimeout(undefined), 3_600_000);
  assert.equal(resolveClamavTimeout(0), 3_600_000);
  assert.equal(resolveClamavTimeout(-1000), 3_600_000);
  assert.equal(resolveClamavTimeout(NaN), 3_600_000);

  // 5. Configurable timeouts within range [1,000, 5,400,000] are honored
  assert.equal(resolveClamavTimeout(60_000), 60_000);
  assert.equal(resolveClamavTimeout(180_000), 180_000);
  assert.equal(resolveClamavTimeout(3_600_000), 3_600_000);
  assert.equal(resolveClamavTimeout(5_000_000), 5_000_000);

  // 6. Configurable timeout exceeding 5,400,000ms is clamped to 5,400,000ms
  assert.equal(resolveClamavTimeout(6_000_000), 5_400_000);
  assert.equal(resolveClamavTimeout(10_000_000), 5_400_000);

  // 7. Configurable timeout below 1,000ms is clamped to 1,000ms
  assert.equal(resolveClamavTimeout(500), 1_000);
});

test('Regression 11b: ClamAV timeout handling safely terminates child process, reports TIMEOUT, and never claims clean scan', async () => {
  const scanDir = mkdtempSync(join(tmpdir(), 'kraken-clam-timeout-'));

  // Mock script that sleeps for 2 seconds to trigger timeout
  const mockClam = createMockScript(
    'clamscan',
    `sleep 2
exit 0`
  );

  try {
    const res = await runClamav(
      { path: scanDir, timeoutMs: 150 },
      { approved: true, customEnv: mockClam.customEnv }
    );

    // Must report TIMEOUT status, not SUCCESS
    assert.equal(res.status, 'timeout');
    assert.notEqual(res.status, 'success');

    // Summary must clearly state scan timed out and was incomplete
    assert.match(res.summary, /timed out/i);
    assert.match(res.summary, /incomplete/i);

    // Must NOT claim no malware detected or clean
    assert.ok(!res.summary.includes('no malware detected'));
    assert.ok(!res.summary.includes('completed'));

    // Warnings must warn user not to treat as clean
    assert.ok(res.warnings.some((w) => /incomplete/i.test(w)));
    assert.ok(res.warnings.some((w) => /not clean|partially scanned/i.test(w)));

    // Errors must record timeout termination
    assert.ok(res.errors.some((e) => /timeout/i.test(e)));
  } finally {
    mockClam.cleanup();
    rmSync(scanDir, { recursive: true, force: true });
  }
});

test('Regression 11c: ClamAV timeout preserves partial scan output and detected infections', async () => {
  const scanDir = mkdtempSync(join(tmpdir(), 'kraken-clam-partial-timeout-'));

  // Mock script that outputs partial scan findings before hanging
  const mockClam = createMockScript(
    'clamscan',
    `echo "${scanDir}/malware.exe: Win.Test.EICAR_HDB-1 FOUND"
echo "Scanned files: 15"
sleep 2
exit 0`
  );

  try {
    const res = await runClamav(
      { path: scanDir, timeoutMs: 200 },
      { approved: true, customEnv: mockClam.customEnv }
    );

    assert.equal(res.status, 'timeout');

    // Partial output emitted before timeout must be preserved
    assert.ok(res.output.includes('Win.Test.EICAR_HDB-1 FOUND'));
    assert.ok(res.output.includes('Scanned files: 15'));

    // Evidence must contain partial stdout
    assert.ok(res.evidence[0]!.includes('Win.Test.EICAR_HDB-1 FOUND'));

    // Warnings must note infections found prior to timeout
    assert.ok(res.warnings.some((w) => /infected files detected before timeout/i.test(w)));
  } finally {
    mockClam.cleanup();
    rmSync(scanDir, { recursive: true, force: true });
  }
});

test('Regression 11d: ClamAV successfully handles scans taking longer than two minutes (120s)', async () => {
  const scanDir = mkdtempSync(join(tmpdir(), 'kraken-clam-long-'));

  // Mock script simulating a successful scan with duration > 2 minutes (e.g. 145 seconds)
  const mockClam = createMockScript(
    'clamscan',
    `echo "----------- SCAN SUMMARY -----------"
echo "Known viruses: 8710132"
echo "Engine version: 1.0.7"
echo "Scanned directories: 25"
echo "Scanned files: 850"
echo "Infected files: 0"
echo "Data scanned: 320.50 MB"
echo "Time: 145.250 sec (2 m 25 s)"
exit 0`
  );

  try {
    // Scan configured with default 15-minute (900,000ms) timeout
    const res = await runClamav(
      { path: scanDir },
      { approved: true, customEnv: mockClam.customEnv }
    );

    assert.equal(res.status, 'success');
    assert.match(res.summary, /no malware detected in 850 files scanned/);

    // Verify structured report extracted the > 2 min scan time
    const report = parseClamavOutput(res.output);
    assert.equal(report.scannedFiles, 850);
    assert.equal(report.infectedFiles, 0);
    assert.equal(report.timeTaken, '145.250 sec (2 m 25 s)');
    assert.equal(report.scanCompleted, true);
  } finally {
    mockClam.cleanup();
    rmSync(scanDir, { recursive: true, force: true });
  }
});

test('Regression 11e: Router parses configurable --timeout flag for clamav command', async () => {
  const scanDir = mkdtempSync(join(tmpdir(), 'kraken-clam-router-t-'));

  const mockClam = createMockScript(
    'clamscan',
    `echo "----------- SCAN SUMMARY -----------"
echo "Scanned files: 5"
echo "Infected files: 0"
exit 0`
  );

  try {
    const routed = await routeCommand(`clamav ${scanDir} --timeout 600000`, {
      approved: true,
      customEnv: mockClam.customEnv
    });

    assert.equal(routed.handled, true);
    assert.equal(routed.execution?.status, 'success');
  } finally {
    mockClam.cleanup();
    rmSync(scanDir, { recursive: true, force: true });
  }
});

test('Regression 11f: ClamAV supports safe cancellation via AbortSignal (Ctrl+C) and terminates child process', async () => {
  const scanDir = mkdtempSync(join(tmpdir(), 'kraken-clam-abort-'));

  const mockClam = createMockScript(
    'clamscan',
    `echo "Scanning in progress..."
sleep 5
exit 0`
  );

  const ac = new AbortController();
  setTimeout(() => ac.abort(), 100);

  try {
    const res = await runClamav(
      { path: scanDir },
      { approved: true, signal: ac.signal, customEnv: mockClam.customEnv }
    );

    assert.equal(res.status, 'cancelled');
    assert.match(res.summary, /cancelled by user signal \(Ctrl\+C\)/i);
    assert.ok(res.warnings.some((w) => /incomplete/i.test(w)));
    assert.equal(res.permissionLimited, false);
  } finally {
    mockClam.cleanup();
    rmSync(scanDir, { recursive: true, force: true });
  }
});


