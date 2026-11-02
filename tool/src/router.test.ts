import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, chmodSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { isCommand, routeCommand } from './router.js';
import {
  runCalculator,
  runSs,
  runSystemctl,
  runUfw,
  runNftables,
  runJournalctl,
  runLynis,
  runClamav,
  runAuditd,
  runTshark,
  runRkhunter,
  runNmapTcp,
  runNmapDiscovery,
  executeTool,
  classifyAvailability
} from './tools/runners.js';
import { historyStore } from './history.js';
import { ollamaTools } from './ollama.js';

function createMockScript(
  binaryName: string,
  scriptBody: string
): { dir: string; binaryPath: string; customEnv: Record<string, string>; cleanup: () => void } {
  const dir = mkdtempSync(join(tmpdir(), 'kraken-cli-test-'));
  const binaryPath = join(dir, binaryName);
  writeFileSync(binaryPath, `#!/bin/sh\n${scriptBody}\n`);
  chmodSync(binaryPath, 0o755);
  return {
    dir,
    binaryPath,
    customEnv: { PATH: `${dir}:${process.env.PATH ?? '/usr/bin:/bin'}` },
    cleanup: () => rmSync(dir, { recursive: true, force: true })
  };
}

// ──────────────────────────────────────────────────────────────────────────
// 1. Router & Deterministic CLI Commands
// ──────────────────────────────────────────────────────────────────────────

test('1. isCommand distinguishes commands from natural language', () => {
  // Known commands
  assert.equal(isCommand('help'), true);
  assert.equal(isCommand('tools'), true);
  assert.equal(isCommand('status'), true);
  assert.equal(isCommand('calculator 2 + 2'), true);
  assert.equal(isCommand('nmap tcp localhost'), true);
  assert.equal(isCommand('ss'), true);
  assert.equal(isCommand('systemctl failed'), true);
  assert.equal(isCommand('firewall'), true);
  assert.equal(isCommand('logs'), true);
  assert.equal(isCommand('security'), true);
  assert.equal(isCommand('history'), true);
  assert.equal(isCommand('exit'), true);

  // Slashes and flags
  assert.equal(isCommand('/help'), true);
  assert.equal(isCommand('/status'), true);
  assert.equal(isCommand('--help'), true);

  // Single-word unknown commands
  assert.equal(isCommand('foobar'), true);
  assert.equal(isCommand('mycommand'), true);

  // Natural language queries
  assert.equal(isCommand('what open ports are on my system?'), false);
  assert.equal(isCommand('can you explain how the firewall works?'), false);
  assert.equal(isCommand('how do I configure nftables?'), false);
  assert.equal(isCommand('please check if there are any failed services'), false);
});

test('2. help command displays CLI help and specific topic usage', async () => {
  const resGeneral = await routeCommand('help');
  assert.equal(resGeneral.handled, true);
  assert.match(resGeneral.output, /Kraken CLI Commands/);
  assert.match(resGeneral.output, /Direct Tool Commands/);

  const resCalc = await routeCommand('help calculator');
  assert.equal(resCalc.handled, true);
  assert.match(resCalc.output, /Command: calculator/);
  assert.match(resCalc.output, /calculator 125 \* 8 \+ 40/);

  const resNmap = await routeCommand('help nmap');
  assert.equal(resNmap.handled, true);
  assert.match(resNmap.output, /Command: nmap/);
});

test('3. tools command lists all registered tools and their availability', async () => {
  const res = await routeCommand('tools');
  assert.equal(res.handled, true);
  assert.match(res.output, /Registered Kraken Security Tools/);
  assert.match(res.output, /calculator/);
  assert.match(res.output, /nmap-tcp/);
  assert.match(res.output, /ss/);
  assert.match(res.output, /systemctl/);
  assert.match(res.output, /ufw/);
  assert.match(res.output, /nftables/);
  assert.match(res.output, /journalctl/);
  assert.match(res.output, /lynis/);
  assert.match(res.output, /clamav/);
  assert.match(res.output, /auditd/);
  assert.match(res.output, /tshark/);
  assert.match(res.output, /rkhunter/);
});

test('4. status command returns system readiness summary', async () => {
  const res = await routeCommand('status');
  assert.equal(res.handled, true);
  assert.match(res.output, /Kraken System Status/);
  assert.match(res.output, /Approved Subnet/);
  assert.match(res.output, /Tools Summary/);
});

test('5. calculator command evaluates expressions and handles empty prompts', async () => {
  const emptyRes = await routeCommand('calculator');
  assert.equal(emptyRes.handled, true);
  assert.match(emptyRes.output, /provide an arithmetic expression/);

  const calcRes = await routeCommand('calculator 125 * 8 + 40');
  assert.equal(calcRes.handled, true);
  assert.equal(calcRes.execution?.status, 'success');
  assert.match(calcRes.output, /1040/);

  const aliasRes = await routeCommand('calc (20 + 5) * 4');
  assert.equal(aliasRes.handled, true);
  assert.equal(aliasRes.execution?.status, 'success');
  assert.match(aliasRes.output, /100/);
});

test('6. exit command signals clean termination', async () => {
  const res = await routeCommand('exit');
  assert.equal(res.handled, true);
  assert.equal(res.exit, true);

  const resQuit = await routeCommand('quit');
  assert.equal(resQuit.handled, true);
  assert.equal(resQuit.exit, true);
});

test('7. Unknown command produces helpful suggestions instead of silently going to AI', async () => {
  const res = await routeCommand('unknown_cmd');
  assert.equal(res.handled, true);
  assert.match(res.output, /Unknown command: "unknown_cmd"/);
  assert.match(res.output, /help.*to see all available commands/i);
});

// ──────────────────────────────────────────────────────────────────────────
// 2. Linux Tool Runners & Safety Checks
// ──────────────────────────────────────────────────────────────────────────

test('8. ss runner parses socket output and handles missing executable', async () => {
  const mockSs = createMockScript('ss', `cat << 'EOF'
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port
tcp   LISTEN 0      128    127.0.0.1:22       0.0.0.0:*
udp   UNCONN 0      0      0.0.0.0:68         0.0.0.0:*
EOF`);
  try {
    const res = await runSs({}, { customEnv: mockSs.customEnv });
    assert.equal(res.status, 'success');
    assert.match(res.summary, /Found 2 socket\(s\)/);
    assert.match(res.output, /127\.0\.0\.1:22/);
  } finally {
    mockSs.cleanup();
  }

  // Missing executable
  const missingRes = await runSs({}, { customEnv: { PATH: '/tmp/empty-kraken-bin-dir' } });
  assert.equal(missingRes.status, 'unavailable');
  assert.match(missingRes.summary, /not installed/);
});

test('9. systemctl runner inspects services and rejects malicious service names', async () => {
  // Mode failed
  const mockSystemctl = createMockScript('systemctl', `echo "0 loaded units listed."`);
  try {
    const res = await runSystemctl({ mode: 'failed' }, { customEnv: mockSystemctl.customEnv });
    assert.equal(res.status, 'success');
    assert.match(res.summary, /No failed systemd services found/);
  } finally {
    mockSystemctl.cleanup();
  }

  // Malicious service name rejection (injection prevention)
  const badRes = await runSystemctl({ mode: 'status', service: 'sshd; rm -rf /' });
  assert.equal(badRes.status, 'failed');
  assert.match(badRes.summary, /Invalid service name format/);
});

test('10. ufw runner handles missing UFW (e.g. Fedora) and permission errors gracefully', async () => {
  // Missing binary (Fedora case)
  const missingUfw = await runUfw({}, { customEnv: { PATH: '/tmp/empty-kraken-bin-dir' } });
  assert.equal(missingUfw.status, 'unavailable');
  assert.match(missingUfw.summary, /UFW is not installed/);
  assert.match(missingUfw.summary, /Fedora/);

  // Permission error
  const mockPerm = createMockScript('ufw', `echo "ERROR: You need to be root to run this script" >&2\nexit 1`);
  try {
    const permRes = await runUfw({}, { customEnv: mockPerm.customEnv });
    assert.equal(permRes.status, 'permission_error');
    assert.equal(permRes.permissionLimited, true);
    assert.match(permRes.summary, /requires root privileges/);
  } finally {
    mockPerm.cleanup();
  }
});

test('11. nftables runner inspects rules and detects unprivileged permission error', async () => {
  // Permission denied mock
  const mockPerm = createMockScript('nft', `echo "nft: Operation not permitted" >&2\nexit 1`);
  try {
    const permRes = await runNftables({}, { customEnv: mockPerm.customEnv });
    assert.equal(permRes.status, 'permission_error');
    assert.equal(permRes.permissionLimited, true);
    assert.match(permRes.summary, /requires root or CAP_NET_ADMIN/);
  } finally {
    mockPerm.cleanup();
  }

  // Successful tables list mock
  const mockSuccess = createMockScript('nft', `echo "table inet filter"`);
  try {
    const successRes = await runNftables({}, { customEnv: mockSuccess.customEnv });
    assert.equal(successRes.status, 'success');
    assert.match(successRes.summary, /nftables ruleset retrieved/);
  } finally {
    mockSuccess.cleanup();
  }
});

test('12. journalctl runner enforces line limits and handles filtered user access', async () => {
  const mockJournal = createMockScript('journalctl', `cat << 'EOF'
Oct 30 12:00:00 fedora systemd[1]: Starting Network Manager...
Oct 30 12:00:01 fedora systemd[1]: Started Network Manager.
EOF`);
  try {
    const res = await runJournalctl({ lines: 10 }, { customEnv: mockJournal.customEnv });
    assert.equal(res.status, 'success');
    assert.match(res.summary, /Retrieved 2 journal log entries/);
  } finally {
    mockJournal.cleanup();
  }

  // Unsafe service name
  const badSvc = await runJournalctl({ service: 'bad;name' });
  assert.equal(badSvc.status, 'failed');
  assert.match(badSvc.summary, /Invalid service name/);
});

test('13. lynis runner requires approval; declining approval results in ZERO execution', async () => {
  // Case A: User declines approval
  const declinedRes = await runLynis({}, {
    approvalHandler: async () => false
  });
  assert.equal(declinedRes.status, 'cancelled');
  assert.match(declinedRes.summary, /cancelled by user/);

  // Case B: User approves
  const mockLynis = createMockScript('lynis', `echo "Hardening index : 78"`);
  try {
    const approvedRes = await runLynis({}, {
      approved: true,
      customEnv: mockLynis.customEnv
    });
    assert.equal(approvedRes.status, 'success');
    assert.match(approvedRes.summary, /Hardening index: 78\/100/);
  } finally {
    mockLynis.cleanup();
  }
});

test('14. clamav runner validates paths, requires approval, and reports infection status', async () => {
  // Flag injection rejected
  const flagRes = await runClamav({ path: '--remove' }, { approved: true });
  assert.equal(flagRes.status, 'failed');
  assert.match(flagRes.summary, /Invalid scan path/);

  // User declines approval
  const declinedRes = await runClamav({ path: '/tmp' }, { approvalHandler: async () => false });
  assert.equal(declinedRes.status, 'cancelled');

  // Clean scan mock (exit code 0)
  const mockClean = createMockScript('clamscan', `echo "Scanned files: 5"\necho "Infected files: 0"\nexit 0`);
  try {
    const resClean = await runClamav({ path: '/tmp' }, { approved: true, customEnv: mockClean.customEnv });
    assert.equal(resClean.status, 'success');
    assert.match(resClean.summary, /no malware detected/);
  } finally {
    mockClean.cleanup();
  }

  // Infected scan mock (exit code 1)
  const mockInfected = createMockScript('clamscan', `echo "/tmp/test.txt: Eicar-Signature FOUND"\necho "Scanned files: 1"\necho "Infected files: 1"\nexit 1`);
  try {
    const resInfected = await runClamav({ path: '/tmp' }, { approved: true, customEnv: mockInfected.customEnv });
    assert.equal(resInfected.status, 'success');
    assert.match(resInfected.summary, /infected files detected/);
    assert.ok(resInfected.warnings.length > 0);
  } finally {
    mockInfected.cleanup();
  }
});

test('15. auditd runner queries kernel status and detects unprivileged permission error', async () => {
  // Permission denied mock
  const mockPerm = createMockScript('auditctl', `echo "You must be root to run this program." >&2\nexit 1`);
  try {
    const res = await runAuditd({}, { customEnv: mockPerm.customEnv });
    assert.equal(res.status, 'permission_error');
    assert.equal(res.permissionLimited, true);
    assert.match(res.summary, /requires root privileges/);
  } finally {
    mockPerm.cleanup();
  }

  // Success mock
  const mockOk = createMockScript('auditctl', `echo "enabled 1\nfailure 1"`);
  try {
    const res = await runAuditd({}, { customEnv: mockOk.customEnv });
    assert.equal(res.status, 'success');
    assert.match(res.summary, /audit system status retrieved/);
  } finally {
    mockOk.cleanup();
  }
});

test('16. tshark runner requires approval and safely bounds packet capture', async () => {
  // Declined approval: live capture (no captureFile / no mode is live by design) is cancelled
  const declined = await runTshark({}, { approvalHandler: async () => false });
  assert.equal(declined.status, 'cancelled');

  // Declined approval: offline analysis is cancelled too
  const declinedOffline = await runTshark(
    { captureFile: '/tmp/never-read.pcap', mode: 'offline' },
    { approvalHandler: async () => false }
  );
  assert.equal(declinedOffline.status, 'cancelled');

  // Approved offline analysis (the path that emits "tshark analysis completed"). It needs only read
  // access to the capture file, so this is independent of the host's capture privileges.
  const pcapDir = mkdtempSync(join(tmpdir(), 'kraken-t16-pcap-'));
  const pcap = join(pcapDir, 'sample.pcap');
  writeFileSync(pcap, Buffer.alloc(64));
  const mockTshark = createMockScript('tshark', `echo "Protocol Hierarchy Statistics"`);
  try {
    const res = await runTshark(
      { captureFile: pcap, mode: 'offline' },
      { approved: true, customEnv: mockTshark.customEnv }
    );
    assert.equal(res.status, 'success');
    assert.match(res.summary, /tshark analysis completed/);
  } finally {
    mockTshark.cleanup();
    rmSync(pcapDir, { recursive: true, force: true });
  }

  // Live capture success with an EXPLICITLY mocked permission preflight and mocked subprocess
  // (see tshark-auditd.test.ts for the full live-capture matrix).
  const liveDir = mkdtempSync(join(tmpdir(), 'kraken-t16-live-'));
  const mockLive = createMockScript(
    'tshark',
    `prev=""; out=""; for a in "$@"; do [ "$prev" = "-w" ] && out="$a"; prev="$a"; done\n` +
      `if [ -n "$out" ]; then printf '%0200d' 0 > "$out"; exit 0; fi\n` +
      `echo "| 0.000 <> 2.000 |     10 |     1000 |"`
  );
  try {
    const res = await runTshark(
      { mode: 'live', interface: 'lo', durationSeconds: 2, outputPath: join(liveDir, 'c.pcap'), reportPath: join(liveDir, 'r.md') },
      {
        approved: true,
        customEnv: mockLive.customEnv,
        permissionPreflight: (toolId, op) => ({
          sufficient: true, toolId, operation: op ?? '', executable: 'tshark', requiredPrivilege: 'none',
          requiredCapability: 'mock', reason: 'mock', canRunUnprivileged: true, status: 'sufficient', explanation: 'mock'
        })
      }
    );
    assert.equal(res.status, 'success');
  } finally {
    mockLive.cleanup();
    rmSync(liveDir, { recursive: true, force: true });
  }
});

test('17. rkhunter runner requires approval and checks rootkit status', async () => {
  // Declined approval
  const declined = await runRkhunter({}, { approvalHandler: async () => false });
  assert.equal(declined.status, 'cancelled');

  // Success mock
  const mockRk = createMockScript('rkhunter', `echo "System checks summary\nFile properties checks: 0 warnings"`);
  try {
    const res = await runRkhunter({}, { approved: true, customEnv: mockRk.customEnv });
    assert.equal(res.status, 'success');
    assert.match(res.summary, /rkhunter.*completed/);
  } finally {
    mockRk.cleanup();
  }
});

test('18. Nmap TCP scan enforces private target allowlist and requires approval', async () => {
  // Public IP rejection (e.g. 8.8.8.8)
  const publicRes = await runNmapTcp({ target: '8.8.8.8' }, { approved: true });
  assert.equal(publicRes.status, 'failed');
  assert.match(publicRes.summary, /Target rejected: only localhost or RFC1918/);

  // Command injection rejection
  const injectionRes = await runNmapTcp({ target: '127.0.0.1; whoami' }, { approved: true });
  assert.equal(injectionRes.status, 'failed');

  // Declining approval results in zero execution
  const declinedRes = await runNmapTcp({ target: '127.0.0.1' }, { approvalHandler: async () => false });
  assert.equal(declinedRes.status, 'cancelled');

  // Valid target with mock
  const mockNmap = createMockScript('nmap', `cat << 'EOF'
<?xml version="1.0"?>
<nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port></ports></host></nmaprun>
EOF`);
  try {
    const okRes = await runNmapTcp({ target: '127.0.0.1' }, { approved: true, customEnv: mockNmap.customEnv });
    assert.equal(okRes.status, 'success');
    assert.match(okRes.summary, /22\/tcp open/);
  } finally {
    mockNmap.cleanup();
  }
});

test('19. Nmap discovery scan is strictly pinned to approved subnet', async () => {
  // Arbitrary subnet rejection. The detector is injected so the test does not depend on the host's real network.
  const detected = {
    status: 'detected' as const,
    candidates: [],
    network: {
      interface: 'wlo1', ip: '192.168.77.20', prefix: 24, subnet: '192.168.77.0/24', gateway: '192.168.77.1',
      isDefaultRoute: true, hostCount: 254, scanRange: '192.168.77.0/24', scanRangeNarrowed: false,
      connectedRoutePresent: true, warnings: []
    }
  };
  const unapproved = await runNmapDiscovery({ target: '10.0.0.0/24' }, { approved: true, networkDetector: () => detected });
  assert.equal(unapproved.status, 'failed');
  assert.match(unapproved.summary, /discovery is strictly pinned/);
});

// ──────────────────────────────────────────────────────────────────────────
// 3. Command Routing Category Aliases
// ──────────────────────────────────────────────────────────────────────────

test('20. Category subcommands route correctly', async () => {
  // network ss
  const netSs = await routeCommand('network ss');
  assert.equal(netSs.handled, true);
  assert.match(netSs.output, /ss/);

  // firewall status
  const fwStatus = await routeCommand('firewall');
  assert.equal(fwStatus.handled, true);

  // services failed
  const srvFailed = await routeCommand('services failed');
  assert.equal(srvFailed.handled, true);

  // logs
  const logsRes = await routeCommand('logs');
  assert.equal(logsRes.handled, true);

  // security overview
  const secOverview = await routeCommand('security');
  assert.equal(secOverview.handled, true);
  assert.match(secOverview.output, /Security Commands/);
});

// ──────────────────────────────────────────────────────────────────────────
// 4. AbortController Subprocess Cancellation (Ctrl+C Simulation)
// ──────────────────────────────────────────────────────────────────────────

test('21. AbortController terminates active subprocess promptly', async () => {
  const mockLong = createMockScript('ss', `sleep 5\nexit 0`);
  try {
    const ac = new AbortController();
    // Schedule abort after 50ms
    setTimeout(() => ac.abort(), 50);

    const res = await runSs({}, { signal: ac.signal, customEnv: mockLong.customEnv });
    assert.equal(res.status, 'failed');
  } finally {
    mockLong.cleanup();
  }
});

// ──────────────────────────────────────────────────────────────────────────
// 5. Shared SQLite History & Redaction
// ──────────────────────────────────────────────────────────────────────────

test('22. SQLite history records executions and redacts sensitive data', async () => {
  const recordId = historyStore.recordExecution({
    toolId: 'calculator',
    status: 'success',
    summary: 'Calculated token: Bearer abc123secretToken',
    output: 'result = 42',
    durationMs: 15,
    evidence: ['42'],
    warnings: [],
    errors: [],
    permissionLimited: false,
    scope: 'user_password=mysecretpassword123'
  });

  assert.ok(recordId > 0);

  const history = historyStore.getHistory(5);
  const found = history.find((h) => h.id === recordId);
  assert.ok(found);
  // Verify token was redacted
  assert.doesNotMatch(found.summary, /abc123secretToken/);
  assert.match(found.summary, /\[REDACTED\]/);
  // Verify password was redacted from scope
  if (found.scope) {
    assert.doesNotMatch(found.scope, /mysecretpassword123/);
    assert.match(found.scope, /\[REDACTED\]/);
  }
});

// ──────────────────────────────────────────────────────────────────────────
// 6. Ollama Tool Calling Declarations & Dispatch
// ──────────────────────────────────────────────────────────────────────────

test('23. Ollama tool declarations cover all registered tools', () => {
  assert.equal(ollamaTools.length, 14);
  const toolNames = ollamaTools.map((t) => t.function.name);
  assert.ok(toolNames.includes('calculator'));
  assert.ok(toolNames.includes('network_scan'));
  assert.ok(toolNames.includes('service_scan'));
  assert.ok(toolNames.includes('network_discovery'));
  assert.ok(toolNames.includes('ss'));
  assert.ok(toolNames.includes('systemctl'));
  assert.ok(toolNames.includes('ufw'));
  assert.ok(toolNames.includes('nftables'));
  assert.ok(toolNames.includes('journalctl'));
  assert.ok(toolNames.includes('lynis'));
  assert.ok(toolNames.includes('clamav'));
  assert.ok(toolNames.includes('auditd'));
  assert.ok(toolNames.includes('tshark'));
  assert.ok(toolNames.includes('rkhunter'));
});

test('24. executeTool handles registered tools and rejects unregistered tool IDs', async () => {
  // Valid tool execution
  const calcRes = await executeTool('calculator', { expression: '10 + 20' });
  assert.equal(calcRes.status, 'success');
  assert.match(calcRes.summary, /30/);

  // Unregistered tool ID
  const invalidRes = await executeTool('unknown_tool' as any, {});
  assert.equal(invalidRes.status, 'failed');
  assert.match(invalidRes.summary, /Unknown or unhandled tool/);
});

test('25. Tool availability classification separates installed state from permission limitation', () => {
  assert.equal(
    classifyAvailability({ installed: false, available: false, usable: false, version: null, statusReason: null, permissionLimited: false }),
    'missing'
  );

  assert.equal(
    classifyAvailability({ installed: true, available: true, usable: false, version: '1.0', statusReason: 'Root needed', permissionLimited: true }),
    'permission_limited'
  );

  assert.equal(
    classifyAvailability({ installed: true, available: true, usable: true, version: '1.0', statusReason: null, permissionLimited: false }),
    'available'
  );
});
