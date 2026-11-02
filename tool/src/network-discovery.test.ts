import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, chmodSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { NetworkInterfaceInfo } from 'node:os';
import {
  detectLocalNetwork,
  parseCidr,
  parseProcNetRoute,
  scannableHostCount,
  validateDiscoveryTarget,
  resolveDiscoveryTimeoutMs,
  classifyNmapFailure,
  clearDiscoveryProposal,
  describeApprovedScope,
  MIN_DISCOVERY_TIMEOUT_MS,
  MAX_DISCOVERY_TIMEOUT_MS,
  DEFAULT_DISCOVERY_TIMEOUT_MS,
  type NetworkDetectionResult,
  type NetworkDetectorDeps
} from './tools/network-scope.js';
import { runNmapDiscovery, parsePartialNmapHosts } from './tools/runners.js';

// ───────────────────────── helpers ─────────────────────────

function maskFromPrefix(prefix: number): string {
  const m = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return [(m >>> 24) & 255, (m >>> 16) & 255, (m >>> 8) & 255, m & 255].join('.');
}

function iface(address: string, prefix: number, over: Partial<NetworkInterfaceInfo> = {}): NetworkInterfaceInfo {
  return {
    address,
    netmask: maskFromPrefix(prefix),
    family: 'IPv4',
    mac: '00:00:00:00:00:00',
    internal: false,
    cidr: `${address}/${prefix}`,
    ...over
  } as NetworkInterfaceInfo;
}

function leHex(ip: string): string {
  return ip
    .split('.')
    .map(Number)
    .reverse()
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
}

function routeLine(ifaceName: string, dest: string, gw: string, prefix: number, metric: number, flags = '0003'): string {
  return `${ifaceName}\t${leHex(dest)}\t${leHex(gw)}\t${flags}\t0\t0\t${metric}\t${leHex(maskFromPrefix(prefix))}\t0\t0\t0`;
}

const ROUTE_HEADER = 'Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT';

function routes(...lines: string[]): string {
  return [ROUTE_HEADER, ...lines].join('\n') + '\n';
}

/** The exact laptop from the bug report: wlo1, 10.210.243.223/24. */
function laptopDeps(over: Partial<NetworkDetectorDeps> = {}): NetworkDetectorDeps {
  return {
    interfaces: () => ({ lo: [iface('127.0.0.1', 8, { internal: true })], wlo1: [iface('10.210.243.223', 24)] }),
    readRoutes: () =>
      routes(routeLine('wlo1', '0.0.0.0', '10.210.243.1', 0, 600), routeLine('wlo1', '10.210.243.0', '0.0.0.0', 24, 600, '0001')),
    readOperstate: () => 'up',
    env: {},
    ...over
  };
}

function detectedResult(deps: NetworkDetectorDeps = laptopDeps()): NetworkDetectionResult {
  return detectLocalNetwork(deps);
}

function createMockScript(binaryName: string, scriptBody: string) {
  const dir = mkdtempSync(join(tmpdir(), 'kraken-disc-test-'));
  const binaryPath = join(dir, binaryName);
  writeFileSync(binaryPath, `#!/bin/sh\n${scriptBody}\n`);
  chmodSync(binaryPath, 0o755);
  return {
    dir,
    customEnv: { PATH: `${dir}:${process.env.PATH ?? '/usr/bin:/bin'}` },
    cleanup: () => rmSync(dir, { recursive: true, force: true })
  };
}

const hostXml = (ip: string) =>
  `<host><status state="up"/><address addr="${ip}" addrtype="ipv4"/><hostnames/></host>`;

// ───────────────────────── detection ─────────────────────────

test('ND1. detects wlo1 / 10.210.243.223/24 dynamically (bug-report laptop)', () => {
  const res = detectedResult();
  assert.equal(res.status, 'detected');
  if (res.status !== 'detected') return;
  assert.equal(res.network.interface, 'wlo1');
  assert.equal(res.network.ip, '10.210.243.223');
  assert.equal(res.network.prefix, 24);
  assert.equal(res.network.subnet, '10.210.243.0/24');
  assert.equal(res.network.scanRange, '10.210.243.0/24');
  assert.equal(res.network.gateway, '10.210.243.1');
  assert.equal(res.network.isDefaultRoute, true);
  assert.equal(res.network.connectedRoutePresent, true);
  assert.equal(res.network.hostCount, 254);
});

test('ND2. subnet sizes: /16 /22 /23 /24 /25 /30 are computed from the prefix, not hardcoded', () => {
  const cases: Array<[string, number, string, number]> = [
    ['172.16.5.9', 16, '172.16.0.0/16', 65534],
    ['10.1.6.77', 22, '10.1.4.0/22', 1022],
    ['192.168.7.130', 23, '192.168.6.0/23', 510],
    ['10.210.243.223', 24, '10.210.243.0/24', 254],
    ['192.168.1.200', 25, '192.168.1.128/25', 126],
    ['10.0.0.6', 30, '10.0.0.4/30', 2]
  ];
  for (const [ip, prefix, subnet, hosts] of cases) {
    const res = detectLocalNetwork(
      laptopDeps({ interfaces: () => ({ eth0: [iface(ip, prefix)] }), readRoutes: () => null })
    );
    assert.equal(res.status, 'detected', `${ip}/${prefix}`);
    if (res.status !== 'detected') continue;
    assert.equal(res.network.subnet, subnet);
    assert.equal(res.network.hostCount, hosts);
  }
  assert.equal(scannableHostCount(31), 2);
  assert.equal(scannableHostCount(32), 1);
});

test('ND3. very large networks (/8, /12, /16) have scope = full network but proposed range narrowed to /24', () => {
  const res = detectLocalNetwork(laptopDeps({ interfaces: () => ({ eth0: [iface('10.45.67.89', 8)] }), readRoutes: () => null }));
  assert.equal(res.status, 'detected');
  if (res.status !== 'detected') return;
  assert.equal(res.network.subnet, '10.0.0.0/8');
  assert.equal(res.network.scanRange, '10.45.67.0/24');
  assert.equal(res.network.scanRangeNarrowed, true);
  assert.ok(res.network.warnings.some((w) => /very large/.test(w)));
  // /16 is wider than the default /20 limit as well
  const r16 = detectLocalNetwork(laptopDeps({ interfaces: () => ({ eth0: [iface('172.20.9.9', 16)] }), readRoutes: () => null }));
  assert.equal(r16.status === 'detected' && r16.network.scanRange, '172.20.9.0/24');
  // A /20 is still proposed in full; the limit is configurable
  const r20 = detectLocalNetwork(laptopDeps({ interfaces: () => ({ eth0: [iface('10.9.9.9', 20)] }), readRoutes: () => null }));
  assert.equal(r20.status === 'detected' && r20.network.scanRange, '10.9.0.0/20');
  const configured = detectLocalNetwork(
    laptopDeps({ interfaces: () => ({ eth0: [iface('172.20.9.9', 16)] }), readRoutes: () => null, env: { KRAKEN_DISCOVERY_MIN_PREFIX: '16' } })
  );
  assert.equal(configured.status === 'detected' && configured.network.scanRange, '172.20.0.0/16');
});

test('ND4. /32 interface is detected but flagged as having no peers', () => {
  const res = detectLocalNetwork(laptopDeps({ interfaces: () => ({ tun0: [iface('10.8.0.2', 32)] }), readRoutes: () => null }));
  assert.equal(res.status, 'detected');
  if (res.status !== 'detected') return;
  assert.equal(res.network.hostCount, 1);
  assert.ok(res.network.warnings.some((w) => /no peer hosts/.test(w)));
});

test('ND5. changing interfaces: each call re-detects (Wi-Fi → Ethernet → new Wi-Fi network)', () => {
  let current: NetworkDetectorDeps = laptopDeps();
  const detect = () => detectLocalNetwork(current);

  const first = detect();
  assert.equal(first.status === 'detected' && first.network.subnet, '10.210.243.0/24');

  // Dock the laptop: Ethernet takes the default route (lower metric) while Wi-Fi stays up.
  current = laptopDeps({
    interfaces: () => ({ wlo1: [iface('10.210.243.223', 24)], enp3s0: [iface('192.168.50.14', 24)] }),
    readRoutes: () =>
      routes(
        routeLine('enp3s0', '0.0.0.0', '192.168.50.1', 0, 100),
        routeLine('wlo1', '0.0.0.0', '10.210.243.1', 0, 600),
        routeLine('enp3s0', '192.168.50.0', '0.0.0.0', 24, 100, '0001'),
        routeLine('wlo1', '10.210.243.0', '0.0.0.0', 24, 600, '0001')
      )
  });
  const second = detect();
  assert.equal(second.status === 'detected' && second.network.interface, 'enp3s0');
  assert.equal(second.status === 'detected' && second.network.subnet, '192.168.50.0/24');

  // Join a different Wi-Fi network with a different size.
  current = laptopDeps({
    interfaces: () => ({ wlo1: [iface('172.16.33.5', 22)] }),
    readRoutes: () => routes(routeLine('wlo1', '0.0.0.0', '172.16.32.1', 0, 600), routeLine('wlo1', '172.16.32.0', '0.0.0.0', 22, 600, '0001'))
  });
  const third = detect();
  assert.equal(third.status === 'detected' && third.network.subnet, '172.16.32.0/22');
});

test('ND6. ambiguity, downed interfaces, virtual bridges and explicit interface choice', () => {
  const two = {
    interfaces: () => ({ eth0: [iface('10.0.1.5', 24)], wlan0: [iface('192.168.9.5', 24)] }),
    readRoutes: () => routes() // no default route at all
  };
  const amb = detectLocalNetwork(laptopDeps(two));
  assert.equal(amb.status, 'ambiguous');
  assert.equal(amb.candidates.length, 2);

  // Operator picks one explicitly.
  const forced = detectLocalNetwork(laptopDeps({ ...two, env: { KRAKEN_NETWORK_INTERFACE: 'wlan0' } }));
  assert.equal(forced.status === 'detected' && forced.network.interface, 'wlan0');
  const badForced = detectLocalNetwork(laptopDeps({ ...two, env: { KRAKEN_NETWORK_INTERFACE: 'nope0' } }));
  assert.equal(badForced.status, 'no_network');

  // Down interface and docker/veth bridges are ignored.
  const filtered = detectLocalNetwork(
    laptopDeps({
      interfaces: () => ({
        docker0: [iface('172.17.0.1', 16)],
        'br-0123456789ab': [iface('172.18.0.1', 16)],
        veth1a2b: [iface('172.19.0.1', 16)],
        eth0: [iface('10.0.1.5', 24)],
        wlan0: [iface('192.168.9.5', 24)]
      }),
      readRoutes: () => null,
      readOperstate: (n) => (n === 'eth0' ? 'down' : 'up')
    })
  );
  assert.equal(filtered.status === 'detected' && filtered.network.interface, 'wlan0');
});

test('ND7. no network / link-local only / public address / unreadable routes', () => {
  assert.equal(detectLocalNetwork(laptopDeps({ interfaces: () => ({ lo: [iface('127.0.0.1', 8, { internal: true })] }) })).status, 'no_network');
  assert.equal(detectLocalNetwork(laptopDeps({ interfaces: () => ({ eth0: [iface('169.254.10.2', 16)] }) })).status, 'no_network');
  assert.equal(detectLocalNetwork(laptopDeps({ interfaces: () => ({}) })).status, 'no_network');

  const pub = detectLocalNetwork(laptopDeps({ interfaces: () => ({ eth0: [iface('8.8.4.4', 24)] }), readRoutes: () => null }));
  assert.equal(pub.status, 'not_private');

  // 100.64/10 (CGNAT) and other non-RFC1918 space is refused too.
  const cgnat = detectLocalNetwork(laptopDeps({ interfaces: () => ({ wwan0: [iface('100.72.1.4', 24)] }), readRoutes: () => null }));
  assert.equal(cgnat.status, 'not_private');

  // A wide mask on a private address that reaches public space is not eligible either (e.g. 10.0.0.1/6 → 8.0.0.0/6).
  const wide = detectLocalNetwork(laptopDeps({ interfaces: () => ({ eth0: [iface('10.0.0.1', 6)] }), readRoutes: () => null }));
  assert.equal(wide.status, 'not_private');

  const noRoutes = detectLocalNetwork(laptopDeps({ readRoutes: () => null }));
  assert.equal(noRoutes.status === 'detected' && noRoutes.network.connectedRoutePresent, null);
  assert.equal(noRoutes.status === 'detected' && noRoutes.network.isDefaultRoute, false);
});

test('ND8. missing connected route is reported (interface has an address but no route to its subnet)', () => {
  const res = detectLocalNetwork(laptopDeps({ readRoutes: () => routes(routeLine('wlo1', '0.0.0.0', '10.210.243.1', 0, 600)) }));
  assert.equal(res.status === 'detected' && res.network.connectedRoutePresent, false);
});

test('ND9. /proc/net/route parsing ignores malformed and down routes', () => {
  const text = routes(
    routeLine('wlo1', '0.0.0.0', '10.210.243.1', 0, 600),
    routeLine('wlo1', '10.210.243.0', '0.0.0.0', 24, 600, '0000'), // not RTF_UP
    'garbage line',
    'eth0\tZZZZZZZZ\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0'
  );
  const parsed = parseProcNetRoute(text);
  assert.equal(parsed.length, 1);
  assert.equal(parsed[0]!.isDefault, true);
  assert.equal(parsed[0]!.gateway, '10.210.243.1');
});

// ───────────────────────── scope validation ─────────────────────────

test('ND10. targets are validated against the detected scope', () => {
  const scope = [parseCidr('10.210.243.0/24')!];
  const ok = (t: string) => validateDiscoveryTarget(t, scope);

  assert.equal(ok('10.210.243.0/24').ok, true);
  assert.equal(ok('10.210.243.77').ok, true); // single host inside
  assert.equal(ok('10.210.243.128/25').ok, true); // sub-range inside

  const stale = ok('192.168.31.0/24');
  assert.equal(stale.ok, false);
  assert.equal(!stale.ok && stale.reason, 'out_of_scope');

  assert.equal(!ok('10.210.0.0/16').ok && (ok('10.210.0.0/16') as { reason: string }).reason, 'out_of_scope'); // wider than scope
  assert.equal((ok('10.210.244.1') as { reason?: string }).reason, 'out_of_scope');
  assert.equal((ok('8.8.8.8') as { reason?: string }).reason, 'not_private');
  assert.equal((ok('0.0.0.0/0') as { reason?: string }).reason, 'not_private');

  for (const bad of ['10.210.243.0/24; rm -rf /', 'localhost', '10.210.243.1-50', '10.210.243.0/33', '10.210.243', '010.210.243.1', '10.210.243.256', '', '10.210.243.1 10.210.243.2', '$(id)']) {
    const r = ok(bad);
    assert.equal(r.ok, false, `should reject ${JSON.stringify(bad)}`);
    assert.equal((r as { reason?: string }).reason, 'invalid', bad);
  }

  // No scope available → nothing can be validated.
  assert.equal(validateDiscoveryTarget('10.210.243.0/24', []).ok, false);
});

// ───────────────────────── timeouts ─────────────────────────

test('ND11. discovery timeout is configurable, scaled by size and always bounded', () => {
  assert.equal(resolveDiscoveryTimeoutMs(254, {}), DEFAULT_DISCOVERY_TIMEOUT_MS);
  assert.ok(resolveDiscoveryTimeoutMs(4094, {}) > DEFAULT_DISCOVERY_TIMEOUT_MS);
  assert.equal(resolveDiscoveryTimeoutMs(65534, {}), MAX_DISCOVERY_TIMEOUT_MS);
  assert.equal(resolveDiscoveryTimeoutMs(254, { KRAKEN_DISCOVERY_TIMEOUT_MS: '90000' }), 90_000);
  assert.equal(resolveDiscoveryTimeoutMs(254, { KRAKEN_DISCOVERY_TIMEOUT_MS: '5' }), MIN_DISCOVERY_TIMEOUT_MS);
  assert.equal(resolveDiscoveryTimeoutMs(254, { KRAKEN_DISCOVERY_TIMEOUT_MS: '99999999' }), MAX_DISCOVERY_TIMEOUT_MS);
  assert.equal(resolveDiscoveryTimeoutMs(254, { KRAKEN_DISCOVERY_TIMEOUT_MS: 'abc' }), DEFAULT_DISCOVERY_TIMEOUT_MS);
  assert.equal(resolveDiscoveryTimeoutMs(254, { KRAKEN_DISCOVERY_TIMEOUT_MS: '-5' }), DEFAULT_DISCOVERY_TIMEOUT_MS);
});

test('ND12. nmap failure text is classified', () => {
  assert.equal(classifyNmapFailure('sendto in send_ip_packet_sd: sendto(4, packet, 28, 0, 10.0.0.1, 16) => Operation not permitted'), 'permission');
  assert.equal(classifyNmapFailure('You requested a scan type which requires root privileges.'), 'permission');
  assert.equal(classifyNmapFailure('route_dst_netlink: ... Network is unreachable'), 'unreachable');
  assert.equal(classifyNmapFailure('connect: No route to host'), 'unreachable');
  assert.equal(classifyNmapFailure('WARNING: something odd'), 'other');
});

test('ND13. partial XML parser only returns fully closed host records', () => {
  const xml = `<?xml version="1.0"?><nmaprun>${hostXml('10.1.1.1')}${hostXml('10.1.1.2')}<host><status state="up"/><address addr="10.1.1.3" addrtype="ipv4"`;
  const hosts = parsePartialNmapHosts(xml);
  assert.deepEqual(hosts.map((h) => h.ipv4), ['10.1.1.1', '10.1.1.2']);
  assert.deepEqual(parsePartialNmapHosts('<nmaprun>'), []);
  assert.deepEqual(parsePartialNmapHosts(''), []);
});

// ───────────────────────── runNmapDiscovery behaviour ─────────────────────────

const detector = (deps: NetworkDetectorDeps = laptopDeps()) => () => detectLocalNetwork(deps);

test('ND14. prompt shows detected interface/IP/subnet and asks for authorization; nothing runs before approval', async () => {
  clearDiscoveryProposal();
  const marker = mkdtempSync(join(tmpdir(), 'kraken-marker-'));
  const flag = join(marker, 'ran');
  const mock = createMockScript('nmap', `touch ${flag}\necho '<nmaprun></nmaprun>'`);
  try {
    let prompt = '';
    const res = await runNmapDiscovery({}, {
      customEnv: mock.customEnv,
      networkDetector: detector(),
      approvalHandler: async (p) => {
        prompt = p;
        return false;
      }
    });
    assert.equal(res.status, 'cancelled');
    assert.equal(existsSync(flag), false, 'nmap must not run before approval');
    assert.match(prompt, /Detected interface: wlo1/);
    assert.match(prompt, /Detected IP: 10\.210\.243\.223/);
    assert.match(prompt, /Detected subnet: 10\.210\.243\.0\/24/);
    assert.match(prompt, /Confirm that you are authorized to scan this network before proceeding\./);

    // No approval handler and no approved flag → still nothing runs.
    const none = await runNmapDiscovery({}, { customEnv: mock.customEnv, networkDetector: detector() });
    assert.equal(none.status, 'cancelled');
    assert.equal(existsSync(flag), false);
  } finally {
    mock.cleanup();
    rmSync(marker, { recursive: true, force: true });
  }
});

test('ND15. approved discovery scans the DETECTED subnet (no hardcoded subnet) and reports success', async () => {
  clearDiscoveryProposal();
  const mock = createMockScript(
    'nmap',
    `for a in "$@"; do last="$a"; done\necho "$last" > "$(dirname "$0")/target"\ncat <<'EOF'\n<?xml version="1.0"?>\n<nmaprun>${hostXml('10.210.243.1')}${hostXml('10.210.243.50')}</nmaprun>\nEOF`
  );
  try {
    const res = await runNmapDiscovery({}, { approved: true, customEnv: mock.customEnv, networkDetector: detector() });
    assert.equal(res.status, 'success');
    assert.equal(res.scope, '10.210.243.0/24');
    assert.match(res.summary, /Discovered 2 responding host\(s\) on 10\.210\.243\.0\/24/);
    assert.match(res.output, /10\.210\.243\.50/);
    const ev = JSON.parse(res.evidence[0]!);
    assert.equal(ev.outcome, 'success');
    assert.equal(ev.partial, false);
    assert.equal(ev.interface, 'wlo1');
    assert.equal(ev.hosts.length, 2);
    const fs = await import('node:fs');
    assert.equal(fs.readFileSync(join(mock.dir, 'target'), 'utf8').trim(), '10.210.243.0/24');
  } finally {
    mock.cleanup();
  }
});

test('ND16. old hardcoded subnet and any out-of-scope target are rejected without running nmap', async () => {
  clearDiscoveryProposal();
  const mock = createMockScript('nmap', `echo ran > "$(dirname "$0")/ran"; echo '<nmaprun></nmaprun>'`);
  try {
    for (const target of ['192.168.31.0/24', '10.0.0.0/24', '8.8.8.8', '10.210.0.0/16', '10.210.243.0/24; id']) {
      const res = await runNmapDiscovery({ target }, { approved: true, customEnv: mock.customEnv, networkDetector: detector() });
      assert.equal(res.status, 'failed', target);
      assert.match(res.summary, /discovery is strictly pinned/, target);
    }
    assert.equal(existsSync(join(mock.dir, 'ran')), false);
    // A sub-range inside the detected network is accepted.
    const inside = await runNmapDiscovery({ target: '10.210.243.128/25' }, { approved: true, customEnv: mock.customEnv, networkDetector: detector() });
    assert.equal(inside.status, 'success');
    assert.equal(inside.scope, '10.210.243.128/25');
  } finally {
    mock.cleanup();
  }
});

test('ND17. approval is bound to the network the user was shown (network changes between prompt and approval)', async () => {
  clearDiscoveryProposal();
  const mock = createMockScript('nmap', `echo ran > "$(dirname "$0")/ran"; echo '<nmaprun></nmaprun>'`);
  try {
    // 1. The user is shown the Wi-Fi network.
    let prompt = '';
    const proposal = await runNmapDiscovery({}, {
      customEnv: mock.customEnv,
      networkDetector: detector(),
      approvalHandler: async (p) => ((prompt = p), false)
    });
    assert.equal(proposal.status, 'cancelled');
    assert.match(prompt, /10\.210\.243\.0\/24/);

    // 2. They answer "yes" after joining a different network.
    const other = laptopDeps({
      interfaces: () => ({ wlo1: [iface('192.168.31.20', 24)] }),
      readRoutes: () => routes(routeLine('wlo1', '0.0.0.0', '192.168.31.1', 0, 600), routeLine('wlo1', '192.168.31.0', '0.0.0.0', 24, 600, '0001'))
    });
    const res = await runNmapDiscovery({}, { approved: true, customEnv: mock.customEnv, networkDetector: detector(other) });
    assert.equal(res.status, 'cancelled');
    assert.match(res.summary, /network changed since approval was requested/);
    assert.equal(existsSync(join(mock.dir, 'ran')), false, 'must not scan the new, unconfirmed network');

    // 3. Re-running shows the new network for a fresh confirmation, which then works.
    let prompt2 = '';
    await runNmapDiscovery({}, { customEnv: mock.customEnv, networkDetector: detector(other), approvalHandler: async (p) => ((prompt2 = p), false) });
    assert.match(prompt2, /Detected subnet: 192\.168\.31\.0\/24/);
    const ok = await runNmapDiscovery({}, { approved: true, customEnv: mock.customEnv, networkDetector: detector(other) });
    assert.equal(ok.status, 'success');
  } finally {
    clearDiscoveryProposal();
    mock.cleanup();
  }
});

test('ND18. TIMEOUT is never success; partial hosts are reported', async () => {
  clearDiscoveryProposal();
  const mock = createMockScript(
    'nmap',
    `printf '<?xml version="1.0"?><nmaprun>${hostXml('10.210.243.1')}${hostXml('10.210.243.9')}<host><status state="up"/><address addr="10.210.243.'\nexec sleep 30`
  );
  try {
    const t0 = Date.now();
    const res = await runNmapDiscovery({}, { approved: true, customEnv: mock.customEnv, networkDetector: detector(), timeoutMs: 1_000 });
    assert.ok(Date.now() - t0 < 15_000, 'must stop at the bounded timeout');
    assert.equal(res.status, 'timeout');
    assert.notEqual(res.status, 'success');
    assert.match(res.summary, /TIMED OUT after 1s/);
    assert.match(res.summary, /scan incomplete/);
    assert.match(res.summary, /Partial result: 2 host\(s\)/);
    assert.match(res.output, /10\.210\.243\.9/);
    const ev = JSON.parse(res.evidence[0]!);
    assert.equal(ev.outcome, 'timeout');
    assert.equal(ev.partial, true);
    assert.equal(ev.hosts.length, 2, 'the unterminated third host record must not be counted');
    assert.ok(res.errors.length > 0);
    assert.ok(res.warnings.some((w) => /partial/i.test(w)));
  } finally {
    mock.cleanup();
  }
});

test('ND19. TIMEOUT with no output says so and is not success', async () => {
  clearDiscoveryProposal();
  const mock = createMockScript('nmap', `exec sleep 30`);
  try {
    const res = await runNmapDiscovery({}, { approved: true, customEnv: mock.customEnv, networkDetector: detector(), timeoutMs: 1_000 });
    assert.equal(res.status, 'timeout');
    assert.match(res.summary, /no hosts found/);
    assert.equal(JSON.parse(res.evidence[0]!).hosts.length, 0);
  } finally {
    mock.cleanup();
  }
});

test('ND20. timeout override can only SHORTEN the built-in timeout; env value is honoured and bounded', async () => {
  clearDiscoveryProposal();
  const mock = createMockScript('nmap', `exec sleep 30`);
  const prev = process.env.KRAKEN_DISCOVERY_TIMEOUT_MS;
  try {
    process.env.KRAKEN_DISCOVERY_TIMEOUT_MS = '1000';
    // ctx asks for 120s, configured max is 1s → 1s wins.
    const res = await runNmapDiscovery({}, { approved: true, customEnv: mock.customEnv, networkDetector: detector(), timeoutMs: 120_000 });
    assert.equal(res.status, 'timeout');
    assert.match(res.summary, /after 1s/);
    assert.equal(JSON.parse(res.evidence[0]!).timeoutMs, 1000);
  } finally {
    if (prev === undefined) delete process.env.KRAKEN_DISCOVERY_TIMEOUT_MS;
    else process.env.KRAKEN_DISCOVERY_TIMEOUT_MS = prev;
    mock.cleanup();
  }
});

test('ND21. unreachable network is distinct from timeout, permission error and success', async () => {
  clearDiscoveryProposal();
  // (a) Nmap/OS reports the network unreachable.
  const unreachable = createMockScript('nmap', `echo 'sendto in send_ip_packet_sd: sendto(4, packet, 28, 0, 10.210.243.5, 16) => Network is unreachable' >&2\nexit 1`);
  // (b) Nmap reports a permission problem.
  const denied = createMockScript('nmap', `echo 'dnet: Failed to open device wlo1' >&2\nexit 1`);
  try {
    const u = await runNmapDiscovery({}, { approved: true, customEnv: unreachable.customEnv, networkDetector: detector() });
    assert.equal(u.status, 'failed');
    assert.match(u.summary, /^Network unreachable:/);
    assert.equal(JSON.parse(u.evidence[0]!).outcome, 'network_unreachable');

    const p = await runNmapDiscovery({}, { approved: true, customEnv: denied.customEnv, networkDetector: detector() });
    assert.equal(p.status, 'permission_error');
    assert.equal(p.permissionLimited, true);
    assert.equal(JSON.parse(p.evidence[0]!).outcome, 'permission_error');
  } finally {
    unreachable.cleanup();
    denied.cleanup();
  }
});

test('ND22. no route / no interface is reported as unreachable BEFORE any scan', async () => {
  clearDiscoveryProposal();
  const mock = createMockScript('nmap', `echo ran > "$(dirname "$0")/ran"; echo '<nmaprun></nmaprun>'`);
  try {
    const noRoute = laptopDeps({ readRoutes: () => routes(routeLine('wlo1', '0.0.0.0', '10.210.243.1', 0, 600)) });
    const r1 = await runNmapDiscovery({}, { approved: true, customEnv: mock.customEnv, networkDetector: detector(noRoute) });
    assert.equal(r1.status, 'failed');
    assert.match(r1.summary, /^Network unreachable: No connected route for 10\.210\.243\.0\/24 on wlo1/);

    const offline = laptopDeps({ interfaces: () => ({ lo: [iface('127.0.0.1', 8, { internal: true })] }) });
    const r2 = await runNmapDiscovery({}, { approved: true, customEnv: mock.customEnv, networkDetector: detector(offline) });
    assert.equal(r2.status, 'failed');
    assert.match(r2.summary, /^Network unreachable:/);

    const ambiguous = laptopDeps({
      interfaces: () => ({ eth0: [iface('10.0.1.5', 24)], wlan0: [iface('192.168.9.5', 24)] }),
      readRoutes: () => routes()
    });
    const r3 = await runNmapDiscovery({}, { approved: true, customEnv: mock.customEnv, networkDetector: detector(ambiguous) });
    assert.equal(r3.status, 'failed');
    assert.match(r3.summary, /^Network ambiguous:/);

    const pub = laptopDeps({ interfaces: () => ({ eth0: [iface('8.8.4.4', 24)] }), readRoutes: () => null });
    const r4 = await runNmapDiscovery({}, { approved: true, customEnv: mock.customEnv, networkDetector: detector(pub) });
    assert.equal(r4.status, 'failed');
    assert.match(r4.summary, /^Network not eligible:/);

    assert.equal(existsSync(join(mock.dir, 'ran')), false, 'nmap must never run in these cases');
  } finally {
    mock.cleanup();
  }
});

test('ND23. zero responding hosts is a genuine success (with a caveat), not a failure', async () => {
  clearDiscoveryProposal();
  const mock = createMockScript('nmap', `echo '<?xml version="1.0"?><nmaprun></nmaprun>'`);
  try {
    const res = await runNmapDiscovery({}, { approved: true, customEnv: mock.customEnv, networkDetector: detector() });
    assert.equal(res.status, 'success');
    assert.match(res.summary, /Discovered 0 responding host/);
    assert.ok(res.warnings.some((w) => /No hosts responded/.test(w)));
  } finally {
    mock.cleanup();
  }
});

test('ND24. truncated output is partial, malformed output is failed; neither is success', async () => {
  clearDiscoveryProposal();
  const truncated = createMockScript('nmap', `printf '<nmaprun>${hostXml('10.210.243.7')}<host><status state="up"/>'\nexit 0`);
  const garbage = createMockScript('nmap', `echo 'not xml at all'`);
  const exitErr = createMockScript('nmap', `echo '<nmaprun></nmaprun>'\necho 'weird problem' >&2\nexit 2`);
  try {
    const t = await runNmapDiscovery({}, { approved: true, customEnv: truncated.customEnv, networkDetector: detector() });
    assert.equal(t.status, 'partial');
    assert.match(t.summary, /partial result: 1 host/);

    const g = await runNmapDiscovery({}, { approved: true, customEnv: garbage.customEnv, networkDetector: detector() });
    assert.equal(g.status, 'failed');

    const e = await runNmapDiscovery({}, { approved: true, customEnv: exitErr.customEnv, networkDetector: detector() });
    assert.equal(e.status, 'failed');
    assert.match(e.summary, /exited with code 2/);
  } finally {
    truncated.cleanup();
    garbage.cleanup();
    exitErr.cleanup();
  }
});

test('ND25. missing nmap is "unavailable"; large detected networks scan only the narrowed range by default', async () => {
  clearDiscoveryProposal();
  const big = laptopDeps({ interfaces: () => ({ eth0: [iface('10.45.67.89', 8)] }), readRoutes: () => null });
  let prompt = '';
  const mock = createMockScript('nmap', `for a in "$@"; do last="$a"; done\necho "$last" > "$(dirname "$0")/target"\necho '<nmaprun></nmaprun>'`);
  try {
    const res = await runNmapDiscovery({}, {
      customEnv: mock.customEnv,
      networkDetector: detector(big),
      approvalHandler: async (p) => ((prompt = p), false)
    });
    assert.equal(res.status, 'cancelled');
    assert.match(prompt, /Detected subnet: 10\.0\.0\.0\/8/);
    assert.match(prompt, /Proposed scan range: 10\.45\.67\.0\/24/);

    // Explicit target elsewhere inside the /8 is still allowed (user chose it).
    const other = await runNmapDiscovery({ target: '10.200.0.0/24' }, { approved: true, customEnv: mock.customEnv, networkDetector: detector(big) });
    assert.equal(other.status, 'success');
    assert.equal(other.scope, '10.200.0.0/24');
  } finally {
    mock.cleanup();
  }
  const missing = await runNmapDiscovery({}, { approved: true, customBinary: '/nonexistent/kraken-nmap', networkDetector: detector() });
  assert.equal(missing.status, 'unavailable');
});

test('ND26. status line describes the dynamic scope; no hardcoded default remains', async () => {
  assert.match(describeApprovedScope(detectedResult(), []), /10\.210\.243\.0\/24 \(detected on wlo1\)/);
  assert.match(describeApprovedScope(detectLocalNetwork(laptopDeps({ interfaces: () => ({}) })), []), /none detected/);
  const fs = await import('node:fs');
  const here = new URL('.', import.meta.url).pathname;
  for (const f of ['tools/runners.ts', 'tools/network-scope.ts', 'router.ts', 'ollama.ts']) {
    assert.doesNotMatch(fs.readFileSync(join(here, f), 'utf8'), /192\.168\.31/, `${f} must not hardcode a subnet`);
  }
});
