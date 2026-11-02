import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync, existsSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { ToolRunOutput, SocketRecord } from './tools/runners.js';
import {
  FindingsEngine,
  calculateSecurityScore,
  correlationEngine,
  compareSnapshots,
  reportGenerator,
  type SystemSnapshot,
  type SecurityFinding,
  type ToolExecutionSummary
} from './intelligence/index.js';
import { historyStore } from './history.js';
import { routeCommand, isCommand } from './router.js';

// Helper to create synthetic ToolRunOutput
function makeRunOutput(
  toolId: ToolRunOutput['toolId'],
  status: ToolRunOutput['status'],
  summary: string,
  output: string,
  evidence: string[] = []
): ToolRunOutput {
  return {
    toolId,
    status,
    summary,
    output,
    durationMs: 50,
    evidence,
    warnings: [],
    errors: [],
    permissionLimited: false
  };
}

// Helper to create synthetic SocketRecord
function makeSocket(
  netid: 'tcp' | 'udp',
  port: number,
  address: string,
  scope: 'loopback' | 'wildcard' | 'interface',
  state = 'LISTEN',
  peer = ''
): SocketRecord {
  return {
    netid,
    state,
    local: {
      raw: `${address}:${port}`,
      address,
      port,
      scope,
      reachability: `Binding on ${address}:${port}`
    },
    peer,
    isTcpListen: netid === 'tcp' && state === 'LISTEN',
    isTcpEstablished: netid === 'tcp' && state === 'ESTAB',
    isUdpUnconn: netid === 'udp' && state === 'UNCONN'
  };
}

// ──────────────────────────────────────────────────────────────────────────
// 1. Security Findings Engine Tests
// ──────────────────────────────────────────────────────────────────────────

test('1. FindingsEngine requires actual evidence and does not hallucinate findings', () => {
  const engine = new FindingsEngine();

  // Clean / empty runs
  const cleanResults: ToolRunOutput[] = [
    makeRunOutput('ss', 'success', 'Found 1 socket(s): 1 loopback only', 'tcp LISTEN 0 128 127.0.0.1:8080 0.0.0.0:*'),
    makeRunOutput('ufw', 'success', 'Status: active', 'Status: active\nDefault: deny (incoming), allow (outgoing)'),
    makeRunOutput('clamav', 'success', 'Scan completed. Inode: 10, Scanned files: 10, Infected files: 0', 'Infected files: 0')
  ];

  const findings = engine.extractFindings(cleanResults);
  // No findings should be produced for clean runs
  assert.equal(findings.length, 0);
});

test('2. FindingsEngine detects ClamAV malware infections with CRITICAL severity', () => {
  const engine = new FindingsEngine();

  const clamavInfected = makeRunOutput(
    'clamav',
    'success',
    'SCAN SUMMARY: Infected files: 1',
    '/tmp/test/malware.exe: Win.Test.EICAR_HDB-1 FOUND\n----------- SCAN SUMMARY -----------\nKnown viruses: 8719241\nEngine version: 1.4.2\nScanned directories: 1\nScanned files: 5\nInfected files: 1\nData scanned: 0.01 MB\nTime: 0.123 sec',
    ['/tmp/test/malware.exe: Win.Test.EICAR_HDB-1 FOUND']
  );

  const findings = engine.extractFindings([clamavInfected]);
  assert.equal(findings.length, 1);
  const f = findings[0]!;
  assert.equal(f.severity, 'critical');
  assert.equal(f.category, 'malware');
  assert.equal(f.sourceTool, 'clamav');
  assert.equal(f.confidence, 'confirmed');
  assert.ok(f.title.includes('Malware'));
  assert.ok(f.id.startsWith('FIND-CLAMAV-MALWARE-'));
  assert.ok(f.evidence.some((e) => e.includes('EICAR')));
  assert.ok(f.severityRationale.length > 10);
});

test('3. FindingsEngine detects Lynis warnings and moderate hardening score', () => {
  const engine = new FindingsEngine();

  const lynisOutput = makeRunOutput(
    'lynis',
    'success',
    'Audit finished with hardening index: 58',
    'Hardening index : 58 [#############       ]\n! Found non-whitelisted SSH configuration [SSH-7408]\n! IPTables firewall not loaded [FIRE-2600]'
  );

  const findings = engine.extractFindings([lynisOutput]);
  assert.ok(findings.length >= 2);

  const scoreFinding = findings.find((f) => f.id.includes('score'));
  assert.ok(scoreFinding);
  assert.equal(scoreFinding?.severity, 'medium');
  assert.equal(scoreFinding?.category, 'audit');

  const warnFinding = findings.find((f) => f.id.includes('warnings'));
  assert.ok(warnFinding);
  assert.equal(warnFinding?.severity, 'medium');
  assert.ok(warnFinding?.evidence.some((e) => e.includes('SSH-7408')));
});

test('4. FindingsEngine detects plaintext insecure listening services (Telnet/FTP)', () => {
  const engine = new FindingsEngine();

  const ssInsecure = makeRunOutput(
    'ss',
    'success',
    'Found 1 listening sockets',
    'tcp LISTEN 0 128 0.0.0.0:23 0.0.0.0:*'
  );

  const findings = engine.extractFindings([ssInsecure]);
  assert.ok(findings.length >= 1);
  const f = findings.find((x) => x.evidence.some((e) => e.includes('23')));
  assert.ok(f);
  assert.equal(f?.severity, 'high');
  assert.ok(f?.title.includes('Telnet') || f?.title.includes('Insecure'));
  assert.ok(f?.severityRationale.includes('Plaintext'));
});

// ──────────────────────────────────────────────────────────────────────────
// 2. Security Risk Prioritization & Truthful Scoring
// ──────────────────────────────────────────────────────────────────────────

test('5. SecurityScore returns UNKNOWN / insufficient_evidence when required tools have not run', () => {
  // Only clamav ran, ss and firewall are missing
  const clamavOnly = [makeRunOutput('clamav', 'success', 'Clean', 'Infected files: 0')];
  const score = calculateSecurityScore([], clamavOnly);

  assert.equal(score.status, 'insufficient_evidence');
  assert.equal(score.score, null);
  assert.equal(score.grade, 'UNKNOWN');
  assert.ok(score.reason.includes('Insufficient inspection evidence'));
  assert.ok(score.disclaimer.includes('cannot be assessed or declared secure without evaluating network exposure'));
});

test('6. SecurityScore calculates weighted deductions and assigns correct letter grades', () => {
  const executed = [
    makeRunOutput('ss', 'success', 'Clean sockets', ''),
    makeRunOutput('ufw', 'success', 'Firewall active', '')
  ];

  // 1 high finding (deduct 20) -> Score 80 -> Grade B
  const findings: SecurityFinding[] = [
    {
      id: 'FIND-1',
      title: 'High severity issue',
      description: 'Test',
      severity: 'high',
      severityRationale: 'High risk',
      category: 'network',
      evidence: ['test'],
      sourceTool: 'ss',
      detectedAt: new Date().toISOString(),
      confidence: 'high',
      recommendedAction: 'Fix'
    }
  ];

  const scoreResult = calculateSecurityScore(findings, executed);
  assert.equal(scoreResult.status, 'evaluated');
  assert.equal(scoreResult.score, 80);
  assert.equal(scoreResult.grade, 'B');
  assert.equal(scoreResult.findingsCount.high, 1);

  // 1 critical finding (deduct 35) + 1 high (20) -> Score 45 -> Grade F
  findings.push({
    id: 'FIND-2',
    title: 'Critical malware',
    description: 'Malware found',
    severity: 'critical',
    severityRationale: 'Active execution risk',
    category: 'malware',
    evidence: ['malware.exe'],
    sourceTool: 'clamav',
    detectedAt: new Date().toISOString(),
    confidence: 'confirmed',
    recommendedAction: 'Isolate'
  });

  const scoreResult2 = calculateSecurityScore(findings, executed);
  assert.equal(scoreResult2.score, 45);
  assert.equal(scoreResult2.grade, 'F');
});

test('7. SecurityScore provides truthful disclaimer when zero findings are detected', () => {
  const executed = [
    makeRunOutput('ss', 'success', 'Sockets checked', ''),
    makeRunOutput('ufw', 'success', 'Firewall checked', '')
  ];

  const scoreResult = calculateSecurityScore([], executed);
  assert.equal(scoreResult.score, 100);
  assert.equal(scoreResult.grade, 'A');
  assert.ok(scoreResult.disclaimer.includes('Zero findings detected across the executed tools'));
  assert.ok(scoreResult.disclaimer.includes('must not be taken as proof that the system is entirely secure'));
});

// ──────────────────────────────────────────────────────────────────────────
// 3. Evidence Correlation Tests
// ──────────────────────────────────────────────────────────────────────────

test('8. CorrelationEngine marks wildcard socket as INFO (protected) when firewall blocks it', () => {
  const ssOutput = makeRunOutput(
    'ss',
    'success',
    'Found 1 wildcard socket',
    'tcp LISTEN 0 128 0.0.0.0:8080 0.0.0.0:*',
    [
      'raw ss output',
      JSON.stringify({
        totalSockets: 1,
        sockets: [makeSocket('tcp', 8080, '0.0.0.0', 'wildcard')]
      })
    ]
  );

  const ufwActive = makeRunOutput(
    'ufw',
    'success',
    'Status: active',
    'Status: active\nTo Action From\n-- ------ ----\n22/tcp ALLOW Anywhere'
  );

  const { findings } = correlationEngine.correlate([ssOutput, ufwActive]);

  // Port 8080 is wildcard listening, BUT port 8080 is not in allowed list of active firewall
  const port8080 = findings.find((f) => f.metadata?.port === 8080);
  assert.ok(port8080);
  assert.equal(port8080?.severity, 'info');
  assert.ok(port8080?.title.includes('Protected by Firewall'));
  assert.ok(port8080?.severityRationale.includes('blocked by default in the active host firewall'));
});

test('9. CorrelationEngine elevates wildcard socket to HIGH when firewall explicitly allows it', () => {
  const ssOutput = makeRunOutput(
    'ss',
    'success',
    'Found 1 wildcard socket',
    'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*',
    [
      'raw ss output',
      JSON.stringify({
        totalSockets: 1,
        sockets: [makeSocket('tcp', 22, '0.0.0.0', 'wildcard')]
      })
    ]
  );

  const firewalldActive = makeRunOutput(
    'ufw',
    'success',
    '[Active manager: firewalld] public (active)',
    'public (active)\n  target: default\n  services: cockpit dhcpv6-client ssh\n  ports: 22/tcp'
  );

  const { findings } = correlationEngine.correlate([ssOutput, firewalldActive]);

  const port22 = findings.find((f) => f.metadata?.port === 22);
  assert.ok(port22);
  assert.equal(port22?.severity, 'high');
  assert.ok(port22?.title.includes('Externally Exposed Service'));
  assert.ok(port22?.severityRationale.includes('Incoming network traffic to port 22 is allowed through the firewall'));
});

// ──────────────────────────────────────────────────────────────────────────
// 4. Baseline & SQLite Persistence Tests
// ──────────────────────────────────────────────────────────────────────────

test('10. Baseline snapshot can be saved, listed, set and retrieved from HistoryStore', () => {
  const snapshot: SystemSnapshot = {
    name: 'Test Baseline',
    isBaseline: true,
    createdAt: new Date().toISOString(),
    metadata: {
      hostname: 'test-host',
      platform: 'linux',
      release: '6.8.0',
      arch: 'x64',
      user: 'som',
      nodeVersion: process.version
    },
    sockets: [makeSocket('tcp', 22, '127.0.0.1', 'loopback')],
    services: [{ name: 'sshd.service', loadState: 'loaded', activeState: 'active', subState: 'running' }],
    firewall: { manager: 'ufw', active: true, rawSummary: 'active' },
    toolAvailability: [{ toolId: 'ss', installed: true, usable: true, version: 'ss22' }],
    clamavDatabase: { present: true, version: '1.4.2' },
    findings: []
  };

  const id = historyStore.saveSnapshot(snapshot);
  assert.ok(id > 0);

  // Retrieve by ID
  const retrieved = historyStore.getSnapshot(id);
  assert.ok(retrieved);
  assert.equal(retrieved?.name, 'Test Baseline');
  assert.equal(retrieved?.sockets.length, 1);
  assert.equal(retrieved?.sockets[0]?.local.port, 22);

  // Retrieve by 'baseline' keyword
  const baseline = historyStore.getSnapshot('baseline');
  assert.ok(baseline);
  assert.equal(baseline?.id, id);

  // List snapshots
  const list = historyStore.listSnapshots();
  assert.ok(list.length >= 1);
  assert.ok(list.some((s) => s.id === id));
});

// ──────────────────────────────────────────────────────────────────────────
// 5. Change Detection Tests
// ──────────────────────────────────────────────────────────────────────────

test('11. compareSnapshots accurately detects added/removed ports and service state changes', () => {
  const base: SystemSnapshot = {
    name: 'Base',
    isBaseline: true,
    createdAt: '2026-11-01T10:00:00.000Z',
    metadata: { hostname: 'box', platform: 'linux', release: '1', arch: 'x64', user: 'u', nodeVersion: 'v22' },
    sockets: [makeSocket('tcp', 22, '127.0.0.1', 'loopback')],
    services: [
      { name: 'sshd.service', loadState: 'loaded', activeState: 'active', subState: 'running' },
      { name: 'nginx.service', loadState: 'loaded', activeState: 'active', subState: 'running' }
    ],
    firewall: { manager: 'ufw', active: true, rawSummary: 'active' },
    toolAvailability: [],
    clamavDatabase: { present: true, version: null },
    findings: []
  };

  const current: SystemSnapshot = {
    name: 'Current',
    isBaseline: false,
    createdAt: '2026-11-01T11:00:00.000Z',
    metadata: { hostname: 'box', platform: 'linux', release: '1', arch: 'x64', user: 'u', nodeVersion: 'v22' },
    // Removed 22, added 8080 and 443
    sockets: [
      makeSocket('tcp', 8080, '0.0.0.0', 'wildcard'),
      makeSocket('tcp', 443, '0.0.0.0', 'wildcard')
    ],
    // nginx stopped, added redis
    services: [
      { name: 'sshd.service', loadState: 'loaded', activeState: 'active', subState: 'running' },
      { name: 'nginx.service', loadState: 'loaded', activeState: 'inactive', subState: 'dead' },
      { name: 'redis.service', loadState: 'loaded', activeState: 'active', subState: 'running' }
    ],
    firewall: { manager: 'ufw', active: true, rawSummary: 'active' },
    toolAvailability: [],
    clamavDatabase: { present: true, version: null },
    findings: [
      {
        id: 'FIND-SS-NETWORK-001',
        title: 'New Wildcard Listener: 8080',
        description: 'New port open',
        severity: 'high',
        severityRationale: 'Exposed',
        category: 'network',
        evidence: ['8080'],
        sourceTool: 'ss',
        detectedAt: '2026-11-01T11:00:00.000Z',
        confidence: 'high',
        recommendedAction: 'Inspect'
      }
    ]
  };

  const diff = compareSnapshots(base, current);

  // New ports: 8080 and 443
  assert.equal(diff.newListeningPorts.length, 2);
  assert.ok(diff.newListeningPorts.some((p) => p.port === 8080));
  assert.ok(diff.newListeningPorts.some((p) => p.port === 443));

  // Removed ports: 22
  assert.equal(diff.removedListeningPorts.length, 1);
  assert.equal(diff.removedListeningPorts[0]?.port, 22);

  // Service changes: nginx state_changed, redis added
  assert.equal(diff.serviceChanges.length, 2);
  const nginxChange = diff.serviceChanges.find((s) => s.name === 'nginx.service');
  assert.equal(nginxChange?.changeType, 'state_changed');
  const redisChange = diff.serviceChanges.find((s) => s.name === 'redis.service');
  assert.equal(redisChange?.changeType, 'added');

  // Findings: 1 new finding
  assert.equal(diff.newFindings.length, 1);
  assert.ok(diff.summary.toLowerCase().includes('observed configuration change'));
});

// ──────────────────────────────────────────────────────────────────────────
// 6. Multi-Format Report Generator Tests
// ──────────────────────────────────────────────────────────────────────────

test('12. ReportGenerator produces valid JSON, Markdown, and HTML reports', () => {
  const snapshot: SystemSnapshot = {
    name: 'Report Test',
    isBaseline: false,
    createdAt: new Date().toISOString(),
    metadata: { hostname: 'box', platform: 'linux', release: '6.8', arch: 'x64', user: 'som', nodeVersion: 'v22' },
    sockets: [makeSocket('tcp', 22, '127.0.0.1', 'loopback')],
    services: [{ name: 'sshd.service', loadState: 'loaded', activeState: 'active', subState: 'running' }],
    firewall: { manager: 'ufw', active: true, rawSummary: 'active' },
    toolAvailability: [{ toolId: 'ss', installed: true, usable: true, version: 'ss22' }],
    clamavDatabase: { present: true, version: '1.4.2' },
    findings: []
  };

  const score = calculateSecurityScore([], snapshot);
  const data = {
    generatedAt: new Date().toISOString(),
    scope: 'Local Intelligence Assessment',
    snapshot,
    score,
    incompleteChecks: [],
    limitations: ['Automated read-only analysis without system modification.']
  };

  // 1. JSON
  const jsonReport = reportGenerator.generateJson(data);
  const parsed = JSON.parse(jsonReport);
  assert.equal(parsed.scope, 'Local Intelligence Assessment');
  assert.equal(parsed.score.score, 100);

  // 2. Markdown
  const mdReport = reportGenerator.generateMarkdown(data);
  assert.ok(mdReport.includes('# Kraken Cybersecurity Intelligence Report'));
  assert.ok(mdReport.includes('**Overall Security Score**'));
  assert.ok(mdReport.includes('Executive Summary & Security Score'));

  // 3. HTML Export to File
  const tmpDir = mkdtempSync(join(tmpdir(), 'kraken-export-'));
  const htmlPath = join(tmpDir, 'report.html');

  const exportRes = reportGenerator.exportReport(data, { format: 'html', outputPath: htmlPath });
  assert.equal(exportRes.savedPath, htmlPath);
  assert.ok(existsSync(htmlPath));

  const htmlContent = readFileSync(htmlPath, 'utf8');
  assert.ok(htmlContent.includes('<!DOCTYPE html>'));
  assert.ok(htmlContent.includes('Kraken Cybersecurity Intelligence Report'));
  assert.ok(htmlContent.includes('<span class="score-val">100</span>'));

  rmSync(tmpDir, { recursive: true, force: true });
});

// ──────────────────────────────────────────────────────────────────────────
// 7. CLI Router Command Integration Tests
// ──────────────────────────────────────────────────────────────────────────

test('13. Router correctly dispatches all Phase 3.3 commands', async () => {
  // Test isCommand recognizing Phase 3.3 commands
  assert.equal(isCommand('security-report'), true);
  assert.equal(isCommand('security-score'), true);
  assert.equal(isCommand('baseline'), true);
  assert.equal(isCommand('compare'), true);
  assert.equal(isCommand('findings'), true);
  assert.equal(isCommand('export'), true);

  // 1. baseline save
  const saveRes = await routeCommand('baseline save Integration-Test-Baseline');
  assert.equal(saveRes.handled, true);
  assert.ok(saveRes.output.includes('Security baseline successfully captured and saved'));

  // 2. baseline show
  const showRes = await routeCommand('baseline show');
  assert.equal(showRes.handled, true);
  assert.ok(showRes.output.includes('Active Security Baseline'));

  // 3. baseline list
  const listRes = await routeCommand('baseline list');
  assert.equal(listRes.handled, true);
  assert.ok(listRes.output.includes('Security Snapshots'));

  // 4. security-score
  const scoreRes = await routeCommand('security-score');
  assert.equal(scoreRes.handled, true);
  assert.ok(scoreRes.output.includes('Kraken Security Risk Scorecard'));

  // 5. findings
  const findingsRes = await routeCommand('findings');
  assert.equal(findingsRes.handled, true);
  assert.ok(findingsRes.output.length > 0);

  // 6. compare baseline
  const compRes = await routeCommand('compare baseline');
  assert.equal(compRes.handled, true);
  assert.ok(compRes.output.includes('Security Baseline Change Detection'));

  // 7. export --format json
  const expRes = await routeCommand('export --format json');
  assert.equal(expRes.handled, true);
  const parsedExp = JSON.parse(expRes.output);
  assert.ok(parsedExp.snapshot);
});

// ──────────────────────────────────────────────────────────────────────────
// 8. Priority 6: Regression Tests for Phase 3.3 Reliability Audit
// ──────────────────────────────────────────────────────────────────────────

test('14. [P1-Score] UNKNOWN when toolExecutionStatus shows all tools failed', () => {
  const executionStatus: ToolExecutionSummary[] = [
    { toolId: 'ss', status: 'failed', summary: 'permission denied', durationMs: 10, errors: ['EPERM'] },
    { toolId: 'ufw', status: 'failed', summary: 'not installed', durationMs: 5, errors: ['ENOENT'] }
  ];

  const snapshot: SystemSnapshot = {
    name: 'All-Failed',
    isBaseline: false,
    createdAt: new Date().toISOString(),
    metadata: { hostname: 'box', platform: 'linux', release: '1', arch: 'x64', user: 'u', nodeVersion: 'v22' },
    sockets: [],
    services: [],
    firewall: { manager: 'none', active: false, rawSummary: '' },
    toolAvailability: [],
    clamavDatabase: { present: false, version: null },
    findings: [],
    toolExecutionStatus: executionStatus
  };

  const score = calculateSecurityScore([], snapshot);
  assert.equal(score.status, 'insufficient_evidence');
  assert.equal(score.score, null);
  assert.equal(score.grade, 'UNKNOWN');
  assert.ok(score.reason.includes('Insufficient inspection evidence'));
  // ss and firewall must appear in missingKeyTools
  assert.ok(score.missingKeyTools.some((m) => m.includes('ss')));
  assert.ok(score.missingKeyTools.some((m) => m.includes('firewall')));
});

test('15. [P1-Score] UNKNOWN when snapshot has no toolExecutionStatus and arrays are empty', () => {
  const snapshot: SystemSnapshot = {
    name: 'Empty-Legacy',
    isBaseline: false,
    createdAt: new Date().toISOString(),
    metadata: { hostname: 'box', platform: 'linux', release: '1', arch: 'x64', user: 'u', nodeVersion: 'v22' },
    sockets: [],       // empty — no evidence ss ran
    services: [],
    firewall: { manager: 'none', active: false, rawSummary: '' },
    toolAvailability: [],
    clamavDatabase: { present: false, version: null },
    findings: []
    // no toolExecutionStatus
  };

  const score = calculateSecurityScore([], snapshot);
  assert.equal(score.status, 'insufficient_evidence');
  assert.equal(score.grade, 'UNKNOWN');
});

test('16. [P1-Score] Evaluated when snapshot has no toolExecutionStatus but has genuine ss/firewall evidence', () => {
  const snapshot: SystemSnapshot = {
    name: 'Legacy-With-Evidence',
    isBaseline: false,
    createdAt: new Date().toISOString(),
    metadata: { hostname: 'box', platform: 'linux', release: '1', arch: 'x64', user: 'u', nodeVersion: 'v22' },
    sockets: [makeSocket('tcp', 22, '127.0.0.1', 'loopback')], // has sockets → ss credited
    services: [],
    firewall: {
      manager: 'ufw',
      active: true,
      statusKnown: true,
      rawSummary: 'Status: active'
    },
    toolAvailability: [],
    clamavDatabase: { present: false, version: null },
    findings: []
    // no toolExecutionStatus
  };

  const score = calculateSecurityScore([], snapshot);
  assert.equal(score.status, 'evaluated');
  assert.notEqual(score.grade, 'UNKNOWN');
  assert.ok(score.evaluatedTools.includes('ss'));
  assert.ok(score.evaluatedTools.includes('ufw'));
});

test('17. [P2-Findings] Does NOT generate findings from failed/timeout/permission_error tool outputs', () => {
  const engine = new FindingsEngine();

  // Simulate a firewall run that failed — its "output" looks like it contains data
  // but since status is 'failed', no firewall-inactive finding must be raised
  const failedFw = makeRunOutput(
    'ufw',
    'failed',
    'Could not check firewall status: permission denied',
    'Status: inactive' // this text would normally trigger a finding
  );

  // Simulate systemctl that timed out with partial output mentioning suspicious services
  const timedOutSystemctl = makeRunOutput(
    'systemctl',
    'timeout',
    'Scan timed out after 30s',
    'suspicious.service  loaded active running' // would look like a service finding
  );

  const findings = engine.extractFindings([failedFw, timedOutSystemctl]);

  // No findings should be produced from failed or timed-out outputs
  const fwFindings = findings.filter((f) => f.sourceTool === 'ufw');
  const svcFindings = findings.filter((f) => f.sourceTool === 'systemctl');
  assert.equal(fwFindings.length, 0, 'Must not produce firewall findings from failed run');
  assert.equal(svcFindings.length, 0, 'Must not produce service findings from timed-out run');
});

test('18. [P2-Findings] ClamAV infections in partial timeout output ARE preserved', () => {
  const engine = new FindingsEngine();

  // ClamAV timed out but captured some infected file lines before the timeout
  const partialClamav = makeRunOutput(
    'clamav',
    'timeout',
    'Scan timed out after 900s. Scanned files: 1200, Infected files: 1 (partial)',
    '/home/som/Downloads/evil.sh: Trojan.GenericKD.123 FOUND\n----------- SCAN SUMMARY -----------\nScanned files: 1200\nInfected files: 1\nData scanned: 320.5 MB',
    ['/home/som/Downloads/evil.sh: Trojan.GenericKD.123 FOUND']
  );

  const findings = engine.extractFindings([partialClamav]);

  // ClamAV malware finding MUST still be produced despite timeout
  const malwareFindings = findings.filter((f) => f.sourceTool === 'clamav' && f.category === 'malware');
  assert.ok(malwareFindings.length >= 1, 'ClamAV infections from partial timeout output must be preserved');
  assert.equal(malwareFindings[0]?.severity, 'critical');
  assert.ok(
    malwareFindings[0]?.evidence.some((e) => e.includes('Trojan')),
    'Evidence must contain the infection line'
  );
});

test('19. [P4-Correlation] Produces confidence:low and UNKNOWN title when firewall status is unknown', () => {
  // ss found a wildcard socket, but the firewall run failed
  const ssOutput = makeRunOutput(
    'ss',
    'success',
    'Found 1 wildcard socket',
    'tcp LISTEN 0 128 0.0.0.0:9200 0.0.0.0:*',
    [
      'raw ss output',
      JSON.stringify({
        totalSockets: 1,
        sockets: [makeSocket('tcp', 9200, '0.0.0.0', 'wildcard')]
      })
    ]
  );

  const failedFw = makeRunOutput(
    'ufw',
    'failed',
    'Failed to read firewall status',
    'Error: connection refused'
  );

  const { findings } = correlationEngine.correlate([ssOutput, failedFw]);

  const port9200 = findings.find((f) => f.metadata?.port === 9200);
  assert.ok(port9200, 'Should produce a finding for port 9200 even with unknown firewall');
  assert.equal(port9200?.confidence, 'low');
  assert.ok(
    port9200?.title.includes('UNKNOWN'),
    `Title should contain UNKNOWN, got: ${port9200?.title}`
  );
});

test('20. [P4-Correlation] Produces confidence:low UNKNOWN-policy title when firewall active but policy incomplete', () => {
  const ssOutput = makeRunOutput(
    'ss',
    'success',
    'Found 1 wildcard socket',
    'tcp LISTEN 0 128 0.0.0.0:3306 0.0.0.0:*',
    [
      'raw ss output',
      JSON.stringify({
        totalSockets: 1,
        sockets: [makeSocket('tcp', 3306, '0.0.0.0', 'wildcard')]
      })
    ]
  );

  // Firewall is active but output has no rule listing (policyKnown will be false)
  const activeNoRules = makeRunOutput(
    'ufw',
    'success',
    'Status: active',
    'Status: active' // no "To Action From" rule table at all
  );

  const { findings } = correlationEngine.correlate([ssOutput, activeNoRules]);

  const port3306 = findings.find((f) => f.metadata?.port === 3306);
  assert.ok(port3306, 'Should produce a finding for port 3306');
  assert.equal(port3306?.confidence, 'low');
  assert.ok(
    port3306?.title.includes('UNKNOWN'),
    `Title should contain UNKNOWN when policy is incomplete, got: ${port3306?.title}`
  );
});

test('21. [P3-History] toolExecutionStatus is persisted and retrieved correctly', () => {
  const executionStatus: ToolExecutionSummary[] = [
    { toolId: 'ss', status: 'success', summary: 'Found 2 sockets', durationMs: 120 },
    { toolId: 'ufw', status: 'partial', summary: 'Active but no rule table', durationMs: 80, warnings: ['No rule table'] },
    { toolId: 'systemctl', status: 'timeout', summary: 'Timed out', durationMs: 30000, errors: ['ETIMEDOUT'] }
  ];

  const snapshot: SystemSnapshot = {
    name: 'Exec-Status-Test',
    isBaseline: false,
    createdAt: new Date().toISOString(),
    metadata: { hostname: 'box', platform: 'linux', release: '1', arch: 'x64', user: 'u', nodeVersion: 'v22' },
    sockets: [makeSocket('tcp', 22, '127.0.0.1', 'loopback')],
    services: [],
    firewall: { manager: 'ufw', active: true, rawSummary: 'active' },
    toolAvailability: [],
    clamavDatabase: { present: false, version: null },
    findings: [],
    toolExecutionStatus: executionStatus
  };

  const id = historyStore.saveSnapshot(snapshot);
  assert.ok(id > 0, 'Snapshot must be saved successfully');

  const retrieved = historyStore.getSnapshot(id);
  assert.ok(retrieved, 'Must retrieve saved snapshot');
  assert.ok(retrieved?.toolExecutionStatus, 'toolExecutionStatus must be present on retrieved snapshot');

  const status = retrieved!.toolExecutionStatus!;
  assert.equal(status.length, 3, 'All 3 tool execution statuses must round-trip');

  const ssStatus = status.find((s) => s.toolId === 'ss');
  assert.equal(ssStatus?.status, 'success');
  assert.equal(ssStatus?.summary, 'Found 2 sockets');

  const ufwStatus = status.find((s) => s.toolId === 'ufw');
  assert.equal(ufwStatus?.status, 'partial');
  assert.deepEqual(ufwStatus?.warnings, ['No rule table']);

  const svcStatus = status.find((s) => s.toolId === 'systemctl');
  assert.equal(svcStatus?.status, 'timeout');
  assert.deepEqual(svcStatus?.errors, ['ETIMEDOUT']);
});

test('22. [P3-History] Old snapshot format (plain ToolAvailabilitySnapshot[]) deserializes without error', () => {
  // Directly insert a row with old-format tool_status_json (a plain array)
  // by saving a snapshot without toolExecutionStatus (mimics a pre-Phase-3.3 snapshot)
  const oldSnapshot: SystemSnapshot = {
    name: 'Old-Format-Snapshot',
    isBaseline: false,
    createdAt: new Date().toISOString(),
    metadata: { hostname: 'box', platform: 'linux', release: '1', arch: 'x64', user: 'u', nodeVersion: 'v22' },
    sockets: [],
    services: [],
    firewall: { manager: 'none', active: false, rawSummary: '' },
    toolAvailability: [{ toolId: 'ss', installed: true, usable: true, version: 'ss22' }],
    clamavDatabase: { present: false, version: null },
    findings: []
    // no toolExecutionStatus — simulates old format
  };

  const id = historyStore.saveSnapshot(oldSnapshot);
  assert.ok(id > 0);

  const retrieved = historyStore.getSnapshot(id);
  assert.ok(retrieved, 'Must retrieve old-format snapshot without error');
  // toolAvailability must still be deserialized
  assert.ok(retrieved!.toolAvailability.length >= 1, 'toolAvailability must survive deserialization');
  // toolExecutionStatus may be absent or empty for old-format snapshots — must not throw
  assert.ok(
    retrieved!.toolExecutionStatus === undefined || Array.isArray(retrieved!.toolExecutionStatus),
    'toolExecutionStatus must be absent or an array, never throw'
  );
});

