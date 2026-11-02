import os from 'node:os';
import { registry, hasClamavDatabase, type ToolMetadata } from '@kraken/shared';
import {
  runSs,
  runSystemctl,
  runFirewall,
  type ExecutionContext,
  type SocketRecord,
  type ToolRunOutput
} from '../tools/runners.js';
import type {
  SystemSnapshot,
  SnapshotComparison,
  PortChange,
  ServiceChange,
  FirewallChange,
  SecurityFinding,
  ToolExecutionSummary
} from './types.js';
import { correlationEngine } from './correlation.js';

export async function captureCurrentSnapshot(
  options: { name?: string; isBaseline?: boolean } = {},
  ctx: ExecutionContext = {}
): Promise<SystemSnapshot> {
  const name = options.name?.trim() || (options.isBaseline ? 'Baseline Snapshot' : `Snapshot ${new Date().toISOString()}`);
  const isBaseline = Boolean(options.isBaseline);
  const createdAt = new Date().toISOString();

  // 1. System Metadata
  const metadata = {
    hostname: os.hostname(),
    platform: os.platform(),
    release: os.release(),
    arch: os.arch(),
    user: os.userInfo().username,
    nodeVersion: process.version
  };

  // 2. Execute inspection tools safely in parallel
  const [ssRes, svcRes, fwRes, allMetadata] = await Promise.all([
    runSs({ listeningOnly: true }, ctx).catch((err): ToolRunOutput => ({
      toolId: 'ss',
      status: 'failed',
      summary: `Failed to inspect sockets: ${err.message}`,
      output: '',
      durationMs: 0,
      evidence: [],
      warnings: [],
      errors: [err.message],
      permissionLimited: false
    })),
    runSystemctl({ mode: 'list' }, ctx).catch((err): ToolRunOutput => ({
      toolId: 'systemctl',
      status: 'failed',
      summary: `Failed to list services: ${err.message}`,
      output: '',
      durationMs: 0,
      evidence: [],
      warnings: [],
      errors: [err.message],
      permissionLimited: false
    })),
    runFirewall({}, ctx).catch((err): ToolRunOutput => ({
      toolId: 'ufw',
      status: 'failed',
      summary: `Failed to inspect firewall: ${err.message}`,
      output: '',
      durationMs: 0,
      evidence: [],
      warnings: [],
      errors: [err.message],
      permissionLimited: false
    })),
    registry.getAllMetadata().catch(() => [] as ToolMetadata[])
  ]);

  // 3. Correlate outputs into structured context and findings
  const { findings, context } = correlationEngine.correlate([ssRes, svcRes, fwRes]);

  // 4. Actual execution statuses of inspection checks
  const toolExecutionStatus: ToolExecutionSummary[] = [
    {
      toolId: ssRes.toolId,
      status: ssRes.status,
      summary: ssRes.summary,
      durationMs: ssRes.durationMs,
      errors: ssRes.errors.length > 0 ? ssRes.errors : undefined,
      warnings: ssRes.warnings.length > 0 ? ssRes.warnings : undefined
    },
    {
      toolId: svcRes.toolId,
      status: svcRes.status,
      summary: svcRes.summary,
      durationMs: svcRes.durationMs,
      errors: svcRes.errors.length > 0 ? svcRes.errors : undefined,
      warnings: svcRes.warnings.length > 0 ? svcRes.warnings : undefined
    },
    {
      toolId: fwRes.toolId,
      status: fwRes.status,
      summary: fwRes.summary,
      durationMs: fwRes.durationMs,
      errors: fwRes.errors.length > 0 ? fwRes.errors : undefined,
      warnings: fwRes.warnings.length > 0 ? fwRes.warnings : undefined
    }
  ];

  // 5. Tool availability snapshot
  const toolAvailability = allMetadata.map((m) => ({
    toolId: m.id,
    installed: Boolean(m.installed),
    usable: Boolean(m.usable),
    version: m.version ?? null
  }));

  // 6. ClamAV database status
  const clamavPresent = hasClamavDatabase();
  const clamavMetadata = allMetadata.find((m) => m.id === 'clamav');

  return {
    name,
    isBaseline,
    createdAt,
    metadata,
    sockets: context.sockets,
    services: context.services,
    firewall: context.firewall,
    toolAvailability,
    toolExecutionStatus,
    clamavDatabase: {
      present: clamavPresent,
      version: clamavMetadata?.version ?? null
    },
    findings
  };
}

export function compareSnapshots(
  base: SystemSnapshot,
  current: SystemSnapshot
): SnapshotComparison {
  const newListeningPorts: PortChange[] = [];
  const removedListeningPorts: PortChange[] = [];

  // Compare Listening Ports (protocol + port + binding)
  const basePortMap = new Map<string, SocketRecord>();
  for (const s of base.sockets) {
    basePortMap.set(`${s.netid}:${s.local.port}:${s.local.address}`, s);
  }

  const currentPortMap = new Map<string, SocketRecord>();
  for (const s of current.sockets) {
    currentPortMap.set(`${s.netid}:${s.local.port}:${s.local.address}`, s);
  }

  for (const [key, s] of currentPortMap.entries()) {
    if (!basePortMap.has(key)) {
      newListeningPorts.push({
        protocol: s.netid,
        port: s.local.port ?? 0,
        binding: s.local.scope,
        process: s.peer || undefined
      });
    }
  }

  for (const [key, s] of basePortMap.entries()) {
    if (!currentPortMap.has(key)) {
      removedListeningPorts.push({
        protocol: s.netid,
        port: s.local.port ?? 0,
        binding: s.local.scope,
        process: s.peer || undefined
      });
    }
  }

  // Compare Services
  const serviceChanges: ServiceChange[] = [];
  const baseSvcMap = new Map<string, string>();
  for (const svc of base.services) {
    baseSvcMap.set(svc.name, `${svc.activeState}/${svc.subState}`);
  }

  const currentSvcMap = new Map<string, string>();
  for (const svc of current.services) {
    currentSvcMap.set(svc.name, `${svc.activeState}/${svc.subState}`);
    if (!baseSvcMap.has(svc.name)) {
      serviceChanges.push({
        name: svc.name,
        newState: `${svc.activeState}/${svc.subState}`,
        changeType: 'added'
      });
    } else if (baseSvcMap.get(svc.name) !== `${svc.activeState}/${svc.subState}`) {
      serviceChanges.push({
        name: svc.name,
        oldState: baseSvcMap.get(svc.name) ?? undefined,
        newState: `${svc.activeState}/${svc.subState}`,
        changeType: 'state_changed'
      });
    }
  }

  for (const [name, state] of baseSvcMap.entries()) {
    if (!currentSvcMap.has(name)) {
      serviceChanges.push({
        name,
        oldState: state,
        changeType: 'removed'
      });
    }
  }

  // Compare Firewall
  const firewallChanges: FirewallChange[] = [];
  if (base.firewall.active !== current.firewall.active) {
    firewallChanges.push({
      category: 'status',
      description: `Firewall active status changed from ${base.firewall.active ? 'ACTIVE' : 'INACTIVE'} to ${current.firewall.active ? 'ACTIVE' : 'INACTIVE'}`
    });
  }

  if (base.firewall.manager !== current.firewall.manager) {
    firewallChanges.push({
      category: 'manager',
      description: `Firewall management backend changed from ${base.firewall.manager} to ${current.firewall.manager}`
    });
  }

  const basePorts = new Set(base.firewall.openPorts ?? []);
  const currentPorts = new Set(current.firewall.openPorts ?? []);
  for (const p of currentPorts) {
    if (!basePorts.has(p)) {
      firewallChanges.push({
        category: 'ports',
        description: `New open firewall port allowed: ${p}`
      });
    }
  }
  for (const p of basePorts) {
    if (!currentPorts.has(p)) {
      firewallChanges.push({
        category: 'ports',
        description: `Previously allowed firewall port closed: ${p}`
      });
    }
  }

  // Compare Findings
  const newFindings: SecurityFinding[] = [];
  const resolvedFindings: SecurityFinding[] = [];
  const unchangedFindings: SecurityFinding[] = [];

  const baseFindingTitles = new Map<string, SecurityFinding>();
  for (const f of base.findings) {
    baseFindingTitles.set(f.title, f);
  }

  const currentFindingTitles = new Map<string, SecurityFinding>();
  for (const f of current.findings) {
    currentFindingTitles.set(f.title, f);
    if (!baseFindingTitles.has(f.title)) {
      newFindings.push(f);
    } else {
      unchangedFindings.push(f);
    }
  }

  for (const [title, f] of baseFindingTitles.entries()) {
    if (!currentFindingTitles.has(title)) {
      resolvedFindings.push(f);
    }
  }

  // Distinguish observed configuration changes from confirmed security problems
  const observedChangesCount =
    newListeningPorts.length +
    removedListeningPorts.length +
    serviceChanges.length +
    firewallChanges.length;

  const confirmedRiskChangesCount =
    newFindings.filter((f) => f.severity === 'critical' || f.severity === 'high').length +
    newListeningPorts.filter((p) => p.binding === 'wildcard' && !current.firewall.active).length;

  let summary = `Comparison of "${base.name}" (${base.createdAt.slice(0, 10)}) vs "${current.name}" (${current.createdAt.slice(0, 10)}): `;
  if (observedChangesCount === 0 && newFindings.length === 0 && resolvedFindings.length === 0) {
    summary += 'No configuration differences or finding changes detected.';
  } else {
    summary += `${observedChangesCount} observed configuration change(s) detected (${newListeningPorts.length} new port(s), ${serviceChanges.length} service change(s), ${firewallChanges.length} firewall delta(s)). `;
    if (newFindings.length > 0) {
      summary += `${newFindings.length} NEW finding(s) detected. `;
    }
    if (resolvedFindings.length > 0) {
      summary += `${resolvedFindings.length} finding(s) RESOLVED. `;
    }
    if (confirmedRiskChangesCount > 0) {
      summary += `Alert: ${confirmedRiskChangesCount} confirmed security risk change(s) require review.`;
    }
  }

  return {
    baselineName: base.name,
    currentName: current.name,
    baselineDate: base.createdAt,
    currentDate: current.createdAt,
    newListeningPorts,
    removedListeningPorts,
    serviceChanges,
    firewallChanges,
    newFindings,
    resolvedFindings,
    unchangedFindings,
    observedChangesCount,
    confirmedRiskChangesCount,
    summary
  };
}
