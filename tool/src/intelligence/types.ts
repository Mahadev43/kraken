import type { ToolId } from '@kraken/shared';
import type { ToolRunOutput, SocketRecord } from '../tools/runners.js';

export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type FindingConfidence = 'confirmed' | 'high' | 'medium' | 'low';
export type FindingCategory =
  | 'network'
  | 'service'
  | 'firewall'
  | 'malware'
  | 'audit'
  | 'rootkit'
  | 'system';

export interface SecurityFinding {
  id: string;
  title: string;
  description: string;
  severity: FindingSeverity;
  severityRationale: string;
  category: FindingCategory;
  evidence: string[];
  sourceTool: ToolId;
  detectedAt: string;
  confidence: FindingConfidence;
  recommendedAction: string;
  correlated?: boolean | undefined;
  metadata?: Record<string, unknown> | undefined;
}

export type ScoreStatus = 'evaluated' | 'insufficient_evidence' | 'unverified';
export type ScoreGrade = 'A' | 'B' | 'C' | 'D' | 'F' | 'UNKNOWN';

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  total: number;
}

export interface SecurityScoreResult {
  score: number | null;
  grade: ScoreGrade;
  status: ScoreStatus;
  reason: string;
  findingsCount: SeverityCounts;
  evaluatedTools: ToolId[];
  missingKeyTools: string[];
  disclaimer: string;
}

export interface ServiceSnapshot {
  name: string;
  loadState: string;
  activeState: string;
  subState: string;
  description?: string | undefined;
}

export interface FirewallSnapshot {
  manager: 'firewalld' | 'ufw' | 'nftables' | 'none';
  active: boolean;
  statusKnown?: boolean | undefined;
  policyKnown?: boolean | undefined;
  activeZones?: string[] | undefined;
  openPorts?: string[] | undefined;
  openServices?: string[] | undefined;
  rawSummary: string;
}

export interface ToolAvailabilitySnapshot {
  toolId: ToolId;
  installed: boolean;
  usable: boolean;
  version: string | null;
}

export interface ToolExecutionSummary {
  toolId: ToolId;
  status: 'success' | 'partial' | 'failed' | 'permission_error' | 'timeout' | 'cancelled' | 'unavailable' | 'not_run';
  summary: string;
  durationMs: number;
  errors?: string[] | undefined;
  warnings?: string[] | undefined;
}

export interface SystemSnapshot {
  id?: number | undefined;
  name: string;
  isBaseline: boolean;
  createdAt: string;
  metadata: {
    hostname: string;
    platform: string;
    release: string;
    arch: string;
    user: string;
    nodeVersion: string;
  };
  sockets: SocketRecord[];
  services: ServiceSnapshot[];
  firewall: FirewallSnapshot;
  toolAvailability: ToolAvailabilitySnapshot[];
  toolExecutionStatus?: ToolExecutionSummary[] | undefined;
  clamavDatabase: {
    present: boolean;
    version: string | null;
  };
  findings: SecurityFinding[];
}

export interface SnapshotSummary {
  id: number;
  name: string;
  isBaseline: boolean;
  createdAt: string;
  socketsCount: number;
  servicesCount: number;
  firewallActive: boolean;
  findingsCount: number;
}

export interface PortChange {
  protocol: string;
  port: number;
  binding: string;
  process?: string | undefined;
}

export interface ServiceChange {
  name: string;
  oldState?: string | undefined;
  newState?: string | undefined;
  changeType: 'added' | 'removed' | 'state_changed';
}

export interface FirewallChange {
  category: string;
  description: string;
}

export interface SnapshotComparison {
  baselineName: string;
  currentName: string;
  baselineDate: string;
  currentDate: string;
  newListeningPorts: PortChange[];
  removedListeningPorts: PortChange[];
  serviceChanges: ServiceChange[];
  firewallChanges: FirewallChange[];
  newFindings: SecurityFinding[];
  resolvedFindings: SecurityFinding[];
  unchangedFindings: SecurityFinding[];
  observedChangesCount: number;
  confirmedRiskChangesCount: number;
  summary: string;
}

export interface ReportExportOptions {
  format: 'json' | 'md' | 'markdown' | 'html';
  outputPath?: string | undefined;
  includeBaselineDiff?: boolean | undefined;
}
