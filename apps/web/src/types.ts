export type ToolCategory =
  | 'network'
  | 'system'
  | 'firewall'
  | 'logs'
  | 'audit'
  | 'antimalware'
  | 'packet-analysis'
  | 'utility';

export type ToolId =
  | 'calculator'
  | 'nmap-tcp'
  | 'nmap-service'
  | 'nmap-discovery'
  | 'ss'
  | 'systemctl'
  | 'ufw'
  | 'nftables'
  | 'journalctl'
  | 'lynis'
  | 'clamav'
  | 'auditd'
  | 'tshark'
  | 'rkhunter';

export interface ToolMetadata {
  id: ToolId;
  name: string;
  description: string;
  available: boolean;
  permissions: string[];
  approvalRequired: boolean;
  readOnly: boolean;
  inputSchema: Record<string, unknown>;
  timeoutMs: number;
  maxOutputBytes: number;
  category?: ToolCategory;
  installed?: boolean;
  usable?: boolean;
  version?: string | null;
  statusReason?: string | null;
  permissionLimited?: boolean;
}

export interface HealthResponse {
  status: 'ok' | 'degraded';
  version: string;
  uptimeSeconds: number;
  database: { status: 'ok' | 'unavailable' };
  ollama: { status: 'available' | 'unavailable' | 'not_checked'; modelAvailable: boolean | null };
  nmap: { status: 'available' | 'unavailable'; version: string | null };
}

export interface ToolExecutionResult {
  executionId: number | null;
  toolId: ToolId;
  status: 'success' | 'partial' | 'failed' | 'permission_error' | 'timeout' | 'cancelled' | 'unavailable' | 'not_run';
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  evidence: string[];
  findings: Array<{
    title: string;
    description: string;
    severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
    resource?: string | null;
    evidence: string;
  }>;
  warnings: string[];
  errors: string[];
  permissionLimitations: string[];
  summary: string;
  exitCode?: number | null;
  scope?: string | null;
}
