import type {
  ToolId,
  ToolCategory,
  ToolMetadata,
  ToolAvailability
} from './index.js';
import { executeCommand } from './executor.js';
import fs from 'node:fs';

export function hasClamavDatabase(): boolean {
  const candidateDirs = [
    '/var/lib/clamav',
    '/var/clamav',
    '/usr/local/share/clamav',
    '/usr/share/clamav',
    '/opt/clamav/share/clamav'
  ];
  for (const dir of candidateDirs) {
    try {
      if (fs.existsSync(dir)) {
        const files = fs.readdirSync(dir);
        if (files.some((f) => f.endsWith('.cvd') || f.endsWith('.cld'))) {
          return true;
        }
      }
    } catch {
      // Ignore filesystem permission or read errors
    }
  }
  return false;
}

export interface ToolDefinition {
  id: ToolId;
  name: string;
  category: ToolCategory;
  description: string;
  permissions: string[];
  approvalRequired: boolean;
  readOnly: boolean;
  timeoutMs: number;
  maxOutputBytes: number;
  inputSchema: Record<string, unknown>;
  checkAvailability: () => Promise<ToolAvailability>;
}

export const toolDefinitions: ToolDefinition[] = [
  {
    id: 'calculator',
    name: 'Calculator',
    category: 'utility',
    description: 'Evaluate finite arithmetic expressions safely without shell execution.',
    permissions: ['none'],
    approvalRequired: false,
    readOnly: true,
    timeoutMs: 1_000,
    maxOutputBytes: 2_000,
    inputSchema: {
      oneOf: [
        {
          type: 'object',
          properties: { a: { type: 'number' }, b: { type: 'number' } },
          required: ['a', 'b'],
          additionalProperties: false
        },
        {
          type: 'object',
          properties: { expression: { type: 'string', maxLength: 200 } },
          required: ['expression'],
          additionalProperties: false
        }
      ]
    },
    async checkAvailability(): Promise<ToolAvailability> {
      return {
        installed: true,
        available: true,
        usable: true,
        version: '1.0.0',
        statusReason: null,
        permissionLimited: false
      };
    }
  },
  {
    id: 'nmap-tcp',
    name: 'Nmap TCP scan',
    category: 'network',
    description: 'Scan the 20 most common TCP ports on localhost or one private IPv4 target.',
    permissions: ['user-level network access'],
    approvalRequired: true,
    readOnly: true,
    timeoutMs: 30_000,
    maxOutputBytes: 12_000,
    inputSchema: {
      type: 'object',
      properties: { target: { type: 'string' }, approved: { const: true } },
      required: ['target', 'approved'],
      additionalProperties: false
    },
    async checkAvailability(): Promise<ToolAvailability> {
      const res = await executeCommand('nmap', ['--version'], { timeoutMs: 3_000, maxBytes: 1_000 });
      if (res.unavailable) {
        return {
          installed: false,
          available: false,
          usable: false,
          version: null,
          statusReason: 'Nmap executable is not installed.',
          permissionLimited: false
        };
      }
      const versionLine = res.stdout.split('\n')[0]?.trim() ?? null;
      return {
        installed: true,
        available: res.ok,
        usable: res.ok,
        version: versionLine,
        statusReason: res.ok ? null : (res.stderr.trim() || 'Nmap version check failed.'),
        permissionLimited: false
      };
    }
  },
  {
    id: 'nmap-service',
    name: 'Nmap service detection',
    category: 'network',
    description: 'Detect services on 20 common TCP ports on localhost or one private IPv4 target.',
    permissions: ['user-level network access'],
    approvalRequired: true,
    readOnly: true,
    timeoutMs: 60_000,
    maxOutputBytes: 12_000,
    inputSchema: {
      type: 'object',
      properties: { target: { type: 'string' }, approved: { const: true } },
      required: ['target', 'approved'],
      additionalProperties: false
    },
    async checkAvailability(): Promise<ToolAvailability> {
      const res = await executeCommand('nmap', ['--version'], { timeoutMs: 3_000, maxBytes: 1_000 });
      if (res.unavailable) {
        return {
          installed: false,
          available: false,
          usable: false,
          version: null,
          statusReason: 'Nmap executable is not installed.',
          permissionLimited: false
        };
      }
      const versionLine = res.stdout.split('\n')[0]?.trim() ?? null;
      return {
        installed: true,
        available: res.ok,
        usable: res.ok,
        version: versionLine,
        statusReason: res.ok ? null : (res.stderr.trim() || 'Nmap version check failed.'),
        permissionLimited: false
      };
    }
  },
  {
    id: 'nmap-discovery',
    name: 'Local network discovery',
    category: 'network',
    description: 'Discover responding hosts on the dynamically detected local subnet after explicit authorization.',
    permissions: ['user-level network access'],
    approvalRequired: true,
    readOnly: true,
    timeoutMs: 60_000,
    maxOutputBytes: 12_000,
    inputSchema: {
      type: 'object',
      properties: { target: { type: 'string' }, approved: { const: true } },
      required: ['target', 'approved'],
      additionalProperties: false
    },
    async checkAvailability(): Promise<ToolAvailability> {
      const res = await executeCommand('nmap', ['--version'], { timeoutMs: 3_000, maxBytes: 1_000 });
      if (res.unavailable) {
        return {
          installed: false,
          available: false,
          usable: false,
          version: null,
          statusReason: 'Nmap executable is not installed.',
          permissionLimited: false
        };
      }
      const versionLine = res.stdout.split('\n')[0]?.trim() ?? null;
      return {
        installed: true,
        available: res.ok,
        usable: res.ok,
        version: versionLine,
        statusReason: res.ok ? null : (res.stderr.trim() || 'Nmap version check failed.'),
        permissionLimited: false
      };
    }
  },
  {
    id: 'ss',
    name: 'Socket statistics (ss)',
    category: 'network',
    description: 'Inspect listening TCP/UDP sockets and network connections.',
    permissions: ['read network sockets'],
    approvalRequired: false,
    readOnly: true,
    timeoutMs: 10_000,
    maxOutputBytes: 32_000,
    inputSchema: {
      type: 'object',
      properties: {
        listeningOnly: { type: 'boolean', default: true },
        tcpOnly: { type: 'boolean', default: false },
        udpOnly: { type: 'boolean', default: false },
        includeProcess: { type: 'boolean', default: false },
        approved: { type: 'boolean', default: false }
      },
      additionalProperties: false
    },
    async checkAvailability(): Promise<ToolAvailability> {
      const res = await executeCommand('ss', ['--version'], { timeoutMs: 3_000, maxBytes: 1_000 });
      if (res.unavailable) {
        return {
          installed: false,
          available: false,
          usable: false,
          version: null,
          statusReason: 'ss executable is not installed.',
          permissionLimited: false
        };
      }
      const versionLine = res.stdout.split('\n')[0]?.trim() ?? null;
      return {
        installed: true,
        available: res.ok,
        usable: res.ok,
        version: versionLine,
        statusReason: res.ok ? null : 'Failed to query socket status.',
        permissionLimited: false
      };
    }
  },
  {
    id: 'systemctl',
    name: 'Systemd service inspector (systemctl)',
    category: 'system',
    description: 'Inspect active, inactive, and failed systemd services in read-only mode.',
    permissions: ['read system service status'],
    approvalRequired: false,
    readOnly: true,
    timeoutMs: 15_000,
    maxOutputBytes: 32_000,
    inputSchema: {
      type: 'object',
      properties: {
        mode: { type: 'string', enum: ['list', 'failed', 'status'], default: 'list' },
        service: { type: 'string', maxLength: 128 },
        approved: { type: 'boolean', default: false }
      },
      additionalProperties: false
    },
    async checkAvailability(): Promise<ToolAvailability> {
      const res = await executeCommand('systemctl', ['--version'], { timeoutMs: 3_000, maxBytes: 1_000 });
      if (res.unavailable) {
        return {
          installed: false,
          available: false,
          usable: false,
          version: null,
          statusReason: 'systemctl is not installed or system does not run systemd.',
          permissionLimited: false
        };
      }
      const versionLine = res.stdout.split('\n')[0]?.trim() ?? null;
      return {
        installed: true,
        available: res.ok,
        usable: res.ok,
        version: versionLine,
        statusReason: res.ok ? null : 'systemctl command failed.',
        permissionLimited: false
      };
    }
  },
  {
    id: 'ufw',
    name: 'Uncomplicated Firewall (UFW)',
    category: 'firewall',
    description: 'Inspect firewall status and configured rules in read-only mode.',
    permissions: ['read firewall status'],
    approvalRequired: false,
    readOnly: true,
    timeoutMs: 10_000,
    maxOutputBytes: 16_000,
    inputSchema: {
      type: 'object',
      properties: {
        statusOnly: { type: 'boolean', default: true },
        approved: { type: 'boolean', default: false }
      },
      additionalProperties: false
    },
    async checkAvailability(): Promise<ToolAvailability> {
      const res = await executeCommand('ufw', ['--version'], { timeoutMs: 3_000, maxBytes: 1_000 });
      if (res.unavailable) {
        return {
          installed: false,
          available: false,
          usable: false,
          version: null,
          statusReason: 'UFW executable is not installed.',
          permissionLimited: false
        };
      }
      const versionLine = res.stdout.split('\n')[0]?.trim() ?? null;
      // Probe status to distinguish installed-inactive from active firewall
      const statusRes = await executeCommand('ufw', ['status'], { timeoutMs: 3_000, maxBytes: 1_000 });
      const statusOut = (statusRes.stdout + statusRes.stderr).toLowerCase();
      const isPerm = statusRes.permissionDenied || /need to be root|permission denied/i.test(statusOut);
      const isInactive = statusOut.includes('status: inactive') || statusOut.includes('inactive');
      const isActive = statusOut.includes('status: active');

      return {
        installed: true,
        available: res.ok,
        usable: isActive,
        version: versionLine,
        statusReason: isActive
          ? null
          : isInactive
            ? 'UFW is installed but inactive (not the active firewall).'
            : isPerm
              ? 'UFW is installed but querying status requires root privileges.'
              : 'UFW is installed but not operational.',
        permissionLimited: isPerm
      };
    }
  },
  {
    id: 'nftables',
    name: 'nftables firewall ruleset',
    category: 'firewall',
    description: 'Inspect nftables packet filtering rules, tables, and chains in read-only mode.',
    permissions: ['read firewall rules'],
    approvalRequired: false,
    readOnly: true,
    timeoutMs: 10_000,
    maxOutputBytes: 32_000,
    inputSchema: {
      type: 'object',
      properties: {
        approved: { type: 'boolean', default: false }
      },
      additionalProperties: false
    },
    async checkAvailability(): Promise<ToolAvailability> {
      const res = await executeCommand('nft', ['--version'], { timeoutMs: 3_000, maxBytes: 1_000 });
      if (res.unavailable) {
        return {
          installed: false,
          available: false,
          usable: false,
          version: null,
          statusReason: 'nftables executable (nft) is not installed.',
          permissionLimited: false
        };
      }
      const versionLine = res.stdout.split('\n')[0]?.trim() ?? null;
      const probe = await executeCommand('nft', ['list', 'tables'], { timeoutMs: 2_000, maxBytes: 1_000 });
      const permLimited = probe.permissionDenied || /permission denied|operation not permitted/i.test(probe.stderr);
      return {
        installed: true,
        available: res.ok,
        usable: res.ok && !permLimited,
        version: versionLine,
        statusReason: permLimited
          ? 'Reading nftables rulesets requires root or CAP_NET_ADMIN.'
          : (res.ok ? null : 'nftables check failed.'),
        permissionLimited: permLimited
      };
    }
  },
  {
    id: 'journalctl',
    name: 'System log inspection (journalctl)',
    category: 'logs',
    description: 'Inspect bounded system and service logs with filtering by priority and time.',
    permissions: ['read system logs'],
    approvalRequired: false,
    readOnly: true,
    timeoutMs: 15_000,
    maxOutputBytes: 32_000,
    inputSchema: {
      type: 'object',
      properties: {
        service: { type: 'string', maxLength: 128 },
        lines: { type: 'number', minimum: 1, maximum: 500, default: 50 },
        priority: { type: 'string', maxLength: 32 },
        since: { type: 'string', maxLength: 64 },
        approved: { type: 'boolean', default: false }
      },
      additionalProperties: false
    },
    async checkAvailability(): Promise<ToolAvailability> {
      const res = await executeCommand('journalctl', ['--version'], { timeoutMs: 3_000, maxBytes: 1_000 });
      if (res.unavailable) {
        return {
          installed: false,
          available: false,
          usable: false,
          version: null,
          statusReason: 'journalctl executable is not installed.',
          permissionLimited: false
        };
      }
      const versionLine = res.stdout.split('\n')[0]?.trim() ?? null;
      const testRead = await executeCommand('journalctl', ['-n', '1', '--no-pager'], { timeoutMs: 2_000, maxBytes: 1_000 });
      const limited = testRead.permissionDenied || /not seeing messages from other users/i.test(testRead.stderr);
      return {
        installed: true,
        available: res.ok,
        usable: res.ok,
        version: versionLine,
        statusReason: limited ? 'Unprivileged user has filtered access to journal logs.' : null,
        permissionLimited: limited
      };
    }
  },
  {
    id: 'lynis',
    name: 'Lynis security auditing',
    category: 'audit',
    description: 'Run approved Lynis security and hardening audits to extract suggestions and warnings.',
    permissions: ['security audit execution'],
    approvalRequired: true,
    readOnly: true,
    timeoutMs: 120_000,
    maxOutputBytes: 32_000,
    inputSchema: {
      type: 'object',
      properties: {
        auditMode: { type: 'string', enum: ['system', 'quick'], default: 'system' },
        approved: { const: true }
      },
      required: ['approved'],
      additionalProperties: false
    },
    async checkAvailability(): Promise<ToolAvailability> {
      const res = await executeCommand('lynis', ['--version'], { timeoutMs: 4_000, maxBytes: 4_000 });
      if (res.unavailable) {
        return {
          installed: false,
          available: false,
          usable: false,
          version: null,
          statusReason: 'Lynis executable is not installed.',
          permissionLimited: false
        };
      }
      const match = /\b(\d+\.\d+(?:\.\d+)?)\b/.exec(res.stdout);
      const version = match ? `Lynis ${match[1]}` : (res.stdout.trim().split('\n')[0] ?? 'Installed');
      const isPermLimited = res.permissionDenied || /security check failed|change ownership/i.test(res.stdout) || /security check failed|change ownership/i.test(res.stderr);
      return {
        installed: true,
        available: true,
        usable: !isPermLimited,
        version,
        statusReason: isPermLimited
          ? 'Lynis requires root or proper file ownership to run audit checks.'
          : null,
        permissionLimited: isPermLimited
      };
    }
  },
  {
    id: 'clamav',
    name: 'ClamAV malware scanner',
    category: 'antimalware',
    description: 'Scan explicitly approved directories and files for known malware signatures.',
    permissions: ['file read access'],
    approvalRequired: true,
    readOnly: true,
    timeoutMs: 3_600_000,
    maxOutputBytes: 32_000,
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', maxLength: 512 },
        approved: { const: true },
        recursive: { type: 'boolean' },
        timeoutMs: { type: 'integer', minimum: 1000, maximum: 5_400_000 }
      },
      required: ['approved'],
      additionalProperties: false
    },
    async checkAvailability(): Promise<ToolAvailability> {
      const res = await executeCommand('clamscan', ['--version'], { timeoutMs: 4_000, maxBytes: 2_000 });
      if (res.unavailable) {
        return {
          installed: false,
          available: false,
          usable: false,
          version: null,
          statusReason: 'ClamAV (clamscan) is not installed.',
          permissionLimited: false
        };
      }
      const versionLine = res.stdout.split('\n')[0]?.trim() ?? null;
      const dbPresent = hasClamavDatabase();
      const dbMissingOutput = /no (?:supported )?virus database (?:files )?found/i.test(res.stderr) || /no (?:supported )?virus database (?:files )?found/i.test(res.stdout);
      const isUsable = dbPresent && !dbMissingOutput;
      return {
        installed: true,
        available: res.ok || Boolean(versionLine),
        usable: isUsable,
        version: versionLine,
        statusReason: !isUsable
          ? 'ClamAV signature database is missing (no .cvd/.cld files in /var/lib/clamav). Run freshclam to download signatures.'
          : null,
        permissionLimited: false
      };
    }
  },
  {
    id: 'auditd',
    name: 'Linux audit system (auditd / auditctl)',
    category: 'audit',
    description: 'Inspect Linux audit subsystem status and query audit records.',
    permissions: ['read kernel audit logs'],
    approvalRequired: false,
    readOnly: true,
    timeoutMs: 10_000,
    maxOutputBytes: 32_000,
    inputSchema: {
      type: 'object',
      properties: {
        lines: { type: 'number', minimum: 1, maximum: 500, default: 50 },
        scope: { type: 'string', enum: ['kernel', 'service', 'full'], default: 'kernel' },
        approved: { type: 'boolean', default: false }
      },
      additionalProperties: false
    },
    async checkAvailability(): Promise<ToolAvailability> {
      const res = await executeCommand('auditctl', ['-v'], { timeoutMs: 3_000, maxBytes: 1_000 });
      if (res.unavailable) {
        return {
          installed: false,
          available: false,
          usable: false,
          version: null,
          statusReason: 'auditctl is not installed.',
          permissionLimited: false
        };
      }
      const isRootRequired = /must be root/i.test(res.stdout) || /must be root/i.test(res.stderr) || res.permissionDenied;
      const versionLine = res.stdout.split('\n')[0]?.trim() ?? null;
      return {
        installed: true,
        available: true,
        usable: !isRootRequired,
        version: isRootRequired ? 'auditctl (unprivileged)' : versionLine,
        statusReason: isRootRequired ? 'auditctl requires root privileges to query kernel audit system.' : null,
        permissionLimited: isRootRequired
      };
    }
  },
  {
    id: 'tshark',
    name: 'Network protocol analyzer (tshark)',
    category: 'packet-analysis',
    description: 'Inspect network capture files and summarize protocols safely with bounded output.',
    permissions: ['packet capture / file read'],
    approvalRequired: true,
    readOnly: true,
    timeoutMs: 360_000,
    maxOutputBytes: 32_000,
    inputSchema: {
      type: 'object',
      properties: {
        captureFile: { type: 'string', maxLength: 512 },
        durationSeconds: { type: 'number', minimum: 1, maximum: 300, default: 60 },
        interface: { type: 'string', maxLength: 64 },
        mode: { type: 'string', enum: ['offline', 'live'] },
        outputPath: { type: 'string', maxLength: 512 },
        approved: { type: 'boolean' }
      },
      additionalProperties: false
    },
    async checkAvailability(): Promise<ToolAvailability> {
      const res = await executeCommand('tshark', ['--version'], { timeoutMs: 3_000, maxBytes: 4_000 });
      if (res.unavailable) {
        return {
          installed: false,
          available: false,
          usable: false,
          version: null,
          statusReason: 'tshark executable is not installed.',
          permissionLimited: false
        };
      }
      const versionLine = res.stdout.split('\n')[0]?.trim() ?? null;
      return {
        installed: true,
        available: res.ok || Boolean(versionLine),
        usable: res.ok || Boolean(versionLine),
        version: versionLine,
        statusReason: null,
        permissionLimited: false
      };
    }
  },
  {
    id: 'rkhunter',
    name: 'Rootkit Hunter (rkhunter)',
    category: 'antimalware',
    description: 'Inspect system for known rootkit indicators and anomalous file modifications.',
    permissions: ['rootkit detection check'],
    approvalRequired: true,
    readOnly: true,
    timeoutMs: 60_000,
    maxOutputBytes: 32_000,
    inputSchema: {
      type: 'object',
      properties: {
        checkMode: { type: 'string', enum: ['check', 'quick'], default: 'quick' },
        approved: { const: true }
      },
      required: ['approved'],
      additionalProperties: false
    },
    async checkAvailability(): Promise<ToolAvailability> {
      const res = await executeCommand('rkhunter', ['--version'], { timeoutMs: 3_000, maxBytes: 1_000 });
      if (res.unavailable) {
        return {
          installed: false,
          available: false,
          usable: false,
          version: null,
          statusReason: 'rkhunter executable is not installed.',
          permissionLimited: false
        };
      }
      const versionLine = res.stdout.split('\n')[0]?.trim() ?? null;
      return {
        installed: true,
        available: res.ok || Boolean(versionLine),
        usable: res.ok || Boolean(versionLine),
        version: versionLine,
        statusReason: null,
        permissionLimited: false
      };
    }
  }
];

export class ToolRegistry {
  private readonly tools = new Map<ToolId, ToolDefinition>();

  constructor() {
    for (const tool of toolDefinitions) {
      this.tools.set(tool.id, tool);
    }
  }

  get(id: ToolId): ToolDefinition | undefined {
    return this.tools.get(id);
  }

  has(id: string): id is ToolId {
    return this.tools.has(id as ToolId);
  }

  getAll(): ToolDefinition[] {
    return Array.from(this.tools.values());
  }

  async getMetadata(id: ToolId): Promise<ToolMetadata | null> {
    const tool = this.tools.get(id);
    if (!tool) return null;
    const availability = await tool.checkAvailability();
    return {
      id: tool.id,
      name: tool.name,
      description: tool.description,
      available: availability.available,
      permissions: tool.permissions,
      approvalRequired: tool.approvalRequired,
      readOnly: tool.readOnly,
      inputSchema: tool.inputSchema,
      timeoutMs: tool.timeoutMs,
      maxOutputBytes: tool.maxOutputBytes,
      category: tool.category,
      installed: availability.installed,
      usable: availability.usable,
      version: availability.version,
      statusReason: availability.statusReason,
      permissionLimited: availability.permissionLimited
    };
  }

  async getAllMetadata(): Promise<ToolMetadata[]> {
    return Promise.all(this.getAll().map((t) => this.getMetadata(t.id) as Promise<ToolMetadata>));
  }
}

export const registry = new ToolRegistry();
