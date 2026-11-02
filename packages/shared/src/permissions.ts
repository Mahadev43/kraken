import { executeCommand, type CommandOptions, type CommandResult } from './executor.js';
import type { ToolId } from './index.js';

export type RequiredPrivilege =
  | 'root'
  | 'cap_net_admin'
  | 'cap_audit_control'
  | 'wireshark_group'
  | 'none';

export interface PermissionRequirement {
  toolId: ToolId;
  operation: string;
  executable: string;
  requiredPrivilege: RequiredPrivilege;
  requiredCapability: string;
  reason: string;
  canRunUnprivileged: boolean;
  unprivilegedAlternative?: string;
}

export interface PermissionPreflightResult {
  sufficient: boolean;
  toolId: ToolId;
  operation: string;
  executable: string;
  requiredPrivilege: RequiredPrivilege;
  requiredCapability: string;
  reason: string;
  canRunUnprivileged: boolean;
  unprivilegedAlternative?: string;
  status: 'sufficient' | 'permission_required' | 'unprivileged_fallback';
  explanation: string;
}

export const PERMISSION_REQUIREMENTS: Record<string, PermissionRequirement> = {
  'nftables:list': {
    toolId: 'nftables',
    operation: 'Inspect kernel nftables ruleset',
    executable: 'nft',
    requiredPrivilege: 'cap_net_admin',
    requiredCapability: 'CAP_NET_ADMIN or root superuser',
    reason: 'Listing kernel packet-filtering tables and chains requires netlink access granted only to root or processes with CAP_NET_ADMIN.',
    canRunUnprivileged: false
  },
  // Kernel audit status is a privileged operation: the netlink audit socket is only readable with
  // CAP_AUDIT_CONTROL / root. It is NOT runnable unprivileged. The unprivileged service-state check
  // is a separate, distinct operation ('auditd:service-status') and must never be reported as a
  // substitute for verifying the kernel audit subsystem.
  'auditd:status': {
    toolId: 'auditd',
    operation: 'Query Linux kernel audit subsystem status (auditctl)',
    executable: 'auditctl',
    requiredPrivilege: 'cap_audit_control',
    requiredCapability: 'CAP_AUDIT_CONTROL or root superuser',
    reason: 'Interrogating the kernel netlink audit socket for subsystem status and active rule counts requires CAP_AUDIT_CONTROL.',
    canRunUnprivileged: false,
    unprivilegedAlternative: 'The auditd systemd service state can be inspected separately without privileges (systemctl is-active auditd), but it does not verify the kernel audit subsystem.'
  },
  'auditd:service-status': {
    toolId: 'auditd',
    operation: 'Inspect auditd systemd service state',
    executable: 'systemctl',
    requiredPrivilege: 'none',
    requiredCapability: 'Standard user privileges',
    reason: 'Reading the systemd active state of a unit is permitted for unprivileged users.',
    canRunUnprivileged: true
  },
  'rkhunter:check': {
    toolId: 'rkhunter',
    operation: 'Run Rootkit Hunter rootkit and file integrity scan',
    executable: 'rkhunter',
    requiredPrivilege: 'root',
    requiredCapability: 'Root superuser',
    reason: 'Inspecting raw block devices, kernel module symbols, privileged process memory, and protected system binaries requires full root privileges.',
    canRunUnprivileged: false
  },
  'ufw:status': {
    toolId: 'ufw',
    operation: 'Query detailed UFW firewall status and rule verbose list',
    executable: 'ufw',
    requiredPrivilege: 'root',
    requiredCapability: 'Root superuser',
    reason: 'UFW requires root privileges to read and parse the active iptables/nftables backend firewall state.',
    canRunUnprivileged: false,
    unprivilegedAlternative: 'Check basic service availability or firewall status via firewalld/systemctl without elevation.'
  },
  'tshark:live-capture': {
    toolId: 'tshark',
    operation: 'Capture live network packets from interface',
    executable: 'tshark',
    requiredPrivilege: 'wireshark_group',
    requiredCapability: 'CAP_NET_RAW / CAP_NET_ADMIN, membership in "wireshark" group, or root superuser',
    reason: 'Opening a network interface in promiscuous/raw capture mode requires raw socket capabilities (dumpcap capability or wireshark group).',
    canRunUnprivileged: false,
    unprivilegedAlternative: 'Offline analysis of existing PCAP capture files does not require elevated privileges.'
  },
  'lynis:privileged-audit': {
    toolId: 'lynis',
    operation: 'Full privileged Lynis security and kernel audit',
    executable: 'lynis',
    requiredPrivilege: 'root',
    requiredCapability: 'Root superuser',
    reason: 'Deep kernel configuration, /root permissions, protected daemon files, and authentication databases require root access for complete inspection.',
    canRunUnprivileged: true,
    unprivilegedAlternative: 'Lynis non-privileged audit mode performs extensive system checks without root; tests requiring root are skipped.'
  }
};

/**
 * Checks whether the current operating system user has root privileges.
 */
export function isRunningAsRoot(): boolean {
  if (typeof process.getuid === 'function') {
    return process.getuid() === 0;
  }
  return false;
}

/**
 * Evaluates whether permissions are sufficient for an operation before execution.
 * Distinguishes permission errors from missing tools and returns structured preflight info.
 */
export function checkPermissionPreflight(
  toolId: ToolId,
  operationKey?: string,
  _args?: Record<string, unknown>
): PermissionPreflightResult {
  const opKey = operationKey ?? `${toolId}:default`;
  const req = PERMISSION_REQUIREMENTS[opKey] ?? {
    toolId,
    operation: `Execute ${toolId}`,
    executable: toolId,
    requiredPrivilege: 'none' as RequiredPrivilege,
    requiredCapability: 'Standard user privileges',
    reason: 'Standard read-only operation.',
    canRunUnprivileged: true
  };

  const isRoot = isRunningAsRoot();

  // If running as root, permissions are always sufficient
  if (isRoot || req.requiredPrivilege === 'none') {
    return {
      sufficient: true,
      toolId: req.toolId,
      operation: req.operation,
      executable: req.executable,
      requiredPrivilege: req.requiredPrivilege,
      requiredCapability: req.requiredCapability,
      reason: req.reason,
      canRunUnprivileged: req.canRunUnprivileged,
      unprivilegedAlternative: req.unprivilegedAlternative,
      status: 'sufficient',
      explanation: `User has sufficient privileges to run ${req.operation}.`
    };
  }

  // Non-root: check if an unprivileged alternative exists
  if (req.canRunUnprivileged) {
    return {
      sufficient: false,
      toolId: req.toolId,
      operation: req.operation,
      executable: req.executable,
      requiredPrivilege: req.requiredPrivilege,
      requiredCapability: req.requiredCapability,
      reason: req.reason,
      canRunUnprivileged: true,
      unprivilegedAlternative: req.unprivilegedAlternative,
      status: 'unprivileged_fallback',
      explanation: `Elevated privileges (${req.requiredCapability}) are required for full operation, but a non-privileged alternative is available: ${req.unprivilegedAlternative}`
    };
  }

  // Purely privileged operation: root / capability required
  return {
    sufficient: false,
    toolId: req.toolId,
    operation: req.operation,
    executable: req.executable,
    requiredPrivilege: req.requiredPrivilege,
    requiredCapability: req.requiredCapability,
    reason: req.reason,
    canRunUnprivileged: false,
    unprivilegedAlternative: req.unprivilegedAlternative,
    status: 'permission_required',
    explanation: `${req.operation} requires elevated privileges (${req.requiredCapability}). Reason: ${req.reason}`
  };
}

/**
 * Narrowly scoped list of allowed privileged operation keys.
 * Absolutely NO general-purpose command execution is permitted.
 */
export type PrivilegedOperationKey =
  | 'nftables:list'
  | 'auditd:status'
  | 'rkhunter:check'
  | 'ufw:status'
  | 'tshark:live-capture'
  | 'lynis:audit';

export interface PrivilegedExecutionOptions extends CommandOptions {
  /** If user provided explicit authorization to elevate for this specific operation */
  authorized?: boolean;
  /** Custom privileged executor for testing or custom environments */
  privilegedExecutor?: (
    executable: string,
    args: string[],
    options: CommandOptions
  ) => Promise<CommandResult>;
}

const SAFE_IFACE_REGEX = /^[a-zA-Z0-9_\-\.:]{1,32}$/;
const SAFE_PATH_REGEX = /^\/[a-zA-Z0-9_\-\.\/]{1,256}$/;

/**
 * Narrowly scoped privileged helper.
 * Strictly verifies the operation against a registered allowlist and validates arguments.
 * NEVER executes AI-generated shell commands or unvalidated binaries.
 */
export async function executePrivilegedOperation(
  operationKey: PrivilegedOperationKey,
  validatedParams: Record<string, string | number> = {},
  options: PrivilegedExecutionOptions = {}
): Promise<CommandResult> {
  // 1. Verify authorization
  if (!options.authorized && !isRunningAsRoot()) {
    const preflight = checkPermissionPreflight(
      PERMISSION_REQUIREMENTS[operationKey]?.toolId ?? 'nftables',
      operationKey
    );
    return {
      ok: false,
      code: 1,
      stdout: '',
      stderr: `Permission denied: ${preflight.explanation} Explicit authorization required.`,
      durationMs: 0,
      timedOut: false,
      overflow: false,
      unavailable: false,
      permissionDenied: true
    };
  }

  // 2. Strict parameter mapping & validation per registered operation
  let executable: string;
  let cmdArgs: string[];

  switch (operationKey) {
    case 'nftables:list': {
      executable = 'nft';
      cmdArgs = ['list', 'ruleset'];
      break;
    }
    case 'auditd:status': {
      executable = 'auditctl';
      cmdArgs = ['-s'];
      break;
    }
    case 'rkhunter:check': {
      executable = 'rkhunter';
      // Strictly read-only flags: never --propupd, never modifying system
      cmdArgs = ['--check', '--sk', '--nocolors', '--rwo'];
      break;
    }
    case 'ufw:status': {
      executable = 'ufw';
      cmdArgs = ['status', 'verbose'];
      break;
    }
    case 'tshark:live-capture': {
      executable = 'tshark';
      const iface = String(validatedParams.interface ?? '');
      if (!SAFE_IFACE_REGEX.test(iface)) {
        throw new Error(`Invalid interface parameter for privileged capture: "${iface}"`);
      }
      const durationSec = Math.max(1, Math.min(300, Number(validatedParams.durationSeconds ?? 60)));
      const outputPath = String(validatedParams.outputPath ?? '');
      if (!SAFE_PATH_REGEX.test(outputPath) || outputPath.includes('..')) {
        throw new Error(`Invalid output path parameter for privileged capture: "${outputPath}"`);
      }
      cmdArgs = ['-i', iface, '-a', `duration:${durationSec}`, '-w', outputPath, '-q'];
      break;
    }
    case 'lynis:audit': {
      executable = 'lynis';
      cmdArgs = ['audit', 'system', '--quick', '--no-colors'];
      break;
    }
    default: {
      const exhaustiveCheck: never = operationKey;
      throw new Error(`Unregistered privileged operation: "${exhaustiveCheck}"`);
    }
  }

  // 3. Execution dispatch: if custom executor provided (e.g. tests), use it
  if (options.privilegedExecutor) {
    return options.privilegedExecutor(executable, cmdArgs, options);
  }

  // 4. If already root, run executable directly
  if (isRunningAsRoot()) {
    return executeCommand(executable, cmdArgs, options);
  }

  // 5. If non-root and authorized: invoke controlled sudo wrapper with exact pre-validated args
  return executeCommand('sudo', ['-n', executable, ...cmdArgs], options);
}
