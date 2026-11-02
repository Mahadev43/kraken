import { executeCommand, type CommandOptions, type CommandResult } from './executor.js';

export type InterfaceType = 'wifi' | 'ethernet' | 'loopback' | 'virtual' | 'other';

export interface NetworkInterfaceInfo {
  name: string;
  type: InterfaceType;
  state: 'UP' | 'DOWN' | 'UNKNOWN';
  operational: boolean;
  isDefault: boolean;
  description: string;
  mac?: string;
  flags: string[];
}

export interface NetworkInterfaceDiscoveryResult {
  defaultInterface: string | null;
  interfaces: NetworkInterfaceInfo[];
  operationalInterfaces: NetworkInterfaceInfo[];
  isAmbiguous: boolean;
  detectionDetails: {
    routeDetected: string | null;
    routeLines: string[];
    linkCount: number;
    tsharkDeviceCount: number;
  };
}

export interface NetworkDetectionOptions extends CommandOptions {
  customExec?: (executable: string, args: string[]) => Promise<CommandResult>;
  mockRouteOutput?: string;
  mockLinkOutput?: string;
  mockTsharkOutput?: string;
}

/**
 * Classifies an interface into Wi-Fi, Ethernet, loopback, virtual, or other.
 */
export function classifyInterface(
  name: string,
  description = '',
  flags: string[] = []
): InterfaceType {
  const lowerName = name.toLowerCase();
  const lowerDesc = description.toLowerCase();
  const upperFlags = flags.map((f) => f.toUpperCase());

  if (lowerName === 'lo' || upperFlags.includes('LOOPBACK') || lowerDesc.includes('loopback')) {
    return 'loopback';
  }

  // Wi-Fi detection
  if (
    lowerName.startsWith('wl') ||
    lowerName.includes('wlan') ||
    lowerName.includes('wifi') ||
    lowerDesc.includes('wi-fi') ||
    lowerDesc.includes('wireless') ||
    lowerDesc.includes('802.11')
  ) {
    return 'wifi';
  }

  // Ethernet detection
  if (
    lowerName.startsWith('en') ||
    lowerName.startsWith('eth') ||
    lowerName.startsWith('em') ||
    lowerDesc.includes('ethernet')
  ) {
    return 'ethernet';
  }

  // Virtual / container / bridge
  if (
    lowerName.startsWith('docker') ||
    lowerName.startsWith('br-') ||
    lowerName.startsWith('veth') ||
    lowerName.startsWith('virbr') ||
    lowerName.startsWith('tun') ||
    lowerName.startsWith('tap') ||
    lowerName.includes('pseudo')
  ) {
    return 'virtual';
  }

  return 'other';
}

/**
 * Parse `ip -o route show default`
 * Matches: default via 192.168.31.1 dev wlo1 proto dhcp src 192.168.31.150 metric 600
 */
export function parseDefaultRoute(routeOutput: string): {
  defaultIface: string | null;
  isAmbiguous: boolean;
  routes: string[];
} {
  const lines = routeOutput
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && l.startsWith('default'));

  if (lines.length === 0) {
    return { defaultIface: null, isAmbiguous: false, routes: [] };
  }

  const detectedIfaces: string[] = [];
  for (const line of lines) {
    const devMatch = line.match(/\bdev\s+([a-zA-Z0-9_\-\.:]+)/);
    if (devMatch && devMatch[1]) {
      detectedIfaces.push(devMatch[1]);
    }
  }

  if (detectedIfaces.length === 0) {
    return { defaultIface: null, isAmbiguous: false, routes: lines };
  }

  const uniqueIfaces = Array.from(new Set(detectedIfaces));
  const isAmbiguous = uniqueIfaces.length > 1;

  return {
    defaultIface: uniqueIfaces[0] ?? null,
    isAmbiguous,
    routes: lines
  };
}

/**
 * Parse `ip -br link`
 * e.g.:
 * lo               UNKNOWN        00:00:00:00:00:00 <LOOPBACK,UP,LOWER_UP>
 * wlo1             UP             xx:xx:xx:xx:xx:xx <BROADCAST,MULTICAST,UP,LOWER_UP>
 * enp3s0           DOWN           yy:yy:yy:yy:yy:yy <NO-CARRIER,BROADCAST,MULTICAST,UP>
 */
export function parseIpLink(
  linkOutput: string
): Map<string, { state: 'UP' | 'DOWN' | 'UNKNOWN'; flags: string[]; mac: string }> {
  const map = new Map<string, { state: 'UP' | 'DOWN' | 'UNKNOWN'; flags: string[]; mac: string }>();

  const lines = linkOutput.split('\n');
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const parts = trimmed.split(/\s+/);
    if (parts.length >= 2) {
      const iface = parts[0]!.replace(/@.*$/, ''); // strip veth peer e.g. veth123@if45
      const rawState = parts[1]!.toUpperCase();
      const state: 'UP' | 'DOWN' | 'UNKNOWN' =
        rawState === 'UP' ? 'UP' : rawState === 'DOWN' ? 'DOWN' : 'UNKNOWN';
      const mac = parts[2] ?? '';
      const flagsMatch = trimmed.match(/<([^>]+)>/);
      const flags = flagsMatch && flagsMatch[1] ? flagsMatch[1].split(',') : [];

      map.set(iface, { state, flags, mac });
    }
  }

  return map;
}

/**
 * Parse `tshark -D`
 * e.g.:
 * 1. wlo1 (Wi-Fi)
 * 2. enp3s0
 * 3. any (Pseudo-device that captures on all interfaces)
 * 4. lo (Loopback)
 */
export function parseTsharkInterfaces(
  tsharkOutput: string
): Map<string, { index: number; description: string }> {
  const map = new Map<string, { index: number; description: string }>();

  const lines = tsharkOutput.split('\n');
  for (const line of lines) {
    const match = line.match(/^\s*(\d+)\.\s+([a-zA-Z0-9_\-\.:]+)(?:\s+\((.*)\))?/);
    if (match && match[1] && match[2]) {
      const index = parseInt(match[1], 10);
      const name = match[2];
      const description = match[3]?.trim() ?? '';
      map.set(name, { index, description });
    }
  }

  return map;
}

/**
 * Auto-detect network interfaces across ip route, ip -br link, and tshark -D.
 * Never hardcodes any interface name like eth0 or wlo1.
 */
export async function detectNetworkInterfaces(
  options: NetworkDetectionOptions = {}
): Promise<NetworkInterfaceDiscoveryResult> {
  const exec = options.customExec ?? ((cmd, args) => executeCommand(cmd, args, options));

  // 1. Fetch default route
  let routeOutput = options.mockRouteOutput;
  let linkOutput = options.mockLinkOutput;
  let tsharkOutput = options.mockTsharkOutput;

  if (routeOutput === undefined) {
    const res = await exec('ip', ['-o', 'route', 'show', 'default']);
    routeOutput = res.ok ? res.stdout : '';
  }

  // 2. Fetch link state
  if (linkOutput === undefined) {
    const res = await exec('ip', ['-br', 'link']);
    linkOutput = res.ok ? res.stdout : '';
  }

  // 3. Fetch tshark interface list
  if (tsharkOutput === undefined) {
    const res = await exec('tshark', ['-D']);
    tsharkOutput = res.stdout;
  }

  const { defaultIface, isAmbiguous: routeAmbiguous, routes } = parseDefaultRoute(routeOutput);
  const linkMap = parseIpLink(linkOutput);
  const tsharkMap = parseTsharkInterfaces(tsharkOutput);

  // Combine all discovered interface names
  const allNames = new Set<string>();
  if (defaultIface) allNames.add(defaultIface);
  for (const name of linkMap.keys()) allNames.add(name);
  for (const name of tsharkMap.keys()) {
    // Avoid pseudo-devices like "any" or remote dumps as concrete physical/host interfaces
    if (name !== 'any' && !name.includes('dump') && !name.includes('sdjournal')) {
      allNames.add(name);
    }
  }

  const interfaces: NetworkInterfaceInfo[] = [];

  for (const name of allNames) {
    const linkInfo = linkMap.get(name);
    const tsharkInfo = tsharkMap.get(name);

    const flags = linkInfo?.flags ?? [];
    const description = tsharkInfo?.description || (name === 'lo' ? 'Loopback' : '');
    const type = classifyInterface(name, description, flags);

    // Operational check:
    // For loopback: state UNKNOWN with <LOOPBACK,UP,LOWER_UP> is operational
    // For physical/virtual: state must be UP or have LOWER_UP
    const state = linkInfo?.state ?? 'UNKNOWN';
    const isOperational =
      state === 'UP' ||
      (type === 'loopback' && flags.includes('UP')) ||
      flags.includes('LOWER_UP');

    const isDef = name === defaultIface;

    interfaces.push({
      name,
      type,
      state,
      operational: isOperational,
      isDefault: isDef,
      description: description || `${type.toUpperCase()} interface`,
      mac: linkInfo?.mac,
      flags
    });
  }

  // Sort interfaces: default first, then operational non-loopback, then loopback, then down
  interfaces.sort((a, b) => {
    if (a.isDefault) return -1;
    if (b.isDefault) return 1;
    if (a.operational && !b.operational) return -1;
    if (!a.operational && b.operational) return 1;
    if (a.type !== 'loopback' && b.type === 'loopback') return -1;
    if (a.type === 'loopback' && b.type !== 'loopback') return 1;
    return a.name.localeCompare(b.name);
  });

  const operationalInterfaces = interfaces.filter((i) => i.operational);

  // Validate that default interface is operational
  let verifiedDefault: string | null = null;
  if (defaultIface) {
    const found = interfaces.find((i) => i.name === defaultIface);
    if (found && found.operational) {
      verifiedDefault = defaultIface;
    }
  }

  // If no default route or default interface is down, pick first operational non-loopback if available
  let isAmbiguous = routeAmbiguous;
  if (!verifiedDefault) {
    const nonLoopbackOperational = operationalInterfaces.filter((i) => i.type !== 'loopback');
    if (nonLoopbackOperational.length === 1) {
      verifiedDefault = nonLoopbackOperational[0]!.name;
    } else if (nonLoopbackOperational.length > 1) {
      isAmbiguous = true;
    } else if (operationalInterfaces.length === 1) {
      verifiedDefault = operationalInterfaces[0]!.name;
    } else {
      isAmbiguous = true;
    }
  }

  return {
    defaultInterface: verifiedDefault,
    interfaces,
    operationalInterfaces,
    isAmbiguous,
    detectionDetails: {
      routeDetected: defaultIface,
      routeLines: routes,
      linkCount: linkMap.size,
      tsharkDeviceCount: tsharkMap.size
    }
  };
}
