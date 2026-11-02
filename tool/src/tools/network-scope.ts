import fs from 'node:fs';
import os from 'node:os';

/**
 * Dynamic local-network detection and approved-scope validation for Kraken network discovery.
 *
 * Design rules:
 *  - Nothing here spawns a process: interface data comes from `os.networkInterfaces()` and routing
 *    data from `/proc/net/route`, so the Nmap process allowlist is not widened.
 *  - Detection only PROPOSES a scope. It never authorizes a scan; approval is always requested
 *    separately by the runner, with the detected values shown to the user.
 *  - Every input is injectable so behaviour (changing interfaces, odd subnet sizes, missing
 *    routes, ...) is fully testable without touching the real network.
 */

// ───────────────────────── Timeouts (configurable, always bounded) ─────────────────────────

export const MIN_DISCOVERY_TIMEOUT_MS = 1_000;
export const DEFAULT_DISCOVERY_TIMEOUT_MS = 60_000;
export const MAX_DISCOVERY_TIMEOUT_MS = 300_000;
/** Up to this many addresses use the flat default timeout; larger ranges get extra time. */
const BASE_TIMEOUT_HOSTS = 256;
const EXTRA_MS_PER_HOST = 250;

function parsePositiveInt(raw: string | undefined): number | null {
  if (raw === undefined || !/^\d+$/.test(raw.trim())) return null;
  const n = Number(raw.trim());
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

/**
 * Built-in discovery timeout for a scan of `hostCount` addresses.
 * `KRAKEN_DISCOVERY_TIMEOUT_MS` overrides the computed default; either way the result is clamped to
 * [MIN_DISCOVERY_TIMEOUT_MS, MAX_DISCOVERY_TIMEOUT_MS]. Callers may further SHORTEN it (never lengthen it).
 */
export function resolveDiscoveryTimeoutMs(hostCount: number, env: NodeJS.ProcessEnv = process.env): number {
  const clamp = (n: number) => Math.min(MAX_DISCOVERY_TIMEOUT_MS, Math.max(MIN_DISCOVERY_TIMEOUT_MS, Math.floor(n)));
  const configured = parsePositiveInt(env.KRAKEN_DISCOVERY_TIMEOUT_MS);
  if (configured !== null) return clamp(configured);
  const extra = Math.max(0, hostCount - BASE_TIMEOUT_HOSTS) * EXTRA_MS_PER_HOST;
  return clamp(DEFAULT_DISCOVERY_TIMEOUT_MS + extra);
}

// ───────────────────────── IPv4 / CIDR helpers ─────────────────────────

export interface Cidr {
  /** Canonical network address, e.g. 10.210.243.0 */
  network: string;
  prefix: number;
  /** Canonical CIDR text, e.g. 10.210.243.0/24 */
  cidr: string;
  /** Unsigned 32-bit integers (inclusive range). */
  first: number;
  last: number;
}

export function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    // Reject empty parts, signs, whitespace and leading zeros (ambiguous: octal in some tools).
    if (!/^(0|[1-9]\d{0,2})$/.test(p)) return null;
    const v = Number(p);
    if (v > 255) return null;
    n = n * 256 + v;
  }
  return n >>> 0;
}

export function intToIpv4(n: number): string {
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}

function prefixMask(prefix: number): number {
  return prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
}

export function netmaskToPrefix(mask: string): number | null {
  const m = ipv4ToInt(mask);
  if (m === null) return null;
  let prefix = 0;
  let seenZero = false;
  for (let bit = 31; bit >= 0; bit--) {
    const set = ((m >>> bit) & 1) === 1;
    if (set && seenZero) return null; // non-contiguous mask
    if (set) prefix++;
    else seenZero = true;
  }
  return prefix;
}

/** Parse "a.b.c.d" (as /32) or "a.b.c.d/n". Host bits are normalised to the network address. */
export function parseCidr(text: string): Cidr | null {
  if (typeof text !== 'string') return null;
  const trimmed = text.trim();
  const m = /^([0-9.]+)(?:\/(\d{1,2}))?$/.exec(trimmed);
  if (!m) return null;
  const ip = ipv4ToInt(m[1]!);
  if (ip === null) return null;
  const prefix = m[2] === undefined ? 32 : Number(m[2]);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
  const mask = prefixMask(prefix);
  const first = (ip & mask) >>> 0;
  const last = (first | (~mask >>> 0)) >>> 0;
  return { network: intToIpv4(first), prefix, cidr: `${intToIpv4(first)}/${prefix}`, first, last };
}

/** Number of addresses a scan of this range would probe (network/broadcast excluded for /30 and larger). */
export function scannableHostCount(prefix: number): number {
  if (prefix >= 32) return 1;
  if (prefix === 31) return 2;
  return Math.pow(2, 32 - prefix) - 2;
}

export function cidrContains(outer: Cidr, inner: Cidr): boolean {
  return inner.first >= outer.first && inner.last <= outer.last;
}

/** RFC1918 private space only (10/8, 172.16/12, 192.168/16). */
export function isRfc1918(ip: string): boolean {
  const n = ipv4ToInt(ip);
  if (n === null) return false;
  return (
    (n >>> 24) === 10 ||
    (n >>> 20) === 0xac1 || // 172.16.0.0/12
    (n >>> 16) === 0xc0a8 // 192.168.0.0/16
  );
}

export function isRfc1918Cidr(c: Cidr): boolean {
  // The whole range must be private; a /7 starting at 10.0.0.0 reaches public space.
  return isRfc1918(intToIpv4(c.first)) && isRfc1918(intToIpv4(c.last));
}

// ───────────────────────── Routing table (/proc/net/route) ─────────────────────────

export interface RouteEntry {
  iface: string;
  destination: string;
  mask: string;
  prefix: number;
  gateway: string | null;
  metric: number;
  isDefault: boolean;
}

function hexLeToIp(hex: string): string | null {
  if (!/^[0-9A-Fa-f]{8}$/.test(hex)) return null;
  const bytes = [0, 2, 4, 6].map((i) => parseInt(hex.slice(i, i + 2), 16));
  return bytes.reverse().join('.');
}

/** Parse the contents of /proc/net/route (little-endian hex columns). Malformed rows are skipped. */
export function parseProcNetRoute(content: string): RouteEntry[] {
  const routes: RouteEntry[] = [];
  const lines = content.split('\n');
  for (const line of lines.slice(1)) {
    const cols = line.trim().split(/\s+/);
    if (cols.length < 8) continue;
    const [iface, dest, gw, flags, , , metric, mask] = cols as [string, string, string, string, string, string, string, string];
    const destination = hexLeToIp(dest);
    const maskIp = hexLeToIp(mask);
    const gateway = hexLeToIp(gw);
    if (!destination || !maskIp || !gateway) continue;
    const prefix = netmaskToPrefix(maskIp);
    if (prefix === null) continue;
    const flagBits = parseInt(flags, 16);
    if (!Number.isFinite(flagBits) || (flagBits & 0x1) === 0) continue; // RTF_UP
    routes.push({
      iface,
      destination,
      mask: maskIp,
      prefix,
      gateway: gateway === '0.0.0.0' ? null : gateway,
      metric: Number(metric) || 0,
      isDefault: destination === '0.0.0.0' && prefix === 0
    });
  }
  return routes;
}

// ───────────────────────── Detection ─────────────────────────

export interface DetectedNetwork {
  interface: string;
  ip: string;
  prefix: number;
  /** Canonical network CIDR of the attached subnet (the approved SCOPE). */
  subnet: string;
  gateway: string | null;
  isDefaultRoute: boolean;
  /** Total scannable addresses in `subnet`. */
  hostCount: number;
  /** The range Kraken proposes to scan: `subnet`, or a /24 around `ip` when `subnet` is very large. */
  scanRange: string;
  scanRangeNarrowed: boolean;
  /** True when a connected route for `subnet` on `interface` was seen, false when absent, null when routes are unreadable. */
  connectedRoutePresent: boolean | null;
  warnings: string[];
}

export interface InterfaceCandidate {
  name: string;
  ip: string;
  prefix: number;
  isDefaultRoute: boolean;
}

export type NetworkDetectionResult =
  | { status: 'detected'; network: DetectedNetwork; candidates: InterfaceCandidate[] }
  | {
      status: 'no_network' | 'ambiguous' | 'not_private' | 'error';
      reason: string;
      candidates: InterfaceCandidate[];
    };

export interface NetworkDetectorDeps {
  interfaces?: () => NodeJS.Dict<os.NetworkInterfaceInfo[]>;
  /** Raw /proc/net/route text, or null when unavailable. */
  readRoutes?: () => string | null;
  /** Contents of /sys/class/net/<iface>/operstate, or null when unavailable. */
  readOperstate?: (iface: string) => string | null;
  env?: NodeJS.ProcessEnv;
}

/** Virtual/container plumbing that is never "the user's network". */
const IGNORED_INTERFACE = /^(lo|docker\d*|br-[0-9a-f]+|veth.*|virbr\d*|vmnet\d*|vboxnet\d*|cni\d*|flannel.*|cali.*|lxcbr\d*)$/;

/** Smallest prefix (largest network) Kraken will propose scanning in full; wider networks are narrowed to a /24. */
export const DEFAULT_MAX_PROPOSED_RANGE_PREFIX = 20;

function defaultReadRoutes(): string | null {
  try {
    return fs.readFileSync('/proc/net/route', 'utf8');
  } catch {
    return null;
  }
}

function defaultReadOperstate(iface: string): string | null {
  if (!/^[a-zA-Z0-9_.:-]{1,32}$/.test(iface)) return null;
  try {
    return fs.readFileSync(`/sys/class/net/${iface}/operstate`, 'utf8').trim();
  } catch {
    return null;
  }
}

function minProposedPrefix(env: NodeJS.ProcessEnv): number {
  const raw = parsePositiveInt(env.KRAKEN_DISCOVERY_MIN_PREFIX);
  // Never allow a configured value below /8 or above /30.
  if (raw === null) return DEFAULT_MAX_PROPOSED_RANGE_PREFIX;
  return Math.min(30, Math.max(8, raw));
}

/**
 * Detect the active IPv4 network. Called fresh on every use (no caching) so a changed interface,
 * a new Wi-Fi network or a VPN coming up is always reflected.
 *
 * Selection order: `KRAKEN_NETWORK_INTERFACE` (explicit operator choice) → the default-route
 * interface (lowest metric) → the only operational candidate. More than one operational candidate with no
 * default route is reported as ambiguous instead of guessing.
 */
export function detectLocalNetwork(deps: NetworkDetectorDeps = {}): NetworkDetectionResult {
  const env = deps.env ?? process.env;
  let ifaces: NodeJS.Dict<os.NetworkInterfaceInfo[]>;
  try {
    ifaces = (deps.interfaces ?? os.networkInterfaces)();
  } catch (err) {
    return { status: 'error', reason: `Could not enumerate network interfaces: ${err instanceof Error ? err.message : String(err)}`, candidates: [] };
  }
  const routeText = (deps.readRoutes ?? defaultReadRoutes)();
  const routes = routeText === null ? null : parseProcNetRoute(routeText);
  const readOperstate = deps.readOperstate ?? defaultReadOperstate;

  const defaultRoutes = (routes ?? []).filter((r) => r.isDefault).sort((a, b) => a.metric - b.metric);
  const defaultIface = defaultRoutes[0]?.iface ?? null;

  type Raw = InterfaceCandidate & { gateway: string | null };
  const raws: Raw[] = [];
  for (const [name, infos] of Object.entries(ifaces)) {
    if (!infos || IGNORED_INTERFACE.test(name)) continue;
    const operstate = readOperstate(name);
    if (operstate === 'down' || operstate === 'lowerlayerdown' || operstate === 'notpresent') continue;
    for (const info of infos) {
      if (info.family !== 'IPv4' || info.internal) continue;
      const prefix = netmaskToPrefix(info.netmask);
      if (prefix === null || ipv4ToInt(info.address) === null) continue;
      if (info.address.startsWith('169.254.')) continue; // link-local / failed DHCP
      raws.push({
        name,
        ip: info.address,
        prefix,
        isDefaultRoute: name === defaultIface,
        gateway: defaultRoutes.find((r) => r.iface === name)?.gateway ?? null
      });
    }
  }
  const candidates: InterfaceCandidate[] = raws.map(({ name, ip, prefix, isDefaultRoute }) => ({ name, ip, prefix, isDefaultRoute }));

  if (raws.length === 0) {
    return { status: 'no_network', reason: 'No active, non-loopback IPv4 network interface was found.', candidates };
  }

  const forced = env.KRAKEN_NETWORK_INTERFACE?.trim();
  let chosen: Raw | undefined;
  if (forced) {
    chosen = raws.find((r) => r.name === forced);
    if (!chosen) {
      return {
        status: 'no_network',
        reason: `Configured interface "${forced}" (KRAKEN_NETWORK_INTERFACE) has no active IPv4 address.`,
        candidates
      };
    }
  } else if (defaultIface) {
    chosen = raws.find((r) => r.isDefaultRoute);
  }
  if (!chosen) {
    if (raws.length === 1) {
      chosen = raws[0];
    } else {
      return {
        status: 'ambiguous',
        reason: `Multiple active interfaces (${raws.map((r) => `${r.name} ${r.ip}/${r.prefix}`).join(', ')}) and no default route to choose between them. Set KRAKEN_NETWORK_INTERFACE to the one you are authorized to scan.`,
        candidates
      };
    }
  }
  if (!chosen) return { status: 'no_network', reason: 'No usable interface could be selected.', candidates };

  const subnetCidr = parseCidr(`${chosen.ip}/${chosen.prefix}`);
  if (!subnetCidr) return { status: 'error', reason: `Interface ${chosen.name} reported an invalid address ${chosen.ip}/${chosen.prefix}.`, candidates };

  if (!isRfc1918Cidr(subnetCidr)) {
    return {
      status: 'not_private',
      reason: `Interface ${chosen.name} is on ${subnetCidr.cidr}, which is not private (RFC1918) address space. Kraken only discovers hosts on private local networks.`,
      candidates
    };
  }

  const warnings: string[] = [];
  const minPrefix = minProposedPrefix(env);
  let scanRange = subnetCidr.cidr;
  let narrowed = false;
  if (subnetCidr.prefix < minPrefix) {
    const around = parseCidr(`${chosen.ip}/24`)!;
    scanRange = around.cidr;
    narrowed = true;
    warnings.push(
      `Detected subnet ${subnetCidr.cidr} is very large (${scannableHostCount(subnetCidr.prefix).toLocaleString('en-US')} addresses); proposing only ${around.cidr}. Pass an explicit target inside ${subnetCidr.cidr} to scan a different part of it.`
    );
  }
  if (subnetCidr.prefix >= 32) {
    warnings.push('The interface has a /32 address: there are no peer hosts on this link to discover.');
  }
  if (!chosen.isDefaultRoute && defaultIface) {
    warnings.push(`${chosen.name} is not the default-route interface (${defaultIface}).`);
  }

  let connectedRoutePresent: boolean | null = null;
  if (routes !== null) {
    connectedRoutePresent = routes.some(
      (r) => r.iface === chosen!.name && !r.isDefault && r.destination === subnetCidr.network && r.prefix === subnetCidr.prefix
    );
  }

  return {
    status: 'detected',
    candidates,
    network: {
      interface: chosen.name,
      ip: chosen.ip,
      prefix: subnetCidr.prefix,
      subnet: subnetCidr.cidr,
      gateway: chosen.gateway,
      isDefaultRoute: chosen.isDefaultRoute,
      hostCount: scannableHostCount(subnetCidr.prefix),
      scanRange,
      scanRangeNarrowed: narrowed,
      connectedRoutePresent,
      warnings
    }
  };
}

// ───────────────────────── Scope validation ─────────────────────────

/** Operator-configured extra approved ranges (`APPROVED_SUBNET`, comma separated). There is NO built-in default. */
export function getConfiguredExtraScopes(env: NodeJS.ProcessEnv = process.env): Cidr[] {
  const raw = env.APPROVED_SUBNET?.trim();
  if (!raw) return [];
  const out: Cidr[] = [];
  for (const piece of raw.split(',')) {
    const c = parseCidr(piece);
    if (c && isRfc1918Cidr(c)) out.push(c);
  }
  return out;
}

export type TargetValidation =
  | { ok: true; target: Cidr }
  | { ok: false; reason: 'invalid' | 'not_private' | 'out_of_scope'; message: string };

/**
 * Validate a requested discovery target against the approved scopes. Only a single IPv4 address or a
 * CIDR that lies entirely inside one approved scope is accepted; hostnames, ranges, lists and anything
 * with shell metacharacters are rejected as invalid.
 */
export function validateDiscoveryTarget(raw: string, scopes: Cidr[]): TargetValidation {
  const parsed = parseCidr(raw);
  if (!parsed) {
    return { ok: false, reason: 'invalid', message: `"${raw.slice(0, 64)}" is not a valid IPv4 address or CIDR range.` };
  }
  if (!isRfc1918Cidr(parsed)) {
    return { ok: false, reason: 'not_private', message: `${parsed.cidr} is not private (RFC1918) address space.` };
  }
  if (!scopes.some((s) => cidrContains(s, parsed))) {
    return {
      ok: false,
      reason: 'out_of_scope',
      message: scopes.length
        ? `${parsed.cidr} is outside the approved network scope (${scopes.map((s) => s.cidr).join(', ')}).`
        : `${parsed.cidr} cannot be validated because no approved network scope is available.`
    };
  }
  return { ok: true, target: parsed };
}

// ───────────────────────── Nmap failure classification ─────────────────────────

export type NmapFailureKind = 'permission' | 'unreachable' | 'other';

const PERMISSION_RE = /operation not permitted|permission denied|requires root|requested a scan type which requires root|failed to open device|access is denied/i;
const UNREACHABLE_RE = /network is unreachable|no route to host|host is unreachable|network is down|no such device|unable to find an interface|failed to determine route|could not find (?:a )?route|no suitable interface/i;

export function classifyNmapFailure(stderrAndStdout: string): NmapFailureKind {
  if (PERMISSION_RE.test(stderrAndStdout)) return 'permission';
  if (UNREACHABLE_RE.test(stderrAndStdout)) return 'unreachable';
  return 'other';
}

// ───────────────────────── Proposal ↔ approval binding ─────────────────────────

export interface DiscoveryProposal {
  interface: string;
  ip: string;
  subnet: string;
  target: string;
  proposedAtMs: number;
}

const PROPOSAL_TTL_MS = 5 * 60_000;
let lastProposal: DiscoveryProposal | null = null;

/** Remember what the user was shown when asked to approve, so a later approval cannot silently apply to a different network. */
export function recordDiscoveryProposal(p: Omit<DiscoveryProposal, 'proposedAtMs'>, now: number = Date.now()): void {
  lastProposal = { ...p, proposedAtMs: now };
}

export function getActiveDiscoveryProposal(now: number = Date.now()): DiscoveryProposal | null {
  if (!lastProposal) return null;
  if (now - lastProposal.proposedAtMs > PROPOSAL_TTL_MS) {
    lastProposal = null;
    return null;
  }
  return lastProposal;
}

export function clearDiscoveryProposal(): void {
  lastProposal = null;
}

/** One-line description used by the `status` command. */
export function describeApprovedScope(result: NetworkDetectionResult, extras: Cidr[]): string {
  const parts: string[] = [];
  if (result.status === 'detected') {
    parts.push(`${result.network.subnet} (detected on ${result.network.interface})`);
  } else {
    parts.push(`none detected (${result.reason.split('.')[0]})`);
  }
  if (extras.length) parts.push(`configured: ${extras.map((e) => e.cidr).join(', ')}`);
  return parts.join('; ');
}
