import { z } from 'zod';

export const ExecutionStatusSchema = z.enum(['success','partial','failed','permission_error','timeout','cancelled','unavailable','not_run']);
export const ToolIdSchema = z.enum([
  'calculator',
  'nmap-tcp',
  'nmap-service',
  'nmap-discovery',
  'ss',
  'systemctl',
  'ufw',
  'nftables',
  'journalctl',
  'lynis',
  'clamav',
  'auditd',
  'tshark',
  'rkhunter'
]);
export const ToolCategorySchema = z.enum([
  'network',
  'system',
  'firewall',
  'logs',
  'audit',
  'antimalware',
  'packet-analysis',
  'utility'
]);
export const SeveritySchema = z.enum(['critical','high','medium','low','info']);
export const FindingSchema = z.object({ title:z.string().max(200), description:z.string().max(2000), severity:SeveritySchema, resource:z.string().max(512).nullable().optional(), evidence:z.string().max(12000) }).strict();

export const ToolAvailabilitySchema = z.object({
  installed: z.boolean(),
  available: z.boolean(),
  usable: z.boolean(),
  version: z.string().nullable(),
  statusReason: z.string().nullable(),
  permissionLimited: z.boolean()
}).strict();

export const ToolMetadataSchema = z.object({
  id: ToolIdSchema,
  name: z.string(),
  description: z.string(),
  available: z.boolean(),
  permissions: z.array(z.string()),
  approvalRequired: z.boolean(),
  readOnly: z.boolean(),
  inputSchema: z.record(z.string(), z.unknown()),
  timeoutMs: z.number().int().positive(),
  maxOutputBytes: z.number().int().positive(),
  category: ToolCategorySchema.optional(),
  installed: z.boolean().optional(),
  usable: z.boolean().optional(),
  version: z.string().nullable().optional(),
  statusReason: z.string().nullable().optional(),
  permissionLimited: z.boolean().optional()
}).strict();

export const ToolExecutionRequestSchema = z.discriminatedUnion('toolId', [
  z.object({toolId:z.literal('calculator'), arguments:z.union([z.object({a:z.number().finite().min(-1e12).max(1e12),b:z.number().finite().min(-1e12).max(1e12)}).strict(),z.object({expression:z.string().min(1).max(200)}).strict()])}).strict(),
  z.object({toolId:z.literal('nmap-tcp'), arguments:z.object({target:z.string().min(1).max(64),approved:z.literal(true)}).strict()}).strict(),
  z.object({toolId:z.literal('nmap-service'), arguments:z.object({target:z.string().min(1).max(64),approved:z.literal(true)}).strict()}).strict(),
  z.object({toolId:z.literal('nmap-discovery'), arguments:z.object({target:z.string().min(1).max(64),approved:z.literal(true)}).strict()}).strict(),
  z.object({toolId:z.literal('ss'), arguments:z.object({listeningOnly:z.boolean().optional(),tcpOnly:z.boolean().optional(),udpOnly:z.boolean().optional(),includeProcess:z.boolean().optional(),approved:z.boolean().optional()}).strict()}).strict(),
  z.object({toolId:z.literal('systemctl'), arguments:z.object({mode:z.enum(['list','failed','status']).optional(),service:z.string().max(128).optional(),approved:z.boolean().optional()}).strict()}).strict(),
  z.object({toolId:z.literal('ufw'), arguments:z.object({statusOnly:z.boolean().optional(),privileged:z.boolean().optional(),approved:z.boolean().optional()}).strict()}).strict(),
  z.object({toolId:z.literal('nftables'), arguments:z.object({privileged:z.boolean().optional(),approved:z.boolean().optional()}).strict()}).strict(),
  z.object({toolId:z.literal('journalctl'), arguments:z.object({service:z.string().max(128).optional(),lines:z.number().int().min(1).max(500).optional(),priority:z.string().max(32).optional(),since:z.string().max(64).optional(),approved:z.boolean().optional()}).strict()}).strict(),
  z.object({toolId:z.literal('lynis'), arguments:z.object({auditMode:z.enum(['system','quick']).optional(),privileged:z.boolean().optional(),approved:z.literal(true)}).strict()}).strict(),
  z.object({toolId:z.literal('clamav'), arguments:z.object({path:z.string().max(512).optional(),timeoutMs:z.number().int().min(1000).max(5_400_000).optional(),recursive:z.boolean().optional(),approved:z.literal(true)}).strict()}).strict(),
  z.object({toolId:z.literal('auditd'), arguments:z.object({lines:z.number().int().min(1).max(500).optional(),scope:z.enum(['kernel','service','full']).optional(),privileged:z.boolean().optional(),approved:z.boolean().optional()}).strict()}).strict(),
  z.object({toolId:z.literal('tshark'), arguments:z.object({captureFile:z.string().max(512).optional(),durationSeconds:z.number().int().min(1).max(300).optional(),interface:z.string().max(64).optional(),mode:z.enum(['offline','live']).optional(),outputPath:z.string().max(512).optional(),approved:z.literal(true)}).strict()}).strict(),
  z.object({toolId:z.literal('rkhunter'), arguments:z.object({checkMode:z.enum(['check','quick','rwo']).optional(),privileged:z.boolean().optional(),approved:z.literal(true)}).strict()}).strict()
]);

export const ToolExecutionResultSchema = z.object({
  executionId: z.number().int().positive().nullable(),
  toolId: ToolIdSchema,
  status: ExecutionStatusSchema,
  startedAt: z.string().datetime(),
  finishedAt: z.string().datetime(),
  durationMs: z.number().int().nonnegative(),
  evidence: z.array(z.string().max(12000)),
  findings: z.array(FindingSchema),
  warnings: z.array(z.string().max(2000)),
  errors: z.array(z.string().max(2000)),
  permissionLimitations: z.array(z.string().max(1000)),
  summary: z.string().max(2000),
  exitCode: z.number().int().nullable().optional(),
  scope: z.string().max(512).nullable().optional(),
  startTime: z.string().datetime().optional(),
  endTime: z.string().datetime().optional(),
  duration: z.number().int().nonnegative().optional()
}).strict();

export const HealthResponseSchema = z.object({
  status: z.enum(['ok','degraded']),
  version: z.string(),
  uptimeSeconds: z.number().nonnegative(),
  database: z.object({status:z.enum(['ok','unavailable'])}),
  ollama: z.object({status:z.enum(['available','unavailable','not_checked']),modelAvailable:z.boolean().nullable()}),
  nmap: z.object({status:z.enum(['available','unavailable']),version:z.string().nullable()}),
  tools: z.record(z.string(), ToolAvailabilitySchema).optional()
}).strict();

export const ApiErrorSchema = z.object({error:z.string(),code:z.string(),details:z.array(z.object({path:z.string(),message:z.string()}).strict()).optional()}).strict();
export const PaginationSchema = z.object({limit:z.coerce.number().int().min(1).max(100).default(20),offset:z.coerce.number().int().min(0).max(1_000_000).default(0),toolId:ToolIdSchema.optional(),status:ExecutionStatusSchema.optional()}).strict();
export const HistoryRecordSchema = z.object({id:z.number().int().positive(),toolId:ToolIdSchema,status:ExecutionStatusSchema,startedAt:z.string().datetime(),finishedAt:z.string().datetime(),durationMs:z.number().int().nonnegative(),summary:z.string(),result:z.unknown()}).strict();
export const CheckRequestSchema = z.object({ check: z.enum(['system-summary','listening-sockets','systemd-failed','journal-errors','lynis','clamav-version','clamav-scan','rkhunter','firewall','audit-status','tshark-version']), approved: z.boolean().default(false), scope: z.string().max(512).optional() }).strict();
export const NetworkScanSchema = z.object({ target: z.string().min(1).max(64), mode: z.enum(['tcp','service','discovery']), approved: z.literal(true) }).strict();
export const AskSchema = z.object({ question: z.string().trim().min(1).max(4000), findingId: z.number().int().positive().optional() }).strict();
export const FindingStatusSchema = z.enum(['open','investigating','resolved','accepted']);
export type ExecutionStatus = z.infer<typeof ExecutionStatusSchema>;
export type ToolId = z.infer<typeof ToolIdSchema>;
export type ToolCategory = z.infer<typeof ToolCategorySchema>;
export type ToolAvailability = z.infer<typeof ToolAvailabilitySchema>;
export type ToolMetadata = z.infer<typeof ToolMetadataSchema>;
export type ToolExecutionRequest = z.infer<typeof ToolExecutionRequestSchema>;
export type ToolExecutionResult = z.infer<typeof ToolExecutionResultSchema>;
export type Severity = z.infer<typeof SeveritySchema>;
export type FindingStatus = z.infer<typeof FindingStatusSchema>;

/** Strict arithmetic parser: supports numeric literals, parentheses, unary signs, + - * /. */
export function evaluateArithmeticExpression(source: string): number {
 if (typeof source !== 'string' || source.length === 0 || source.length > 200) throw new Error('Expression must be 1–200 characters.');
 let i = 0;
 const skip = () => { while (/\s/.test(source[i] ?? '') && i < source.length) i++; };
 const number = (): number => {
  skip(); const m = /^(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?/.exec(source.slice(i));
  if (!m) throw new Error(`Expected a number at position ${i}.`);
  i += m[0].length; const n = Number(m[0]); if (!Number.isFinite(n)) throw new Error('Numbers must be finite.'); return n;
 };
 let expression: () => number;
 const factor = (): number => {
  skip(); const ch = source[i];
  if (ch === '+') { i++; return factor(); }
  if (ch === '-') { i++; return -factor(); }
  if (ch === '(') { i++; const v = expression(); skip(); if (source[i] !== ')') throw new Error(`Expected ')' at position ${i}.`); i++; return v; }
  return number();
 };
 const term = (): number => { let v = factor(); while (true) { skip(); const op = source[i]; if (op !== '*' && op !== '/') break; i++; const rhs = factor(); if (op === '/' && rhs === 0) throw new Error('Division by zero is not allowed.'); v = op === '*' ? v * rhs : v / rhs; if (!Number.isFinite(v)) throw new Error('Result is not finite.'); } return v; };
 expression = (): number => { let v = term(); while (true) { skip(); const op = source[i]; if (op !== '+' && op !== '-') break; i++; const rhs = term(); v = op === '+' ? v + rhs : v - rhs; if (!Number.isFinite(v)) throw new Error('Result is not finite.'); } return v; };
 const result = expression(); skip(); if (i !== source.length) throw new Error(`Unexpected character at position ${i}.`); return result;
}

export type DiscoveredHost = { ipv4: string; hostname: string | null; mac: string | null; vendor: string | null; macSource: 'nmap' | 'neighbor_table' | 'unavailable' };
export type ParsedNmapPort = { port: number; protocol: string; state: 'open' | 'closed' | 'filtered' | 'unknown'; service: string | null };
export type ParsedNmapXmlResult = { ports: ParsedNmapPort[]; hosts: string[]; discoveredHosts: DiscoveredHost[]; summary: string };

function decodeXmlEntities(str: string): string {
 return str
  .replace(/&quot;/g, '"')
  .replace(/&apos;/g, "'")
  .replace(/&lt;/g, '<')
  .replace(/&gt;/g, '>')
  .replace(/&amp;/g, '&')
  .replace(/&#(\d+);/g, (_, dec) => {
   const code = Number(dec);
   return Number.isFinite(code) ? String.fromCharCode(code) : '';
  })
  .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => {
   const code = parseInt(hex, 16);
   return Number.isFinite(code) ? String.fromCharCode(code) : '';
  });
}

function parseXmlAttributes(tagString: string): Record<string, string> {
 const attrs: Record<string, string> = {};
 const attrRegex = /([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
 let match: RegExpExecArray | null;
 while ((match = attrRegex.exec(tagString)) !== null) {
  const key = match[1];
  const val = match[2] ?? match[3] ?? '';
  if (key) {
   attrs[key] = decodeXmlEntities(val);
  }
 }
 return attrs;
}

export function parseNmapXml(xml: string): ParsedNmapXmlResult {
 if (typeof xml !== 'string' || xml.length === 0 || !/<nmaprun\b/.test(xml) || !/<\/nmaprun>/.test(xml)) throw new Error('Nmap returned missing or malformed XML; no findings can be confirmed.');
 const ports: ParsedNmapPort[] = [];
 for (const match of xml.matchAll(/<port\b([^>]*)>([\s\S]*?)<\/port>/g)) {
  const attrs = parseXmlAttributes(match[1] ?? '');
  const body = match[2] ?? '';
  const port = Number(attrs['portid']);
  const protocol = attrs['protocol'];
  if (!Number.isInteger(port) || port < 1 || port > 65535 || !protocol) continue;
  const stateMatch = /<state\b([^>]*)\/?>/.exec(body);
  const stateAttrs = stateMatch ? parseXmlAttributes(stateMatch[1] ?? '') : {};
  const rawState = stateAttrs['state'];
  const state: ParsedNmapPort['state'] = rawState === 'open' || rawState === 'closed' || rawState === 'filtered' ? rawState : 'unknown';
  const serviceMatch = /<service\b([^>]*)\/?>/.exec(body);
  const serviceAttrs = serviceMatch ? parseXmlAttributes(serviceMatch[1] ?? '') : {};
  const service = serviceAttrs['name'] ?? null;
  ports.push({ port, protocol, state, service });
 }

 const discoveredHosts: DiscoveredHost[] = [];
 for (const hostMatch of xml.matchAll(/<host\b([^>]*)>([\s\S]*?)<\/host>/g)) {
  const hostBody = hostMatch[2] ?? '';
  const statusMatch = /<status\b([^>]*)\/?>/.exec(hostBody);
  if (statusMatch) {
   const statusAttrs = parseXmlAttributes(statusMatch[1] ?? '');
   if (statusAttrs['state'] && statusAttrs['state'] !== 'up') {
    continue;
   }
  }

  let ipv4: string | null = null;
  let mac: string | null = null;
  let vendor: string | null = null;

  for (const addrMatch of hostBody.matchAll(/<address\b([^>]*)\/?>/g)) {
   const attrs = parseXmlAttributes(addrMatch[1] ?? '');
   const addrType = attrs['addrtype'];
   const addr = attrs['addr']?.trim();
   if (addrType === 'ipv4' && addr) {
    ipv4 = addr;
   } else if (addrType === 'mac' && addr) {
    mac = addr;
    if (attrs['vendor'] && attrs['vendor'].trim()) {
     vendor = attrs['vendor'].trim();
    }
   }
  }

  if (!ipv4) continue;

  let hostname: string | null = null;
  for (const hnMatch of hostBody.matchAll(/<hostname\b([^>]*)\/?>/g)) {
   const attrs = parseXmlAttributes(hnMatch[1] ?? '');
   if (attrs['name']) {
    hostname = attrs['name'];
    break;
   }
  }

  discoveredHosts.push({
   ipv4,
   hostname: hostname ?? null,
   mac: mac ?? null,
   vendor: vendor ?? null,
   macSource: mac ? 'nmap' : 'unavailable'
  });
 }

 const hosts = discoveredHosts.map(h => h.ipv4);
 const summary = ports.length ? ports.map(p => `${p.port}/${p.protocol} ${p.state}${p.service ? ` (${p.service})` : ''}`).join('\n') : 'Nmap XML contains no port records; no port state can be inferred.';
 return { ports, hosts, discoveredHosts, summary };
}

const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$/;
const MAC_RE = /^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$/;

/**
 * Parse the text output of `ip neigh show` into a Map of IP → uppercase MAC.
 * Only includes entries with a valid lladdr and a valid IPv4 address.
 * Accepts states: REACHABLE, STALE, DELAY, PROBE, PERMANENT (any entry with a valid lladdr).
 * Skips FAILED, INCOMPLETE entries (which lack lladdr).
 */
export function parseNeighborTable(output: string): Map<string, string> {
 const result = new Map<string, string>();
 if (typeof output !== 'string' || output.length === 0) return result;
 for (const line of output.split('\n')) {
  const trimmed = line.trim();
  if (!trimmed) continue;
  // Format: <IP> dev <iface> lladdr <MAC> <STATE>
  // Or sometimes: <IP> dev <iface> <STATE> (no lladdr for FAILED/INCOMPLETE)
  const lladdrIndex = trimmed.indexOf(' lladdr ');
  if (lladdrIndex === -1) continue;
  const ip = trimmed.split(/\s+/)[0];
  if (!ip || !IPV4_RE.test(ip)) continue;
  const afterLladdr = trimmed.slice(lladdrIndex + 8).trim();
  const mac = afterLladdr.split(/\s+/)[0];
  if (!mac || !MAC_RE.test(mac)) continue;
  result.set(ip, mac.toUpperCase());
 }
 return result;
}

/**
 * Enrich discovered hosts with MAC addresses from the neighbor table.
 * Pure function: returns a new array, does not mutate inputs.
 * Only enriches hosts where mac is null and macSource is 'unavailable'.
 * Never adds new hosts, never overwrites Nmap-provided MACs, never sets vendor.
 */
export function enrichWithNeighborTable(
 hosts: DiscoveredHost[],
 neighborMap: Map<string, string>
): DiscoveredHost[] {
 return hosts.map(host => {
  if (host.mac !== null || host.macSource !== 'unavailable') return host;
  const neighborMac = neighborMap.get(host.ipv4);
  if (!neighborMac) return host;
  return { ...host, mac: neighborMac, macSource: 'neighbor_table' as const };
 });
}

export * from './executor.js';
export * from './registry.js';
export * from './permissions.js';
export * from './network.js';
