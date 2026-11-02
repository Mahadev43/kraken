import {
  evaluateArithmeticExpression,
  parseNmapXml,
  parseNeighborTable,
  enrichWithNeighborTable,
  type DiscoveredHost,
  type ParsedNmapPort,
  type ParsedNmapXmlResult
} from '@kraken/shared';

export {
  evaluateArithmeticExpression,
  parseNmapXml,
  parseNeighborTable,
  enrichWithNeighborTable,
  type DiscoveredHost,
  type ParsedNmapPort,
  type ParsedNmapXmlResult
};

export function isAllowedIPv4(target: string): boolean {
  if (target === 'localhost') return true;
  const parts = target.split('.');
  if (parts.length !== 4) return false;
  const octets = parts.map(p => (/^\d{1,3}$/.test(p) ? Number(p) : NaN));
  if (octets.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  if (target !== octets.join('.')) return false;
  const [a, b] = octets;
  return a === 127 || a === 10 || (a === 172 && b !== undefined && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

export class ToolCallGuard {
  private readonly seen = new Set<string>();
  private count = 0;
  constructor(private readonly maxCalls = 4) {}
  claim(signature: string): boolean {
    if (this.seen.has(signature) || this.count >= this.maxCalls) return false;
    this.seen.add(signature);
    this.count++;
    return true;
  }
}
