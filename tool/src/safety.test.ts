import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluateArithmeticExpression, parseNmapXml, isAllowedIPv4, ToolCallGuard } from './safety.js';

test('calculator evaluates precedence and parentheses deterministically', () => {
 assert.equal(evaluateArithmeticExpression('125 * 8 + 40'), 1040);
 assert.equal(evaluateArithmeticExpression('(2 + 3) * 4'), 20);
 assert.equal(evaluateArithmeticExpression('10 / 2 - 1'), 4);
});
test('calculator rejects malformed, unsupported and unsafe expressions', () => {
 for (const value of ['1 + process.exit()', '1/0', '2 ** 3', '1 +', '', '1;2', '1e999']) assert.throws(() => evaluateArithmeticExpression(value));
});
test('duplicate and excessive calls are suppressed', () => {
 const guard = new ToolCallGuard(2); assert.equal(guard.claim('calculator:1'), true); assert.equal(guard.claim('calculator:1'), false); assert.equal(guard.claim('nmap:local'), true); assert.equal(guard.claim('other:3'), false);
});
test('Nmap XML reports only states in evidence', () => {
 const xml = '<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port><port protocol="tcp" portid="80"><state state="closed"/><service name="http"/></port><port protocol="tcp" portid="443"><state state="filtered"/></port></ports></host></nmaprun>';
 const parsed = parseNmapXml(xml); assert.deepEqual(parsed.ports.map(p => [p.port, p.state]), [[22,'open'],[80,'closed'],[443,'filtered']]); assert.match(parsed.summary, /22\/tcp open \(ssh\)/); assert.match(parsed.summary, /443\/tcp filtered/);
});
test('malformed Nmap XML is an explicit error', () => { assert.throws(() => parseNmapXml('<nmaprun><host>')); });
test('private target allowlist rejects public, malformed and command-injection strings', () => { assert.equal(isAllowedIPv4('localhost'), true); assert.equal(isAllowedIPv4('127.0.0.1'), true); assert.equal(isAllowedIPv4('192.168.31.230'), true); assert.equal(isAllowedIPv4('8.8.8.8'), false); assert.equal(isAllowedIPv4('192.168.1.5;id'), false); });
