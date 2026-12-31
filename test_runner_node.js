/**
 * Hardened Unit & Integration Test Suite for ACL Generator
 * Covers: wildcard math, types/sanitizers, analyzer, simulator, reverse parser,
 * multi-vendor CLI generators (Cisco IOS, Juniper JunOS, Huawei VRP), exporter, i18n, and starter templates.
 * Runs cleanly in both Node.js ESM CLI and Browser V8 ES Modules without global exitCode side effects in exports.
 */

import './test/setup_env.js';

import {
  isValidIp,
  isValidSubnetMask,
  maskToWildcard,
  calculateNetworkAddress,
  wildcardMaskToCidr,
  subnetMaskToCidr,
  wildcardToCidr
} from './src/core/wildcard.js';
import {
  ACL_TYPES,
  ACTIONS,
  PROTOCOLS,
  ADDRESS_TYPES,
  VENDORS,
  normalizePort,
  escapeHtml,
  sanitizeCliAscii,
  createDefaultRule
} from './src/core/types.js';
import { analyzeACL } from './src/core/analyzer.js';
import { simulatePacketMatch } from './src/core/simulator.js';
import { parseCiscoACLScript } from './src/core/parser.js';
import { generateCiscoACL } from './src/core/generators/cisco.js';
import { generateJuniperACL } from './src/core/generators/juniper.js';
import { generateHuaweiACL } from './src/core/generators/huawei.js';
import { generateACLScript } from './src/core/exporter.js';
import { getStarterTemplates } from './src/components/TemplatesModal.js';
import { translations } from './src/core/i18n.js';

export function runFullTestSuite(customModules = {}) {
  const _isValidIp = customModules.isValidIp || isValidIp;
  const _maskToWildcard = customModules.maskToWildcard || maskToWildcard;
  const _calculateNetworkAddress = customModules.calculateNetworkAddress || calculateNetworkAddress;
  const _normalizePort = customModules.normalizePort || normalizePort;
  const _escapeHtml = customModules.escapeHtml || escapeHtml;
  const _analyzeACL = customModules.analyzeACL || analyzeACL;
  const _simulatePacketMatch = customModules.simulatePacketMatch || simulatePacketMatch;
  const _parseCiscoACLScript = customModules.parseCiscoACLScript || parseCiscoACLScript;
  const _generateCiscoACL = customModules.generateCiscoACL || generateCiscoACL;
  const _generateJuniperACL = customModules.generateJuniperACL || generateJuniperACL;
  const _generateHuaweiACL = customModules.generateHuaweiACL || generateHuaweiACL;
  const _generateACLScript = customModules.generateACLScript || generateACLScript;

  let passedCount = 0;
  let failedCount = 0;
  const results = [];

  function runTest(id, funcName, inputDesc, expectedDesc, evaluateFn) {
    try {
      const { pass, actual } = evaluateFn();
      if (pass) {
        passedCount++;
        results.push({ id, funcName, inputDesc, expectedDesc, actual: String(actual), status: 'PASS' });
      } else {
        failedCount++;
        results.push({ id, funcName, inputDesc, expectedDesc, actual: String(actual), status: 'FAIL' });
      }
    } catch (err) {
      failedCount++;
      results.push({ id, funcName, inputDesc, expectedDesc, actual: `ERROR: ${err.message}`, status: 'FAIL' });
    }
  }

  // =========================================================================
  // 1. WILDCARD, CIDR & NETWORK MATH (T01 - T11)
  // =========================================================================
  runTest('T01', 'maskToWildcard', '255.255.255.0', '0.0.0.255', () => {
    const actual = _maskToWildcard('255.255.255.0');
    return { pass: actual === '0.0.0.255', actual };
  });

  runTest('T02', 'maskToWildcard', '255.255.240.0', '0.0.15.255', () => {
    const actual = _maskToWildcard('255.255.240.0');
    return { pass: actual === '0.0.15.255', actual };
  });

  runTest('T03', 'maskToWildcard', '24 and numeric 0', '0.0.0.255 and 255.255.255.255', () => {
    const a = _maskToWildcard('24');
    const b = _maskToWildcard(0);
    return { pass: a === '0.0.0.255' && b === '255.255.255.255', actual: `${a} | ${b}` };
  });

  runTest('T04', 'isValidIp', '10.20.10.1', 'true', () => {
    const actual = _isValidIp('10.20.10.1');
    return { pass: actual === true, actual };
  });

  runTest('T05', 'isValidIp', '256.1.1.1 and 10.0.0.1\\n', 'false', () => {
    const a = _isValidIp('256.1.1.1');
    const b = _isValidIp('10.0.0.1\n');
    return { pass: a === false && b === false, actual: `${a} | ${b}` };
  });

  runTest('T06', 'isValidIp', '10.20.10.01 (leading zero)', 'false', () => {
    const actual = _isValidIp('10.20.10.01');
    return { pass: actual === false, actual };
  });

  runTest('T07', 'wildcardMaskToCidr', '255.255.255.255 (/0) and 0.0.0.0 (/32)', '0 and 32', () => {
    const c0 = wildcardMaskToCidr('255.255.255.255');
    const c32 = wildcardMaskToCidr('0.0.0.0');
    const alias0 = wildcardToCidr('255.255.255.255');
    return { pass: c0 === 0 && c32 === 32 && alias0 === 0, actual: `c0=${c0}, c32=${c32}, alias0=${alias0}` };
  });

  runTest('T08', 'subnetMaskToCidr', '0.0.0.0 (/0) and 255.255.255.255 (/32)', '0 and 32', () => {
    const c0 = subnetMaskToCidr('0.0.0.0');
    const c32 = subnetMaskToCidr('255.255.255.255');
    const bad = subnetMaskToCidr('0.0.0.255');
    return { pass: c0 === 0 && c32 === 32 && bad === null, actual: `c0=${c0}, c32=${c32}, bad=${bad}` };
  });

  runTest('T09', 'wildcardMaskToCidr', 'Non-contiguous 0.0.0.254 & 0.0.255.0', 'null (no 2x-256x widening)', () => {
    const a = wildcardMaskToCidr('0.0.0.254');
    const b = wildcardMaskToCidr('0.0.255.0');
    return { pass: a === null && b === null, actual: `${a} | ${b}` };
  });

  runTest('T10', 'maskToWildcard & isValidSubnetMask', 'Reject Cisco wildcard 0.0.0.255', 'empty string and false', () => {
    const wc = _maskToWildcard('0.0.0.255');
    const ok = isValidSubnetMask('0.0.0.255');
    return { pass: wc === '' && ok === false, actual: `wc="${wc}", ok=${ok}` };
  });

  runTest('T11', 'calculateNetworkAddress', '10.20.10.50/24 and 192.168.1.50/0', '10.20.10.0 and 0.0.0.0', () => {
    const a = _calculateNetworkAddress('10.20.10.50', '24');
    const b = _calculateNetworkAddress('192.168.1.50', 0);
    return { pass: a === '10.20.10.0' && b === '0.0.0.0', actual: `${a} | ${b}` };
  });

  // =========================================================================
  // 2. TYPES, PORT NORMALIZATION & XSS/CLI SANITIZERS (S01 - S06)
  // =========================================================================
  runTest('S01', 'normalizePort', 'Boundary ports 0, 65535, -1, 65536', '0, 65535, null, null', () => {
    const a = _normalizePort(0);
    const b = _normalizePort('65535');
    const c = _normalizePort('-1');
    const d = _normalizePort('65536');
    return { pass: a === 0 && b === 65535 && c === null && d === null, actual: `${a},${b},${c},${d}` };
  });

  runTest('S02', 'normalizePort', 'Reject trailing XSS/CLI injection payloads', 'null for 22<img...> and 80 time-range X', () => {
    const a = _normalizePort('22<img src=x onerror=alert(1)>');
    const b = _normalizePort('80 time-range EVIL');
    const c = _normalizePort('80abc');
    return { pass: a === null && b === null && c === null, actual: `${a},${b},${c}` };
  });

  runTest('S03', 'normalizePort', 'Block Object.prototype keys', 'null for constructor / __proto__ / toString', () => {
    const a = _normalizePort('constructor');
    const b = _normalizePort('__proto__');
    const c = _normalizePort('toString');
    return { pass: a === null && b === null && c === null, actual: `${a},${b},${c}` };
  });

  runTest('S04', 'normalizePort', 'Cisco IANA aliases www, isakmp, netbios-ss, tacacs', '80, 500, 139, 49', () => {
    const a = _normalizePort('www');
    const b = _normalizePort('isakmp');
    const c = _normalizePort('netbios-ss');
    const d = _normalizePort('tacacs');
    return { pass: a === 80 && b === 500 && c === 139 && d === 49, actual: `${a},${b},${c},${d}` };
  });

  runTest('S05', 'escapeHtml', 'String and array type-confusion payloads', 'HTML entities escaped for both', () => {
    const s = _escapeHtml('<img src=x onerror="alert(1)">');
    const arr = _escapeHtml(['"><img src=x onerror=alert(1)>']);
    const pass = !s.includes('<') && !arr.includes('<') && arr.includes('&lt;img');
    return { pass, actual: `${s} | ${arr}` };
  });

  runTest('S06', 'sanitizeCliAscii', 'Turkish UTF-8 + CRLF + ? stripping', 'Pure 7-bit ASCII single-line without ?', () => {
    const actual = sanitizeCliAscii('Yönetim şifresi?\nusername pwn', 100);
    const isAscii = /^[\x20-\x7E]*$/.test(actual);
    const pass = isAscii && !actual.includes('?') && !actual.includes('\n') && actual.includes('Yonetim sifresi');
    return { pass, actual };
  });

  // =========================================================================
  // 3. ANALYZER: SHADOWING, GENERALIZATION, RISK ENGINE & METADATA (A01 - A18)
  // =========================================================================
  runTest('A01', 'analyzeACL', 'range 1000-2000 vs eq 1500', 'shadowed-2 error with originalIndex=2', () => {
    const r1 = { ...createDefaultRule(1), protocol: PROTOCOLS.TCP, dstPortOperator: 'range', dstPort: '1000', dstPortEnd: '2000', action: ACTIONS.PERMIT };
    const r2 = { ...createDefaultRule(2), protocol: PROTOCOLS.TCP, dstPortOperator: 'eq', dstPort: '1500', action: ACTIONS.DENY };
    const w = _analyzeACL({ type: ACL_TYPES.EXTENDED_NAMED }, [r1, r2]);
    const hit = w.find(x => x.id === 'shadowed-2' && x.severity === 'error');
    return { pass: Boolean(hit && hit.originalIndex === 2), actual: JSON.stringify(hit || w.map(x => x.id)) };
  });

  runTest('A02', 'analyzeACL', 'range 1000-2000 vs eq 3000 (disjoint)', 'No shadow/partial', () => {
    const r1 = { ...createDefaultRule(1), protocol: PROTOCOLS.TCP, dstPortOperator: 'range', dstPort: '1000', dstPortEnd: '2000', action: ACTIONS.PERMIT };
    const r2 = { ...createDefaultRule(2), protocol: PROTOCOLS.TCP, dstPortOperator: 'eq', dstPort: '3000', action: ACTIONS.DENY };
    const w = _analyzeACL({ type: ACL_TYPES.EXTENDED_NAMED }, [r1, r2]);
    return { pass: !w.some(x => x.id === 'shadowed-2' || x.id === 'partial-2'), actual: JSON.stringify(w.map(x => x.id)) };
  });

  runTest('A03', 'analyzeACL', 'range 1000-2000 vs range 1500-2500 (true correlation)', 'partial-2 warning present', () => {
    const r1 = { ...createDefaultRule(1), protocol: PROTOCOLS.TCP, dstPortOperator: 'range', dstPort: '1000', dstPortEnd: '2000', action: ACTIONS.PERMIT };
    const r2 = { ...createDefaultRule(2), protocol: PROTOCOLS.TCP, dstPortOperator: 'range', dstPort: '1500', dstPortEnd: '2500', action: ACTIONS.DENY };
    const w = _analyzeACL({ type: ACL_TYPES.EXTENDED_NAMED }, [r1, r2]);
    return { pass: w.some(x => x.id === 'partial-2' && !x.message.includes('DENYTED')), actual: JSON.stringify(w.map(x => x.id)) };
  });

  runTest('A04', 'analyzeACL', 'Generalization: permit tcp eq 443 above deny ip any any', 'Zero false shadowed/partial alarms (MIGO-EX-01)', () => {
    const r1 = { ...createDefaultRule(1), protocol: PROTOCOLS.TCP, dstPortOperator: 'eq', dstPort: '443', action: ACTIONS.PERMIT };
    const r2 = { ...createDefaultRule(2), protocol: PROTOCOLS.IP, action: ACTIONS.DENY };
    const w = _analyzeACL({ type: ACL_TYPES.EXTENDED_NAMED }, [r1, r2]);
    return { pass: !w.some(x => x.id === 'shadowed-2' || x.id === 'partial-2'), actual: JSON.stringify(w.map(x => x.id)) };
  });

  runTest('A05', 'analyzeACL', 'permit ip any any vs deny tcp eq 22', 'shadowed-2 error present', () => {
    const r1 = { ...createDefaultRule(1), protocol: PROTOCOLS.IP, action: ACTIONS.PERMIT };
    const r2 = { ...createDefaultRule(2), protocol: PROTOCOLS.TCP, dstPortOperator: 'eq', dstPort: '22', action: ACTIONS.DENY };
    const w = _analyzeACL({ type: ACL_TYPES.EXTENDED_NAMED }, [r1, r2]);
    return { pass: w.some(x => x.id === 'shadowed-2' && x.severity === 'error'), actual: JSON.stringify(w.map(x => x.id)) };
  });

  runTest('A06', 'analyzeACL', 'icmp echo vs echo-reply and echo vs echo', 'No overlap vs full shadow', () => {
    const r1 = { ...createDefaultRule(1), protocol: PROTOCOLS.ICMP, icmpType: 'echo', action: ACTIONS.PERMIT };
    const r2 = { ...createDefaultRule(2), protocol: PROTOCOLS.ICMP, icmpType: 'echo-reply', action: ACTIONS.DENY };
    const r3 = { ...createDefaultRule(3), protocol: PROTOCOLS.ICMP, icmpType: 'echo', action: ACTIONS.DENY };
    const w1 = _analyzeACL({ type: ACL_TYPES.EXTENDED_NAMED }, [r1, r2]);
    const w2 = _analyzeACL({ type: ACL_TYPES.EXTENDED_NAMED }, [r1, r3]);
    const pass = !w1.some(x => x.id === 'shadowed-2' || x.id === 'partial-2') && w2.some(x => x.id === 'shadowed-3' && x.severity === 'error');
    return { pass, actual: `${JSON.stringify(w1.map(x => x.id))} | ${JSON.stringify(w2.map(x => x.id))}` };
  });

  runTest('A07', 'analyzeACL', 'Disabled ACE #2 must not shadow or shift ACE #3 index', 'shadowed-3 reports originalIndex=3', () => {
    const r1 = { ...createDefaultRule(10), id: '10', enabled: true, protocol: PROTOCOLS.IP, action: ACTIONS.PERMIT };
    const r2 = { ...createDefaultRule(20), id: '20', enabled: false, protocol: PROTOCOLS.UDP, action: ACTIONS.DENY };
    const r3 = { ...createDefaultRule(30), id: '30', enabled: true, protocol: PROTOCOLS.TCP, action: ACTIONS.DENY };
    const w = _analyzeACL({ type: ACL_TYPES.EXTENDED_NAMED }, [r1, r2, r3]);
    const hit = w.find(x => x.id === 'shadowed-30');
    return { pass: Boolean(hit && hit.originalIndex === 3 && hit.title.includes('ACE #3')), actual: JSON.stringify(hit || w.map(x => x.id)) };
  });

  runTest('A08', 'analyzeACL', 'Disabled ACE #1 must not shadow active ACE #2', 'No shadowed-2', () => {
    const r1 = { ...createDefaultRule(1), enabled: false, protocol: PROTOCOLS.IP, action: ACTIONS.PERMIT };
    const r2 = { ...createDefaultRule(2), enabled: true, protocol: PROTOCOLS.TCP, action: ACTIONS.DENY };
    const w = _analyzeACL({ type: ACL_TYPES.EXTENDED_NAMED }, [r1, r2]);
    return { pass: !w.some(x => x.id === 'shadowed-2'), actual: JSON.stringify(w.map(x => x.id)) };
  });

  runTest('A09', 'analyzeACL', 'Port neq 0 above any port (MIGO-EX-03)', 'Must NOT falsely mark deny tcp any any as FULLY SHADOWED', () => {
    const r1 = { ...createDefaultRule(1), protocol: PROTOCOLS.TCP, dstPortOperator: 'neq', dstPort: '0', action: ACTIONS.PERMIT };
    const r2 = { ...createDefaultRule(2), protocol: PROTOCOLS.TCP, dstPortOperator: 'any', action: ACTIONS.DENY };
    const w = _analyzeACL({ type: ACL_TYPES.EXTENDED_NAMED }, [r1, r2]);
    return { pass: !w.some(x => x.id === 'shadowed-2'), actual: JSON.stringify(w.map(x => x.id)) };
  });

  runTest('A10', 'analyzeACL', 'range 0 65535 subsumes neq 80; gt 65535 does NOT shadow eq 65535', 'shadowed-2 for range, none for gt 65535', () => {
    const r1 = { ...createDefaultRule(1), protocol: PROTOCOLS.TCP, dstPortOperator: 'range', dstPort: '0', dstPortEnd: '65535', action: ACTIONS.PERMIT };
    const r2 = { ...createDefaultRule(2), protocol: PROTOCOLS.TCP, dstPortOperator: 'neq', dstPort: '80', action: ACTIONS.DENY };
    const w1 = _analyzeACL({ type: ACL_TYPES.EXTENDED_NAMED }, [r1, r2]);

    const r3 = { ...createDefaultRule(1), protocol: PROTOCOLS.TCP, dstPortOperator: 'gt', dstPort: '65535', action: ACTIONS.PERMIT };
    const r4 = { ...createDefaultRule(2), protocol: PROTOCOLS.TCP, dstPortOperator: 'eq', dstPort: '65535', action: ACTIONS.DENY };
    const w2 = _analyzeACL({ type: ACL_TYPES.EXTENDED_NAMED }, [r3, r4]);

    const pass = w1.some(x => x.id === 'shadowed-2' && x.severity === 'error') && !w2.some(x => x.id === 'shadowed-2');
    return { pass, actual: `w1=${JSON.stringify(w1.map(x => x.id))} | w2=${JSON.stringify(w2.map(x => x.id))}` };
  });

  runTest('A11', 'analyzeACL', 'DUPLICATE vs REDUNDANT: /8 above /24 must be REDUNDANT, not DUPLICATE', 'REDUNDANT ACE (not DUPLICATE ACE)', () => {
    const r1 = { ...createDefaultRule(1), srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.0.0.0', srcMask: '255.0.0.0', action: ACTIONS.PERMIT };
    const r2 = { ...createDefaultRule(2), srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.0.0.0', srcMask: '255.255.255.0', action: ACTIONS.PERMIT };
    const w = _analyzeACL({ type: ACL_TYPES.EXTENDED_NAMED }, [r1, r2]);
    const hit = w.find(x => x.id === 'shadowed-2');
    return { pass: Boolean(hit && hit.title.includes('REDUNDANT ACE') && !hit.title.includes('DUPLICATE ACE')), actual: hit ? hit.title : 'none' };
  });

  runTest('A12', 'analyzeACL', 'Host vs /32 semantic equivalence', 'REDUNDANT ACE (shadowed-2 warning)', () => {
    const r1 = { ...createDefaultRule(1), srcType: ADDRESS_TYPES.HOST, srcIp: '10.20.10.1', action: ACTIONS.PERMIT };
    const r2 = { ...createDefaultRule(2), srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.1', srcMask: '255.255.255.255', action: ACTIONS.PERMIT };
    const w = _analyzeACL({ type: ACL_TYPES.EXTENDED_NAMED }, [r1, r2]);
    return { pass: w.some(x => x.id === 'shadowed-2' && x.severity === 'warning'), actual: JSON.stringify(w.map(x => x.id)) };
  });

  runTest('A13', 'analyzeACL', 'Risk engine: 10.20.40.20 eq 22 flagged, 10.140.0.1 eq 22 NOT flagged', 'Exact mgmt subnet detection', () => {
    const rHit = { ...createDefaultRule(1), protocol: PROTOCOLS.TCP, dstType: ADDRESS_TYPES.HOST, dstIp: '10.20.40.20', dstPortOperator: 'eq', dstPort: '22', action: ACTIONS.PERMIT };
    const rMiss = { ...createDefaultRule(1), protocol: PROTOCOLS.TCP, dstType: ADDRESS_TYPES.HOST, dstIp: '10.140.0.1', dstPortOperator: 'eq', dstPort: '22', action: ACTIONS.PERMIT };
    const wHit = _analyzeACL({ type: ACL_TYPES.EXTENDED_NAMED }, [rHit]);
    const wMiss = _analyzeACL({ type: ACL_TYPES.EXTENDED_NAMED }, [rMiss]);
    const pass = wHit.some(x => x.id.includes('risk-mgmt-ssh')) && !wMiss.some(x => x.id.includes('risk-mgmt-ssh'));
    return { pass, actual: `hit=${wHit.some(x => x.id.includes('risk-mgmt-ssh'))}, miss=${wMiss.some(x => x.id.includes('risk-mgmt-ssh'))}` };
  });

  runTest('A14', 'analyzeACL', 'Risk engine evasion resistance: range 20-25, /16 supernet, any eq 22, 0.0.0.0/0', 'All 4 evasions caught!', () => {
    const rRange = { ...createDefaultRule(1), protocol: PROTOCOLS.TCP, dstType: ADDRESS_TYPES.HOST, dstIp: '10.20.40.20', dstPortOperator: 'range', dstPort: '20', dstPortEnd: '25', action: ACTIONS.PERMIT };
    const rSuper = { ...createDefaultRule(1), protocol: PROTOCOLS.TCP, dstType: ADDRESS_TYPES.SUBNET, dstIp: '10.20.0.0', dstMask: '255.255.0.0', dstPortOperator: 'eq', dstPort: '22', action: ACTIONS.PERMIT };
    const rAny22 = { ...createDefaultRule(1), protocol: PROTOCOLS.TCP, dstType: ADDRESS_TYPES.ANY, dstPortOperator: 'eq', dstPort: '22', action: ACTIONS.PERMIT };
    const rZero = { ...createDefaultRule(1), protocol: PROTOCOLS.IP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '0.0.0.0', srcMask: '0.0.0.0', dstType: ADDRESS_TYPES.SUBNET, dstIp: '0.0.0.0', dstMask: '0.0.0.0', action: ACTIONS.PERMIT };

    const c1 = _analyzeACL({ type: ACL_TYPES.EXTENDED_NAMED }, [rRange]).some(x => x.id.includes('risk-mgmt-ssh'));
    const c2 = _analyzeACL({ type: ACL_TYPES.EXTENDED_NAMED }, [rSuper]).some(x => x.id.includes('risk-mgmt-ssh'));
    const c3 = _analyzeACL({ type: ACL_TYPES.EXTENDED_NAMED }, [rAny22]).some(x => x.id.includes('risk-mgmt-ssh'));
    const c4 = _analyzeACL({ type: ACL_TYPES.EXTENDED_NAMED }, [rZero]).some(x => x.id.includes('risk-any-any'));
    return { pass: c1 && c2 && c3 && c4, actual: `range=${c1}, super=${c2}, any22=${c3}, zero=${c4}` };
  });

  runTest('A15', 'analyzeACL', 'No false positive on lt 22 to mgmt subnet & no crash on missing interfaceDirection', '0 mgmt risk & 0 crash', () => {
    const rLt = { ...createDefaultRule(1), protocol: PROTOCOLS.TCP, dstType: ADDRESS_TYPES.HOST, dstIp: '10.20.40.20', dstPortOperator: 'lt', dstPort: '22', action: ACTIONS.PERMIT };
    const w = _analyzeACL({ type: ACL_TYPES.EXTENDED_NAMED, interfaceName: 'Gi0/1' }, [rLt]);
    return { pass: !w.some(x => x.id.includes('risk-mgmt-ssh')), actual: JSON.stringify(w.map(x => x.id)) };
  });

  runTest('A16', 'analyzeACL', 'Huawei VRP without catch-all deny emits huawei-fail-open error', 'huawei-fail-open present', () => {
    const r1 = { ...createDefaultRule(1), protocol: PROTOCOLS.TCP, dstPortOperator: 'eq', dstPort: '443', action: ACTIONS.PERMIT };
    const w = _analyzeACL({ type: ACL_TYPES.EXTENDED_NAMED, vendor: VENDORS.HUAWEI }, [r1]);
    return { pass: w.some(x => x.id === 'huawei-fail-open' && x.severity === 'error'), actual: JSON.stringify(w.map(x => x.id)) };
  });

  runTest('A17', 'analyzeACL', 'Standard ACL mode evaluates source only (flags permit any & shadowing)', 'risk-any-any and shadowed-2', () => {
    const r1 = { ...createDefaultRule(1), protocol: PROTOCOLS.TCP, srcType: ADDRESS_TYPES.ANY, dstType: ADDRESS_TYPES.HOST, dstIp: '192.168.1.50', dstPortOperator: 'eq', dstPort: '80', action: ACTIONS.PERMIT };
    const r2 = { ...createDefaultRule(2), protocol: PROTOCOLS.UDP, srcType: ADDRESS_TYPES.HOST, srcIp: '10.0.0.1', action: ACTIONS.DENY };
    const w = _analyzeACL({ type: ACL_TYPES.STANDARD_NAMED }, [r1, r2]);
    const hasBroad = w.some(x => x.id === 'risk-any-any-1');
    const hasShadow = w.some(x => x.id === 'shadowed-2' && x.severity === 'error');
    return { pass: hasBroad && hasShadow, actual: JSON.stringify(w.map(x => x.id)) };
  });

  runTest('A18', 'analyzeACL & simulatePacketMatch', 'TCP established rule does NOT shadow non-established deny or match fresh SYN packet (MIGO-R-04)', 'No false shadow; SYN hits DENY, established hits PERMIT', () => {
    const r1 = { ...createDefaultRule(1), protocol: PROTOCOLS.TCP, established: true, action: ACTIONS.PERMIT };
    const r2 = { ...createDefaultRule(2), protocol: PROTOCOLS.TCP, dstPortOperator: 'eq', dstPort: '22', action: ACTIONS.DENY };
    const w = _analyzeACL({ type: ACL_TYPES.EXTENDED_NAMED }, [r1, r2]);
    const simSyn = _simulatePacketMatch([r1, r2], { protocol: PROTOCOLS.TCP, srcIp: '10.0.0.1', dstIp: '10.0.0.2', srcPort: '50000', dstPort: '22', established: false });
    const simEst = _simulatePacketMatch([r1, r2], { protocol: PROTOCOLS.TCP, srcIp: '10.0.0.1', dstIp: '10.0.0.2', srcPort: '50000', dstPort: '22', established: true });
    const pass = !w.some(x => x.id === 'shadowed-2' && x.severity === 'error') &&
      !w.some(x => x.id === 'risk-any-any-1') &&
      !w.some(x => x.id === 'risk-mgmt-ssh-1') &&
      simSyn.matchedIndex === 2 && simSyn.action === ACTIONS.DENY &&
      simEst.matchedIndex === 1 && simEst.action === ACTIONS.PERMIT;
    return { pass, actual: `warns=${JSON.stringify(w.map(x => x.id))}, syn=${simSyn.action}@${simSyn.matchedIndex}, est=${simEst.action}@${simEst.matchedIndex}` };
  });

  // =========================================================================
  // 4. SIMULATOR: VALIDATION, ORIGINAL INDEX, STANDARD ACL & HUAWEI (M01 - M05)
  // =========================================================================
  runTest('M01', 'simulatePacketMatch', 'Reject invalid IP 999.999.1.1 and invalid port 70000', 'invalidInput=true for both', () => {
    const r1 = { ...createDefaultRule(1), protocol: PROTOCOLS.IP, action: ACTIONS.PERMIT };
    const resIp = _simulatePacketMatch([r1], { protocol: PROTOCOLS.TCP, srcIp: '999.999.1.1', dstIp: '10.0.0.1', dstPort: '80' });
    const resPort = _simulatePacketMatch([r1], { protocol: PROTOCOLS.TCP, srcIp: '10.0.0.1', dstIp: '10.0.0.2', dstPort: '70000' });
    return { pass: Boolean(resIp.invalidInput && resPort.invalidInput), actual: `ip=${resIp.invalidInput}, port=${resPort.invalidInput}` };
  });

  runTest('M02', 'simulatePacketMatch', 'Preserve original 1-based ACE index across disabled rules', 'matchedIndex === 3 (not 2)', () => {
    const r1 = { ...createDefaultRule(1), enabled: true, protocol: PROTOCOLS.UDP, action: ACTIONS.PERMIT };
    const r2 = { ...createDefaultRule(2), enabled: false, protocol: PROTOCOLS.IP, action: ACTIONS.DENY };
    const r3 = { ...createDefaultRule(3), enabled: true, protocol: PROTOCOLS.TCP, dstPortOperator: 'eq', dstPort: '443', action: ACTIONS.PERMIT };
    const res = _simulatePacketMatch([r1, r2, r3], { protocol: PROTOCOLS.TCP, srcIp: '10.0.0.1', dstIp: '10.0.0.2', dstPort: '443' });
    return { pass: res.matched && res.matchedIndex === 3, actual: `matchedIndex=${res.matchedIndex}` };
  });

  runTest('M03', 'simulatePacketMatch', 'Fail-closed on incomplete range (missing dstPortEnd)', 'Does NOT match port 22', () => {
    const r1 = { ...createDefaultRule(1), protocol: PROTOCOLS.TCP, dstPortOperator: 'range', dstPort: '1000', dstPortEnd: '', action: ACTIONS.PERMIT };
    const res = _simulatePacketMatch([r1], { protocol: PROTOCOLS.TCP, srcIp: '10.0.0.1', dstIp: '10.0.0.2', dstPort: '22' });
    return { pass: !res.matched && res.implicitDeny === true, actual: `matched=${res.matched}` };
  });

  runTest('M04', 'simulatePacketMatch', 'Huawei VRP unmatched packet reports defaultPermit=true (PERMIT)', 'defaultPermit=true, action=permit', () => {
    const r1 = { ...createDefaultRule(1), protocol: PROTOCOLS.TCP, dstPortOperator: 'eq', dstPort: '443', action: ACTIONS.PERMIT };
    const res = _simulatePacketMatch([r1], { protocol: PROTOCOLS.TCP, srcIp: '1.2.3.4', dstIp: '10.0.0.5', dstPort: '22' }, { vendor: VENDORS.HUAWEI });
    return { pass: !res.matched && res.defaultPermit === true && res.action === ACTIONS.PERMIT, actual: JSON.stringify(res) };
  });

  runTest('M05', 'simulatePacketMatch', 'Standard ACL matches source only regardless of protocol/port', 'Matches Rule 1 PERMIT for UDP/53', () => {
    const r1 = { ...createDefaultRule(1), protocol: PROTOCOLS.TCP, srcType: ADDRESS_TYPES.ANY, dstType: ADDRESS_TYPES.HOST, dstIp: '192.168.1.50', dstPortOperator: 'eq', dstPort: '80', action: ACTIONS.PERMIT };
    const res = _simulatePacketMatch([r1], { protocol: PROTOCOLS.UDP, srcIp: '10.9.9.9', dstIp: '8.8.8.8', dstPort: '53' }, { config: { type: ACL_TYPES.STANDARD_NAMED } });
    return { pass: res.matched && res.action === ACTIONS.PERMIT, actual: JSON.stringify({ matched: res.matched, action: res.action }) };
  });

  // =========================================================================
  // 5. MULTI-VENDOR CLI GENERATORS & EXPORTER (G01 - G10)
  // =========================================================================
  runTest('G01', 'generateCiscoACL', 'Fail-closed on invalid numbered ID (MY_SECURE_ACL) & empty ACL interface omission', 'Halts generation; omits fail-open ip access-group', () => {
    const r1 = { ...createDefaultRule(1), protocol: PROTOCOLS.TCP, dstPortOperator: 'eq', dstPort: '80', action: ACTIONS.PERMIT };
    const badNum = _generateCiscoACL({ type: ACL_TYPES.EXTENDED_NUMBERED, identifier: 'MY_SECURE_ACL', interfaceName: 'Gi0/0' }, [r1]);
    const emptyAcl = _generateCiscoACL({ type: ACL_TYPES.EXTENDED_NUMBERED, identifier: '101', interfaceName: 'Gi0/0' }, []);
    const pass = badNum.includes('[ERROR]') && !badNum.includes('ip access-group') && !emptyAcl.includes('ip access-group');
    return { pass, actual: `badNumHasBind=${badNum.includes('ip access-group')}, emptyHasBind=${emptyAcl.includes('ip access-group')}` };
  });

  runTest('G02', 'generateCiscoACL', 'Port 0 preserved, alias https->443, canonical subnet IP, 7-bit ASCII Turkish remark, single spaces', 'Valid IOS syntax with zero UTF-8 or double spaces', () => {
    const r1 = { ...createDefaultRule(1), protocol: PROTOCOLS.TCP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '192.168.1.50', srcMask: '24', dstPortOperator: 'eq', dstPort: 'https', log: true, remark: 'Web Sunucusu erişim?' };
    const r2 = { ...createDefaultRule(2), protocol: PROTOCOLS.TCP, dstPortOperator: 'eq', dstPort: 0, action: ACTIONS.DENY };
    const out = _generateCiscoACL({ type: ACL_TYPES.EXTENDED_NAMED, identifier: 'CORP_ACL', interfaceName: 'Gi0/1', interfaceDirection: 'in' }, [r1, r2]);
    const isAscii = /^[\x0A\x20-\x7E]*$/.test(out);
    const pass = isAscii &&
      out.includes('permit tcp 192.168.1.0 0.0.0.255 any eq 443 log') &&
      !out.includes('  log') &&
      out.includes('deny tcp any any eq 0') &&
      out.includes('remark Web Sunucusu erisim');
    return { pass, actual: out };
  });

  runTest('G03', 'generateCiscoACL', 'Block CRLF & CLI injection in identifier/interface/remark', 'No injected global commands', () => {
    const r1 = { ...createDefaultRule(1), protocol: PROTOCOLS.IP, remark: 'ok\nusername backdoor privilege 15 secret 123' };
    const out1 = _generateCiscoACL({ type: ACL_TYPES.EXTENDED_NAMED, identifier: 'ACL\nusername pwn', interfaceName: 'Gi0/1' }, [r1]);
    const out2 = _generateCiscoACL({ type: ACL_TYPES.EXTENDED_NAMED, identifier: 'SAFE_ACL', interfaceName: 'Gi0/1\nusername pwn' }, [r1]);
    const lines2 = out2.split('\n');
    const injectedLine = lines2.some(l => l.trim().startsWith('username '));
    const pass = out1.includes('[ERROR]') && !out1.includes('ip access-list') && !injectedLine && !out2.includes('interface Gi0/1');
    return { pass, actual: `out1Err=${out1.includes('[ERROR]')}, injectedLine=${injectedLine}` };
  });

  runTest('G04', 'generateJuniperACL', 'Valid hierarchical syntax: { } addresses, filter input, hierarchical interfaces, no set mix', '100% hierarchical commit-ready JunOS', () => {
    const r1 = { ...createDefaultRule(1), protocol: PROTOCOLS.TCP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '192.168.1.50', srcMask: '24', dstType: ADDRESS_TYPES.HOST, dstIp: '10.0.0.5', dstPortOperator: 'eq', dstPort: 'www', remark: 'Web HTTP' };
    const r2 = { ...createDefaultRule(2), protocol: PROTOCOLS.ICMP, icmpType: 'echo', action: ACTIONS.PERMIT, remark: 'Ping' };
    const r3 = { ...createDefaultRule(3), protocol: PROTOCOLS.IP, action: ACTIONS.DENY, log: true, remark: 'Default Deny' };
    const out = _generateJuniperACL({ type: ACL_TYPES.EXTENDED_NAMED, identifier: 'DMZ_FILTER', interfaceName: 'ge-0/0/0.10', interfaceDirection: 'in' }, [r1, r2, r3]);
    const pass = out.includes('source-address {\n                        192.168.1.0/24;\n                    }') &&
      out.includes('destination-address {\n                        10.0.0.5/32;\n                    }') &&
      out.includes('destination-port 80;') &&
      out.includes('icmp-type echo-request;') &&
      !out.includes('set interfaces') &&
      !out.includes('filter in ') &&
      out.includes('unit 10 {') &&
      out.includes('input DMZ_FILTER;') &&
      !out.includes('from {\n                }');
    return { pass, actual: out };
  });

  runTest('G05', 'generateJuniperACL', 'Block single-line JunOS hierarchical block escape injection', 'Halts generation on { } ; # payload', () => {
    const r1 = { ...createDefaultRule(1), protocol: PROTOCOLS.IP, action: ACTIONS.PERMIT };
    const out = _generateJuniperACL({
      type: ACL_TYPES.EXTENDED_NAMED,
      identifier: 'MY_F { } } } system { login { user backdoor { class super-user; } } } #'
    }, [r1]);
    const pass = out.includes('[ERROR]') && !out.includes('firewall {') && !out.includes('system {');
    return { pass, actual: out };
  });

  runTest('G06', 'generateJuniperACL', 'Unique term names on cloned remarks + gt 65535 / non-contiguous fail-closed', 'Distinct term names; bad rules omitted', () => {
    const r1 = { ...createDefaultRule(1), protocol: PROTOCOLS.TCP, dstPortOperator: 'eq', dstPort: '80', remark: 'Same Remark' };
    const r2 = { ...createDefaultRule(2), protocol: PROTOCOLS.TCP, dstPortOperator: 'eq', dstPort: '443', remark: 'Same Remark', action: ACTIONS.DENY };
    const rBad = { ...createDefaultRule(3), protocol: PROTOCOLS.TCP, dstPortOperator: 'gt', dstPort: '65535', action: ACTIONS.PERMIT };
    const out = _generateJuniperACL({ type: ACL_TYPES.EXTENDED_NAMED, identifier: 'UNIQ_F' }, [r1, r2, rBad]);
    const termMatches = out.match(/term\s+[A-Za-z0-9_-]+\s+\{/g) || [];
    const uniqueTerms = new Set(termMatches);
    const pass = termMatches.length === 2 && uniqueTerms.size === 2 && out.includes('[ERROR] ACE #3');
    return { pass, actual: `terms=${JSON.stringify(termMatches)}` };
  });

  runTest('G07', 'generateHuaweiACL', 'Explicit final deny ip (fail-closed!), acl number 3000, neq->lt+gt, VRP ICMP, inbound default', 'Valid fail-closed VRP CLI', () => {
    const r1 = { ...createDefaultRule(1), protocol: PROTOCOLS.TCP, dstPortOperator: 'neq', dstPort: '80', action: ACTIONS.PERMIT };
    const r2 = { ...createDefaultRule(2), protocol: PROTOCOLS.ICMP, icmpType: 'time-exceeded', action: ACTIONS.PERMIT };
    const r3 = { ...createDefaultRule(3), protocol: PROTOCOLS.TCP, dstPortOperator: 'eq', dstPort: 0, action: ACTIONS.DENY };
    const out = _generateHuaweiACL({ type: ACL_TYPES.EXTENDED_NUMBERED, identifier: '3000', interfaceName: 'GE0/0/1', interfaceDirection: 'IN' }, [r1, r2, r3]);
    const pass = out.includes('system-view') &&
      out.includes('acl number 3000') &&
      !out.includes('acl name 3000') &&
      !out.includes('destination-port neq') &&
      out.includes('destination-port lt 80') &&
      out.includes('destination-port gt 80') &&
      out.includes('icmp-type ttl-exceeded') &&
      out.includes('destination-port eq 0') &&
      out.includes('deny ip') &&
      out.includes('traffic-filter inbound acl 3000');
    return { pass, actual: out };
  });

  runTest('G08', 'generateACLScript', 'Case-insensitive vendor dispatch & null safety', 'Routes JUNIPER and HUAWEI properly', () => {
    const r1 = { ...createDefaultRule(1), protocol: PROTOCOLS.TCP, dstPortOperator: 'eq', dstPort: '443' };
    const jun = _generateACLScript({ vendor: 'JUNIPER', identifier: 'F1' }, [r1]);
    const hua = _generateACLScript({ vendor: 'HUAWEI', identifier: 'H1' }, [r1]);
    return { pass: jun.includes('firewall {') && hua.includes('acl name H1 advance'), actual: `jun=${jun.includes('firewall {')}, hua=${hua.includes('acl name H1 advance')}` };
  });

  runTest('G09', 'generateJuniperACL & generateHuaweiACL', 'Block ICMP Object.prototype injection (constructor) & Huawei NaN/out-of-range numbered ACL (MIGO-R-03/10)', 'All rejected fail-closed with 0 native-code / NaN output', () => {
    const badIcmpRule = { ...createDefaultRule(1), protocol: PROTOCOLS.ICMP, icmpType: 'constructor', action: ACTIONS.PERMIT };
    const junOut = _generateJuniperACL({ type: ACL_TYPES.EXTENDED_NAMED, identifier: 'ICMP_SAFE' }, [badIcmpRule]);
    const huaOut = _generateHuaweiACL({ type: ACL_TYPES.EXTENDED_NAMED, identifier: 'ICMP_SAFE' }, [badIcmpRule]);
    const huaHuge = _generateHuaweiACL({ type: ACL_TYPES.EXTENDED_NUMBERED, identifier: '9'.repeat(400) }, [createDefaultRule(1)]);
    const huaZero = _generateHuaweiACL({ type: ACL_TYPES.EXTENDED_NUMBERED, identifier: '0' }, [createDefaultRule(1)]);
    const ciscoLeadZero = _generateCiscoACL({ type: ACL_TYPES.EXTENDED_NUMBERED, identifier: '0100' }, [createDefaultRule(1)]);

    const pass = !junOut.includes('native code') && junOut.includes('[ERROR]') &&
      !huaOut.includes('native code') && huaOut.includes('[ERROR]') &&
      !huaHuge.includes('NaN') && huaHuge.includes('[ERROR]') &&
      huaZero.includes('[ERROR]') && ciscoLeadZero.includes('[ERROR]');
    return { pass, actual: `junErr=${junOut.includes('[ERROR]')}, huaErr=${huaOut.includes('[ERROR]')}, hugeNaN=${huaHuge.includes('NaN')}, cisco0100=${ciscoLeadZero.includes('[ERROR]')}` };
  });

  runTest('G10', 'generateHuaweiACL & generateCiscoACL & generateJuniperACL', 'Huawei multi-code ICMP notes (3/3, 11/0, 12/0, 5/0) & fail-closed programmatic aclType injection across all 3 vendors (MIGO-R-05/06)', 'All 4 VRP ICMP notes present; zero raw aclType injection across all 3 vendors', () => {
    const icmpRules = [
      { ...createDefaultRule(1), protocol: PROTOCOLS.ICMP, icmpType: 'unreachable', action: ACTIONS.PERMIT },
      { ...createDefaultRule(2), protocol: PROTOCOLS.ICMP, icmpType: 'time-exceeded', action: ACTIONS.PERMIT },
      { ...createDefaultRule(3), protocol: PROTOCOLS.ICMP, icmpType: 'parameter-problem', action: ACTIONS.PERMIT },
      { ...createDefaultRule(4), protocol: PROTOCOLS.ICMP, icmpType: 'redirect', action: ACTIONS.PERMIT }
    ];
    const huaIcmp = _generateHuaweiACL({ type: ACL_TYPES.EXTENDED_NAMED, identifier: 'ICMP_NOTES' }, icmpRules);
    const hasNotes = huaIcmp.includes('port-unreachable 3/3') &&
      huaIcmp.includes('ttl-exceeded 11/0') &&
      huaIcmp.includes('12/0 pointer-indicates-error') &&
      huaIcmp.includes('5/0 network-redirect');

    const evilTypeCfg = { type: 'x\nusername pwn privilege 15', identifier: 'BAD ID' };
    const ciscoBad = _generateCiscoACL(evilTypeCfg, [createDefaultRule(1)]);
    const junBad = _generateJuniperACL(evilTypeCfg, [createDefaultRule(1)]);
    const huaBad = _generateHuaweiACL(evilTypeCfg, [createDefaultRule(1)]);
    const noInject = [ciscoBad, junBad, huaBad].every(out =>
      out.includes('[ERROR]') && !out.includes('username pwn')
    );

    return { pass: hasNotes && noInject, actual: `notes=${hasNotes}, noInject=${noInject}` };
  });

  // =========================================================================
  // 6. REVERSE CISCO PARSER & ROUND-TRIP FIDELITY (P01 - P09)
  // =========================================================================
  runTest('P01', 'parseCiscoACLScript', 'show access-lists header + sequence numbers + (42 matches) + established + log', 'Parses cleanly with established=true', () => {
    const cli = `Extended IP access list AUDIT_TEST\n 10 permit tcp any gt 1023 10.0.0.0 0.0.0.255 eq 443 established log (42 matches)\n 20 deny ip any any (1 match)`;
    const p = _parseCiscoACLScript(cli);
    const pass = p.config.identifier === 'AUDIT_TEST' &&
      p.rules.length === 2 &&
      p.rules[0].srcPortOperator === 'gt' && p.rules[0].srcPort === '1023' &&
      p.rules[0].dstPortOperator === 'eq' && p.rules[0].dstPort === '443' &&
      p.rules[0].established === true && p.rules[0].log === true &&
      p.rules[1].action === ACTIONS.DENY;
    return { pass, actual: JSON.stringify({ id: p.config.identifier, len: p.rules.length, r0: p.rules[0] }) };
  });

  runTest('P02', 'parseCiscoACLScript', 'Canonical Cisco Standard ACL bare host: access-list 10 permit 192.168.1.50', 'Parsed as HOST (NEVER permit any!)', () => {
    const p1 = _parseCiscoACLScript('access-list 10 permit 192.168.1.50');
    const p2 = _parseCiscoACLScript('ip access-list standard VTY\n permit 10.20.40.5 log');
    const pass = p1.rules.length === 1 && p1.rules[0].srcType === ADDRESS_TYPES.HOST && p1.rules[0].srcIp === '192.168.1.50' &&
      p2.rules.length === 1 && p2.rules[0].srcType === ADDRESS_TYPES.HOST && p2.rules[0].srcIp === '10.20.40.5' && p2.rules[0].log === true;
    return { pass, actual: JSON.stringify({ p1: p1.rules[0], p2: p2.rules[0] }) };
  });

  runTest('P03', 'parseCiscoACLScript', '/0 round-trip: deny ip 0.0.0.0 255.255.255.255 any', 'Preserves 0.0.0.0 255.255.255.255 (NOT /32 0.0.0.0!)', () => {
    const p = _parseCiscoACLScript('ip access-list extended ZERO_TEST\n deny ip 0.0.0.0 255.255.255.255 any');
    const regen = _generateCiscoACL(p.config, p.rules);
    const pass = p.rules.length === 1 && p.rules[0].srcMask === '0.0.0.0' && regen.includes('deny ip 0.0.0.0 255.255.255.255 any');
    return { pass, actual: regen };
  });

  runTest('P04', 'parseCiscoACLScript', 'show access-lists wildcard bits syntax: 10 permit 10.20.10.0, wildcard bits 0.0.0.255', 'Parses subnet 10.20.10.0/24', () => {
    const p = _parseCiscoACLScript('Standard IP access list 10\n 10 permit 10.20.10.0, wildcard bits 0.0.0.255 (12 matches)');
    const pass = p.rules.length === 1 && p.rules[0].srcType === ADDRESS_TYPES.SUBNET && p.rules[0].srcMask === '255.255.255.0';
    return { pass, actual: JSON.stringify(p.rules[0]) };
  });

  runTest('P05', 'parseCiscoACLScript', 'Fail-closed on unsupported GRE, object-group, time-range, bare permit', 'Rejected with errors (0 fail-open rules)', () => {
    const cli = `ip access-list extended UNSUP\n permit gre host 1.1.1.1 host 2.2.2.2\n permit tcp object-group GRP any eq 80\n permit ip any any time-range WORK\n permit`;
    const p = _parseCiscoACLScript(cli);
    return { pass: p.rules.length === 0 && p.errors.length >= 4, actual: `rules=${p.rules.length}, errors=${p.errors.length}` };
  });

  runTest('P06', 'parseCiscoACLScript', 'Named Cisco ports www & isakmp normalized cleanly + non-contiguous wildcard preserved', 'www->80, isakmp->500, wildcard 0.0.0.254 kept', () => {
    const cli = `ip access-list extended ALIAS_TEST\n permit tcp 10.0.0.0 0.0.0.254 host 10.0.0.5 eq www\n permit udp any any eq isakmp`;
    const p = _parseCiscoACLScript(cli);
    const pass = p.rules.length === 2 &&
      p.rules[0].srcWildcard === '0.0.0.254' && p.rules[0].srcMask === '' && p.rules[0].dstPort === '80' &&
      p.rules[1].dstPort === '500';
    return { pass, actual: JSON.stringify(p.rules) };
  });

  runTest('P07', 'parseCiscoACLScript', 'ICMP echo vs echo-reply parsed and analyzed cleanly', 'No shadow between echo and echo-reply', () => {
    const p = _parseCiscoACLScript('ip access-list extended TEST_ICMP\n permit icmp any any echo\n deny icmp any any echo-reply');
    const w = _analyzeACL(p.config, p.rules);
    return { pass: p.rules.length === 2 && p.rules[0].icmpType === 'echo' && p.rules[1].icmpType === 'echo-reply' && !w.some(x => x.id === 'shadowed-2'), actual: JSON.stringify(w.map(x => x.id)) };
  });

  runTest('P08', 'parseCiscoACLScript', 'Non-string input & oversized input DoS cap', 'No crash; rules capped <= 500', () => {
    const pNull = _parseCiscoACLScript(null);
    const big = 'ip access-list extended BIG\n' + ' permit ip any any\n'.repeat(700);
    const pBig = _parseCiscoACLScript(big);
    return { pass: pNull.rules.length === 0 && pNull.errors.length > 0 && pBig.rules.length === 500 && pBig.warnings.length > 0, actual: `bigLen=${pBig.rules.length}` };
  });

  runTest('P09', 'parseCiscoACLScript', 'log <tag> must NOT swallow fragments/ack/established constraints (MIGO-R-02)', 'fragments & ack rejected fail-closed; log established sets established=true', () => {
    const pFrag = _parseCiscoACLScript('ip access-list extended F1\n permit ip any any log fragments');
    const pAck = _parseCiscoACLScript('ip access-list extended F2\n permit tcp any any eq 80 log ack');
    const pEst = _parseCiscoACLScript('ip access-list extended F3\n permit tcp any any eq 80 log established');
    const pass = pFrag.rules.length === 0 && pFrag.errors.length > 0 &&
      pAck.rules.length === 0 && pAck.errors.length > 0 &&
      pEst.rules.length === 1 && pEst.rules[0].log === true && pEst.rules[0].established === true;
    return { pass, actual: `frag=${pFrag.rules.length}, ack=${pAck.rules.length}, est=${pEst.rules.length}/${pEst.rules[0]?.established}/${pEst.rules[0]?.log}` };
  });

  // =========================================================================
  // 7. STARTER TEMPLATES SECURITY VERIFICATION (TM01 - TM03)
  // =========================================================================
  runTest('TM01', 'getStarterTemplates', '[CORP-VLAN] Zero-Trust blocks Management VLAN 443/80/ICMP & permits Public 443 + DC SMB/445', 'Mgmt=DENY, Public443=PERMIT, DC445=PERMIT', () => {
    const corp = getStarterTemplates().find(t => t.config.identifier === 'USER_VLAN_IN');
    const mgmt443 = _simulatePacketMatch(corp.rules, { protocol: PROTOCOLS.TCP, srcIp: '10.20.10.55', dstIp: '10.20.40.1', dstPort: '443' });
    const mgmt80 = _simulatePacketMatch(corp.rules, { protocol: PROTOCOLS.TCP, srcIp: '10.20.10.55', dstIp: '10.20.40.1', dstPort: '80' });
    const mgmtIcmp = _simulatePacketMatch(corp.rules, { protocol: PROTOCOLS.ICMP, srcIp: '10.20.10.55', dstIp: '10.20.40.1', icmpType: 'echo' });
    const voice443 = _simulatePacketMatch(corp.rules, { protocol: PROTOCOLS.TCP, srcIp: '10.20.10.55', dstIp: '10.20.20.5', dstPort: '443' });
    const pub443 = _simulatePacketMatch(corp.rules, { protocol: PROTOCOLS.TCP, srcIp: '10.20.10.55', dstIp: '1.1.1.1', dstPort: '443' });
    const dcSmb = _simulatePacketMatch(corp.rules, { protocol: PROTOCOLS.TCP, srcIp: '10.20.10.55', dstIp: '10.20.30.10', dstPort: '445' });
    const dirDnsTcp = _simulatePacketMatch(corp.rules, { protocol: PROTOCOLS.TCP, srcIp: '10.20.10.55', dstIp: '8.8.8.8', dstPort: '53' });

    const pass = mgmt443.action === ACTIONS.DENY &&
      mgmt80.action === ACTIONS.DENY &&
      mgmtIcmp.action === ACTIONS.DENY &&
      voice443.action === ACTIONS.DENY &&
      pub443.action === ACTIONS.PERMIT &&
      dcSmb.action === ACTIONS.PERMIT &&
      dirDnsTcp.action === ACTIONS.DENY;
    return { pass, actual: `mgmt443=${mgmt443.action}, mgmt80=${mgmt80.action}, mgmtIcmp=${mgmtIcmp.action}, voice=${voice443.action}, pub443=${pub443.action}, dcSmb=${dcSmb.action}, dnsTcp=${dirDnsTcp.action}` };
  });

  runTest('TM02', 'getStarterTemplates', '[VLAN-ISO] permits Guest DHCP Discover & blocks all RFC 1918 (10/8, 172.16/12, 192.168/16)', 'DHCP=PERMIT, all RFC1918=DENY, Public=PERMIT', () => {
    const iso = getStarterTemplates().find(t => t.config.identifier === 'GUEST_ISOLATION_ACL');
    const dhcp = _simulatePacketMatch(iso.rules, { protocol: PROTOCOLS.UDP, srcIp: '0.0.0.0', dstIp: '255.255.255.255', srcPort: '68', dstPort: '67' });
    const r10 = _simulatePacketMatch(iso.rules, { protocol: PROTOCOLS.TCP, srcIp: '192.168.50.10', dstIp: '10.1.2.3', dstPort: '443' });
    const r172 = _simulatePacketMatch(iso.rules, { protocol: PROTOCOLS.TCP, srcIp: '192.168.50.10', dstIp: '172.16.5.5', dstPort: '443' });
    const r192 = _simulatePacketMatch(iso.rules, { protocol: PROTOCOLS.TCP, srcIp: '192.168.50.10', dstIp: '192.168.10.1', dstPort: '443' });
    const pub = _simulatePacketMatch(iso.rules, { protocol: PROTOCOLS.TCP, srcIp: '192.168.50.10', dstIp: '8.8.4.4', dstPort: '443' });
    const pass = dhcp.action === ACTIONS.PERMIT && r10.action === ACTIONS.DENY && r172.action === ACTIONS.DENY && r192.action === ACTIONS.DENY && pub.action === ACTIONS.PERMIT;
    return { pass, actual: `dhcp=${dhcp.action}, r10=${r10.action}, r172=${r172.action}, r192=${r192.action}, pub=${pub.action}` };
  });

  runTest('TM03', 'getStarterTemplates', 'All template remarks are 7-bit ASCII and [DMZ]/[CORP-VLAN] have 0 false Generalization partial alarms', '100% ASCII remarks & 0 false partial alarms on final deny', () => {
    const templates = getStarterTemplates();
    const allAscii = templates.every(tmpl => tmpl.rules.every(r => /^[\x20-\x7E]*$/.test(r.remark || '')));
    const dmz = templates.find(t => t.config.identifier === 'WEB_DMZ_ACL');
    const corp = templates.find(t => t.config.identifier === 'USER_VLAN_IN');
    const dmzWarnings = _analyzeACL(dmz.config, dmz.rules);
    const corpWarnings = _analyzeACL(corp.config, corp.rules);
    const dmzFalsePartial = dmzWarnings.filter(w => w.id === 'partial-4').length;
    const corpFalsePartial = corpWarnings.filter(w => w.id === 'partial-34').length;
    return { pass: allAscii && dmzFalsePartial === 0 && corpFalsePartial === 0, actual: `ascii=${allAscii}, dmzP4=${dmzFalsePartial}, corpP34=${corpFalsePartial}` };
  });

  // =========================================================================
  // 8. i18n KEY & PLACEHOLDER PARITY VERIFICATION (I01)
  // =========================================================================
  runTest('I01', 'i18n', 'Exact TR/EN key parity and {placeholder} token parity', '0 missing keys and 0 placeholder mismatches', () => {
    const flatten = (obj, prefix = '') => {
      const out = {};
      for (const [k, v] of Object.entries(obj)) {
        const key = prefix ? `${prefix}.${k}` : k;
        if (v && typeof v === 'object') Object.assign(out, flatten(v, key));
        else out[key] = String(v);
      }
      return out;
    };
    const trFlat = flatten(translations.tr);
    const enFlat = flatten(translations.en);
    const trKeys = Object.keys(trFlat).sort();
    const enKeys = Object.keys(enFlat).sort();
    const missingInEn = trKeys.filter(k => !(k in enFlat));
    const missingInTr = enKeys.filter(k => !(k in trFlat));
    const tokenMismatches = [];
    for (const k of trKeys) {
      if (!(k in enFlat)) continue;
      const trToks = [...new Set(trFlat[k].match(/\{[a-zA-Z0-9_]+\}/g) || [])].sort().join(',');
      const enToks = [...new Set(enFlat[k].match(/\{[a-zA-Z0-9_]+\}/g) || [])].sort().join(',');
      if (trToks !== enToks) tokenMismatches.push(`${k}: tr=[${trToks}] vs en=[${enToks}]`);
    }
    const pass = missingInEn.length === 0 && missingInTr.length === 0 && tokenMismatches.length === 0;
    return { pass, actual: `missEn=${missingInEn.length}, missTr=${missingInTr.length}, tokMismatch=${tokenMismatches.join(';')}` };
  });

  return { passedCount, failedCount, total: passedCount + failedCount, results };
}

// Auto-run ONLY when invoked directly via Node.js CLI (zero side effects when imported)
async function maybeRunCli() {
  if (typeof process === 'undefined' || !Array.isArray(process.argv) || !process.argv[1]) return;
  const { pathToFileURL } = await import('node:url');
  if (pathToFileURL(process.argv[1]).href !== import.meta.url) return;

  console.log('==================================================================');
  console.log('  ACL GENERATOR — UNIT & INTEGRATION TEST SUITE');
  console.log('==================================================================\n');
  const summary = runFullTestSuite();
  summary.results.forEach(r => {
    if (r.status === 'PASS') {
      console.log(`[PASS] ${r.id} | ${r.funcName} - ${r.inputDesc}`);
    } else {
      console.error(`[FAIL] ${r.id} | ${r.funcName} - ${r.inputDesc}. Expected: ${r.expectedDesc}, Actual: ${r.actual}`);
    }
  });
  console.log('\n==================================================================');
  console.log(`TOTAL: ${summary.total} | PASSED: ${summary.passedCount} | FAILED: ${summary.failedCount}`);
  console.log(`FINAL DECISION: ${summary.failedCount === 0 ? 'PASS' : 'FAIL'}`);
  console.log('==================================================================');
  if (summary.failedCount > 0) {
    process.exitCode = 1;
  }
}

maybeRunCli();
