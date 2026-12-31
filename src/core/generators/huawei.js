/**
 * Huawei VRP ACL Generator
 * (Fail-Closed Explicit Deny, Basic/Advanced & Numbered/Named Compliant, VRP ICMP/Port Translation)
 */

import {
  ACL_TYPES,
  ACTIONS,
  ADDRESS_TYPES,
  PROTOCOLS,
  normalizePort,
  sanitizeCliAscii,
  isValidInterfaceName
} from '../types.js';
import { isValidIp, ipToInt, intToIp, maskToWildcard } from '../wildcard.js';

// Null-prototype frozen map prevents Object.prototype leaks ('constructor', '__proto__', etc.)
const HUAWEI_ICMP_MAP = Object.freeze(Object.assign(Object.create(null), {
  'echo': 'echo',
  'echo-reply': 'echo-reply',
  'unreachable': 'port-unreachable',
  'time-exceeded': 'ttl-exceeded',
  'parameter-problem': '12 0',
  'redirect': '5 0'
}));

const HUAWEI_ICMP_NOTES = Object.freeze(Object.assign(Object.create(null), {
  'unreachable': 'Huawei VRP requires specific ICMP Type 3 codes (mapped to port-unreachable 3/3; add fragmentation-needed 3/4 if PMTUD is needed).',
  'time-exceeded': 'Huawei VRP requires specific ICMP Type 11 codes (mapped to ttl-exceeded 11/0; add fragment-reassembly-time-exceeded 11/1 if needed).',
  'parameter-problem': 'Huawei VRP requires specific ICMP Type 12 codes (mapped to 12/0 pointer-indicates-error).',
  'redirect': 'Huawei VRP requires specific ICMP Type 5 codes (mapped to 5/0 network-redirect; use 5/1 host-redirect if needed).'
}));

const VALID_PORT_OPS = new Set(['any', 'eq', 'neq', 'gt', 'lt', 'range']);
const VALID_ACL_TYPES = new Set(Object.values(ACL_TYPES));

function resolveHuaweiAddress(type, ip, mask, rawWildcard) {
  if (!type || type === ADDRESS_TYPES.ANY) {
    return { ok: true, text: 'any' };
  }
  if (type === ADDRESS_TYPES.HOST) {
    if (!isValidIp(ip)) {
      return { ok: false, error: 'Invalid host IP address' };
    }
    return { ok: true, text: `${ip.trim()} 0` };
  }
  if (type === ADDRESS_TYPES.SUBNET) {
    if (!isValidIp(ip)) {
      return { ok: false, error: 'Invalid subnet IP address' };
    }
    const hasExplicitMask = mask !== null && mask !== undefined && String(mask).trim() !== '';
    let wildcard = hasExplicitMask ? maskToWildcard(mask) : '';
    if (!hasExplicitMask && rawWildcard && isValidIp(rawWildcard)) {
      wildcard = rawWildcard.trim();
    }
    if (!wildcard) {
      return { ok: false, error: 'Invalid subnet mask or wildcard' };
    }
    const ipInt = ipToInt(ip);
    const wildInt = ipToInt(wildcard);
    const canonicalIp = intToIp((ipInt & ~wildInt) >>> 0);
    return { ok: true, text: `${canonicalIp} ${wildcard}` };
  }
  return { ok: false, error: 'Unsupported address type' };
}

/**
 * Resolves port criteria into an array of valid Huawei VRP port clauses.
 * Because VRP does not support 'neq', expands 'neq P' into ['lt P', 'gt P'] variants.
 */
function resolveHuaweiPortVariants(operator, port, portEnd, portPrefix = 'destination-port') {
  const op = (operator || 'any').toString().trim().toLowerCase();
  if (op === 'any') return { ok: true, variants: [''] };
  if (!VALID_PORT_OPS.has(op)) {
    return { ok: false, error: 'Unsupported port operator' };
  }

  const p1 = normalizePort(port);
  if (p1 === null) {
    return { ok: false, error: `Invalid port value for operator "${op}"` };
  }

  if (op === 'eq') {
    return { ok: true, variants: [`${portPrefix} eq ${p1}`] };
  }
  if (op === 'gt') {
    if (p1 >= 65535) return { ok: false, error: `Invalid VRP port condition "gt ${p1}" (empty range)` };
    return { ok: true, variants: [`${portPrefix} gt ${p1}`] };
  }
  if (op === 'lt') {
    if (p1 <= 0) return { ok: false, error: `Invalid VRP port condition "lt ${p1}" (empty range)` };
    return { ok: true, variants: [`${portPrefix} lt ${p1}`] };
  }
  if (op === 'range') {
    const p2 = normalizePort(portEnd);
    if (p2 === null) {
      return { ok: false, error: 'Missing or invalid range end port' };
    }
    return { ok: true, variants: [`${portPrefix} range ${Math.min(p1, p2)} ${Math.max(p1, p2)}`] };
  }
  if (op === 'neq') {
    // Huawei VRP has no 'neq' operator -> decompose cleanly into lt P and/or gt P
    const variants = [];
    if (p1 > 0) variants.push(`${portPrefix} lt ${p1}`);
    if (p1 < 65535) variants.push(`${portPrefix} gt ${p1}`);
    return { ok: true, variants };
  }
  return { ok: false, error: 'Unsupported port operator' };
}

function isUnconditionalCatchAll(rule, isExtended) {
  if (!rule) return false;
  if (rule.srcType && rule.srcType !== ADDRESS_TYPES.ANY) return false;
  if (!isExtended) return true;
  const proto = String(rule.protocol || PROTOCOLS.IP).trim().toLowerCase();
  if (proto !== PROTOCOLS.IP) return false;
  if (rule.dstType && rule.dstType !== ADDRESS_TYPES.ANY) return false;
  return true;
}

export function generateHuaweiACL(config = {}, rules = []) {
  const safeConfig = config || {};
  const safeRules = Array.isArray(rules) ? rules : [];
  const lines = [];
  const activeRules = safeRules.filter(r => r && r.enabled);

  const aclType = safeConfig.type || ACL_TYPES.EXTENDED_NAMED;
  if (!VALID_ACL_TYPES.has(aclType)) {
    lines.push(`# [ERROR] Unsupported Huawei VRP ACL type (fail-closed; generation halted).`);
    return lines.join('\n');
  }
  const isNamed = aclType === ACL_TYPES.STANDARD_NAMED || aclType === ACL_TYPES.EXTENDED_NAMED;
  const isExtended = aclType === ACL_TYPES.EXTENDED_NUMBERED || aclType === ACL_TYPES.EXTENDED_NAMED;

  const defaultId = isNamed ? 'MY_ACL' : (isExtended ? '3000' : '2000');
  const rawId = safeConfig.identifier !== undefined && safeConfig.identifier !== null
    ? String(safeConfig.identifier).trim()
    : '';
  const candidateId = rawId || defaultId;

  let aclHeaderCmd = '';
  let aclRefCmd = '';
  let mappingNote = '';

  if (isNamed) {
    // Huawei VRP named ACLs MUST start with a letter and contain no spaces/metachars
    if (!/^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(candidateId)) {
      lines.push(`# [ERROR] Invalid Huawei VRP named ACL identifier (must start with an ASCII letter, [A-Za-z0-9_-] only).`);
      lines.push(`# [ERROR] Generation halted (fail-closed).`);
      return lines.join('\n');
    }
    const modeKw = isExtended ? 'advance' : 'basic';
    aclHeaderCmd = `acl name ${candidateId} ${modeKw}`;
    aclRefCmd = `acl name ${candidateId}`;
  } else {
    // Numbered ACL: VRP Basic = 2000-2999, Advanced = 3000-3999 (also accepts valid Cisco IPv4 numbered ranges with explicit mapping note)
    if (!/^[1-9]\d{0,3}$/.test(candidateId)) {
      lines.push(`# [ERROR] Invalid Huawei VRP numbered ACL identifier (expected ${isExtended ? '3000-3999' : '2000-2999'}).`);
      lines.push(`# [ERROR] Generation halted (fail-closed).`);
      return lines.join('\n');
    }
    let num = Number(candidateId);
    const isValidCiscoExt = (num >= 100 && num <= 199) || (num >= 2000 && num <= 2699);
    const isValidCiscoStd = (num >= 1 && num <= 99) || (num >= 1300 && num <= 1999);
    if (isExtended) {
      if (num >= 3000 && num <= 3999) {
        // Native VRP Advanced range
      } else if (isValidCiscoExt) {
        const mapped = 3000 + (num % 1000);
        mappingNote = `# [NOTE] Cisco numbered ACL ${num} mapped to valid Huawei VRP Advanced ACL number ${mapped} (3000-3999).`;
        num = mapped;
      } else {
        lines.push(`# [ERROR] Out-of-range Huawei VRP numbered Advanced ACL identifier (expected 3000-3999).`);
        lines.push(`# [ERROR] Generation halted (fail-closed).`);
        return lines.join('\n');
      }
    } else {
      if (num >= 2000 && num <= 2999) {
        // Native VRP Basic range
      } else if (isValidCiscoStd) {
        const mapped = 2000 + (num % 1000);
        mappingNote = `# [NOTE] Cisco numbered ACL ${num} mapped to valid Huawei VRP Basic ACL number ${mapped} (2000-2999).`;
        num = mapped;
      } else {
        lines.push(`# [ERROR] Out-of-range Huawei VRP numbered Basic ACL identifier (expected 2000-2999).`);
        lines.push(`# [ERROR] Generation halted (fail-closed).`);
        return lines.join('\n');
      }
    }
    aclHeaderCmd = `acl number ${num}`;
    aclRefCmd = `acl ${num}`;
  }

  lines.push(`system-view`);
  if (mappingNote) lines.push(mappingNote);
  lines.push(aclHeaderCmd);

  let nextRuleNum = 5;
  let emittedCount = 0;
  let lastEmittedRule = null;

  activeRules.forEach((rule, idx) => {
    const aceNum = idx + 1;
    const action = String(rule.action || '').trim().toLowerCase();
    if (action !== ACTIONS.PERMIT && action !== ACTIONS.DENY) {
      lines.push(`# [ERROR] ACE #${aceNum}: Invalid action (rule omitted).`);
      return;
    }

    const protocol = isExtended ? String(rule.protocol || PROTOCOLS.IP).trim().toLowerCase() : PROTOCOLS.IP;
    if (isExtended && ![PROTOCOLS.IP, PROTOCOLS.TCP, PROTOCOLS.UDP, PROTOCOLS.ICMP].includes(protocol)) {
      lines.push(`# [ERROR] ACE #${aceNum}: Unsupported protocol (rule omitted).`);
      return;
    }

    const srcAddr = resolveHuaweiAddress(rule.srcType, rule.srcIp, rule.srcMask, rule.srcWildcard);
    if (!srcAddr.ok) {
      lines.push(`# [ERROR] ACE #${aceNum}: ${srcAddr.error} (rule omitted).`);
      return;
    }

    let dstAddr = { ok: true, text: 'any' };
    if (isExtended) {
      dstAddr = resolveHuaweiAddress(rule.dstType, rule.dstIp, rule.dstMask, rule.dstWildcard);
      if (!dstAddr.ok) {
        lines.push(`# [ERROR] ACE #${aceNum}: ${dstAddr.error} (rule omitted).`);
        return;
      }
    }

    const isTcpUdp = isExtended && (protocol === PROTOCOLS.TCP || protocol === PROTOCOLS.UDP);
    let srcPortRes = { ok: true, variants: [''] };
    let dstPortRes = { ok: true, variants: [''] };
    if (isTcpUdp) {
      srcPortRes = resolveHuaweiPortVariants(rule.srcPortOperator, rule.srcPort, rule.srcPortEnd, 'source-port');
      if (!srcPortRes.ok) {
        lines.push(`# [ERROR] ACE #${aceNum} src-port: ${srcPortRes.error} (rule omitted).`);
        return;
      }
      dstPortRes = resolveHuaweiPortVariants(rule.dstPortOperator, rule.dstPort, rule.dstPortEnd, 'destination-port');
      if (!dstPortRes.ok) {
        lines.push(`# [ERROR] ACE #${aceNum} dst-port: ${dstPortRes.error} (rule omitted).`);
        return;
      }
    }

    let icmpToken = '';
    if (isExtended && protocol === PROTOCOLS.ICMP && rule.icmpType && rule.icmpType !== 'any') {
      const icmpKey = String(rule.icmpType).trim().toLowerCase();
      if (!Object.prototype.hasOwnProperty.call(HUAWEI_ICMP_MAP, icmpKey)) {
        lines.push(`# [ERROR] ACE #${aceNum}: Unsupported ICMP type (rule omitted).`);
        return;
      }
      if (Object.prototype.hasOwnProperty.call(HUAWEI_ICMP_NOTES, icmpKey)) {
        lines.push(`# [NOTE] ACE #${aceNum}: ${HUAWEI_ICMP_NOTES[icmpKey]}`);
      }
      icmpToken = `icmp-type ${HUAWEI_ICMP_MAP[icmpKey]}`;
    }

    const tcpFlagToken = (isExtended && protocol === PROTOCOLS.TCP && rule.established) ? 'tcp-flag established' : '';
    const logToken = rule.log ? 'logging' : '';
    const safeDesc = sanitizeCliAscii(rule.remark || '', 127);

    for (const sp of srcPortRes.variants) {
      for (const dp of dstPortRes.variants) {
        const rNum = nextRuleNum;
        nextRuleNum += 5;

        let tokens;
        if (isExtended) {
          const srcPart = srcAddr.text === 'any' ? '' : `source ${srcAddr.text}`;
          const dstPart = dstAddr.text === 'any' ? '' : `destination ${dstAddr.text}`;
          tokens = ['rule', String(rNum), action, protocol, srcPart, sp, dstPart, dp, icmpToken, tcpFlagToken, logToken];
        } else {
          // Basic ACL (2000-2999 / basic): source only, no protocol/destination/ports
          const srcPart = srcAddr.text === 'any' ? '' : `source ${srcAddr.text}`;
          tokens = ['rule', String(rNum), action, srcPart, logToken];
        }

        lines.push(` ${tokens.filter(Boolean).join(' ')}`);
        if (safeDesc) {
          lines.push(` rule ${rNum} description ${safeDesc}`);
        }
        emittedCount++;
        lastEmittedRule = rule;
      }
    }
  });

  // Fail-closed protection: Huawei VRP traffic-filter defaults to PERMIT when unmatched!
  // Append explicit final deny rule whenever last emitted rule is not already an unconditional catch-all.
  if (emittedCount > 0 && !isUnconditionalCatchAll(lastEmittedRule, isExtended)) {
    const finalNum = nextRuleNum;
    const denyCmd = isExtended ? `rule ${finalNum} deny ip` : `rule ${finalNum} deny`;
    lines.push(` ${denyCmd}`);
    lines.push(` rule ${finalNum} description Explicit default deny (Huawei VRP traffic-filter fails open without this)`);
  }

  lines.push(`quit`);

  if (safeConfig.interfaceName && String(safeConfig.interfaceName).trim()) {
    const rawIface = String(safeConfig.interfaceName).trim();
    if (emittedCount === 0) {
      lines.push(`# [WARN] No valid active rules; interface traffic-filter omitted to prevent fail-open.`);
    } else if (!isValidInterfaceName(rawIface)) {
      lines.push(`# [ERROR] Invalid interface name; interface application omitted.`);
    } else {
      // Safe inbound default (never flips undefined/'IN'/'inbound' to 'outbound')
      const rawDir = String(safeConfig.interfaceDirection || 'in').trim().toLowerCase();
      const huaweiDir = (rawDir === 'out' || rawDir === 'outbound' || rawDir === 'output') ? 'outbound' : 'inbound';
      lines.push(`interface ${rawIface}`);
      lines.push(` traffic-filter ${huaweiDir} ${aclRefCmd}`);
      lines.push(`quit`);
    }
  }

  lines.push(`return`);

  return lines.join('\n');
}
