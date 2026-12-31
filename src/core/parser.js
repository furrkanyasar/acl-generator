/**
 * Reverse Cisco IOS / IOS-XE ACL Parser Module
 * (Supports show running-config & show access-lists, Sequence Numbers, Match Counters,
 *  Wildcard-Bits Syntax, Bare Standard Host IPs, /0 Preservation, Fail-Closed Error Reporting & DoS Caps)
 */

import {
  ACL_TYPES,
  ACTIONS,
  PROTOCOLS,
  ADDRESS_TYPES,
  VALID_ICMP_TYPES,
  createDefaultRule,
  normalizePort,
  sanitizeCliAscii,
  sanitizeCliIdentifier,
  sanitizeInterfaceName
} from './types.js';
import {
  isValidIp,
  wildcardMaskToCidr,
  intToIp,
  cidrToSubnetInt
} from './wildcard.js';

const MAX_INPUT_BYTES = 256 * 1024;
const MAX_PARSED_RULES = 500;

const SUPPORTED_PROTOCOLS = new Set([PROTOCOLS.IP, PROTOCOLS.TCP, PROTOCOLS.UDP, PROTOCOLS.ICMP]);
const UNSUPPORTED_PROTOCOLS = new Set(['gre', 'esp', 'ahp', 'ospf', 'eigrp', 'pim', 'nos', 'igmp', 'pcp', 'ipinip']);
const UNSUPPORTED_CONSTRAINTS = new Set(['time-range', 'dscp', 'precedence', 'tos', 'fragments', 'reflect', 'evaluate', 'ttl', 'option', 'ack', 'rst', 'fin', 'psh', 'syn', 'urg', 'match-all', 'match-any']);

/**
 * Converts a contiguous Cisco wildcard mask to dotted subnet mask (including 255.255.255.255 -> 0.0.0.0).
 * Returns '' for non-contiguous wildcards so caller preserves raw wildcard without widening.
 */
function wildcardToSubnetMask(wildcardStr) {
  const cidr = wildcardMaskToCidr(wildcardStr);
  if (cidr === null) return '';
  const maskInt = cidrToSubnetInt(cidr);
  return maskInt !== null ? intToIp(maskInt) : '';
}

function stripTrailingMatchCounter(line) {
  return line.replace(/\s*\(\s*\d+\s+match(?:es)?\s*\)\s*$/i, '').trim();
}

function normalizeWildcardBitsSyntax(line) {
  // Converts Cisco 'show access-lists' form: '10.20.10.0, wildcard bits 0.0.0.255' -> '10.20.10.0 0.0.0.255'
  return line.replace(/,\s*wildcard\s+bits\s+/gi, ' ');
}

export function parseCiscoACLScript(rawText) {
  const config = {
    type: ACL_TYPES.EXTENDED_NAMED,
    identifier: 'PARSED_ACL',
    interfaceName: '',
    interfaceDirection: 'in'
  };
  const rules = [];
  const warnings = [];
  const errors = [];

  if (typeof rawText !== 'string') {
    errors.push('Invalid input: expected a Cisco CLI string.');
    return { config, rules, warnings, errors };
  }

  let boundedText = rawText;
  if (boundedText.length > MAX_INPUT_BYTES) {
    warnings.push(`Input exceeded ${MAX_INPUT_BYTES} bytes and was truncated to prevent browser DoS.`);
    boundedText = boundedText.slice(0, MAX_INPUT_BYTES);
  }

  const rawLines = boundedText
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .split('\n');

  let currentRemark = '';
  let ruleCounter = 1;
  let currentInterface = '';
  let aclHeaderSeen = false;
  let inSecondaryAclBlock = false;
  let explicitHeaderIdentifier = '';

  for (let lineIdx = 0; lineIdx < rawLines.length; lineIdx++) {
    const lineNo = lineIdx + 1;
    let line = rawLines[lineIdx].trim();
    if (!line || line.startsWith('!') || line.toLowerCase() === 'exit' || line.toLowerCase() === 'end') {
      continue;
    }

    line = stripTrailingMatchCounter(line);
    line = normalizeWildcardBitsSyntax(line);
    const lowerLine = line.toLowerCase();

    // 1. Interface block header
    if (lowerLine.startsWith('interface ')) {
      const rawIface = line.slice('interface '.length).trim();
      const safeIface = sanitizeInterfaceName(rawIface);
      if (safeIface) {
        currentInterface = safeIface;
      } else {
        warnings.push(`Line ${lineNo}: Ignored invalid interface name "${sanitizeCliAscii(rawIface, 40)}".`);
        currentInterface = '';
      }
      inSecondaryAclBlock = false;
      continue;
    }

    // 2. Interface ACL binding
    if (lowerLine.startsWith('ip access-group ')) {
      const parts = line.split(/\s+/);
      if (parts.length >= 3) {
        const boundId = sanitizeCliIdentifier(parts[2], '', 63);
        const dirToken = (parts[3] || 'in').toLowerCase();
        const normDir = (dirToken === 'out' || dirToken === 'outbound') ? 'out' : 'in';

        // Do not let an unrelated second interface access-group overwrite our parsed ACL
        if (!explicitHeaderIdentifier || !boundId || boundId === explicitHeaderIdentifier) {
          if (boundId) config.identifier = boundId;
          config.interfaceDirection = normDir;
          if (currentInterface) config.interfaceName = currentInterface;
        } else {
          warnings.push(`Line ${lineNo}: Ignored access-group for different ACL "${boundId}" (keeping "${explicitHeaderIdentifier}").`);
        }
      }
      continue;
    }

    // 3. 'show access-lists' headers: 'Extended IP access list NAME' / 'Standard IP access list ID'
    const showAclMatch = line.match(/^(extended|standard)\s+ip\s+access\s+list\s+(\S+)/i);
    if (showAclMatch) {
      const kind = showAclMatch[1].toLowerCase();
      const rawId = showAclMatch[2];
      if (aclHeaderSeen && rules.length > 0) {
        warnings.push(`Line ${lineNo}: Multiple ACL blocks detected ("${sanitizeCliAscii(rawId, 40)}"); only the first ACL block was imported.`);
        inSecondaryAclBlock = true;
        continue;
      }
      aclHeaderSeen = true;
      inSecondaryAclBlock = false;
      const isNum = /^\d+$/.test(rawId);
      if (kind === 'extended') {
        config.type = isNum ? ACL_TYPES.EXTENDED_NUMBERED : ACL_TYPES.EXTENDED_NAMED;
      } else {
        config.type = isNum ? ACL_TYPES.STANDARD_NUMBERED : ACL_TYPES.STANDARD_NAMED;
      }
      config.identifier = isNum ? rawId : sanitizeCliIdentifier(rawId, 'PARSED_ACL', 63, true);
      explicitHeaderIdentifier = config.identifier;
      continue;
    }

    // 4. 'ip access-list extended|standard <NAME>' (ignore global 'ip access-list logging/resequence/...' commands)
    if (lowerLine.startsWith('ip access-list ')) {
      const parts = line.split(/\s+/);
      const subCmd = (parts[2] || '').toLowerCase();
      if (subCmd !== 'extended' && subCmd !== 'standard') {
        warnings.push(`Line ${lineNo}: Ignored global non-ACL directive "${sanitizeCliAscii(line, 60)}".`);
        continue;
      }
      if (parts.length >= 4) {
        const rawId = parts[3];
        if (aclHeaderSeen && rules.length > 0) {
          warnings.push(`Line ${lineNo}: Multiple ACL blocks detected ("${sanitizeCliAscii(rawId, 40)}"); only the first ACL block was imported.`);
          inSecondaryAclBlock = true;
          continue;
        }
        aclHeaderSeen = true;
        inSecondaryAclBlock = false;
        config.type = subCmd === 'extended' ? ACL_TYPES.EXTENDED_NAMED : ACL_TYPES.STANDARD_NAMED;
        config.identifier = sanitizeCliIdentifier(rawId, 'PARSED_ACL', 63, true);
        explicitHeaderIdentifier = config.identifier;
      }
      continue;
    }

    if (inSecondaryAclBlock) {
      continue;
    }

    let tokens = line.split(/\s+/);
    if (tokens.length === 0) continue;

    // 5. Handle numbered 'access-list <N> ...'
    if (tokens[0].toLowerCase() === 'access-list') {
      if (tokens.length < 3 || !/^[1-9]\d*$/.test(tokens[1])) {
        errors.push(`Line ${lineNo}: Malformed or invalid access-list number in "${sanitizeCliAscii(line, 60)}" rejected (fail-closed).`);
        continue;
      }
      const num = Number(tokens[1]);
      let detectedType = null;
      if ((num >= 100 && num <= 199) || (num >= 2000 && num <= 2699)) {
        detectedType = ACL_TYPES.EXTENDED_NUMBERED;
      } else if ((num >= 1 && num <= 99) || (num >= 1300 && num <= 1999)) {
        detectedType = ACL_TYPES.STANDARD_NUMBERED;
      } else {
        errors.push(`Line ${lineNo}: Unsupported non-IPv4 access-list number ${num} (supported: 1-99, 100-199, 1300-1999, 2000-2699).`);
        continue;
      }

      if (aclHeaderSeen && explicitHeaderIdentifier && explicitHeaderIdentifier !== tokens[1] && rules.length > 0) {
        warnings.push(`Line ${lineNo}: Multiple numbered ACLs detected (${tokens[1]} vs ${explicitHeaderIdentifier}); keeping first ACL.`);
        continue;
      }
      aclHeaderSeen = true;
      config.type = detectedType;
      config.identifier = tokens[1];
      explicitHeaderIdentifier = tokens[1];
      tokens = tokens.slice(2);
    }

    // 6. Strip optional leading sequence number (e.g. '10 permit ...' or '20 remark ...')
    if (tokens.length >= 2 && /^\d+$/.test(tokens[0])) {
      tokens = tokens.slice(1);
    }

    if (tokens.length === 0) continue;

    // 7. Strict remark token check (only when remark is actually the leading command keyword)
    if (tokens[0].toLowerCase() === 'remark') {
      currentRemark = sanitizeCliAscii(tokens.slice(1).join(' '), 100);
      continue;
    }

    const actionCandidate = tokens[0].toLowerCase();
    if (actionCandidate !== ACTIONS.PERMIT && actionCandidate !== ACTIONS.DENY) {
      warnings.push(`Line ${lineNo}: Skipped unrecognized directive "${sanitizeCliAscii(line, 60)}".`);
      continue;
    }

    if (rules.length >= MAX_PARSED_RULES) {
      warnings.push(`Maximum limit of ${MAX_PARSED_RULES} ACE rules reached; remaining lines skipped.`);
      break;
    }

    // Reject incomplete lines like bare 'permit' or 'deny' (fail-closed, never turn into permit ip any any!)
    if (tokens.length < 2) {
      errors.push(`Line ${lineNo}: Incomplete ACE "${sanitizeCliAscii(line, 60)}" rejected (fail-closed).`);
      continue;
    }

    // Reject object-group references explicitly instead of misparsing them as IPs
    if (tokens.some(tk => tk.toLowerCase() === 'object-group')) {
      errors.push(`Line ${lineNo}: Unsupported "object-group" syntax in "${sanitizeCliAscii(line, 60)}" rejected (fail-closed).`);
      continue;
    }

    const rule = createDefaultRule(ruleCounter);
    rule.action = actionCandidate;
    if (currentRemark) {
      rule.remark = currentRemark;
      currentRemark = '';
    }

    const isExtended = config.type.includes('extended');
    const bodyTokens = tokens.slice(1);

    // Strip known trailing options (log-input, log [tag], established) and detect unsupported fail-open constraints
    let hasUnsupportedConstraint = false;
    const unsupportedFound = [];
    let scanEnd = bodyTokens.length;

    while (scanEnd > 0) {
      const last = bodyTokens[scanEnd - 1].toLowerCase();
      if (last === 'log' || last === 'log-input') {
        rule.log = true;
        if (last === 'log-input') {
          warnings.push(`Line ${lineNo}: "log-input" normalized to "log" (input interface/MAC detail not modeled).`);
        }
        scanEnd--;
        continue;
      }
      // Handle 'log <tag>' or 'log-input <tag>' ONLY when the trailing token is NOT a reserved ACL constraint/flag!
      if (
        scanEnd >= 2 &&
        (bodyTokens[scanEnd - 2].toLowerCase() === 'log' || bodyTokens[scanEnd - 2].toLowerCase() === 'log-input') &&
        !UNSUPPORTED_CONSTRAINTS.has(last) &&
        last !== 'established' &&
        last !== 'log' &&
        last !== 'log-input'
      ) {
        rule.log = true;
        if (bodyTokens[scanEnd - 2].toLowerCase() === 'log-input') {
          warnings.push(`Line ${lineNo}: "log-input" normalized to "log" (input interface/MAC detail not modeled).`);
        }
        scanEnd -= 2;
        continue;
      }
      if (last === 'established') {
        rule.established = true;
        scanEnd--;
        continue;
      }
      // Check two-token unsupported constraints (time-range <name>, dscp <val>, precedence <val>, tos <val>, ttl <val>, reflect <name>, evaluate <name>)
      if (scanEnd >= 2 && UNSUPPORTED_CONSTRAINTS.has(bodyTokens[scanEnd - 2].toLowerCase())) {
        hasUnsupportedConstraint = true;
        unsupportedFound.push(`${bodyTokens[scanEnd - 2]} ${bodyTokens[scanEnd - 1]}`);
        scanEnd -= 2;
        continue;
      }
      if (UNSUPPORTED_CONSTRAINTS.has(last)) {
        hasUnsupportedConstraint = true;
        unsupportedFound.push(last);
        scanEnd--;
        continue;
      }
      break;
    }

    if (hasUnsupportedConstraint) {
      // Fail-closed on unsupported constraints on PERMIT rules (would silently widen access!)
      const msg = `Line ${lineNo}: Unsupported ACL constraint (${unsupportedFound.join(', ')}) in "${sanitizeCliAscii(line, 70)}" — rule skipped to prevent silent policy widening.`;
      errors.push(msg);
      warnings.push(msg);
      continue;
    }

    const coreTokens = bodyTokens.slice(0, scanEnd);
    let idx = 0;

    if (isExtended) {
      if (idx >= coreTokens.length) {
        errors.push(`Line ${lineNo}: Missing protocol/address in "${sanitizeCliAscii(line, 60)}" (rejected).`);
        continue;
      }
      const protoCandidate = coreTokens[idx].toLowerCase();
      if (SUPPORTED_PROTOCOLS.has(protoCandidate)) {
        rule.protocol = protoCandidate;
        idx++;
      } else if (UNSUPPORTED_PROTOCOLS.has(protoCandidate)) {
        const msg = `Line ${lineNo}: Unsupported protocol "${protoCandidate}" in "${sanitizeCliAscii(line, 60)}" — rule skipped (fail-closed).`;
        errors.push(msg);
        warnings.push(msg);
        continue;
      } else {
        const msg = `Line ${lineNo}: Unrecognized extended ACL protocol "${sanitizeCliAscii(protoCandidate, 30)}" — rule skipped (fail-closed).`;
        errors.push(msg);
        warnings.push(msg);
        continue;
      }
    }

    // Parse Source Address (mandatory!)
    const srcRes = parseAddressToken(coreTokens, idx, rule, 'src', isExtended);
    if (!srcRes.ok) {
      errors.push(`Line ${lineNo}: ${srcRes.error} in "${sanitizeCliAscii(line, 60)}" (rejected).`);
      continue;
    }
    idx = srcRes.nextIdx;

    // Parse Source Port (TCP/UDP only)
    if (isExtended && (rule.protocol === PROTOCOLS.TCP || rule.protocol === PROTOCOLS.UDP)) {
      const spRes = parsePortToken(coreTokens, idx, rule, 'src');
      if (!spRes.ok) {
        errors.push(`Line ${lineNo}: ${spRes.error} (rejected).`);
        continue;
      }
      idx = spRes.nextIdx;
    }

    // Parse Destination Address (Extended Only, mandatory!)
    if (isExtended) {
      const dstRes = parseAddressToken(coreTokens, idx, rule, 'dst', isExtended);
      if (!dstRes.ok) {
        errors.push(`Line ${lineNo}: ${dstRes.error} in "${sanitizeCliAscii(line, 60)}" (rejected).`);
        continue;
      }
      idx = dstRes.nextIdx;
    }

    // Parse Destination Port (TCP/UDP only)
    if (isExtended && (rule.protocol === PROTOCOLS.TCP || rule.protocol === PROTOCOLS.UDP)) {
      const dpRes = parsePortToken(coreTokens, idx, rule, 'dst');
      if (!dpRes.ok) {
        errors.push(`Line ${lineNo}: ${dpRes.error} (rejected).`);
        continue;
      }
      idx = dpRes.nextIdx;
    }

    // Parse ICMP Type (ICMP only)
    if (isExtended && rule.protocol === PROTOCOLS.ICMP && idx < coreTokens.length) {
      const icmpCandidate = coreTokens[idx].toLowerCase();
      if (VALID_ICMP_TYPES.includes(icmpCandidate)) {
        rule.icmpType = icmpCandidate;
        idx++;
      } else {
        warnings.push(`Line ${lineNo}: Unsupported ICMP type "${sanitizeCliAscii(icmpCandidate, 30)}" — rule skipped (fail-closed).`);
        errors.push(`Line ${lineNo}: Unsupported ICMP type "${sanitizeCliAscii(icmpCandidate, 30)}".`);
        continue;
      }
    }

    // Reject trailing unparsed tokens (e.g. Cisco multi-port 'eq www 443' or unknown modifiers) to avoid silent widening
    if (idx < coreTokens.length) {
      const leftover = sanitizeCliAscii(coreTokens.slice(idx).join(' '), 50);
      const msg = `Line ${lineNo}: Unparsed trailing tokens "${leftover}" in "${sanitizeCliAscii(line, 70)}" — rule skipped (fail-closed).`;
      errors.push(msg);
      warnings.push(msg);
      continue;
    }

    if (rule.established && rule.protocol !== PROTOCOLS.TCP) {
      rule.established = false;
      warnings.push(`Line ${lineNo}: Ignored "established" flag on non-TCP rule.`);
    }

    rule.id = String(ruleCounter++);
    rules.push(rule);
  }

  return { config, rules, warnings, errors };
}

function parseAddressToken(tokens, idx, rule, prefix, isExtended = true) {
  if (idx >= tokens.length) {
    return { ok: false, error: `Missing ${prefix} address` };
  }

  const t0 = tokens[idx].toLowerCase();
  if (t0 === 'any') {
    rule[`${prefix}Type`] = ADDRESS_TYPES.ANY;
    return { ok: true, nextIdx: idx + 1 };
  }

  if (t0 === 'host') {
    if (idx + 1 >= tokens.length || !isValidIp(tokens[idx + 1])) {
      return { ok: false, error: `Invalid ${prefix} host IP` };
    }
    rule[`${prefix}Type`] = ADDRESS_TYPES.HOST;
    rule[`${prefix}Ip`] = tokens[idx + 1].trim();
    return { ok: true, nextIdx: idx + 2 };
  }

  if (!isValidIp(tokens[idx])) {
    return { ok: false, error: `Invalid ${prefix} IP address` };
  }

  // Check if followed by a valid wildcard IP (<IP> <WILDCARD>)
  if (idx + 1 < tokens.length && isValidIp(tokens[idx + 1])) {
    const ipStr = tokens[idx].trim();
    const wildStr = tokens[idx + 1].trim();
    rule[`${prefix}Type`] = ADDRESS_TYPES.SUBNET;
    rule[`${prefix}Ip`] = ipStr;
    rule[`${prefix}Wildcard`] = wildStr;
    rule[`${prefix}Mask`] = wildcardToSubnetMask(wildStr); // '' if non-contiguous, '0.0.0.0' if 255.255.255.255
    return { ok: true, nextIdx: idx + 2 };
  }

  // Canonical Cisco Standard ACL bare host form: 'permit 192.168.1.50' -> HOST (NEVER silently ANY!)
  if (!isExtended) {
    rule[`${prefix}Type`] = ADDRESS_TYPES.HOST;
    rule[`${prefix}Ip`] = tokens[idx].trim();
    return { ok: true, nextIdx: idx + 1 };
  }

  return { ok: false, error: `Missing wildcard mask for ${prefix} address (use "host <IP>" or "<IP> <wildcard>")` };
}

function parsePortToken(tokens, idx, rule, prefix) {
  if (idx >= tokens.length) return { ok: true, nextIdx: idx };

  const op = tokens[idx].toLowerCase();
  if (['eq', 'neq', 'gt', 'lt'].includes(op)) {
    if (idx + 1 >= tokens.length) {
      return { ok: false, error: `Missing port operand for "${op}"` };
    }
    const norm = normalizePort(tokens[idx + 1]);
    if (norm === null) {
      return { ok: false, error: `Unrecognized port "${sanitizeCliAscii(tokens[idx + 1], 30)}"` };
    }
    rule[`${prefix}PortOperator`] = op;
    rule[`${prefix}Port`] = String(norm);
    return { ok: true, nextIdx: idx + 2 };
  }

  if (op === 'range') {
    if (idx + 2 >= tokens.length) {
      return { ok: false, error: 'Incomplete port range (expected 2 port operands)' };
    }
    const p1 = normalizePort(tokens[idx + 1]);
    const p2 = normalizePort(tokens[idx + 2]);
    if (p1 === null || p2 === null) {
      return { ok: false, error: `Invalid port range "${sanitizeCliAscii(tokens[idx + 1], 20)} ${sanitizeCliAscii(tokens[idx + 2], 20)}"` };
    }
    rule[`${prefix}PortOperator`] = 'range';
    rule[`${prefix}Port`] = String(Math.min(p1, p2));
    rule[`${prefix}PortEnd`] = String(Math.max(p1, p2));
    return { ok: true, nextIdx: idx + 3 };
  }

  return { ok: true, nextIdx: idx };
}
