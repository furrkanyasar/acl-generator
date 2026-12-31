/**
 * Traffic Packet Matcher & Simulator Engine
 * (Validated Inputs, Original ACE Indexing, Standard-ACL & Vendor-Aware First-Match Diagnostics)
 */

import { ACL_TYPES, ACTIONS, PROTOCOLS, ADDRESS_TYPES, VENDORS, normalizePort } from './types.js';
import { isValidIp, ipToInt, maskToWildcard } from './wildcard.js';

function matchIp(ruleType, ruleIp, ruleMask, ruleWildcard, packetIp) {
  if (!isValidIp(packetIp)) return false;
  if (!ruleType || ruleType === ADDRESS_TYPES.ANY) return true;

  if (ruleType === ADDRESS_TYPES.HOST) {
    return isValidIp(ruleIp) && ruleIp.trim() === packetIp.trim();
  }

  if (ruleType === ADDRESS_TYPES.SUBNET) {
    if (!isValidIp(ruleIp)) return false;
    const hasExplicitMask = ruleMask !== null && ruleMask !== undefined && String(ruleMask).trim() !== '';
    let wildcard = hasExplicitMask ? maskToWildcard(ruleMask) : '';
    if (!hasExplicitMask && ruleWildcard && isValidIp(ruleWildcard)) {
      wildcard = ruleWildcard.trim();
    }
    if (!wildcard) return false;

    const wildInt = ipToInt(wildcard);
    const ruleNetInt = ipToInt(ruleIp);
    const pktIpInt = ipToInt(packetIp);

    return (((pktIpInt & ~wildInt) >>> 0) === ((ruleNetInt & ~wildInt) >>> 0));
  }

  return false;
}

function matchPort(operator, rulePort, rulePortEnd, packetPort) {
  const op = (operator || 'any').toString().trim().toLowerCase();
  if (op === 'any') return true;

  // Fail-closed: if a non-'any' port operator lacks a valid rulePort or packetPort, do NOT match
  const pPort = normalizePort(packetPort);
  const rPort = normalizePort(rulePort);
  if (pPort === null || rPort === null) return false;

  if (op === 'eq') return pPort === rPort;
  if (op === 'neq') return pPort !== rPort;
  if (op === 'gt') return pPort > rPort;
  if (op === 'lt') return pPort < rPort;
  if (op === 'range') {
    const rEnd = normalizePort(rulePortEnd);
    if (rEnd === null) return false;
    const low = Math.min(rPort, rEnd);
    const high = Math.max(rPort, rEnd);
    return pPort >= low && pPort <= high;
  }
  return false;
}

function checkRuleMatch(rule, packet, isStandard) {
  if (!matchIp(rule.srcType, rule.srcIp, rule.srcMask, rule.srcWildcard, packet.srcIp)) {
    return false;
  }

  // Standard ACLs evaluate ONLY Source IP
  if (isStandard) return true;

  const ruleProto = String(rule.protocol || PROTOCOLS.IP).trim().toLowerCase();
  const pktProto = String(packet.protocol || PROTOCOLS.IP).trim().toLowerCase();

  if (ruleProto !== PROTOCOLS.IP && ruleProto !== pktProto) return false;

  if (!matchIp(rule.dstType, rule.dstIp, rule.dstMask, rule.dstWildcard, packet.dstIp)) {
    return false;
  }

  // Port & TCP established matching applies ONLY when rule itself is TCP or UDP (never for 'ip' rules)
  if (ruleProto === PROTOCOLS.TCP || ruleProto === PROTOCOLS.UDP) {
    if (!matchPort(rule.srcPortOperator, rule.srcPort, rule.srcPortEnd, packet.srcPort)) {
      return false;
    }
    if (!matchPort(rule.dstPortOperator, rule.dstPort, rule.dstPortEnd, packet.dstPort)) {
      return false;
    }
    if (ruleProto === PROTOCOLS.TCP && rule.established && !packet.established) {
      return false;
    }
  }

  // ICMP type matching applies ONLY when rule itself is ICMP
  if (ruleProto === PROTOCOLS.ICMP && rule.icmpType && rule.icmpType !== 'any') {
    const pktIcmp = (packet.icmpType || '').toString().trim().toLowerCase();
    if (!pktIcmp || pktIcmp !== String(rule.icmpType).trim().toLowerCase()) {
      return false;
    }
  }

  return true;
}

export function simulatePacketMatch(rules, packet, options = {}) {
  const safeRules = Array.isArray(rules) ? rules : [];
  const config = options.config || {};
  const aclType = config.type || ACL_TYPES.EXTENDED_NAMED;
  const isStandard = aclType === ACL_TYPES.STANDARD_NAMED || aclType === ACL_TYPES.STANDARD_NUMBERED;
  const vendor = String(options.vendor || config.vendor || VENDORS.CISCO).trim().toLowerCase();

  // Validate packet fields up front (prevents 999.999.1.1 or port 70000 from returning PERMIT/DENY)
  if (!packet || !isValidIp(packet.srcIp)) {
    return {
      matched: false,
      invalidInput: true,
      error: 'Invalid source IPv4 address.',
      action: ACTIONS.DENY,
      overridden: []
    };
  }
  if (!isStandard && !isValidIp(packet.dstIp)) {
    return {
      matched: false,
      invalidInput: true,
      error: 'Invalid destination IPv4 address.',
      action: ACTIONS.DENY,
      overridden: []
    };
  }

  const pktProto = String(packet.protocol || PROTOCOLS.IP).trim().toLowerCase();
  if (!isStandard && (pktProto === PROTOCOLS.TCP || pktProto === PROTOCOLS.UDP)) {
    if (packet.srcPort !== undefined && packet.srcPort !== '' && normalizePort(packet.srcPort) === null) {
      return {
        matched: false,
        invalidInput: true,
        error: 'Invalid source port (must be 0-65535).',
        action: ACTIONS.DENY,
        overridden: []
      };
    }
    if (packet.dstPort !== undefined && packet.dstPort !== '' && normalizePort(packet.dstPort) === null) {
      return {
        matched: false,
        invalidInput: true,
        error: 'Invalid destination port (must be 0-65535).',
        action: ACTIONS.DENY,
        overridden: []
      };
    }
  }

  // Preserve original 1-based ACE indices across disabled rules
  const indexedActiveRules = safeRules
    .map((rule, idx) => ({ rule, originalIndex: idx + 1 }))
    .filter(item => item.rule && item.rule.enabled);

  for (let i = 0; i < indexedActiveRules.length; i++) {
    const { rule, originalIndex } = indexedActiveRules[i];

    if (checkRuleMatch(rule, packet, isStandard)) {
      const overridden = [];
      for (let j = i + 1; j < indexedActiveRules.length; j++) {
        const lower = indexedActiveRules[j];
        if (lower.rule.action !== rule.action && checkRuleMatch(lower.rule, packet, isStandard)) {
          overridden.push({ index: lower.originalIndex, rule: lower.rule });
        }
      }

      return {
        matched: true,
        matchedIndex: originalIndex,
        rule,
        action: rule.action,
        overridden
      };
    }
  }

  // Unmatched traffic default policy depends on vendor!
  if (vendor === VENDORS.HUAWEI) {
    return {
      matched: false,
      implicitDeny: false,
      defaultPermit: true,
      action: ACTIONS.PERMIT,
      overridden: []
    };
  }

  return {
    matched: false,
    implicitDeny: true,
    defaultPermit: false,
    action: ACTIONS.DENY,
    overridden: []
  };
}
