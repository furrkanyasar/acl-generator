/**
 * ACL Analyzer & Static Security Risk Engine
 * (Vendor/Standard-Aware, Generalization vs. Correlation Separation, Exact Bitwise & Port Set Algebra)
 */

import { ACL_TYPES, ACTIONS, PROTOCOLS, ADDRESS_TYPES, VENDORS, normalizePort } from './types.js';
import { isValidIp, ipToInt, maskToWildcard, cidrToSubnetInt } from './wildcard.js';
import { t } from './i18n.js';

function isIpInSubnet(ip, subnetIp, subnetMask) {
  if (!isValidIp(ip) || !isValidIp(subnetIp)) return false;
  let maskInt = null;
  if (subnetMask !== null && subnetMask !== undefined) {
    const str = String(subnetMask).trim().replace(/^\//, '');
    if (/^\d+$/.test(str)) {
      maskInt = cidrToSubnetInt(str);
    } else if (isValidIp(str)) {
      const wc = maskToWildcard(str);
      if (wc) maskInt = (~ipToInt(wc)) >>> 0;
    }
  }
  if (maskInt === null) return false;
  return (((ipToInt(ip) & maskInt) >>> 0) === ((ipToInt(subnetIp) & maskInt) >>> 0));
}

function resolveEffectiveWildcard(mask, rawWildcard) {
  const hasExplicitMask = mask !== null && mask !== undefined && String(mask).trim() !== '';
  if (hasExplicitMask) {
    return maskToWildcard(mask);
  }
  if (rawWildcard && isValidIp(rawWildcard)) return rawWildcard.trim();
  return '';
}

function normalizeAddress(type, ip, mask, rawWildcard = '') {
  if (!type || type === ADDRESS_TYPES.ANY) {
    return { type: ADDRESS_TYPES.ANY, ip: '', mask: '', wildcard: '255.255.255.255' };
  }
  if (type === ADDRESS_TYPES.HOST) {
    return { type: ADDRESS_TYPES.HOST, ip: ip ? ip.trim() : '', mask: '255.255.255.255', wildcard: '0.0.0.0' };
  }
  if (type === ADDRESS_TYPES.SUBNET) {
    const w = resolveEffectiveWildcard(mask, rawWildcard);
    if (w === '255.255.255.255') {
      return { type: ADDRESS_TYPES.ANY, ip: '', mask: '0.0.0.0', wildcard: '255.255.255.255' };
    }
    if (w === '0.0.0.0') {
      return { type: ADDRESS_TYPES.HOST, ip: ip ? ip.trim() : '', mask: '255.255.255.255', wildcard: '0.0.0.0' };
    }
    return { type: ADDRESS_TYPES.SUBNET, ip: ip ? ip.trim() : '', mask: mask || '', wildcard: w };
  }
  return { type, ip: ip || '', mask: mask || '', wildcard: rawWildcard || '' };
}

function isIpSubsumed(aType, aIp, aMask, aWild, bType, bIp, bMask, bWild) {
  const normA = normalizeAddress(aType, aIp, aMask, aWild);
  const normB = normalizeAddress(bType, bIp, bMask, bWild);

  if (normA.type === ADDRESS_TYPES.ANY) return true;
  if (normB.type === ADDRESS_TYPES.ANY) return false;

  if (normA.type === ADDRESS_TYPES.HOST && normB.type === ADDRESS_TYPES.HOST) {
    return isValidIp(normA.ip) && isValidIp(normB.ip) && normA.ip === normB.ip;
  }

  if (normA.type === ADDRESS_TYPES.SUBNET && normB.type === ADDRESS_TYPES.HOST) {
    if (!isValidIp(normA.ip) || !isValidIp(normB.ip) || !normA.wildcard) return false;
    const aWildInt = ipToInt(normA.wildcard);
    const aIpInt = ipToInt(normA.ip);
    const bIpInt = ipToInt(normB.ip);
    return (((bIpInt & ~aWildInt) >>> 0) === ((aIpInt & ~aWildInt) >>> 0));
  }

  if (normA.type === ADDRESS_TYPES.SUBNET && normB.type === ADDRESS_TYPES.SUBNET) {
    if (!isValidIp(normA.ip) || !isValidIp(normB.ip) || !normA.wildcard || !normB.wildcard) return false;
    const aWildInt = ipToInt(normA.wildcard);
    const bWildInt = ipToInt(normB.wildcard);
    const aIpInt = ipToInt(normA.ip);
    const bIpInt = ipToInt(normB.ip);

    const bSubnetFitsInA = (((bIpInt & ~aWildInt) >>> 0) === ((aIpInt & ~aWildInt) >>> 0));
    const aIsBroader = (((aWildInt & bWildInt) >>> 0) === bWildInt);
    return bSubnetFitsInA && aIsBroader;
  }

  return false;
}

/**
 * Exact bitwise IP set intersection check — supports hosts, contiguous subnets, AND non-contiguous wildcards.
 */
function checkIpOverlap(aType, aIp, aMask, aWild, bType, bIp, bMask, bWild) {
  const normA = normalizeAddress(aType, aIp, aMask, aWild);
  const normB = normalizeAddress(bType, bIp, bMask, bWild);

  if (normA.type === ADDRESS_TYPES.ANY || normB.type === ADDRESS_TYPES.ANY) return true;
  if (!isValidIp(normA.ip) || !isValidIp(normB.ip)) return false;
  if (!normA.wildcard || !normB.wildcard) return false;

  const aIpInt = ipToInt(normA.ip);
  const bIpInt = ipToInt(normB.ip);
  const aWildInt = ipToInt(normA.wildcard);
  const bWildInt = ipToInt(normB.wildcard);

  // Two wildcard-masked address sets intersect iff fixed bits in BOTH masks agree:
  // ((aIp ^ bIp) & ~(aWild | bWild)) === 0
  const fixedMask = (~(aWildInt | bWildInt)) >>> 0;
  return (((aIpInt ^ bIpInt) & fixedMask) >>> 0) === 0;
}

function isProtocolSubsumed(aProto, bProto) {
  if (aProto === PROTOCOLS.IP) return true;
  return aProto === bProto;
}

function checkProtocolOverlap(aProto, bProto) {
  if (aProto === PROTOCOLS.IP || bProto === PROTOCOLS.IP) return true;
  return aProto === bProto;
}

/**
 * Exact finite interval-union representation of port sets over [0, 65535].
 * Handles empty sets (gt 65535, lt 0), port 0, and 'neq P' -> [[0, P-1], [P+1, 65535]].
 */
function getPortIntervals(op, port, portEnd) {
  const normOp = (op || 'any').toString().trim().toLowerCase();
  if (normOp === 'any') return [[0, 65535]];

  const p1 = normalizePort(port);
  if (p1 === null) return [];

  if (normOp === 'eq') return [[p1, p1]];
  if (normOp === 'gt') return p1 >= 65535 ? [] : [[p1 + 1, 65535]];
  if (normOp === 'lt') return p1 <= 0 ? [] : [[0, p1 - 1]];
  if (normOp === 'range') {
    const p2 = normalizePort(portEnd);
    if (p2 === null) return [];
    return [[Math.min(p1, p2), Math.max(p1, p2)]];
  }
  if (normOp === 'neq') {
    const intervals = [];
    if (p1 > 0) intervals.push([0, p1 - 1]);
    if (p1 < 65535) intervals.push([p1 + 1, 65535]);
    return intervals;
  }
  return [];
}

function isPortSubsumed(aOp, aPort, aPortEnd, bOp, bPort, bPortEnd) {
  const setA = getPortIntervals(aOp, aPort, aPortEnd);
  const setB = getPortIntervals(bOp, bPort, bPortEnd);
  if (setB.length === 0) return false; // Empty/invalid lower port condition is not meaningfully shadowed
  if (setA.length === 0) return false;

  // Every interval [bStart, bEnd] in B must be completely covered by intervals in A
  return setB.every(([bStart, bEnd]) => {
    let cursor = bStart;
    for (const [aStart, aEnd] of setA) {
      if (aEnd < cursor) continue;
      if (aStart > cursor) return false;
      cursor = aEnd + 1;
      if (cursor > bEnd) return true;
    }
    return cursor > bEnd;
  });
}

function checkPortOverlap(aOp, aPort, aPortEnd, bOp, bPort, bPortEnd) {
  const setA = getPortIntervals(aOp, aPort, aPortEnd);
  const setB = getPortIntervals(bOp, bPort, bPortEnd);
  for (const [aS, aE] of setA) {
    for (const [bS, bE] of setB) {
      if (Math.max(aS, bS) <= Math.min(aE, bE)) return true;
    }
  }
  return false;
}

function isIcmpSubsumed(aIcmp, bIcmp) {
  if (!aIcmp || aIcmp === 'any') return true;
  return aIcmp === bIcmp;
}

function checkIcmpOverlap(aIcmp, bIcmp) {
  if (!aIcmp || aIcmp === 'any' || !bIcmp || bIcmp === 'any') return true;
  return aIcmp === bIcmp;
}

function ruleSubsumes(a, b, isStandard) {
  const srcSub = isIpSubsumed(
    a.srcType, a.srcIp, a.srcMask, a.srcWildcard,
    b.srcType, b.srcIp, b.srcMask, b.srcWildcard
  );
  if (isStandard) return srcSub;

  const protoSub = isProtocolSubsumed(a.protocol, b.protocol);
  if (!protoSub || !srcSub) return false;

  const dstSub = isIpSubsumed(
    a.dstType, a.dstIp, a.dstMask, a.dstWildcard,
    b.dstType, b.dstIp, b.dstMask, b.dstWildcard
  );
  if (!dstSub) return false;

  // Port subsumption only when upper rule restricts TCP/UDP ports (IP subsumes all L4 ports)
  const aIsTcpUdp = a.protocol === PROTOCOLS.TCP || a.protocol === PROTOCOLS.UDP;
  const bIsTcpUdp = b.protocol === PROTOCOLS.TCP || b.protocol === PROTOCOLS.UDP;
  let srcPortSub = true;
  let dstPortSub = true;
  if (aIsTcpUdp && bIsTcpUdp) {
    srcPortSub = isPortSubsumed(a.srcPortOperator, a.srcPort, a.srcPortEnd, b.srcPortOperator, b.srcPort, b.srcPortEnd);
    dstPortSub = isPortSubsumed(a.dstPortOperator, a.dstPort, a.dstPortEnd, b.dstPortOperator, b.dstPort, b.dstPortEnd);
  }

  const icmpSub = (a.protocol === PROTOCOLS.ICMP && b.protocol === PROTOCOLS.ICMP)
    ? isIcmpSubsumed(a.icmpType, b.icmpType)
    : true;

  // A TCP 'established' rule matches ONLY ACK/RST packets and therefore does NOT subsume a non-established rule (which also matches SYN)!
  const estabSub = (a.protocol === PROTOCOLS.TCP && a.established)
    ? Boolean(b.protocol === PROTOCOLS.TCP && b.established)
    : true;

  return srcPortSub && dstPortSub && icmpSub && estabSub;
}

function rulesOverlap(a, b, isStandard) {
  const srcOv = checkIpOverlap(
    a.srcType, a.srcIp, a.srcMask, a.srcWildcard,
    b.srcType, b.srcIp, b.srcMask, b.srcWildcard
  );
  if (isStandard) return srcOv;

  const protoOv = checkProtocolOverlap(a.protocol, b.protocol);
  if (!protoOv || !srcOv) return false;

  const dstOv = checkIpOverlap(
    a.dstType, a.dstIp, a.dstMask, a.dstWildcard,
    b.dstType, b.dstIp, b.dstMask, b.dstWildcard
  );
  if (!dstOv) return false;

  const bothTcpUdp = (a.protocol === PROTOCOLS.TCP || a.protocol === PROTOCOLS.UDP) &&
    (b.protocol === PROTOCOLS.TCP || b.protocol === PROTOCOLS.UDP);
  const srcPortOv = bothTcpUdp
    ? checkPortOverlap(a.srcPortOperator, a.srcPort, a.srcPortEnd, b.srcPortOperator, b.srcPort, b.srcPortEnd)
    : true;
  const dstPortOv = bothTcpUdp
    ? checkPortOverlap(a.dstPortOperator, a.dstPort, a.dstPortEnd, b.dstPortOperator, b.dstPort, b.dstPortEnd)
    : true;
  const icmpOv = (a.protocol === PROTOCOLS.ICMP && b.protocol === PROTOCOLS.ICMP)
    ? checkIcmpOverlap(a.icmpType, b.icmpType)
    : true;

  return srcPortOv && dstPortOv && icmpOv;
}

export function analyzeACL(aclConfig = {}, rules = []) {
  const safeConfig = aclConfig || {};
  const safeRules = Array.isArray(rules) ? rules : [];
  const warnings = [];

  const aclType = safeConfig.type || ACL_TYPES.EXTENDED_NAMED;
  const isStandard = aclType === ACL_TYPES.STANDARD_NUMBERED || aclType === ACL_TYPES.STANDARD_NAMED;
  const vendor = String(safeConfig.vendor || VENDORS.CISCO).trim().toLowerCase();

  const indexedRules = safeRules.map((r, index) => ({ ...r, originalIndex: index + 1 }));
  const activeRules = indexedRules.filter(r => r && r.enabled);

  // 1. Default Policy / Implicit Deny Warning (Vendor-Aware!)
  if (vendor === VENDORS.HUAWEI) {
    const lastActive = activeRules[activeRules.length - 1];
    const hasExplicitCatchAllDeny = Boolean(
      lastActive &&
      lastActive.action === ACTIONS.DENY &&
      (!lastActive.srcType || lastActive.srcType === ADDRESS_TYPES.ANY) &&
      (isStandard || (
        (lastActive.protocol === PROTOCOLS.IP) &&
        (!lastActive.dstType || lastActive.dstType === ADDRESS_TYPES.ANY)
      ))
    );
    warnings.push({
      id: hasExplicitCatchAllDeny ? 'implicit-deny' : 'huawei-fail-open',
      type: hasExplicitCatchAllDeny ? 'info' : 'danger',
      severity: hasExplicitCatchAllDeny ? 'info' : 'error',
      title: hasExplicitCatchAllDeny ? t('huaweiExplicitDenyTitle') : t('huaweiFailOpenTitle'),
      message: hasExplicitCatchAllDeny
        ? t('huaweiExplicitDenyMsg')
        : t('huaweiDefaultPermitMsg')
    });
  } else {
    warnings.push({
      id: 'implicit-deny',
      type: 'warning',
      severity: 'important',
      title: t('implicitDenyTitle'),
      message: t('implicitDenyMsg')
    });
  }

  // 2. Best Practice Placement Advice
  warnings.push({
    id: 'placement-advice',
    type: 'tip',
    severity: 'info',
    title: isStandard ? t('standardPlacementTitle') : t('extendedPlacementTitle'),
    message: isStandard ? t('standardPlacementMsg') : t('extendedPlacementMsg')
  });

  // 3. Interface Direction Note (null-safe & normalized across in/inbound/input)
  if (safeConfig.interfaceName) {
    const rawDir = String(safeConfig.interfaceDirection || 'in').trim().toLowerCase();
    const isInbound = rawDir === 'in' || rawDir === 'inbound' || rawDir === 'input';
    const dirLabel = isInbound ? 'IN' : 'OUT';
    const dirText = isInbound
      ? `${t('inboundDesc')} (${safeConfig.interfaceName})`
      : `${t('outboundDesc')} (${safeConfig.interfaceName})`;

    warnings.push({
      id: 'interface-direction',
      type: 'info',
      severity: 'info',
      title: `${t('interfaceDirTitle')} (${dirLabel})`,
      message: dirText
    });
  }

  const DANGEROUS_PORTS = [22, 23, 135, 137, 138, 139, 445, 1433, 3306, 3389, 5432];

  for (let i = 0; i < activeRules.length; i++) {
    const prevRule = activeRules[i];

    // Static Security Risk Assessment (Semantic & Port-Operator Aware)
    if (prevRule.action === ACTIONS.PERMIT) {
      const normSrc = normalizeAddress(prevRule.srcType, prevRule.srcIp, prevRule.srcMask, prevRule.srcWildcard);
      const normDst = normalizeAddress(prevRule.dstType, prevRule.dstIp, prevRule.dstMask, prevRule.dstWildcard);

      // High Risk: Unrestricted Permit (Standard: permit any; Extended: permit ip/tcp/udp any any without port/established filter)
      const isAnyAnyIp = isStandard
        ? normSrc.type === ADDRESS_TYPES.ANY
        : (
            (prevRule.protocol === PROTOCOLS.IP && normSrc.type === ADDRESS_TYPES.ANY && normDst.type === ADDRESS_TYPES.ANY) ||
            ((prevRule.protocol === PROTOCOLS.TCP || prevRule.protocol === PROTOCOLS.UDP) &&
              !(prevRule.protocol === PROTOCOLS.TCP && prevRule.established) &&
              normSrc.type === ADDRESS_TYPES.ANY &&
              normDst.type === ADDRESS_TYPES.ANY &&
              (!prevRule.dstPortOperator || prevRule.dstPortOperator === 'any') &&
              (!prevRule.srcPortOperator || prevRule.srcPortOperator === 'any'))
          );

      if (isAnyAnyIp) {
        const scopeDesc = isStandard ? 'ANY' : `${prevRule.protocol.toUpperCase()} ANY -> ANY`;
        warnings.push({
          id: `risk-any-any-${prevRule.id}`,
          type: 'danger',
          severity: 'error',
          originalIndex: prevRule.originalIndex,
          ruleId: prevRule.id,
          title: t('riskAnyAnyTitle').replace('{index}', String(prevRule.originalIndex)),
          message: t('riskAnyAnyMsg')
            .replace('{index}', String(prevRule.originalIndex))
            .replace('{scope}', scopeDesc)
        });
      }

      if (!isStandard) {
        // High Risk: Permit SSH (22) or Telnet (23) to Management Subnet (10.20.40.0/24)
        // Uses exact IP overlap (catches host, /24, supernets like /16, and ANY) and port set overlap (catches eq, range, gt, lt, neq, any)
        const reachesMgmt = checkIpOverlap(
          prevRule.dstType, prevRule.dstIp, prevRule.dstMask, prevRule.dstWildcard,
          ADDRESS_TYPES.SUBNET, '10.20.40.0', '255.255.255.0', '0.0.0.255'
        );
        const isEstablishedTcp = prevRule.protocol === PROTOCOLS.TCP && Boolean(prevRule.established);
        const allowsTcp = prevRule.protocol === PROTOCOLS.TCP || prevRule.protocol === PROTOCOLS.IP;
        const allowsSshOrTelnet = prevRule.protocol === PROTOCOLS.IP ||
          checkPortOverlap(prevRule.dstPortOperator, prevRule.dstPort, prevRule.dstPortEnd, 'eq', '22', '') ||
          checkPortOverlap(prevRule.dstPortOperator, prevRule.dstPort, prevRule.dstPortEnd, 'eq', '23', '');

        if (allowsTcp && !isEstablishedTcp && reachesMgmt && allowsSshOrTelnet) {
          const safePortLabel = prevRule.protocol === PROTOCOLS.IP
            ? 'ALL (IP)'
            : `${prevRule.dstPortOperator || 'any'} ${prevRule.dstPort ?? ''}${prevRule.dstPortOperator === 'range' && prevRule.dstPortEnd ? '-' + prevRule.dstPortEnd : ''}`.trim();
          warnings.push({
            id: `risk-mgmt-ssh-${prevRule.id}`,
            type: 'danger',
            severity: 'error',
            originalIndex: prevRule.originalIndex,
            ruleId: prevRule.id,
            title: t('riskMgmtTitle').replace('{index}', String(prevRule.originalIndex)),
            message: t('riskMgmtMsg')
              .replace('{index}', String(prevRule.originalIndex))
              .replace('{port}', safePortLabel)
          });
        }

        // High Risk: Permit Sensitive Enterprise Ports from ANY (respects port operators: eq/range/gt/lt/neq/any)
        const isUnrestrictedNonEstablished = !(prevRule.protocol === PROTOCOLS.TCP && prevRule.established);
        if (normSrc.type === ADDRESS_TYPES.ANY && isUnrestrictedNonEstablished && (prevRule.protocol === PROTOCOLS.TCP || prevRule.protocol === PROTOCOLS.UDP)) {
          const exposedPorts = DANGEROUS_PORTS.filter(dp =>
            checkPortOverlap(prevRule.dstPortOperator, prevRule.dstPort, prevRule.dstPortEnd, 'eq', String(dp), '')
          );
          const isExplicitPortOrScopedDst = (prevRule.dstPortOperator && prevRule.dstPortOperator !== 'any') ||
            (normDst.type !== ADDRESS_TYPES.ANY);
          if (exposedPorts.length > 0 && isExplicitPortOrScopedDst && !isAnyAnyIp) {
            const portSummary = (!prevRule.dstPortOperator || prevRule.dstPortOperator === 'any')
              ? 'ALL (0-65535)'
              : `${exposedPorts.slice(0, 5).join(', ')}${exposedPorts.length > 5 ? ', ...' : ''}`;
            warnings.push({
              id: `risk-exposed-service-${prevRule.id}`,
              type: 'warning',
              severity: 'important',
              originalIndex: prevRule.originalIndex,
              ruleId: prevRule.id,
              title: t('riskExposedTitle').replace('{index}', String(prevRule.originalIndex)),
              message: t('riskExposedMsg')
                .replace('{index}', String(prevRule.originalIndex))
                .replace('{ports}', portSummary)
            });
          }
        }
      }
    }

    for (let j = i + 1; j < activeRules.length; j++) {
      const nextRule = activeRules[j];

      const isFullShadow = ruleSubsumes(prevRule, nextRule, isStandard);

      if (isFullShadow) {
        if (prevRule.action === nextRule.action) {
          // Exact semantic equivalence (bidirectional subsumption) vs general redundancy
          const isExactDuplicate = ruleSubsumes(nextRule, prevRule, isStandard) &&
            prevRule.protocol === nextRule.protocol &&
            prevRule.srcType === nextRule.srcType &&
            (isStandard || prevRule.dstType === nextRule.dstType);

          warnings.push({
            id: `shadowed-${nextRule.id}`,
            type: 'warning',
            severity: 'warning',
            originalIndex: nextRule.originalIndex,
            ruleId: nextRule.id,
            shadowedByIndex: prevRule.originalIndex,
            title: (isExactDuplicate ? t('dupAceTitle') : t('redundantAceTitle')).replace('{index}', String(nextRule.originalIndex)),
            message: t('redundantAceMsg')
              .replace('{index}', String(nextRule.originalIndex))
              .replace('{prev}', String(prevRule.originalIndex))
              .replace('{action}', prevRule.action.toUpperCase())
              .replace('{proto}', isStandard ? 'STANDARD' : prevRule.protocol.toUpperCase())
          });
        } else {
          const msg = t('shadowedMsg')
            .replace('{next}', String(nextRule.originalIndex))
            .replace('{nextProto}', `${nextRule.action.toUpperCase()} ${isStandard ? 'STANDARD' : nextRule.protocol}`)
            .replace('{prev}', String(prevRule.originalIndex))
            .replace('{prevProto}', `${prevRule.action.toUpperCase()} ${isStandard ? 'STANDARD' : prevRule.protocol}`);

          warnings.push({
            id: `shadowed-${nextRule.id}`,
            type: 'danger',
            severity: 'error',
            originalIndex: nextRule.originalIndex,
            ruleId: nextRule.id,
            shadowedByIndex: prevRule.originalIndex,
            title: t('fullShadowTitle').replace('{index}', String(nextRule.originalIndex)),
            message: `${msg} [${prevRule.action.toUpperCase()} -> ${nextRule.action.toUpperCase()}]`
          });
        }
      } else if (prevRule.action !== nextRule.action) {
        const hasOverlap = rulesOverlap(prevRule, nextRule, isStandard);
        // Al-Shaer & Hamed anomaly separation:
        // If nextRule strictly subsumes prevRule (Generalization / Specific-Before-General Exception, e.g. specific permit above catch-all deny),
        // it is intentional whitelist ordering, NOT a partial shadowing correlation conflict!
        const isGeneralization = ruleSubsumes(nextRule, prevRule, isStandard);

        if (hasOverlap && !isGeneralization) {
          warnings.push({
            id: `partial-${nextRule.id}`,
            type: 'warning',
            severity: 'important',
            originalIndex: nextRule.originalIndex,
            ruleId: nextRule.id,
            shadowedByIndex: prevRule.originalIndex,
            title: t('partialShadowTitle').replace('{index}', String(nextRule.originalIndex)),
            message: t('partialShadowMsg')
              .replace(/\{index\}/g, String(nextRule.originalIndex))
              .replace('{nextAction}', nextRule.action.toUpperCase())
              .replace('{nextProto}', isStandard ? 'STANDARD' : nextRule.protocol.toUpperCase())
              .replace('{prev}', String(prevRule.originalIndex))
              .replace(/\{prevAction\}/g, prevRule.action.toUpperCase())
          });
        }
      }
    }
  }

  return warnings;
}

export { isIpInSubnet };
