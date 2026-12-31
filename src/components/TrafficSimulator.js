/**
 * Traffic Packet Matcher & Simulator Component
 * (XSS-Hardened, Input-Validated, Vendor/Standard-Aware Explainable First-Match Diagnostics)
 */

import { ACL_TYPES, PROTOCOLS, ACTIONS, VENDORS, escapeHtml, normalizePort, getIcmpTypes } from '../core/types.js';
import { isValidIp } from '../core/wildcard.js';
import { simulatePacketMatch } from '../core/simulator.js';
import { generateCiscoACL } from '../core/generators/cisco.js';
import { t } from '../core/i18n.js';

function formatSingleRuleLine(rule, config) {
  if (!rule) return '';
  const type = (config && config.type) || ACL_TYPES.EXTENDED_NAMED;
  const isStandard = type === ACL_TYPES.STANDARD_NAMED || type === ACL_TYPES.STANDARD_NUMBERED;
  const lines = generateCiscoACL(
    { type: isStandard ? ACL_TYPES.STANDARD_NAMED : ACL_TYPES.EXTENDED_NAMED, identifier: 'SIM_PREVIEW' },
    [{ ...rule, enabled: true, remark: '' }]
  )
    .split('\n')
    .map(l => l.trim())
    .filter(l => l && !l.startsWith('!') && !l.startsWith('ip access-list') && !l.startsWith('remark ') && l !== 'exit');

  return lines[0] || `${rule.action || ''} ${rule.protocol || ''}`.trim();
}

export function renderTrafficSimulator(container, { config, vendor, rules, currentPacket, onSimulate }) {
  const effectiveConfig = config || { type: ACL_TYPES.EXTENDED_NAMED };
  const effectiveVendor = vendor || effectiveConfig.vendor || VENDORS.CISCO;
  const isStandard = effectiveConfig.type === ACL_TYPES.STANDARD_NAMED || effectiveConfig.type === ACL_TYPES.STANDARD_NUMBERED;

  const pkt = currentPacket || {
    srcIp: '192.168.1.50',
    dstIp: '10.0.0.1',
    protocol: PROTOCOLS.TCP,
    srcPort: '1024',
    dstPort: '80',
    icmpType: 'echo'
  };

  const getResultHtml = (packetData) => {
    // Strict client-side packet validation (rejects 999.999.1.1, port 70000, etc.)
    const validationErrors = [];
    if (!isValidIp(packetData.srcIp)) {
      validationErrors.push(`${t('simSrcIp')}: ${packetData.srcIp || `(${t('emptyValueLabel')})`}`);
    }
    if (!isStandard && !isValidIp(packetData.dstIp)) {
      validationErrors.push(`${t('simDstIp')}: ${packetData.dstIp || `(${t('emptyValueLabel')})`}`);
    }
    if (!isStandard && (packetData.protocol === PROTOCOLS.TCP || packetData.protocol === PROTOCOLS.UDP)) {
      if (packetData.srcPort !== '' && normalizePort(packetData.srcPort) === null) {
        validationErrors.push(`${t('simSrcPort')}: ${packetData.srcPort}`);
      }
      if (packetData.dstPort === '' || normalizePort(packetData.dstPort) === null) {
        validationErrors.push(`${t('simDstPort')}: ${packetData.dstPort || `(${t('emptyValueLabel')})`}`);
      }
    }

    if (validationErrors.length > 0) {
      return `
        <div class="syslog-line error" style="margin-top:0.4rem; padding:0.65rem;">
          <span class="syslog-hdr" style="color: var(--badge-deny-fg)">
            ${escapeHtml(t('invalidPacketHdr'))}
          </span>
          <div style="font-family:var(--font-mono); margin-top:0.3rem; color:var(--text-main); font-size:0.82rem;">
            ${escapeHtml(t('invalidFormWarning'))} (${escapeHtml(validationErrors.join(' | '))})
          </div>
        </div>
      `;
    }

    const res = simulatePacketMatch(rules, packetData, { config: effectiveConfig, vendor: effectiveVendor });
    if (res.invalidInput) {
      return `
        <div class="syslog-line error" style="margin-top:0.4rem; padding:0.65rem;">
          <span class="syslog-hdr" style="color: var(--badge-deny-fg)">${escapeHtml(t('invalidPacketHdr'))}</span>
          <div style="font-family:var(--font-mono); margin-top:0.3rem; color:var(--text-main); font-size:0.82rem;">
            ${escapeHtml(res.error || t('invalidFormWarning'))}
          </div>
        </div>
      `;
    }

    if (res.matched) {
      const isPermit = res.action === ACTIONS.PERMIT;
      const safeRuleStr = escapeHtml(formatSingleRuleLine(res.rule, effectiveConfig));
      const safeAction = String(res.action || '').toUpperCase();
      const matchedHdr = t('matchedLineHdr')
        .replace('{action}', safeAction)
        .replace('{index}', String(res.matchedIndex));

      let overrideHtml = '';
      if (res.overridden && res.overridden.length > 0) {
        const protoLabel = String(packetData.protocol || '').toUpperCase();
        let detailSuffix = '';
        if (packetData.protocol === PROTOCOLS.TCP || packetData.protocol === PROTOCOLS.UDP) {
          detailSuffix = `/${packetData.dstPort || ''}`;
        } else if (packetData.protocol === PROTOCOLS.ICMP && packetData.icmpType) {
          detailSuffix = `/${packetData.icmpType}`;
        }
        const safePacketSummary = escapeHtml(
          `${packetData.srcIp} → ${packetData.dstIp} [${protoLabel}${detailSuffix}]`
        );

        const overriddenCards = res.overridden.map(ov => {
          const lowerActionStr = String(ov.rule.action || '').toUpperCase();
          const safeLowerRuleStr = escapeHtml(formatSingleRuleLine(ov.rule, effectiveConfig));
          const decisionMsg = t('decisionLogicMsg')
            .replace('{matchedIndex}', String(res.matchedIndex))
            .replace('{overriddenIndex}', String(ov.index))
            .replace('{action}', lowerActionStr);

          return `
            <div style="font-family:var(--font-mono); background:rgba(0,0,0,0.2); padding:0.35rem 0.5rem; border-radius:4px;">
              <span style="color:var(--text-muted); font-size:0.75rem;">${escapeHtml(t('laterConflictingAce'))}</span><br/>
              <span style="color:var(--text-main); font-weight:600;">ACE #${escapeHtml(ov.index)}: ${safeLowerRuleStr}</span>
            </div>
            <div style="color:var(--text-main); line-height:1.4; margin-top:0.15rem;">
              <b>${escapeHtml(t('decisionLogicHeader'))}</b> ${escapeHtml(decisionMsg)}
            </div>
          `;
        }).join('');

        overrideHtml = `
          <div style="margin-top:0.6rem; padding:0.65rem; background:rgba(234, 179, 8, 0.08); border:1px solid rgba(234, 179, 8, 0.35); border-radius:6px; font-size:0.8rem;">
            <div style="font-weight:700; color:#fde68a; display:flex; align-items:center; gap:0.4rem; font-size:0.85rem;">
              <span>${escapeHtml(t('explainableTitle'))}</span>
            </div>

            <div style="margin-top:0.4rem; display:flex; flex-direction:column; gap:0.35rem;">
              ${overriddenCards}
              <div style="background:rgba(239, 68, 68, 0.1); border-left:3px solid #ef4444; padding:0.35rem 0.5rem; color:var(--text-main); font-size:0.78rem;">
                <b>${escapeHtml(t('shadowedPacketSpace'))}</b> ${safePacketSummary}
              </div>
            </div>
          </div>
        `;
      }

      return `
        <div class="syslog-line ${isPermit ? 'info' : 'error'}" style="margin-top:0.4rem; padding:0.65rem;">
          <span class="syslog-hdr" style="color: ${isPermit ? 'var(--badge-permit-fg)' : 'var(--badge-deny-fg)'}">
            ${escapeHtml(matchedHdr)}
          </span>
          <div style="font-family:var(--font-mono); margin-top:0.3rem; color:var(--text-main); font-size:0.88rem; font-weight:600;">
            ${safeRuleStr}
          </div>
          ${overrideHtml}
        </div>
      `;
    } else if (res.defaultPermit) {
      return `
        <div class="syslog-line error" style="margin-top:0.4rem; padding:0.65rem;">
          <span class="syslog-hdr" style="color: var(--badge-deny-fg)">
            ${escapeHtml(t('huaweiDefaultPermitHdr'))}
          </span>
          <div style="font-family:var(--font-mono); margin-top:0.3rem; color:var(--text-main); font-size:0.82rem;">
            ${escapeHtml(t('huaweiDefaultPermitMsg'))}
          </div>
        </div>
      `;
    } else {
      return `
        <div class="syslog-line important" style="margin-top:0.4rem; padding:0.55rem;">
          <span class="syslog-hdr" style="color: var(--badge-warn-fg)">
            ${escapeHtml(t('implicitDenyHdr'))}
          </span>
          <div style="font-family:var(--font-mono); margin-top:0.3rem; color:var(--text-muted); font-size:0.82rem;">
            ${escapeHtml(t('implicitDenyDetail'))}
          </div>
        </div>
      `;
    }
  };

  const safeSrcIp = escapeHtml(pkt.srcIp || '');
  const safeDstIp = escapeHtml(pkt.dstIp || '');
  const safeSrcPort = escapeHtml(pkt.srcPort || '1024');
  const safeDstPort = escapeHtml(pkt.dstPort || '80');

  container.innerHTML = `
    <div class="card" style="flex: 1; min-height: 0; display: flex; flex-direction: column;">
      <div class="card-header">
        <div class="card-title">
          ${escapeHtml(t('trafficSimTab'))}
        </div>
      </div>

      <form id="sim-form" style="display:flex; flex-direction:column; gap:0.5rem;">
        <div class="form-grid" style="grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));">
          <div class="form-group">
            <label for="sim-src-ip">${escapeHtml(t('simSrcIp'))}</label>
            <input type="text" id="sim-src-ip" value="${safeSrcIp}" placeholder="192.168.1.50" />
          </div>

          <div class="form-group">
            <label for="sim-dst-ip">${escapeHtml(t('simDstIp'))}</label>
            <input type="text" id="sim-dst-ip" value="${safeDstIp}" placeholder="10.0.0.1" ${isStandard ? 'disabled' : ''} />
          </div>

          <div class="form-group">
            <label for="sim-protocol">${escapeHtml(t('protocolLabel'))}</label>
            <select id="sim-protocol" ${isStandard ? 'disabled' : ''}>
              <option value="${PROTOCOLS.TCP}" ${pkt.protocol === PROTOCOLS.TCP ? 'selected' : ''}>TCP</option>
              <option value="${PROTOCOLS.UDP}" ${pkt.protocol === PROTOCOLS.UDP ? 'selected' : ''}>UDP</option>
              <option value="${PROTOCOLS.ICMP}" ${pkt.protocol === PROTOCOLS.ICMP ? 'selected' : ''}>ICMP</option>
              <option value="${PROTOCOLS.IP}" ${pkt.protocol === PROTOCOLS.IP ? 'selected' : ''}>IP</option>
            </select>
          </div>

          ${!isStandard && (pkt.protocol === PROTOCOLS.TCP || pkt.protocol === PROTOCOLS.UDP) ? `
            <div class="form-group">
              <label for="sim-src-port">${escapeHtml(t('simSrcPort'))}</label>
              <input type="text" id="sim-src-port" value="${safeSrcPort}" placeholder="1024" />
            </div>

            <div class="form-group">
              <label for="sim-dst-port">${escapeHtml(t('simDstPort'))}</label>
              <input type="text" id="sim-dst-port" value="${safeDstPort}" placeholder="80" />
            </div>
          ` : ''}

          ${!isStandard && pkt.protocol === PROTOCOLS.ICMP ? `
            <div class="form-group">
              <label for="sim-icmp-type">${escapeHtml(t('icmpTypeLabel'))}</label>
              <select id="sim-icmp-type">
                ${getIcmpTypes().map(i => `<option value="${escapeHtml(i.value)}" ${pkt.icmpType === i.value ? 'selected' : ''}>${escapeHtml(i.name)}</option>`).join('')}
              </select>
            </div>
          ` : ''}
        </div>

        <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem; margin-top:0.3rem;">
          ${!isStandard && pkt.protocol === PROTOCOLS.TCP ? `
            <label for="sim-established" class="checkbox-touch-label" style="display:inline-flex; align-items:center; gap:0.35rem; cursor:pointer; font-family:var(--font-mono); font-size:0.75rem;">
              <input type="checkbox" id="sim-established" ${pkt.established ? 'checked' : ''} />
              <span>${escapeHtml(t('simEstablishedLabel'))}</span>
            </label>
          ` : '<div></div>'}
          <button type="button" id="btn-run-sim" class="btn btn-primary" style="height:36px; padding:0 1rem;">
            ${escapeHtml(t('testPacketBtn'))}
          </button>
        </div>
      </form>

      <div style="margin-top:0.6rem; flex:1; overflow-y:auto;">
        <div style="font-size:0.72rem; font-weight:700; color:var(--text-muted); font-family:var(--font-mono); text-transform:uppercase;">
          ${escapeHtml(t('matchResultTitle'))}
        </div>
        <div id="sim-result-box" aria-live="polite">
          ${getResultHtml(pkt)}
        </div>
      </div>
    </div>
  `;

  const extractSimPacket = () => {
    const srcIpEl = document.getElementById('sim-src-ip');
    const dstIpEl = document.getElementById('sim-dst-ip');
    const protoEl = document.getElementById('sim-protocol');
    const srcPortEl = document.getElementById('sim-src-port');
    const dstPortEl = document.getElementById('sim-dst-port');
    const icmpEl = document.getElementById('sim-icmp-type');
    const estabEl = document.getElementById('sim-established');
    const protocol = protoEl ? protoEl.value : pkt.protocol;

    return {
      srcIp: srcIpEl ? srcIpEl.value.trim() : pkt.srcIp,
      dstIp: dstIpEl ? dstIpEl.value.trim() : pkt.dstIp,
      protocol,
      srcPort: srcPortEl ? srcPortEl.value.trim() : (pkt.srcPort || '1024'),
      dstPort: dstPortEl ? dstPortEl.value.trim() : (pkt.dstPort || '80'),
      icmpType: icmpEl ? icmpEl.value : (pkt.icmpType || 'echo'),
      established: protocol === PROTOCOLS.TCP ? Boolean(estabEl ? estabEl.checked : pkt.established) : false
    };
  };

  const runSimulation = () => {
    const currentPkt = extractSimPacket();
    const resultBox = document.getElementById('sim-result-box');
    if (resultBox) {
      resultBox.innerHTML = getResultHtml(currentPkt);
    }
    if (onSimulate) onSimulate(currentPkt);
  };

  document.getElementById('sim-protocol')?.addEventListener('change', () => {
    const updatedPkt = extractSimPacket();
    if (onSimulate) onSimulate(updatedPkt);
    renderTrafficSimulator(container, { config: effectiveConfig, vendor: effectiveVendor, rules, currentPacket: updatedPkt, onSimulate });
    document.getElementById('sim-protocol')?.focus();
  });

  document.getElementById('sim-established')?.addEventListener('change', () => {
    runSimulation();
  });

  document.getElementById('sim-icmp-type')?.addEventListener('change', () => {
    runSimulation();
  });

  document.getElementById('btn-run-sim')?.addEventListener('click', (e) => {
    e.preventDefault();
    runSimulation();
  });

  document.getElementById('sim-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    runSimulation();
  });
}
