/**
 * Rule Builder Form Component (Hardened Validation, XSS-Safe & Clean Draft State)
 */

import { ACTIONS, PROTOCOLS, ADDRESS_TYPES, normalizePort, getCommonPorts, getIcmpTypes, createDefaultRule, escapeHtml } from '../core/types.js';
import { isValidIp, isValidSubnetMask, maskToWildcard } from '../core/wildcard.js';
import { t } from '../core/i18n.js';

export function renderRuleForm(container, { aclType, editingRule, draftRule = null, onSaveRule, onCancelEdit }) {
  const isExtended = aclType.includes('extended');
  const isEditMode = Boolean(editingRule);
  const baseRule = draftRule || editingRule || createDefaultRule();
  const rule = { ...createDefaultRule(baseRule.id || 1), ...baseRule };

  const isTcpOrUdp = isExtended && (rule.protocol === PROTOCOLS.TCP || rule.protocol === PROTOCOLS.UDP);
  const isTcp = isExtended && rule.protocol === PROTOCOLS.TCP;
  const isIcmp = isExtended && rule.protocol === PROTOCOLS.ICMP;

  const srcWildcard = rule.srcType === ADDRESS_TYPES.SUBNET ? maskToWildcard(rule.srcMask) : '';
  const dstWildcard = rule.dstType === ADDRESS_TYPES.SUBNET ? maskToWildcard(rule.dstMask) : '';

  const commonPorts = getCommonPorts();
  const icmpTypes = getIcmpTypes();

  const safeEditId = escapeHtml(editingRule ? editingRule.id : '');
  const safeSrcIp = escapeHtml(rule.srcIp || '');
  const safeSrcMask = escapeHtml(rule.srcMask || '');
  const safeSrcPort = escapeHtml(rule.srcPort ?? '');
  const safeSrcPortEnd = escapeHtml(rule.srcPortEnd ?? '');
  const safeDstIp = escapeHtml(rule.dstIp || '');
  const safeDstMask = escapeHtml(rule.dstMask || '');
  const safeDstPort = escapeHtml(rule.dstPort ?? '');
  const safeDstPortEnd = escapeHtml(rule.dstPortEnd ?? '');
  const safeRemark = escapeHtml(rule.remark || '');

  container.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div class="card-title">
          ${isEditMode ? `${escapeHtml(t('editRuleTitle'))} #${safeEditId}` : escapeHtml(t('constructRuleTitle'))}
        </div>
      </div>

      <form id="rule-form">
        <div class="form-grid">
          <!-- Action -->
          <div class="form-group">
            <label for="rule-action">${escapeHtml(t('actionLabel'))}</label>
            <select id="rule-action">
              <option value="${ACTIONS.PERMIT}" ${rule.action === ACTIONS.PERMIT ? 'selected' : ''}>${escapeHtml(t('permitAction'))}</option>
              <option value="${ACTIONS.DENY}" ${rule.action === ACTIONS.DENY ? 'selected' : ''}>${escapeHtml(t('denyAction'))}</option>
            </select>
          </div>

          <!-- Protocol -->
          <div class="form-group">
            <label for="rule-protocol">${escapeHtml(t('protocolLabel'))} ${!isExtended ? `<span style="color:var(--status-amber, #f59e0b);">${escapeHtml(t('extendedOnly'))}</span>` : ''}</label>
            <select id="rule-protocol" ${!isExtended ? 'disabled' : ''}>
              <option value="${PROTOCOLS.IP}" ${rule.protocol === PROTOCOLS.IP ? 'selected' : ''}>IP</option>
              <option value="${PROTOCOLS.TCP}" ${rule.protocol === PROTOCOLS.TCP ? 'selected' : ''}>TCP</option>
              <option value="${PROTOCOLS.UDP}" ${rule.protocol === PROTOCOLS.UDP ? 'selected' : ''}>UDP</option>
              <option value="${PROTOCOLS.ICMP}" ${rule.protocol === PROTOCOLS.ICMP ? 'selected' : ''}>ICMP</option>
            </select>
          </div>

          <!-- Source Selection -->
          <div class="form-group">
            <label for="rule-src-type">${escapeHtml(t('srcAddrLabel'))}</label>
            <select id="rule-src-type">
              <option value="${ADDRESS_TYPES.ANY}" ${rule.srcType === ADDRESS_TYPES.ANY ? 'selected' : ''}>${escapeHtml(t('anyAddr'))}</option>
              <option value="${ADDRESS_TYPES.HOST}" ${rule.srcType === ADDRESS_TYPES.HOST ? 'selected' : ''}>${escapeHtml(t('singleHost'))}</option>
              <option value="${ADDRESS_TYPES.SUBNET}" ${rule.srcType === ADDRESS_TYPES.SUBNET ? 'selected' : ''}>${escapeHtml(t('subnetNet'))}</option>
            </select>
          </div>

          <div class="form-group ${rule.srcType === ADDRESS_TYPES.ANY ? 'style-hidden' : ''}" id="src-ip-group">
            <label for="rule-src-ip">${escapeHtml(rule.srcType === ADDRESS_TYPES.HOST ? t('hostIpLabel') : t('subnetIpLabel'))}</label>
            <input type="text" id="rule-src-ip" value="${safeSrcIp}" placeholder="192.168.1.50" />
          </div>

          <div class="form-group ${rule.srcType !== ADDRESS_TYPES.SUBNET ? 'style-hidden' : ''}" id="src-mask-group">
            <label for="rule-src-mask">${escapeHtml(t('maskLabel'))}</label>
            <input type="text" id="rule-src-mask" value="${safeSrcMask}" placeholder="255.255.255.0 / 24" />
            <div class="helper-text" id="src-wildcard-preview">${escapeHtml(t('wildcardPreview'))}: ${escapeHtml(srcWildcard || '—')}</div>
          </div>

          <!-- Source Port Fields (TCP/UDP) -->
          ${isTcpOrUdp ? `
            <div class="form-group">
              <label for="rule-src-port-op">${escapeHtml(t('srcPortOpLabel'))}</label>
              <select id="rule-src-port-op">
                <option value="any" ${rule.srcPortOperator === 'any' ? 'selected' : ''}>${escapeHtml(t('portAny'))}</option>
                <option value="eq" ${rule.srcPortOperator === 'eq' ? 'selected' : ''}>${escapeHtml(t('portEq'))}</option>
                <option value="neq" ${rule.srcPortOperator === 'neq' ? 'selected' : ''}>${escapeHtml(t('portNeq'))}</option>
                <option value="gt" ${rule.srcPortOperator === 'gt' ? 'selected' : ''}>${escapeHtml(t('portGt'))}</option>
                <option value="lt" ${rule.srcPortOperator === 'lt' ? 'selected' : ''}>${escapeHtml(t('portLt'))}</option>
                <option value="range" ${rule.srcPortOperator === 'range' ? 'selected' : ''}>${escapeHtml(t('portRange'))}</option>
              </select>
            </div>

            <div class="form-group ${rule.srcPortOperator === 'any' ? 'style-hidden' : ''}" id="src-port-group">
              <label for="rule-src-port">${escapeHtml(t('portPresetLabel'))}</label>
              ${rule.srcPortOperator === 'range' ? `
                <div style="display:flex; gap:0.3rem;">
                  <input type="text" id="rule-src-port" value="${safeSrcPort}" placeholder="${escapeHtml(t('portStart') || 'Start')}" aria-label="${escapeHtml(t('portStart') || 'Start')}" style="flex:1" />
                  <input type="text" id="rule-src-port-end" value="${safeSrcPortEnd}" placeholder="${escapeHtml(t('portEnd') || 'End')}" aria-label="${escapeHtml(t('portEnd') || 'End')}" style="flex:1" />
                </div>
              ` : `
                <div style="display:flex; gap:0.3rem;">
                  <input type="text" id="rule-src-port" value="${safeSrcPort}" placeholder="80" style="flex:1" />
                  <select id="src-port-preset" aria-label="${escapeHtml(t('portPresetLabel'))}" style="width:130px;">
                    <option value="">${escapeHtml(t('presetSelect'))}</option>
                    ${commonPorts.map(p => `<option value="${p.value}">${escapeHtml(p.name)}</option>`).join('')}
                  </select>
                </div>
              `}
            </div>
          ` : ''}

          <!-- Destination Selection (Extended Only) -->
          ${isExtended ? `
            <div class="form-group">
              <label for="rule-dst-type">${escapeHtml(t('dstAddrLabel'))}</label>
              <select id="rule-dst-type">
                <option value="${ADDRESS_TYPES.ANY}" ${rule.dstType === ADDRESS_TYPES.ANY ? 'selected' : ''}>${escapeHtml(t('anyAddr'))}</option>
                <option value="${ADDRESS_TYPES.HOST}" ${rule.dstType === ADDRESS_TYPES.HOST ? 'selected' : ''}>${escapeHtml(t('singleHost'))}</option>
                <option value="${ADDRESS_TYPES.SUBNET}" ${rule.dstType === ADDRESS_TYPES.SUBNET ? 'selected' : ''}>${escapeHtml(t('subnetNet'))}</option>
              </select>
            </div>

            <div class="form-group ${rule.dstType === ADDRESS_TYPES.ANY ? 'style-hidden' : ''}" id="dst-ip-group">
              <label for="rule-dst-ip">${escapeHtml(rule.dstType === ADDRESS_TYPES.HOST ? t('hostIpLabel') : t('subnetIpLabel'))}</label>
              <input type="text" id="rule-dst-ip" value="${safeDstIp}" placeholder="10.0.0.1" />
            </div>

            <div class="form-group ${rule.dstType !== ADDRESS_TYPES.SUBNET ? 'style-hidden' : ''}" id="dst-mask-group">
              <label for="rule-dst-mask">${escapeHtml(t('maskLabel'))}</label>
              <input type="text" id="rule-dst-mask" value="${safeDstMask}" placeholder="255.255.255.0 / 24" />
              <div class="helper-text" id="dst-wildcard-preview">${escapeHtml(t('wildcardPreview'))}: ${escapeHtml(dstWildcard || '—')}</div>
            </div>
          ` : ''}

          <!-- Destination Port Fields (TCP/UDP) -->
          ${isTcpOrUdp ? `
            <div class="form-group">
              <label for="rule-dst-port-op">${escapeHtml(t('dstPortOpLabel'))}</label>
              <select id="rule-dst-port-op">
                <option value="any" ${rule.dstPortOperator === 'any' ? 'selected' : ''}>${escapeHtml(t('portAny'))}</option>
                <option value="eq" ${rule.dstPortOperator === 'eq' ? 'selected' : ''}>${escapeHtml(t('portEq'))}</option>
                <option value="neq" ${rule.dstPortOperator === 'neq' ? 'selected' : ''}>${escapeHtml(t('portNeq'))}</option>
                <option value="gt" ${rule.dstPortOperator === 'gt' ? 'selected' : ''}>${escapeHtml(t('portGt'))}</option>
                <option value="lt" ${rule.dstPortOperator === 'lt' ? 'selected' : ''}>${escapeHtml(t('portLt'))}</option>
                <option value="range" ${rule.dstPortOperator === 'range' ? 'selected' : ''}>${escapeHtml(t('portRange'))}</option>
              </select>
            </div>

            <div class="form-group ${rule.dstPortOperator === 'any' ? 'style-hidden' : ''}" id="dst-port-group">
              <label for="rule-dst-port">${escapeHtml(t('portPresetLabel'))}</label>
              ${rule.dstPortOperator === 'range' ? `
                <div style="display:flex; gap:0.3rem;">
                  <input type="text" id="rule-dst-port" value="${safeDstPort}" placeholder="${escapeHtml(t('portStart') || 'Start')}" aria-label="${escapeHtml(t('portStart') || 'Start')}" style="flex:1" />
                  <input type="text" id="rule-dst-port-end" value="${safeDstPortEnd}" placeholder="${escapeHtml(t('portEnd') || 'End')}" aria-label="${escapeHtml(t('portEnd') || 'End')}" style="flex:1" />
                </div>
              ` : `
                <div style="display:flex; gap:0.3rem;">
                  <input type="text" id="rule-dst-port" value="${safeDstPort}" placeholder="80" style="flex:1" />
                  <select id="dst-port-preset" aria-label="${escapeHtml(t('portPresetLabel'))}" style="width:130px;">
                    <option value="">${escapeHtml(t('presetSelect'))}</option>
                    ${commonPorts.map(p => `<option value="${p.value}">${escapeHtml(p.name)}</option>`).join('')}
                  </select>
                </div>
              `}
            </div>
          ` : ''}

          <!-- ICMP Type Field (ICMP) -->
          ${isIcmp ? `
            <div class="form-group">
              <label for="rule-icmp-type">${escapeHtml(t('icmpTypeLabel'))}</label>
              <select id="rule-icmp-type">
                ${icmpTypes.map(i => `<option value="${i.value}" ${rule.icmpType === i.value ? 'selected' : ''}>${escapeHtml(i.name)}</option>`).join('')}
              </select>
            </div>
          ` : ''}

          <!-- Remark & Logging Options -->
          <div class="form-group full-width" style="display:flex; gap:1rem; align-items:center;">
            <div style="flex:1">
              <label for="rule-remark">${escapeHtml(t('remarkLabel'))}</label>
              <input type="text" id="rule-remark" value="${safeRemark}" placeholder="${escapeHtml(t('remarkPlaceholder'))}" />
            </div>

            <div style="margin-top:1.1rem; display:flex; flex-wrap:wrap; gap:1rem; align-items:center; justify-content:center;">
              ${isTcp ? `
                <label for="rule-established" class="checkbox-touch-label" style="display:inline-flex; align-items:center; gap:0.35rem; cursor:pointer; font-family:var(--font-mono); font-size:0.75rem;">
                  <input type="checkbox" id="rule-established" ${rule.established ? 'checked' : ''} />
                  <span>${escapeHtml(t('tcpEstablishedLabel'))}</span>
                </label>
              ` : ''}
              <label for="rule-log" class="checkbox-touch-label" style="display:inline-flex; align-items:center; gap:0.35rem; cursor:pointer; font-family:var(--font-mono); font-size:0.75rem;">
                <input type="checkbox" id="rule-log" ${rule.log ? 'checked' : ''} />
                <span>${escapeHtml(t('logMatchesLabel'))}</span>
              </label>
            </div>
          </div>
        </div>

        <div style="margin-top: 0.6rem; display: flex; gap: 0.4rem; justify-content: flex-end;">
          ${isEditMode ? `<button type="button" id="btn-cancel-rule" class="btn">${escapeHtml(t('cancelBtn'))}</button>` : ''}
          <button type="submit" class="btn btn-primary">
            ${escapeHtml(isEditMode ? t('updateRuleBtn') : t('addRuleBtn'))}
          </button>
        </div>
      </form>
    </div>
  `;

  // Real-time Wildcard Preview Updates
  const updateWildcardHelper = (maskInputId, previewId) => {
    const el = document.getElementById(maskInputId);
    const prev = document.getElementById(previewId);
    if (el && prev) {
      el.addEventListener('input', (e) => {
        const val = e.target.value;
        const wc = maskToWildcard(val);
        prev.textContent = `${t('wildcardPreview')}: ${wc || (val.trim() ? t('invalidBadge') : '—')}`;
      });
    }
  };

  updateWildcardHelper('rule-src-mask', 'src-wildcard-preview');
  updateWildcardHelper('rule-dst-mask', 'dst-wildcard-preview');

  // Preset Handlers
  const bindPreset = (presetId, inputId) => {
    const presetEl = document.getElementById(presetId);
    const inputEl = document.getElementById(inputId);
    if (presetEl && inputEl) {
      presetEl.addEventListener('change', (e) => {
        if (e.target.value) inputEl.value = e.target.value;
      });
    }
  };

  bindPreset('src-port-preset', 'rule-src-port');
  bindPreset('dst-port-preset', 'rule-dst-port');

  // Reactive Re-render when Protocol, Address Type, or Port Operator changes
  // Keeps editingRule intact AND restores keyboard focus to the triggering control!
  const retrigger = (e) => {
    const triggerId = (e && e.target && e.target.id) || (document.activeElement && document.activeElement.id) || '';
    const currentRuleData = extractRuleData(rule, isExtended);
    renderRuleForm(container, { aclType, editingRule, draftRule: currentRuleData, onSaveRule, onCancelEdit });
    if (triggerId) {
      const nextFocusEl = document.getElementById(triggerId);
      if (nextFocusEl && typeof nextFocusEl.focus === 'function') {
        nextFocusEl.focus();
      }
    }
  };

  document.getElementById('rule-protocol')?.addEventListener('change', retrigger);
  document.getElementById('rule-src-type')?.addEventListener('change', retrigger);
  document.getElementById('rule-src-port-op')?.addEventListener('change', retrigger);
  document.getElementById('rule-dst-type')?.addEventListener('change', retrigger);
  document.getElementById('rule-dst-port-op')?.addEventListener('change', retrigger);

  if (document.getElementById('btn-cancel-rule')) {
    document.getElementById('btn-cancel-rule').addEventListener('click', onCancelEdit);
  }

  document.getElementById('rule-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const finalRule = extractRuleData(rule, isExtended);

    const fieldIds = [
      'rule-src-ip', 'rule-src-mask', 'rule-dst-ip', 'rule-dst-mask',
      'rule-src-port', 'rule-src-port-end', 'rule-dst-port', 'rule-dst-port-end'
    ];
    fieldIds.forEach(id => {
      const el = document.getElementById(id);
      if (el) {
        el.style.borderColor = '';
        el.removeAttribute('aria-invalid');
      }
    });

    let invalidFieldId = null;

    // Source IP & Mask Validation
    if (finalRule.srcType === ADDRESS_TYPES.HOST || finalRule.srcType === ADDRESS_TYPES.SUBNET) {
      if (!finalRule.srcIp || !isValidIp(finalRule.srcIp)) {
        invalidFieldId = 'rule-src-ip';
      }
    }
    if (!invalidFieldId && finalRule.srcType === ADDRESS_TYPES.SUBNET) {
      if (!finalRule.srcMask || !isValidSubnetMask(finalRule.srcMask)) {
        invalidFieldId = 'rule-src-mask';
      }
    }

    // Destination IP & Mask Validation (Extended Only)
    if (!invalidFieldId && isExtended && (finalRule.dstType === ADDRESS_TYPES.HOST || finalRule.dstType === ADDRESS_TYPES.SUBNET)) {
      if (!finalRule.dstIp || !isValidIp(finalRule.dstIp)) {
        invalidFieldId = 'rule-dst-ip';
      }
    }
    if (!invalidFieldId && isExtended && finalRule.dstType === ADDRESS_TYPES.SUBNET) {
      if (!finalRule.dstMask || !isValidSubnetMask(finalRule.dstMask)) {
        invalidFieldId = 'rule-dst-mask';
      }
    }

    // Strict Port Validation (only for active TCP/UDP operators !== 'any')
    const validatePortGroup = (op, portVal, portEndVal, portId, portEndId) => {
      if (!op || op === 'any') return null;
      const p1 = normalizePort(portVal);
      if (p1 === null) return portId;
      if (op === 'gt' && p1 >= 65535) return portId;
      if (op === 'lt' && p1 <= 0) return portId;
      if (op === 'range') {
        const p2 = normalizePort(portEndVal);
        if (p2 === null || p1 > p2) return portEndId;
      }
      return null;
    };

    const finalIsTcpUdp = isExtended && (finalRule.protocol === PROTOCOLS.TCP || finalRule.protocol === PROTOCOLS.UDP);
    if (!invalidFieldId && finalIsTcpUdp) {
      invalidFieldId = validatePortGroup(
        finalRule.srcPortOperator, finalRule.srcPort, finalRule.srcPortEnd,
        'rule-src-port', 'rule-src-port-end'
      );
    }
    if (!invalidFieldId && finalIsTcpUdp) {
      invalidFieldId = validatePortGroup(
        finalRule.dstPortOperator, finalRule.dstPort, finalRule.dstPortEnd,
        'rule-dst-port', 'rule-dst-port-end'
      );
    }

    if (invalidFieldId) {
      const el = document.getElementById(invalidFieldId);
      if (el) {
        el.style.borderColor = 'var(--status-red, #ef4444)';
        el.setAttribute('aria-invalid', 'true');
        el.focus();
      }
      alert(t('invalidFormWarning'));
      return;
    }

    // Normalize valid ports to canonical numeric strings on save to prevent alias/injection leakage
    if (finalIsTcpUdp) {
      if (finalRule.srcPortOperator !== 'any') {
        finalRule.srcPort = String(normalizePort(finalRule.srcPort));
        finalRule.srcPortEnd = finalRule.srcPortOperator === 'range' ? String(normalizePort(finalRule.srcPortEnd)) : '';
      }
      if (finalRule.dstPortOperator !== 'any') {
        finalRule.dstPort = String(normalizePort(finalRule.dstPort));
        finalRule.dstPortEnd = finalRule.dstPortOperator === 'range' ? String(normalizePort(finalRule.dstPortEnd)) : '';
      }
    }

    onSaveRule(finalRule);
  });
}

function extractRuleData(baseRule, isExtended) {
  const getVal = id => {
    const el = document.getElementById(id);
    return el ? el.value.trim() : '';
  };
  const getCheck = id => document.getElementById(id)?.checked || false;

  const protocol = isExtended ? (getVal('rule-protocol') || PROTOCOLS.IP) : PROTOCOLS.IP;
  const isTcpUdp = isExtended && (protocol === PROTOCOLS.TCP || protocol === PROTOCOLS.UDP);
  const isIcmp = isExtended && protocol === PROTOCOLS.ICMP;

  const srcType = getVal('rule-src-type') || ADDRESS_TYPES.ANY;
  const srcIp = srcType === ADDRESS_TYPES.ANY ? '' : getVal('rule-src-ip');
  const srcMask = srcType === ADDRESS_TYPES.SUBNET ? getVal('rule-src-mask') : '';
  const srcWildcard = srcType === ADDRESS_TYPES.SUBNET ? maskToWildcard(srcMask) : '';

  const dstType = isExtended ? (getVal('rule-dst-type') || ADDRESS_TYPES.ANY) : ADDRESS_TYPES.ANY;
  const dstIp = (isExtended && dstType !== ADDRESS_TYPES.ANY) ? getVal('rule-dst-ip') : '';
  const dstMask = (isExtended && dstType === ADDRESS_TYPES.SUBNET) ? getVal('rule-dst-mask') : '';
  const dstWildcard = (isExtended && dstType === ADDRESS_TYPES.SUBNET) ? maskToWildcard(dstMask) : '';

  const srcPortOperator = isTcpUdp ? (getVal('rule-src-port-op') || 'any') : 'any';
  const srcPort = (isTcpUdp && srcPortOperator !== 'any') ? getVal('rule-src-port') : '';
  const srcPortEnd = (isTcpUdp && srcPortOperator === 'range') ? getVal('rule-src-port-end') : '';

  const dstPortOperator = isTcpUdp ? (getVal('rule-dst-port-op') || 'any') : 'any';
  const dstPort = (isTcpUdp && dstPortOperator !== 'any') ? getVal('rule-dst-port') : '';
  const dstPortEnd = (isTcpUdp && dstPortOperator === 'range') ? getVal('rule-dst-port-end') : '';

  return {
    id: baseRule.id,
    enabled: baseRule.enabled !== undefined ? Boolean(baseRule.enabled) : true,
    action: getVal('rule-action') || ACTIONS.PERMIT,
    protocol,
    srcType,
    srcIp,
    srcMask,
    srcWildcard,
    srcPortOperator,
    srcPort,
    srcPortEnd,
    dstType,
    dstIp,
    dstMask,
    dstWildcard,
    dstPortOperator,
    dstPort,
    dstPortEnd,
    icmpType: isIcmp ? (getVal('rule-icmp-type') || 'any') : 'any',
    established: (isExtended && protocol === PROTOCOLS.TCP) ? getCheck('rule-established') : false,
    log: getCheck('rule-log'),
    remark: getVal('rule-remark')
  };
}
