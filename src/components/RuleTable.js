/**
 * Rule Table Component
 * (Full Policy Fidelity: range start-end, icmpType, established, remark, enable/disable toggle,
 *  Standard-ACL display, Shadow/Partial/Risk badges, Event Delegation & WCAG Semantic Table)
 */

import { ACL_TYPES, ACTIONS, ADDRESS_TYPES, PROTOCOLS, escapeHtml } from '../core/types.js';
import { maskToWildcard } from '../core/wildcard.js';
import { t } from '../core/i18n.js';

const ICON_UP = `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M7 14l5-5 5 5H7z"/></svg>`;
const ICON_DOWN = `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M7 10l5 5 5-5H7z"/></svg>`;
const ICON_EDIT = `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 17.25V21h3.75L17.81 9.94l-3.75-3.75L3 17.25zM20.71 7.04c.39-.39.39-1.02 0-1.41l-2.34-2.34c-.39-.39-1.02-.39-1.41 0l-1.83 1.83 3.75 3.75 1.83-1.83z"/></svg>`;
const ICON_CLONE = `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M16 1H4c-1.1 0-2 .9-2 2v14h2V3h12V1zm3 4H8c-1.1 0-2 .9-2 2v14c0 1.1.9 2 2 2h11c1.1 0 2-.9 2-2V7c0-1.1-.9-2-2-2zm0 16H8V7h11v14z"/></svg>`;
const ICON_DELETE = `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 19c0 1.1.9 2 2 2h8c1.1 0 2-.9 2-2V7H6v12zM19 4h-3.5l-1-1h-5l-1 1H5v2h14V4z"/></svg>`;
const ICON_POWER = `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M13 3h-2v10h2V3zm4.83 2.17l-1.42 1.42A6.92 6.92 0 0 1 19 12c0 3.87-3.13 7-7 7s-7-3.13-7-7c0-2.16.98-4.08 2.58-5.41L6.17 5.17A8.932 8.932 0 0 0 3 12a9 9 0 0 0 18 0c0-2.74-1.23-5.18-3.17-6.83z"/></svg>`;

function formatAddressBadge(type, ip, mask, rawWildcard) {
  const safeIp = escapeHtml(ip);
  const safeMask = escapeHtml(mask);
  if (!type || type === ADDRESS_TYPES.ANY) return '<span style="color:var(--text-muted);">any</span>';
  if (type === ADDRESS_TYPES.HOST) return `<span>host <b style="color:#38bdf8;">${safeIp}</b></span>`;
  if (type === ADDRESS_TYPES.SUBNET) {
    const wc = maskToWildcard(mask) || (rawWildcard || '');
    return `<span>subnet <b>${safeIp}</b> <small style="color:var(--text-muted)">(${escapeHtml(wc) || safeMask})</small></span>`;
  }
  return 'any';
}

function formatPortBadge(op, port, portEnd) {
  if (!op || op === 'any' || port === '' || port === null || port === undefined) return '';
  if (op === 'range' && portEnd !== '' && portEnd !== null && portEnd !== undefined) {
    return `<span style="font-size:0.76rem; color:var(--badge-warn-fg); margin-left:0.25rem;">range ${escapeHtml(port)}-${escapeHtml(portEnd)}</span>`;
  }
  return `<span style="font-size:0.76rem; color:var(--badge-warn-fg); margin-left:0.25rem;">${escapeHtml(op)} ${escapeHtml(port)}</span>`;
}

export function renderRuleTable(container, { aclType, rules, warnings, onMoveUp, onMoveDown, onToggleEnabled, onEdit, onDuplicate, onDelete }) {
  const isStandard = aclType === ACL_TYPES.STANDARD_NAMED || aclType === ACL_TYPES.STANDARD_NUMBERED;

  const shadowedRuleIds = new Set(
    warnings.filter(w => w.id && w.id.startsWith('shadowed-')).map(w => w.id.replace('shadowed-', ''))
  );
  const partialRuleIds = new Set(
    warnings.filter(w => w.id && w.id.startsWith('partial-')).map(w => w.id.replace('partial-', ''))
  );
  const riskRuleIds = new Set(
    warnings.filter(w => w.id && w.id.startsWith('risk-')).map(w => w.ruleId || w.id.split('-').pop())
  );

  container.innerHTML = `
    <div class="card rule-table-card">
      <div class="card-header">
        <div class="card-title">
          ${escapeHtml(t('activeRulesTitle'))} (${rules.length})
        </div>
        <div style="font-size:0.74rem; color:var(--text-muted); font-family:var(--font-mono);">
          ${escapeHtml(t('orderWarning'))}
        </div>
      </div>

      ${rules.length === 0 ? `
        <div style="text-align:center; padding:1.2rem; color:var(--text-muted); font-family:var(--font-mono);">
          ${escapeHtml(t('noRulesYet'))}
        </div>
      ` : `
        <div class="rule-table-wrapper">
          <table class="rule-table">
            <thead>
              <tr>
                <th scope="col" style="width: 34px;">${escapeHtml(t('colNum'))}</th>
                <th scope="col" style="width: 75px;">${escapeHtml(t('colAction'))}</th>
                <th scope="col" style="width: 70px;">${escapeHtml(t('colProto'))}</th>
                <th scope="col">${escapeHtml(t('colSrc'))}</th>
                <th scope="col">${escapeHtml(t('colDst'))}</th>
                <th scope="col" style="width: 45px;">${escapeHtml(t('colLog'))}</th>
                <th scope="col" style="width: 174px; text-align:right;">${escapeHtml(t('colActions'))}</th>
              </tr>
            </thead>
            <tbody id="rule-table-body">
              ${rules.map((rule, idx) => {
                const isShadowed = shadowedRuleIds.has(rule.id);
                const isPartial = !isShadowed && partialRuleIds.has(rule.id);
                const isRisk = riskRuleIds.has(rule.id);
                const isDisabled = !rule.enabled;
                const rowClasses = [
                  isShadowed ? 'shadowed' : (isPartial ? 'partial-warn' : (isRisk ? 'risk-warn' : '')),
                  isDisabled ? 'rule-disabled' : ''
                ].filter(Boolean).join(' ');

                const isTcpUdp = !isStandard && (rule.protocol === PROTOCOLS.TCP || rule.protocol === PROTOCOLS.UDP);
                const isIcmp = !isStandard && rule.protocol === PROTOCOLS.ICMP;
                const safeRemark = rule.remark ? escapeHtml(rule.remark) : '';
                const aceLabel = `ACE #${idx + 1}`;

                return `
                  <tr class="${rowClasses}" ${safeRemark ? `title="// ${safeRemark}"` : ''}>
                    <td style="font-weight:bold; white-space:nowrap;">
                      ${idx + 1}
                      ${isDisabled ? `<span class="badge badge-disabled" title="${escapeHtml(t('toggleEnable'))}">${escapeHtml(t('disabledBadge'))}</span>` : ''}
                      ${isShadowed ? `<span class="badge badge-warning" title="${escapeHtml(t('shadowedRuleTooltip'))}">[!]</span>` : ''}
                      ${isPartial ? `<span class="badge badge-warning" title="${escapeHtml(t('partialRuleTooltip'))}">[~]</span>` : ''}
                      ${isRisk ? `<span class="badge badge-warning" title="${escapeHtml(t('riskRuleTooltip'))}">[R]</span>` : ''}
                    </td>
                    <td>
                      <span class="badge ${rule.action === ACTIONS.PERMIT ? 'badge-permit' : 'badge-deny'}">
                        ${escapeHtml(String(rule.action || '').toUpperCase())}
                      </span>
                    </td>
                    <td>
                      ${isStandard ? `<span style="color:var(--text-dim);">—</span>` : `
                        <span class="badge badge-protocol">${escapeHtml(String(rule.protocol || '').toUpperCase())}</span>
                        ${isIcmp && rule.icmpType && rule.icmpType !== 'any' ? `<div style="font-size:0.7rem; color:var(--badge-warn-fg); margin-top:0.15rem;">${escapeHtml(rule.icmpType)}</div>` : ''}
                        ${rule.protocol === PROTOCOLS.TCP && rule.established ? `<div style="font-size:0.68rem; color:#38bdf8; margin-top:0.15rem;">estab</div>` : ''}
                      `}
                    </td>
                    <td>
                      ${formatAddressBadge(rule.srcType, rule.srcIp, rule.srcMask, rule.srcWildcard)}
                      ${isTcpUdp ? formatPortBadge(rule.srcPortOperator, rule.srcPort, rule.srcPortEnd) : ''}
                    </td>
                    <td>
                      ${isStandard ? `<span style="color:var(--text-dim);">—</span>` : `
                        ${formatAddressBadge(rule.dstType, rule.dstIp, rule.dstMask, rule.dstWildcard)}
                        ${isTcpUdp ? formatPortBadge(rule.dstPortOperator, rule.dstPort, rule.dstPortEnd) : ''}
                      `}
                    </td>
                    <td style="font-size:0.78rem;">
                      ${rule.log ? '<span style="color:#38bdf8; font-weight:700;">LOG</span>' : '<span style="color:var(--text-dim)">-</span>'}
                    </td>
                    <td style="text-align:right; white-space:nowrap;">
                      <div style="display:inline-flex; gap:0.2rem;">
                        <button type="button" class="btn btn-icon" data-act="up" data-idx="${idx}" ${idx === 0 ? 'disabled' : ''} title="${escapeHtml(t('moveUp'))}" aria-label="${aceLabel} ${escapeHtml(t('moveUp'))}">${ICON_UP}</button>
                        <button type="button" class="btn btn-icon" data-act="down" data-idx="${idx}" ${idx === rules.length - 1 ? 'disabled' : ''} title="${escapeHtml(t('moveDown'))}" aria-label="${aceLabel} ${escapeHtml(t('moveDown'))}">${ICON_DOWN}</button>
                        <button type="button" class="btn btn-icon" data-act="toggle" data-id="${escapeHtml(rule.id)}" title="${escapeHtml(isDisabled ? t('toggleEnable') : t('toggleDisable'))}" aria-label="${aceLabel} ${escapeHtml(isDisabled ? t('toggleEnable') : t('toggleDisable'))}">${ICON_POWER}</button>
                        <button type="button" class="btn btn-icon" data-act="edit" data-id="${escapeHtml(rule.id)}" title="${escapeHtml(t('editRule'))}" aria-label="${aceLabel} ${escapeHtml(t('editRule'))}">${ICON_EDIT}</button>
                        <button type="button" class="btn btn-icon" data-act="dup" data-id="${escapeHtml(rule.id)}" title="${escapeHtml(t('duplicateRule'))}" aria-label="${aceLabel} ${escapeHtml(t('duplicateRule'))}">${ICON_CLONE}</button>
                        <button type="button" class="btn btn-icon btn-danger" data-act="del" data-id="${escapeHtml(rule.id)}" title="${escapeHtml(t('deleteRule'))}" aria-label="${aceLabel} ${escapeHtml(t('deleteRule'))}">${ICON_DELETE}</button>
                      </div>
                    </td>
                  </tr>
                `;
              }).join('')}
            </tbody>
          </table>
        </div>
      `}
    </div>
  `;

  // Single event delegation handler (scales cleanly to 500 ACEs without 6xN listeners)
  const tbody = container.querySelector('#rule-table-body');
  if (tbody) {
    tbody.addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-act]');
      if (!btn || btn.disabled) return;
      const act = btn.dataset.act;
      if (act === 'up') onMoveUp(parseInt(btn.dataset.idx, 10));
      else if (act === 'down') onMoveDown(parseInt(btn.dataset.idx, 10));
      else if (act === 'toggle' && onToggleEnabled) onToggleEnabled(btn.dataset.id);
      else if (act === 'edit') onEdit(btn.dataset.id);
      else if (act === 'dup') onDuplicate(btn.dataset.id);
      else if (act === 'del') {
        if (confirm(t('deleteRuleConfirm'))) {
          onDelete(btn.dataset.id);
        }
      }
    });
  }
}
