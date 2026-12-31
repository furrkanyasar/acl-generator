/**
 * ACL Settings Component (Focus-Preserving Ultra-Compact NOC Grid)
 */

import { ACL_TYPES, escapeHtml } from '../core/types.js';
import { t } from '../core/i18n.js';

export function renderACLSettings(container, config, onChange) {
  const safeId = escapeHtml(config.identifier || '');
  const safeIface = escapeHtml(config.interfaceName || '');

  container.innerHTML = `
    <div class="card" style="flex-shrink: 0;">
      <div class="card-header">
        <div class="card-title">
          ${escapeHtml(t('settingsTitle'))}
        </div>
      </div>

      <div class="form-grid">
        <div class="form-group">
          <label for="acl-type">${escapeHtml(t('aclTypeLabel'))}</label>
          <select id="acl-type">
            <option value="${ACL_TYPES.EXTENDED_NAMED}" ${config.type === ACL_TYPES.EXTENDED_NAMED ? 'selected' : ''}>${escapeHtml(t('extNamed'))}</option>
            <option value="${ACL_TYPES.EXTENDED_NUMBERED}" ${config.type === ACL_TYPES.EXTENDED_NUMBERED ? 'selected' : ''}>${escapeHtml(t('extNum'))}</option>
            <option value="${ACL_TYPES.STANDARD_NAMED}" ${config.type === ACL_TYPES.STANDARD_NAMED ? 'selected' : ''}>${escapeHtml(t('stdNamed'))}</option>
            <option value="${ACL_TYPES.STANDARD_NUMBERED}" ${config.type === ACL_TYPES.STANDARD_NUMBERED ? 'selected' : ''}>${escapeHtml(t('stdNum'))}</option>
          </select>
        </div>

        <div class="form-group">
          <label for="acl-identifier">${escapeHtml(t('aclIdentifierLabel'))}</label>
          <input type="text" id="acl-identifier" value="${safeId}" placeholder="MY_SECURE_ACL / 101" />
        </div>

        <div class="form-group">
          <label for="interface-name">${escapeHtml(t('interfaceNameLabel'))}</label>
          <input type="text" id="interface-name" value="${safeIface}" placeholder="GigabitEthernet0/0/1" />
        </div>

        <div class="form-group">
          <label for="interface-direction">${escapeHtml(t('directionLabel'))}</label>
          <select id="interface-direction">
            <option value="in" ${config.interfaceDirection === 'in' ? 'selected' : ''}>${escapeHtml(t('dirInbound'))}</option>
            <option value="out" ${config.interfaceDirection === 'out' ? 'selected' : ''}>${escapeHtml(t('dirOutbound'))}</option>
          </select>
        </div>
      </div>
    </div>
  `;

  // Text inputs pass { textOnly: true } so app.js updates CLI/Syslog without destroying focus or RuleForm draft!
  document.getElementById('acl-identifier').addEventListener('input', (e) => {
    onChange({ identifier: e.target.value }, { textOnly: true });
  });
  document.getElementById('interface-name').addEventListener('input', (e) => {
    onChange({ interfaceName: e.target.value }, { textOnly: true });
  });

  // Dropdown structural changes update relevant sections cleanly
  document.getElementById('acl-type').addEventListener('change', (e) => {
    onChange({ type: e.target.value }, { textOnly: false });
  });
  document.getElementById('interface-direction').addEventListener('change', (e) => {
    onChange({ interfaceDirection: e.target.value }, { textOnly: true });
  });
}
