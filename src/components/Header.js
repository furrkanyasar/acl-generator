/**
 * Header Component (Accessible Responsive NOC Navbar with Semantic H1 & ARIA State)
 */

import { VENDORS, escapeHtml } from '../core/types.js';
import { t, getLanguage } from '../core/i18n.js';

export function renderHeader(container, { vendor, onVendorChange, onLangChange, onOpenTemplates, onOpenImport, onReset }) {
  const currentLang = getLanguage();

  container.innerHTML = `
    <header class="header-bar">
      <div class="brand">
        <div class="brand-icon-box" aria-hidden="true">ACL</div>
        <div class="brand-text">
          <h1 class="brand-title">${escapeHtml(t('appName'))}</h1>
          <span class="brand-subtitle">${escapeHtml(t('appSubtitle'))}</span>
        </div>
      </div>

      <div class="header-controls">
        <div class="lang-toggle" role="group" aria-label="${escapeHtml(t('languageGroupLabel'))}">
          <button type="button" class="lang-btn ${currentLang === 'tr' ? 'active' : ''}" id="lang-btn-tr" aria-pressed="${currentLang === 'tr' ? 'true' : 'false'}">TR</button>
          <button type="button" class="lang-btn ${currentLang === 'en' ? 'active' : ''}" id="lang-btn-en" aria-pressed="${currentLang === 'en' ? 'true' : 'false'}">EN</button>
        </div>

        <div style="margin: 0; min-width: 140px;">
          <select id="vendor-select" aria-label="${escapeHtml(t('vendorLabel'))}" style="height: 32px; padding: 0 0.5rem; font-size: 0.82rem; width: 100%;">
            <option value="${VENDORS.CISCO}" ${vendor === VENDORS.CISCO ? 'selected' : ''}>Cisco IOS</option>
            <option value="${VENDORS.JUNIPER}" ${vendor === VENDORS.JUNIPER ? 'selected' : ''}>Juniper JunOS</option>
            <option value="${VENDORS.HUAWEI}" ${vendor === VENDORS.HUAWEI ? 'selected' : ''}>Huawei VRP</option>
          </select>
        </div>

        <button type="button" id="btn-import" class="btn btn-sm">
          ${escapeHtml(t('importCli'))}
        </button>

        <button type="button" id="btn-templates" class="btn btn-sm">
          ${escapeHtml(t('starterTemplates'))}
        </button>

        <button type="button" id="btn-reset" class="btn btn-danger btn-sm">
          ${escapeHtml(t('resetApp'))}
        </button>
      </div>
    </header>
  `;

  document.getElementById('vendor-select').addEventListener('change', (e) => {
    onVendorChange(e.target.value);
  });

  document.getElementById('lang-btn-tr').addEventListener('click', () => onLangChange('tr'));
  document.getElementById('lang-btn-en').addEventListener('click', () => onLangChange('en'));

  document.getElementById('btn-import').addEventListener('click', onOpenImport);
  document.getElementById('btn-templates').addEventListener('click', onOpenTemplates);
  document.getElementById('btn-reset').addEventListener('click', onReset);
}
