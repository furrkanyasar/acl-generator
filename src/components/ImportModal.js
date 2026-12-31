/**
 * Reverse ACL Parser Import Modal Component (Clean Lifecycle, Focus Trap & Warning Reporting)
 */

import { parseCiscoACLScript } from '../core/parser.js';
import { escapeHtml } from '../core/types.js';
import { t } from '../core/i18n.js';

export function renderImportModal(container, { onImportSuccess, onClose }) {
  const getFocusable = () => {
    const dialog = container.querySelector('.modal-content');
    if (!dialog) return [];
    return Array.from(dialog.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])'))
      .filter(el => !el.disabled);
  };

  const handleKeydown = (e) => {
    if (e.key === 'Escape') {
      cleanup();
      onClose();
      return;
    }
    if (e.key === 'Tab') {
      const focusable = getFocusable();
      if (focusable.length === 0) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    }
  };

  const cleanup = () => {
    document.removeEventListener('keydown', handleKeydown);
  };

  document.addEventListener('keydown', handleKeydown);

  container.innerHTML = `
    <div class="modal-backdrop" id="import-modal-bg" role="dialog" aria-modal="true" aria-labelledby="import-title">
      <div class="modal-content" style="max-width: 650px;">
        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.75rem;">
          <h2 id="import-title" style="font-size:0.92rem; font-weight:700; font-family:var(--font-mono);">${escapeHtml(t('importModalTitle'))}</h2>
          <button type="button" id="import-close-btn" class="btn btn-sm">${escapeHtml(t('closeBtn'))}</button>
        </div>

        <form id="import-form">
          <textarea id="raw-cli-input" aria-label="${escapeHtml(t('importModalTitle'))}" style="width:100%; height:220px; font-family:var(--font-mono); font-size:0.82rem; padding:0.6rem; background:var(--bg-terminal); color:#e2e8f0; border:1px solid var(--border-input);" placeholder="${escapeHtml(t('importPlaceholder'))}"></textarea>

          <div style="margin-top:0.75rem; display:flex; justify-content:flex-end; gap:0.5rem;">
            <button type="button" id="import-cancel-btn" class="btn btn-sm">${escapeHtml(t('cancelBtn'))}</button>
            <button type="submit" class="btn btn-sm btn-primary">${escapeHtml(t('parseBtn'))}</button>
          </div>
        </form>
      </div>
    </div>
  `;

  document.getElementById('raw-cli-input')?.focus();

  document.getElementById('import-close-btn').addEventListener('click', () => {
    cleanup();
    onClose();
  });
  document.getElementById('import-cancel-btn').addEventListener('click', () => {
    cleanup();
    onClose();
  });
  document.getElementById('import-modal-bg').addEventListener('click', (e) => {
    if (e.target.id === 'import-modal-bg') {
      cleanup();
      onClose();
    }
  });

  document.getElementById('import-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const text = document.getElementById('raw-cli-input').value;
    if (text.trim()) {
      const parsedData = parseCiscoACLScript(text);
      if (parsedData.rules.length > 0) {
        if (parsedData.warnings && parsedData.warnings.length > 0) {
          alert(`${t('importWarningsPrefix')}\n- ${parsedData.warnings.slice(0, 8).join('\n- ')}`);
        }
        cleanup();
        onImportSuccess(parsedData);
      } else {
        const detail = parsedData.errors && parsedData.errors.length > 0
          ? `\n\n${parsedData.errors.slice(0, 5).join('\n')}`
          : '';
        alert(`${t('importNoRulesWarning')}${detail}`);
      }
    }
  });
}
