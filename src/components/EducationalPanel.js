/**
 * Educational Advice & Warning Engine Box
 * (XSS-Hardened, Severity-Sorted, Reuses Pre-Computed Warnings without Duplicate O(N^2) Pass)
 */

import { analyzeACL } from '../core/analyzer.js';
import { escapeHtml } from '../core/types.js';
import { t } from '../core/i18n.js';

const ALLOWED_SEVERITIES = new Set(['info', 'warning', 'important', 'error']);
const SEVERITY_RANK = Object.freeze({ error: 0, important: 1, warning: 2, info: 3 });

export function renderEducationalPanel(container, { config, vendor, rules, warnings }) {
  const effectiveConfig = vendor ? { ...config, vendor } : config;
  const rawWarnings = Array.isArray(warnings) ? warnings : analyzeACL(effectiveConfig, rules);

  const sortedWarnings = [...rawWarnings].sort((a, b) => {
    const ra = SEVERITY_RANK[a.severity] ?? 9;
    const rb = SEVERITY_RANK[b.severity] ?? 9;
    return ra - rb;
  });

  container.innerHTML = `
    <div class="card syslog-card">
      <div class="card-header">
        <div class="card-title">
          ${escapeHtml(t('proTipsTitle'))} (${sortedWarnings.length})
        </div>
      </div>

      <div class="syslog-container">
        ${sortedWarnings.map(item => {
          const sev = ALLOWED_SEVERITIES.has(item.severity) ? item.severity : 'info';
          return `
            <div class="syslog-line ${sev}">
              <span class="syslog-hdr">${escapeHtml(item.title)}</span>
              <span>${escapeHtml(item.message)}</span>
            </div>
          `;
        }).join('')}
      </div>
    </div>
  `;
}
