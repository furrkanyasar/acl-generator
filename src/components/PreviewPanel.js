/**
 * Live CLI Code Preview Panel
 * (Single-Pass Line Tokenizer, Scroll-Synced Line Gutter, Verified Clipboard Feedback & Safe Blob Revoke)
 */

import { generateACLScript } from '../core/exporter.js';
import { escapeHtml } from '../core/types.js';
import { t } from '../core/i18n.js';

// Single-pass token regex: longest keywords first so 'destination-port' / 'source-port' never split on 'destination'/'source'
const CLI_TOKEN_REGEX = /\b(ip access-list|ip access-group|access-list|destination-address|source-address|destination-port-except|source-port-except|destination-port|source-port|traffic-filter|tcp-established|system-view|icmp-type|interface|firewall|family|filter|term|from|then|rule|acl|source|destination|protocol|established|logging|remark|description|quit|return|exit)\b|\b(permit|accept)\b|\b(deny|discard|reject)\b|\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?:\/\d{1,2})?)\b/g;

function highlightCliLine(rawLine) {
  const trimmed = rawLine.trimStart();
  if (trimmed.startsWith('!') || trimmed.startsWith('#')) {
    return `<span class="comment">${escapeHtml(rawLine)}</span>`;
  }
  if (/^(?:access-list\s+\S+\s+)?remark\s+/i.test(trimmed) || /^rule\s+\d+\s+description\s+/i.test(trimmed)) {
    return `<span class="comment">${escapeHtml(rawLine)}</span>`;
  }

  let out = '';
  let lastIndex = 0;
  CLI_TOKEN_REGEX.lastIndex = 0;
  let match;
  while ((match = CLI_TOKEN_REGEX.exec(rawLine)) !== null) {
    if (match.index > lastIndex) {
      out += escapeHtml(rawLine.slice(lastIndex, match.index));
    }
    const token = escapeHtml(match[0]);
    if (match[1]) out += `<span class="keyword">${token}</span>`;
    else if (match[2]) out += `<span class="action-permit">${token}</span>`;
    else if (match[3]) out += `<span class="action-deny">${token}</span>`;
    else if (match[4]) out += `<span class="ip">${token}</span>`;
    else out += token;
    lastIndex = CLI_TOKEN_REGEX.lastIndex;
  }
  if (lastIndex < rawLine.length) {
    out += escapeHtml(rawLine.slice(lastIndex));
  }
  return out;
}

export function renderPreviewPanel(container, { config, rules }) {
  const rawCode = generateACLScript(config, rules);
  const lines = rawCode.split('\n');

  const lineNumbersHtml = lines.map((_, i) => (i + 1).toString().padStart(2, '0')).join('\n');
  const highlightedCode = lines.map(highlightCliLine).join('\n');

  container.innerHTML = `
    <div class="card preview-card">
      <div class="card-header">
        <div class="card-title">
          ${escapeHtml(t('cliTitle'))}
        </div>
        <div style="display:flex; gap:0.35rem;">
          <button type="button" id="btn-copy-code" class="btn btn-sm btn-primary">
            ${escapeHtml(t('copyScript'))}
          </button>
          <button type="button" id="btn-download-code" class="btn btn-sm">
            ${escapeHtml(t('downloadScript'))}
          </button>
        </div>
      </div>

      <div class="terminal-window">
        <div class="line-numbers-col" id="cli-line-numbers" aria-hidden="true">${lineNumbersHtml}</div>
        <pre class="code-preview" id="cli-code-block">${highlightedCode}</pre>
      </div>
    </div>
  `;

  // Sync line-number gutter vertical scroll with code block
  const codeBlock = document.getElementById('cli-code-block');
  const lineGutter = document.getElementById('cli-line-numbers');
  if (codeBlock && lineGutter) {
    codeBlock.addEventListener('scroll', () => {
      lineGutter.scrollTop = codeBlock.scrollTop;
    });
  }

  document.getElementById('btn-copy-code').addEventListener('click', () => {
    const setBtnLabel = (label) => {
      const btn = document.getElementById('btn-copy-code');
      if (btn) {
        btn.textContent = label;
        setTimeout(() => {
          const curr = document.getElementById('btn-copy-code');
          if (curr) curr.textContent = t('copyScript');
        }, 2000);
      }
    };

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(rawCode)
        .then(() => setBtnLabel(t('copied')))
        .catch(() => fallbackCopy(rawCode, setBtnLabel));
    } else {
      fallbackCopy(rawCode, setBtnLabel);
    }
  });

  function fallbackCopy(text, setBtnLabel) {
    let copied = false;
    const textArea = document.createElement('textarea');
    try {
      textArea.value = text;
      textArea.setAttribute('readonly', '');
      textArea.style.position = 'fixed';
      textArea.style.left = '-999999px';
      textArea.style.top = '-999999px';
      document.body.appendChild(textArea);
      textArea.focus();
      textArea.select();
      copied = document.execCommand('copy') === true;
    } catch (e) {
      copied = false;
    } finally {
      if (textArea.parentNode) textArea.remove();
    }
    setBtnLabel(copied ? t('copied') : t('copyFailed'));
  }

  document.getElementById('btn-download-code').addEventListener('click', () => {
    const safeName = (config.identifier || 'acl').trim().replace(/[^a-zA-Z0-9_-]/g, '_') || 'acl';
    const blob = new Blob([rawCode], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${safeName}_script.cfg`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
}
