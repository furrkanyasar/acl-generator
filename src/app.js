/**
 * Main Application Controller
 * (One-Time Shell Mount, Selective Focus-Preserving Re-Rendering, Single O(N^2) Analysis Pass,
 *  WAI-ARIA Tabs, Schema-Versioned Persistence & Render Error Boundary)
 */

import { VENDORS, ACL_TYPES, ACTIONS, PROTOCOLS, ADDRESS_TYPES, VALID_ICMP_TYPES, createDefaultRule, escapeHtml } from './core/types.js';
import { setLanguage, t } from './core/i18n.js';
import { renderHeader } from './components/Header.js';
import { renderACLSettings } from './components/ACLSettings.js';
import { renderRuleForm } from './components/RuleForm.js';
import { renderRuleTable } from './components/RuleTable.js';
import { renderPreviewPanel } from './components/PreviewPanel.js';
import { renderEducationalPanel } from './components/EducationalPanel.js';
import { renderTemplatesModal } from './components/TemplatesModal.js';
import { renderImportModal } from './components/ImportModal.js';
import { renderTrafficSimulator } from './components/TrafficSimulator.js';
import { analyzeACL } from './core/analyzer.js';

const STORAGE_STATE_KEY = 'acl_gen_app_state';
const SCHEMA_VERSION = 2;

function buildDefaultState() {
  return {
    schemaVersion: SCHEMA_VERSION,
    vendor: VENDORS.CISCO,
    config: {
      type: ACL_TYPES.EXTENDED_NAMED,
      identifier: 'MY_SECURE_ACL',
      interfaceName: 'GigabitEthernet0/1',
      interfaceDirection: 'in'
    },
    rules: [
      {
        ...createDefaultRule(1),
        action: ACTIONS.PERMIT,
        protocol: PROTOCOLS.TCP,
        srcType: ADDRESS_TYPES.HOST,
        srcIp: '192.168.1.50',
        dstType: ADDRESS_TYPES.ANY,
        dstPortOperator: 'eq',
        dstPort: '80',
        remark: 'Allow HTTP traffic from Host'
      },
      {
        ...createDefaultRule(2),
        action: ACTIONS.DENY,
        protocol: PROTOCOLS.IP,
        srcType: ADDRESS_TYPES.SUBNET,
        srcIp: '192.168.1.0',
        srcMask: '255.255.255.0',
        srcWildcard: '0.0.0.255',
        dstType: ADDRESS_TYPES.ANY,
        remark: 'Block rest of subnet'
      }
    ],
    editingRuleId: null,
    isTemplatesOpen: false,
    isImportOpen: false,
    activeRightTab: 'cli',
    simPacket: {
      srcIp: '192.168.1.50',
      dstIp: '10.0.0.1',
      protocol: PROTOCOLS.TCP,
      srcPort: '1024',
      dstPort: '80',
      icmpType: 'echo'
    }
  };
}

function loadInitialState() {
  const defaults = buildDefaultState();
  try {
    const saved = localStorage.getItem(STORAGE_STATE_KEY);
    if (saved) {
      const parsed = JSON.parse(saved);
      if (parsed && typeof parsed === 'object' && Array.isArray(parsed.rules)) {
        const rawCfg = (parsed.config && typeof parsed.config === 'object' && !Array.isArray(parsed.config)) ? parsed.config : {};
        const validAclTypes = Object.values(ACL_TYPES);
        const sanitizedConfig = {
          ...defaults.config,
          ...rawCfg,
          type: validAclTypes.includes(rawCfg.type) ? rawCfg.type : defaults.config.type,
          interfaceDirection: ['in', 'out'].includes(String(rawCfg.interfaceDirection || '').toLowerCase())
            ? String(rawCfg.interfaceDirection).toLowerCase()
            : defaults.config.interfaceDirection
        };
        const sanitizedRules = parsed.rules
          .filter(r => r && typeof r === 'object' && !Array.isArray(r))
          .map((r, idx) => {
            const merged = { ...createDefaultRule(idx + 1), ...r, id: String(r.id || idx + 1) };
            if (!VALID_ICMP_TYPES.includes(merged.icmpType)) merged.icmpType = 'any';
            return merged;
          });
        return {
          ...defaults,
          schemaVersion: SCHEMA_VERSION,
          vendor: Object.values(VENDORS).includes(parsed.vendor) ? parsed.vendor : defaults.vendor,
          config: sanitizedConfig,
          rules: sanitizedRules,
          activeRightTab: ['cli', 'sim', 'syslog'].includes(parsed.activeRightTab) ? parsed.activeRightTab : defaults.activeRightTab,
          simPacket: { ...defaults.simPacket, ...(parsed.simPacket && typeof parsed.simPacket === 'object' && !Array.isArray(parsed.simPacket) ? parsed.simPacket : {}) }
        };
      }
    }
  } catch (e) {
    // Corrupt localStorage -> recover cleanly with defaults
  }
  return defaults;
}

let saveTimer = null;
function saveStateToStorage(st, debounced = false) {
  const writeNow = () => {
    try {
      localStorage.setItem(STORAGE_STATE_KEY, JSON.stringify({
        schemaVersion: SCHEMA_VERSION,
        vendor: st.vendor,
        config: st.config,
        rules: st.rules,
        activeRightTab: st.activeRightTab,
        simPacket: st.simPacket
      }));
    } catch (e) {
      // Ignore storage quota or private-mode security errors
    }
  };
  if (debounced) {
    clearTimeout(saveTimer);
    saveTimer = setTimeout(writeNow, 150);
  } else {
    clearTimeout(saveTimer);
    writeNow();
  }
}

let state = loadInitialState();
let shellMounted = false;
let lastFocusedIdBeforeModal = null;

function getEffectiveConfig() {
  return { ...state.config, vendor: state.vendor };
}

function mountShellIfNeeded() {
  const root = document.getElementById('app-container');
  if (!root) return false;
  if (shellMounted && document.getElementById('header-root')) return true;

  root.innerHTML = `
    <div id="header-root"></div>

    <main class="main-layout">
      <!-- Left Column (45%): Controls & Buffer Table -->
      <div class="column">
        <div id="acl-settings-root"></div>
        <div id="rule-form-root"></div>
        <div id="rule-table-root" style="flex:1; min-height:0; display:flex; flex-direction:column;"></div>
      </div>

      <!-- Right Column (55%): CLI Terminal, Packet Simulator, & Syslog Console -->
      <div class="column">
        <div class="tab-bar" id="console-tablist" role="tablist" aria-label="${escapeHtml(t('consoleViewsLabel'))}">
          <button type="button" role="tab" class="btn btn-sm" id="tab-btn-cli" aria-controls="right-tab-content-root" aria-selected="false" tabindex="-1"></button>
          <button type="button" role="tab" class="btn btn-sm" id="tab-btn-sim" aria-controls="right-tab-content-root" aria-selected="true" tabindex="0"></button>
          <button type="button" role="tab" class="btn btn-sm" id="tab-btn-syslog" aria-controls="right-tab-content-root" aria-selected="false" tabindex="-1"></button>
        </div>

        <div id="right-tab-content-root" role="tabpanel" style="flex:1; min-height:0; display:flex; flex-direction:column;"></div>
      </div>
    </main>

    <div id="modal-root"></div>
  `;

  const tabOrder = ['cli', 'sim', 'syslog'];
  const tabIds = ['tab-btn-cli', 'tab-btn-sim', 'tab-btn-syslog'];
  tabOrder.forEach((key, idx) => {
    const btn = document.getElementById(tabIds[idx]);
    btn.addEventListener('click', () => switchTab(key));
    btn.addEventListener('keydown', (e) => {
      let nextIdx = null;
      if (e.key === 'ArrowRight') nextIdx = (idx + 1) % tabOrder.length;
      else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + tabOrder.length) % tabOrder.length;
      else if (e.key === 'Home') nextIdx = 0;
      else if (e.key === 'End') nextIdx = tabOrder.length - 1;
      if (nextIdx !== null) {
        e.preventDefault();
        switchTab(tabOrder[nextIdx]);
        document.getElementById(tabIds[nextIdx])?.focus();
      }
    });
  });

  shellMounted = true;
  return true;
}

function updateTabBarUI() {
  const tablist = document.getElementById('console-tablist');
  if (tablist) tablist.setAttribute('aria-label', t('consoleViewsLabel'));
  const tabs = [
    { id: 'tab-btn-cli', key: 'cli', label: t('cliBufferTab') },
    { id: 'tab-btn-sim', key: 'sim', label: t('trafficSimTab') },
    { id: 'tab-btn-syslog', key: 'syslog', label: t('syslogTab') }
  ];
  tabs.forEach(tab => {
    const btn = document.getElementById(tab.id);
    if (!btn) return;
    const isActive = state.activeRightTab === tab.key;
    btn.textContent = tab.label;
    btn.classList.toggle('btn-primary', isActive);
    btn.setAttribute('aria-selected', isActive ? 'true' : 'false');
    btn.setAttribute('tabindex', isActive ? '0' : '-1');
  });
}

function switchTab(tabKey) {
  state = { ...state, activeRightTab: tabKey };
  saveStateToStorage(state);
  updateTabBarUI();
  renderRightPanel(analyzeACL(getEffectiveConfig(), state.rules));
}

function renderRightPanel(cachedWarnings) {
  const tabContentRoot = document.getElementById('right-tab-content-root');
  if (!tabContentRoot) return;
  const effectiveConfig = getEffectiveConfig();
  const warnings = cachedWarnings || analyzeACL(effectiveConfig, state.rules);

  if (state.activeRightTab === 'cli') {
    tabContentRoot.setAttribute('aria-labelledby', 'tab-btn-cli');
    renderPreviewPanel(tabContentRoot, {
      config: effectiveConfig,
      rules: state.rules
    });
  } else if (state.activeRightTab === 'sim') {
    tabContentRoot.setAttribute('aria-labelledby', 'tab-btn-sim');
    renderTrafficSimulator(tabContentRoot, {
      config: effectiveConfig,
      vendor: state.vendor,
      rules: state.rules,
      currentPacket: state.simPacket,
      onSimulate: (pkt) => {
        state.simPacket = pkt;
        saveStateToStorage(state);
      }
    });
  } else {
    tabContentRoot.setAttribute('aria-labelledby', 'tab-btn-syslog');
    renderEducationalPanel(tabContentRoot, {
      config: effectiveConfig,
      vendor: state.vendor,
      rules: state.rules,
      warnings
    });
  }
}

function renderHeaderSection() {
  const el = document.getElementById('header-root');
  if (!el) return;
  renderHeader(el, {
    vendor: state.vendor,
    onVendorChange: (newVendor) => {
      state = { ...state, vendor: newVendor };
      saveStateToStorage(state);
      const warnings = analyzeACL(getEffectiveConfig(), state.rules);
      renderTableSection(warnings);
      renderRightPanel(warnings);
    },
    onLangChange: (lang) => {
      setLanguage(lang);
      renderAllSections();
    },
    onOpenTemplates: () => {
      lastFocusedIdBeforeModal = document.activeElement && document.activeElement.id ? document.activeElement.id : 'btn-templates';
      state = { ...state, isTemplatesOpen: true };
      renderModalSection();
    },
    onOpenImport: () => {
      lastFocusedIdBeforeModal = document.activeElement && document.activeElement.id ? document.activeElement.id : 'btn-import';
      state = { ...state, isImportOpen: true };
      renderModalSection();
    },
    onReset: () => {
      if (confirm(t('resetConfirm'))) {
        try {
          localStorage.removeItem(STORAGE_STATE_KEY);
        } catch (e) {}
        state = buildDefaultState();
        saveStateToStorage(state);
        renderAllSections();
      }
    }
  });
}

function renderSettingsSection() {
  const el = document.getElementById('acl-settings-root');
  if (!el) return;
  renderACLSettings(el, state.config, (configUpdate, opts = {}) => {
    const nextConfig = { ...state.config, ...configUpdate };
    if (configUpdate.type) {
      const idTrim = String(nextConfig.identifier || '').trim();
      if (configUpdate.type === ACL_TYPES.EXTENDED_NUMBERED && !/^\d+$/.test(idTrim)) {
        nextConfig.identifier = '100';
      } else if (configUpdate.type === ACL_TYPES.STANDARD_NUMBERED && !/^\d+$/.test(idTrim)) {
        nextConfig.identifier = '10';
      } else if ((configUpdate.type === ACL_TYPES.EXTENDED_NAMED || configUpdate.type === ACL_TYPES.STANDARD_NAMED) && /^\d+$/.test(idTrim)) {
        nextConfig.identifier = 'MY_SECURE_ACL';
      }
    }

    state = {
      ...state,
      config: nextConfig,
      editingRuleId: configUpdate.type ? null : state.editingRuleId
    };

    if (opts.textOnly) {
      // Selective update: preserves keyboard focus in #acl-identifier/#interface-name AND preserves RuleForm draft!
      saveStateToStorage(state, true);
      const warnings = analyzeACL(getEffectiveConfig(), state.rules);
      renderRightPanel(warnings);
    } else {
      saveStateToStorage(state);
      const warnings = analyzeACL(getEffectiveConfig(), state.rules);
      renderSettingsSection();
      renderFormSection();
      renderTableSection(warnings);
      renderRightPanel(warnings);
    }
  });
}

function renderFormSection() {
  const el = document.getElementById('rule-form-root');
  if (!el) return;
  const editingRule = state.editingRuleId ? state.rules.find(r => r.id === state.editingRuleId) : null;
  renderRuleForm(el, {
    aclType: state.config.type,
    editingRule,
    onSaveRule: (ruleData) => {
      if (state.editingRuleId) {
        state = {
          ...state,
          rules: state.rules.map(r => r.id === state.editingRuleId ? ruleData : r),
          editingRuleId: null
        };
      } else {
        const nextId = (state.rules.reduce((max, r) => Math.max(max, parseInt(r.id, 10) || 0), 0) + 1).toString();
        ruleData.id = nextId;
        state = { ...state, rules: [...state.rules, ruleData] };
      }
      saveStateToStorage(state);
      const warnings = analyzeACL(getEffectiveConfig(), state.rules);
      renderFormSection();
      renderTableSection(warnings);
      renderRightPanel(warnings);
    },
    onCancelEdit: () => {
      state = { ...state, editingRuleId: null };
      renderFormSection();
    }
  });
}

function renderTableSection(cachedWarnings) {
  const el = document.getElementById('rule-table-root');
  if (!el) return;
  const effectiveConfig = getEffectiveConfig();
  const warnings = cachedWarnings || analyzeACL(effectiveConfig, state.rules);

  const commitRules = (nextRules, nextEditingId = state.editingRuleId) => {
    state = { ...state, rules: nextRules, editingRuleId: nextEditingId };
    saveStateToStorage(state);
    const updatedWarnings = analyzeACL(getEffectiveConfig(), state.rules);
    renderTableSection(updatedWarnings);
    renderRightPanel(updatedWarnings);
  };

  renderRuleTable(el, {
    aclType: state.config.type,
    rules: state.rules,
    warnings,
    onMoveUp: (idx) => {
      if (idx <= 0) return;
      const copy = [...state.rules];
      [copy[idx - 1], copy[idx]] = [copy[idx], copy[idx - 1]];
      commitRules(copy);
    },
    onMoveDown: (idx) => {
      if (idx >= state.rules.length - 1) return;
      const copy = [...state.rules];
      [copy[idx], copy[idx + 1]] = [copy[idx + 1], copy[idx]];
      commitRules(copy);
    },
    onToggleEnabled: (id) => {
      commitRules(state.rules.map(r => r.id === id ? { ...r, enabled: !r.enabled } : r));
    },
    onEdit: (id) => {
      state = { ...state, editingRuleId: id };
      renderFormSection();
    },
    onDuplicate: (id) => {
      const target = state.rules.find(r => r.id === id);
      if (!target) return;
      const nextId = (state.rules.reduce((max, r) => Math.max(max, parseInt(r.id, 10) || 0), 0) + 1).toString();
      commitRules([...state.rules, { ...target, id: nextId }]);
    },
    onDelete: (id) => {
      const wasEditingDeleted = state.editingRuleId === id;
      const nextEdit = wasEditingDeleted ? null : state.editingRuleId;
      commitRules(state.rules.filter(r => r.id !== id), nextEdit);
      if (wasEditingDeleted) renderFormSection();
    }
  });
}

function restoreFocusAfterModal() {
  if (lastFocusedIdBeforeModal) {
    const target = document.getElementById(lastFocusedIdBeforeModal);
    if (target && typeof target.focus === 'function') {
      target.focus();
    }
  }
  lastFocusedIdBeforeModal = null;
}

function renderModalSection() {
  const modalRoot = document.getElementById('modal-root');
  if (!modalRoot) return;

  if (state.isTemplatesOpen) {
    renderTemplatesModal(modalRoot, {
      onSelectTemplate: (template) => {
        state = {
          ...state,
          vendor: state.vendor || template.config.vendor || VENDORS.CISCO,
          config: { ...template.config },
          rules: template.rules.map(r => ({ ...r })),
          editingRuleId: null,
          isTemplatesOpen: false
        };
        saveStateToStorage(state);
        renderAllSections();
        restoreFocusAfterModal();
      },
      onClose: () => {
        state = { ...state, isTemplatesOpen: false };
        modalRoot.innerHTML = '';
        restoreFocusAfterModal();
      }
    });
  } else if (state.isImportOpen) {
    renderImportModal(modalRoot, {
      onImportSuccess: (parsed) => {
        state = {
          ...state,
          config: {
            ...state.config,
            ...parsed.config,
            interfaceName: parsed.config.interfaceName || state.config.interfaceName
          },
          rules: parsed.rules,
          editingRuleId: null,
          isImportOpen: false
        };
        saveStateToStorage(state);
        renderAllSections();
        restoreFocusAfterModal();
      },
      onClose: () => {
        state = { ...state, isImportOpen: false };
        modalRoot.innerHTML = '';
        restoreFocusAfterModal();
      }
    });
  } else {
    modalRoot.innerHTML = '';
  }
}

function renderAllSections() {
  try {
    if (!mountShellIfNeeded()) return;
    const warnings = analyzeACL(getEffectiveConfig(), state.rules);
    renderHeaderSection();
    renderSettingsSection();
    renderFormSection();
    renderTableSection(warnings);
    updateTabBarUI();
    renderRightPanel(warnings);
    renderModalSection();
  } catch (err) {
    // Error Boundary recovery UI prevents white-screen lockout on corrupt state
    const root = document.getElementById('app-container');
    if (root) {
      shellMounted = false;
      root.innerHTML = `
        <div class="card" style="max-width:560px; margin:2rem auto;">
          <div class="card-header"><div class="card-title">Application Recovery</div></div>
          <p style="font-family:var(--font-mono); font-size:0.85rem; margin-bottom:0.8rem;">
            An unexpected UI state error occurred: ${escapeHtml(err && err.message ? err.message : String(err))}
          </p>
          <button type="button" id="btn-recover-reset" class="btn btn-danger">Reset Saved State &amp; Reload</button>
        </div>
      `;
      document.getElementById('btn-recover-reset')?.addEventListener('click', () => {
        try { localStorage.removeItem(STORAGE_STATE_KEY); } catch (e) {}
        state = buildDefaultState();
        renderAllSections();
      });
    }
  }
}

document.addEventListener('DOMContentLoaded', () => {
  renderAllSections();
});
