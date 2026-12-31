/**
 * Starter Templates Modal Component
 * (Hardened Zero-Trust Ordering, Full Canonical Rule Schema, 7-Bit ASCII CLI Remarks & Keyboard Accessible)
 */

import { ACL_TYPES, ACTIONS, PROTOCOLS, ADDRESS_TYPES, createDefaultRule, escapeHtml } from '../core/types.js';
import { maskToWildcard } from '../core/wildcard.js';
import { t, getLanguage } from '../core/i18n.js';

function makeRule(id, overrides) {
  const base = createDefaultRule(id);
  const merged = { ...base, ...overrides, id: String(id) };
  if (merged.srcType === ADDRESS_TYPES.SUBNET && merged.srcMask && !merged.srcWildcard) {
    merged.srcWildcard = maskToWildcard(merged.srcMask);
  }
  if (merged.dstType === ADDRESS_TYPES.SUBNET && merged.dstMask && !merged.dstWildcard) {
    merged.dstWildcard = maskToWildcard(merged.dstMask);
  }
  return merged;
}

export function getStarterTemplates() {
  const isTr = getLanguage() === 'tr';

  return [
    {
      name: isTr ? '[DMZ] Web Sunucusu Güvenlik Sıkılaştırması' : '[DMZ] Web Server Hardening',
      description: isTr
        ? 'DMZ Web Sunucusuna (192.168.1.50) HTTP (80) ve HTTPS (443) ile Yönetici bilgisayarından SSH (22) erişimine izin verir.'
        : 'Permits inbound HTTP (80) & HTTPS (443) to DMZ Web Server (192.168.1.50) and SSH (22) from Admin host.',
      config: {
        vendor: 'cisco',
        type: ACL_TYPES.EXTENDED_NAMED,
        identifier: 'WEB_DMZ_ACL',
        interfaceName: 'GigabitEthernet0/0/1',
        interfaceDirection: 'in'
      },
      rules: [
        makeRule(1, {
          action: ACTIONS.PERMIT,
          protocol: PROTOCOLS.TCP,
          srcType: ADDRESS_TYPES.ANY,
          dstType: ADDRESS_TYPES.HOST,
          dstIp: '192.168.1.50',
          dstPortOperator: 'eq',
          dstPort: '80',
          remark: 'Allow Public HTTP traffic to DMZ Web Server'
        }),
        makeRule(2, {
          action: ACTIONS.PERMIT,
          protocol: PROTOCOLS.TCP,
          srcType: ADDRESS_TYPES.ANY,
          dstType: ADDRESS_TYPES.HOST,
          dstIp: '192.168.1.50',
          dstPortOperator: 'eq',
          dstPort: '443',
          remark: 'Allow Public HTTPS traffic to DMZ Web Server'
        }),
        makeRule(3, {
          action: ACTIONS.PERMIT,
          protocol: PROTOCOLS.TCP,
          srcType: ADDRESS_TYPES.HOST,
          srcIp: '10.0.0.100',
          dstType: ADDRESS_TYPES.HOST,
          dstIp: '192.168.1.50',
          dstPortOperator: 'eq',
          dstPort: '22',
          log: true,
          remark: 'Allow Admin Host SSH access'
        }),
        makeRule(4, {
          action: ACTIONS.DENY,
          protocol: PROTOCOLS.IP,
          srcType: ADDRESS_TYPES.ANY,
          dstType: ADDRESS_TYPES.HOST,
          dstIp: '192.168.1.50',
          log: true,
          remark: 'Explicitly Deny and Log all other IP traffic to Web Server'
        })
      ]
    },
    {
      name: isTr ? '[VLAN-ISO] Misafir Ağ İzolasyonu' : '[VLAN-ISO] Guest Network Isolation',
      description: isTr
        ? 'Misafir Ağının (192.168.50.0/24) DHCP ve İnternet erişimine izin verir; tüm RFC 1918 iç kurumsal ağlara (10/8, 172.16/12, 192.168/16) geçişi engeller.'
        : 'Permits Guest VLAN (192.168.50.0/24) DHCP and Internet access while blocking all RFC 1918 internal corporate networks (10/8, 172.16/12, 192.168/16).',
      config: {
        vendor: 'cisco',
        type: ACL_TYPES.EXTENDED_NAMED,
        identifier: 'GUEST_ISOLATION_ACL',
        interfaceName: 'VLAN50',
        interfaceDirection: 'in'
      },
      rules: [
        makeRule(1, {
          action: ACTIONS.PERMIT,
          protocol: PROTOCOLS.UDP,
          srcType: ADDRESS_TYPES.ANY,
          srcPortOperator: 'eq',
          srcPort: '68',
          dstType: ADDRESS_TYPES.ANY,
          dstPortOperator: 'eq',
          dstPort: '67',
          remark: 'Permit Guest DHCP Discover and Request'
        }),
        makeRule(2, {
          action: ACTIONS.DENY,
          protocol: PROTOCOLS.IP,
          srcType: ADDRESS_TYPES.SUBNET,
          srcIp: '192.168.50.0',
          srcMask: '255.255.255.0',
          dstType: ADDRESS_TYPES.SUBNET,
          dstIp: '10.0.0.0',
          dstMask: '255.0.0.0',
          log: true,
          remark: 'Block Guest access to RFC1918 10.0.0.0/8'
        }),
        makeRule(3, {
          action: ACTIONS.DENY,
          protocol: PROTOCOLS.IP,
          srcType: ADDRESS_TYPES.SUBNET,
          srcIp: '192.168.50.0',
          srcMask: '255.255.255.0',
          dstType: ADDRESS_TYPES.SUBNET,
          dstIp: '172.16.0.0',
          dstMask: '255.240.0.0',
          log: true,
          remark: 'Block Guest access to RFC1918 172.16.0.0/12'
        }),
        makeRule(4, {
          action: ACTIONS.DENY,
          protocol: PROTOCOLS.IP,
          srcType: ADDRESS_TYPES.SUBNET,
          srcIp: '192.168.50.0',
          srcMask: '255.255.255.0',
          dstType: ADDRESS_TYPES.SUBNET,
          dstIp: '192.168.0.0',
          dstMask: '255.255.0.0',
          log: true,
          remark: 'Block Guest access to RFC1918 192.168.0.0/16'
        }),
        makeRule(5, {
          action: ACTIONS.PERMIT,
          protocol: PROTOCOLS.IP,
          srcType: ADDRESS_TYPES.SUBNET,
          srcIp: '192.168.50.0',
          srcMask: '255.255.255.0',
          dstType: ADDRESS_TYPES.ANY,
          remark: 'Permit Guest Subnet to Public Internet'
        }),
        makeRule(6, {
          action: ACTIONS.DENY,
          protocol: PROTOCOLS.IP,
          srcType: ADDRESS_TYPES.ANY,
          dstType: ADDRESS_TYPES.ANY,
          log: true,
          remark: 'Explicit Final Deny and Log'
        })
      ]
    },
    {
      name: isTr ? '[SEC-ADV] Kurumsal Altyapı & Yönetim Ağı Güvenliği' : '[SEC-ADV] Enterprise Infrastructure & Management Hardening',
      description: isTr
        ? 'Sadece yetkili Yönetim Subnetinden (10.20.10.0/24) Yönetim VLANına (10.20.40.0/24) SSH (22) ve HTTPS (443) erişimine izin verir, yetkisiz tüm yönetişim erişimini engeller ve loglar.'
        : 'Permits SSH (22) & HTTPS (443) from Authorized Admin Subnet (10.20.10.0/24) to Management VLAN (10.20.40.0/24), denying and logging all unauthorized management attempts.',
      config: {
        vendor: 'cisco',
        type: ACL_TYPES.EXTENDED_NAMED,
        identifier: 'CORP_MGMT_HARDENING_ACL',
        interfaceName: 'GigabitEthernet0/0/0',
        interfaceDirection: 'in'
      },
      rules: [
        makeRule(1, {
          action: ACTIONS.PERMIT,
          protocol: PROTOCOLS.ICMP,
          srcType: ADDRESS_TYPES.SUBNET,
          srcIp: '10.20.10.0',
          srcMask: '255.255.255.0',
          dstType: ADDRESS_TYPES.SUBNET,
          dstIp: '10.20.40.0',
          dstMask: '255.255.255.0',
          icmpType: 'echo',
          remark: 'Permit ICMP Echo for management network diagnostics'
        }),
        makeRule(2, {
          action: ACTIONS.PERMIT,
          protocol: PROTOCOLS.TCP,
          srcType: ADDRESS_TYPES.SUBNET,
          srcIp: '10.20.10.0',
          srcMask: '255.255.255.0',
          dstType: ADDRESS_TYPES.SUBNET,
          dstIp: '10.20.40.0',
          dstMask: '255.255.255.0',
          dstPortOperator: 'eq',
          dstPort: '22',
          log: true,
          remark: 'Permit Secure SSH from Admin Subnet to Management VLAN'
        }),
        makeRule(3, {
          action: ACTIONS.PERMIT,
          protocol: PROTOCOLS.TCP,
          srcType: ADDRESS_TYPES.SUBNET,
          srcIp: '10.20.10.0',
          srcMask: '255.255.255.0',
          dstType: ADDRESS_TYPES.SUBNET,
          dstIp: '10.20.40.0',
          dstMask: '255.255.255.0',
          dstPortOperator: 'eq',
          dstPort: '443',
          log: true,
          remark: 'Permit Secure HTTPS Web GUI from Admin Subnet'
        }),
        makeRule(4, {
          action: ACTIONS.DENY,
          protocol: PROTOCOLS.IP,
          srcType: ADDRESS_TYPES.ANY,
          dstType: ADDRESS_TYPES.SUBNET,
          dstIp: '10.20.40.0',
          dstMask: '255.255.255.0',
          log: true,
          remark: 'Block and Log all unauthorized access to Management Subnet'
        })
      ]
    },
    {
      name: isTr ? '[CORP-VLAN] Kurumsal Kullanıcı VLAN Güvenlik Politikası (VLAN 110)' : '[CORP-VLAN] Enterprise User VLAN Security Policy (VLAN 110)',
      description: isTr
        ? 'Kurumsal Kullanıcı Subneti (10.20.10.0/24) için DHCP, DNS, AD/Kerberos, LDAP, SMB/GPO, Web, Mail ve Voice servislerine izin veren; İnternet çıkışından ÖNCE Yönetim/Voice/Guest/RFC1918 yanal hareketini ve doğrudan Internet DNS/SSH/Telnet erişimini engelleyen Zero-Trust politikası.'
        : 'Zero-Trust enterprise policy for User VLAN (10.20.10.0/24) permitting internal AD/DNS/SMB/Web/Mail/Voice services, blocking Management/Voice/Guest/RFC1918 lateral movement and direct Internet DNS/SSH/Telnet BEFORE permitting outbound Internet Web/ICMP.',
      config: {
        vendor: 'cisco',
        type: ACL_TYPES.EXTENDED_NAMED,
        identifier: 'USER_VLAN_IN',
        interfaceName: 'Vlan110',
        interfaceDirection: 'in'
      },
      rules: [
        // 1. Explicitly Permitted Internal Corporate Services
        makeRule(1, { action: ACTIONS.PERMIT, protocol: PROTOCOLS.UDP, srcType: ADDRESS_TYPES.ANY, srcPortOperator: 'eq', srcPort: '68', dstType: ADDRESS_TYPES.ANY, dstPortOperator: 'eq', dstPort: '67', remark: 'DHCP Client to Server' }),
        makeRule(2, { action: ACTIONS.PERMIT, protocol: PROTOCOLS.UDP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.HOST, dstIp: '10.20.30.10', dstPortOperator: 'eq', dstPort: '53', remark: 'Corporate DNS UDP' }),
        makeRule(3, { action: ACTIONS.PERMIT, protocol: PROTOCOLS.TCP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.HOST, dstIp: '10.20.30.10', dstPortOperator: 'eq', dstPort: '53', remark: 'Corporate DNS TCP' }),
        makeRule(4, { action: ACTIONS.PERMIT, protocol: PROTOCOLS.UDP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.HOST, dstIp: '10.20.30.12', dstPortOperator: 'eq', dstPort: '123', remark: 'Corporate NTP' }),
        makeRule(5, { action: ACTIONS.PERMIT, protocol: PROTOCOLS.TCP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.HOST, dstIp: '10.20.30.10', dstPortOperator: 'eq', dstPort: '88', remark: 'Active Directory Kerberos TCP' }),
        makeRule(6, { action: ACTIONS.PERMIT, protocol: PROTOCOLS.UDP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.HOST, dstIp: '10.20.30.10', dstPortOperator: 'eq', dstPort: '88', remark: 'Active Directory Kerberos UDP' }),
        makeRule(7, { action: ACTIONS.PERMIT, protocol: PROTOCOLS.TCP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.HOST, dstIp: '10.20.30.10', dstPortOperator: 'eq', dstPort: '389', remark: 'Active Directory LDAP TCP' }),
        makeRule(8, { action: ACTIONS.PERMIT, protocol: PROTOCOLS.UDP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.HOST, dstIp: '10.20.30.10', dstPortOperator: 'eq', dstPort: '389', remark: 'Active Directory CLDAP UDP' }),
        makeRule(9, { action: ACTIONS.PERMIT, protocol: PROTOCOLS.TCP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.HOST, dstIp: '10.20.30.10', dstPortOperator: 'eq', dstPort: '636', remark: 'Active Directory LDAPS Secure' }),
        makeRule(10, { action: ACTIONS.PERMIT, protocol: PROTOCOLS.TCP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.HOST, dstIp: '10.20.30.10', dstPortOperator: 'eq', dstPort: '445', remark: 'Active Directory SYSVOL GPO SMB' }),
        makeRule(11, { action: ACTIONS.PERMIT, protocol: PROTOCOLS.TCP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.HOST, dstIp: '10.20.30.10', dstPortOperator: 'eq', dstPort: '3268', remark: 'Global Catalog' }),
        makeRule(12, { action: ACTIONS.PERMIT, protocol: PROTOCOLS.TCP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.HOST, dstIp: '10.20.30.10', dstPortOperator: 'eq', dstPort: '135', remark: 'AD RPC Endpoint Mapper' }),
        makeRule(13, { action: ACTIONS.PERMIT, protocol: PROTOCOLS.TCP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.HOST, dstIp: '10.20.30.10', dstPortOperator: 'range', dstPort: '49152', dstPortEnd: '65535', remark: 'AD RPC Dynamic Range' }),
        makeRule(14, { action: ACTIONS.PERMIT, protocol: PROTOCOLS.TCP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.HOST, dstIp: '10.20.30.20', dstPortOperator: 'eq', dstPort: '80', remark: 'Internal Web App HTTP' }),
        makeRule(15, { action: ACTIONS.PERMIT, protocol: PROTOCOLS.TCP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.HOST, dstIp: '10.20.30.20', dstPortOperator: 'eq', dstPort: '443', remark: 'Internal Web App HTTPS' }),
        makeRule(16, { action: ACTIONS.PERMIT, protocol: PROTOCOLS.TCP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.HOST, dstIp: '10.20.30.21', dstPortOperator: 'eq', dstPort: '25', remark: 'Mail SMTP' }),
        makeRule(17, { action: ACTIONS.PERMIT, protocol: PROTOCOLS.TCP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.HOST, dstIp: '10.20.30.22', dstPortOperator: 'eq', dstPort: '445', remark: 'File Server SMB' }),
        makeRule(18, { action: ACTIONS.PERMIT, protocol: PROTOCOLS.UDP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.HOST, dstIp: '10.20.40.30', dstPortOperator: 'eq', dstPort: '1812', remark: 'RADIUS Authentication' }),
        makeRule(19, { action: ACTIONS.PERMIT, protocol: PROTOCOLS.UDP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.SUBNET, dstIp: '10.20.20.0', dstMask: '255.255.255.0', dstPortOperator: 'eq', dstPort: '5060', remark: 'Voice SIP Protocol' }),
        makeRule(20, { action: ACTIONS.PERMIT, protocol: PROTOCOLS.UDP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.SUBNET, dstIp: '10.20.20.0', dstMask: '255.255.255.0', dstPortOperator: 'range', dstPort: '16384', dstPortEnd: '32767', remark: 'Voice RTP Audio Range' }),

        // 2. CRITICAL ZERO-TRUST DENIES MUST PRECEDE GENERAL INTERNET OUTBOUND PERMITS!
        makeRule(21, { action: ACTIONS.DENY, protocol: PROTOCOLS.IP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.SUBNET, dstIp: '10.20.40.0', dstMask: '255.255.255.0', log: true, remark: 'Block All Lateral Access to Management VLAN' }),
        makeRule(22, { action: ACTIONS.DENY, protocol: PROTOCOLS.IP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.SUBNET, dstIp: '10.20.20.0', dstMask: '255.255.255.0', log: true, remark: 'Block Voice VLAN Lateral Movement' }),
        makeRule(23, { action: ACTIONS.DENY, protocol: PROTOCOLS.IP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.SUBNET, dstIp: '10.20.50.0', dstMask: '255.255.255.0', log: true, remark: 'Block Guest VLAN Lateral Access' }),
        makeRule(24, { action: ACTIONS.DENY, protocol: PROTOCOLS.IP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.SUBNET, dstIp: '10.0.0.0', dstMask: '255.0.0.0', log: true, remark: 'Block Remaining Internal RFC1918 10/8' }),
        makeRule(25, { action: ACTIONS.DENY, protocol: PROTOCOLS.IP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.SUBNET, dstIp: '172.16.0.0', dstMask: '255.240.0.0', log: true, remark: 'Block Internal RFC1918 172.16/12' }),
        makeRule(26, { action: ACTIONS.DENY, protocol: PROTOCOLS.IP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.SUBNET, dstIp: '192.168.0.0', dstMask: '255.255.0.0', log: true, remark: 'Block Internal RFC1918 192.168/16' }),
        makeRule(27, { action: ACTIONS.DENY, protocol: PROTOCOLS.UDP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.ANY, dstPortOperator: 'eq', dstPort: '53', log: true, remark: 'Block Direct Internet DNS UDP' }),
        makeRule(28, { action: ACTIONS.DENY, protocol: PROTOCOLS.TCP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.ANY, dstPortOperator: 'eq', dstPort: '53', log: true, remark: 'Block Direct Internet DNS TCP' }),
        makeRule(29, { action: ACTIONS.DENY, protocol: PROTOCOLS.TCP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.ANY, dstPortOperator: 'eq', dstPort: '22', log: true, remark: 'Block Admin SSH Outbound' }),
        makeRule(30, { action: ACTIONS.DENY, protocol: PROTOCOLS.TCP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.ANY, dstPortOperator: 'eq', dstPort: '23', log: true, remark: 'Block Admin Telnet Outbound' }),

        // 3. Controlled Public Internet Outbound (after all internal/RFC1918 blocks!)
        makeRule(31, { action: ACTIONS.PERMIT, protocol: PROTOCOLS.TCP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.ANY, dstPortOperator: 'eq', dstPort: '80', remark: 'Public Internet HTTP Outbound' }),
        makeRule(32, { action: ACTIONS.PERMIT, protocol: PROTOCOLS.TCP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.ANY, dstPortOperator: 'eq', dstPort: '443', remark: 'Public Internet HTTPS Outbound' }),
        makeRule(33, { action: ACTIONS.PERMIT, protocol: PROTOCOLS.ICMP, srcType: ADDRESS_TYPES.SUBNET, srcIp: '10.20.10.0', srcMask: '255.255.255.0', dstType: ADDRESS_TYPES.ANY, icmpType: 'echo', remark: 'Public ICMP Echo Ping Diagnostics' }),

        // 4. Explicit Final Default Deny and Log
        makeRule(34, { action: ACTIONS.DENY, protocol: PROTOCOLS.IP, srcType: ADDRESS_TYPES.ANY, dstType: ADDRESS_TYPES.ANY, log: true, remark: 'Explicit Final Default Deny and Log' })
      ]
    }
  ];
}

export function renderTemplatesModal(container, { onSelectTemplate, onClose }) {
  const templates = getStarterTemplates();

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
    <div class="modal-backdrop" id="modal-bg" role="dialog" aria-modal="true" aria-labelledby="templates-title">
      <div class="modal-content">
        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:1rem;">
          <h2 id="templates-title" style="font-size:1rem; font-weight:700; font-family:var(--font-mono);">${escapeHtml(t('templatesModalTitle'))}</h2>
          <button type="button" id="modal-close-btn" class="btn btn-sm">${escapeHtml(t('closeBtn'))}</button>
        </div>

        <div style="display:flex; flex-direction:column; gap:0.6rem;">
          ${templates.map((tmpl, idx) => `
            <button type="button" class="card template-card-btn" id="template-card-${idx}">
              <div style="font-weight:700; font-size:0.88rem; margin-bottom:0.2rem; color:var(--cisco-teal); font-family:var(--font-mono);">${escapeHtml(tmpl.name)}</div>
              <div style="font-size:0.78rem; color:var(--text-muted); line-height:1.35; font-family:var(--font-mono);">${escapeHtml(tmpl.description)}</div>
            </button>
          `).join('')}
        </div>
      </div>
    </div>
  `;

  document.getElementById('template-card-0')?.focus();

  document.getElementById('modal-close-btn').addEventListener('click', () => {
    cleanup();
    onClose();
  });
  document.getElementById('modal-bg').addEventListener('click', (e) => {
    if (e.target.id === 'modal-bg') {
      cleanup();
      onClose();
    }
  });

  templates.forEach((tmpl, idx) => {
    document.getElementById(`template-card-${idx}`).addEventListener('click', () => {
      cleanup();
      onSelectTemplate(tmpl);
    });
  });
}
