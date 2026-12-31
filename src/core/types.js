/**
 * Core Data Models, Constants, Port Normalization & CLI/HTML Sanitizers
 */
import { t } from './i18n.js';

export const VENDORS = Object.freeze({
  CISCO: 'cisco',
  JUNIPER: 'juniper',
  HUAWEI: 'huawei'
});

export const ACL_TYPES = Object.freeze({
  STANDARD_NUMBERED: 'standard_numbered',
  STANDARD_NAMED: 'standard_named',
  EXTENDED_NUMBERED: 'extended_numbered',
  EXTENDED_NAMED: 'extended_named'
});

export const ACTIONS = Object.freeze({
  PERMIT: 'permit',
  DENY: 'deny'
});

export const PROTOCOLS = Object.freeze({
  IP: 'ip',
  TCP: 'tcp',
  UDP: 'udp',
  ICMP: 'icmp'
});

export const ADDRESS_TYPES = Object.freeze({
  ANY: 'any',
  HOST: 'host',
  SUBNET: 'subnet'
});

export const PORT_OPERATORS = Object.freeze({
  ANY: 'any',
  EQ: 'eq',
  NEQ: 'neq',
  GT: 'gt',
  LT: 'lt',
  RANGE: 'range'
});

// Null-prototype frozen map prevents Object.prototype leaks ('constructor', '__proto__', 'toString', etc.)
export const PORT_ALIASES = Object.freeze(Object.assign(Object.create(null), {
  'echo': 7,
  'discard': 9,
  'daytime': 13,
  'chargen': 19,
  'ftp-data': 20,
  'ftp': 21,
  'ssh': 22,
  'telnet': 23,
  'smtp': 25,
  'time': 37,
  'nameserver': 42,
  'whois': 43,
  'tacacs': 49,
  'domain': 53,
  'dns': 53,
  'bootps': 67,
  'dhcp': 67,
  'bootpc': 68,
  'tftp': 69,
  'gopher': 70,
  'finger': 79,
  'www': 80,
  'http': 80,
  'hostname': 101,
  'pop2': 109,
  'pop3': 110,
  'sunrpc': 111,
  'ident': 113,
  'nntp': 119,
  'ntp': 123,
  'netbios-ns': 137,
  'netbios-dgm': 138,
  'netbios-ss': 139,
  'netbios-ssn': 139,
  'imap': 143,
  'snmp': 161,
  'snmptrap': 162,
  'xdmcp': 177,
  'bgp': 179,
  'irc': 194,
  'dnsix': 195,
  'ldap': 389,
  'mobile-ip': 434,
  'https': 443,
  'microsoft-ds': 445,
  'pim-auto-rp': 496,
  'isakmp': 500,
  'biff': 512,
  'exec': 512,
  'login': 513,
  'who': 513,
  'cmd': 514,
  'syslog': 514,
  'lpd': 515,
  'talk': 517,
  'rip': 520,
  'uucp': 540,
  'klogin': 543,
  'kshell': 544,
  'submission': 587,
  'ldaps': 636,
  'imaps': 993,
  'pop3s': 995,
  'rdp': 3389,
  'non500-isakmp': 4500
}));

export const VALID_ICMP_TYPES = Object.freeze([
  'any',
  'echo',
  'echo-reply',
  'unreachable',
  'time-exceeded',
  'parameter-problem',
  'redirect'
]);

const ASCII_TRANSLIT_MAP = Object.freeze({
  'ş': 's', 'Ş': 'S',
  'ğ': 'g', 'Ğ': 'G',
  'ü': 'u', 'Ü': 'U',
  'ö': 'o', 'Ö': 'O',
  'ç': 'c', 'Ç': 'C',
  'ı': 'i', 'İ': 'I'
});

/**
 * Strictly normalizes a port number or known IANA/Cisco port alias into integer [0, 65535].
 * Rejects trailing garbage ('80 time-range X', '22<img...>'), negative/overflow values, and prototype keys.
 */
export function normalizePort(portValue) {
  if (portValue === null || portValue === undefined) return null;
  if (typeof portValue === 'boolean' || typeof portValue === 'object') return null;

  if (typeof portValue === 'number') {
    if (!Number.isInteger(portValue) || portValue < 0 || portValue > 65535) return null;
    return portValue;
  }

  if (typeof portValue !== 'string') return null;
  const str = portValue.trim().toLowerCase();
  if (!str) return null;

  if (Object.prototype.hasOwnProperty.call(PORT_ALIASES, str)) {
    return PORT_ALIASES[str];
  }

  if (!/^\d+$/.test(str)) return null;
  const parsed = Number(str);
  if (!Number.isInteger(parsed) || parsed < 0 || parsed > 65535) return null;
  return parsed;
}

/**
 * Escapes any value for safe interpolation into HTML text or quoted attribute contexts.
 * Always coerces non-string values to string to prevent array/object type-confusion bypasses.
 */
export function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;')
    .replace(/`/g, '&#96;');
}

/**
 * Transliterates common UTF-8 letters (incl. Turkish) to 7-bit printable ASCII,
 * strips control chars, CR/LF, and '?' (CLI interactive help char), and enforces maxLen.
 */
export function sanitizeCliAscii(str, maxLen = 100) {
  if (str === null || str === undefined) return '';
  const raw = String(str);
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch === '\r' || ch === '\n' || ch === '\t') {
      out += ' ';
      continue;
    }
    const mapped = ASCII_TRANSLIT_MAP[ch] || ch;
    const code = mapped.charCodeAt(0);
    // Allow printable 7-bit ASCII (0x20-0x7E) except '?' (Cisco/VRP interactive help trigger)
    if (code >= 0x20 && code <= 0x7E && mapped !== '?') {
      out += mapped;
    }
  }
  return out.replace(/\s+/g, ' ').trim().slice(0, maxLen);
}

/**
 * Validates whether a Cisco ACL identifier is valid for the given ACL type.
 */
export function isValidCiscoAclIdentifier(identifier, aclType) {
  if (typeof identifier !== 'string') return false;
  const trimmed = identifier.trim();
  if (!trimmed) return false;

  if (aclType === ACL_TYPES.STANDARD_NUMBERED) {
    if (!/^[1-9]\d*$/.test(trimmed)) return false;
    const n = Number(trimmed);
    return (n >= 1 && n <= 99) || (n >= 1300 && n <= 1999);
  }
  if (aclType === ACL_TYPES.EXTENDED_NUMBERED) {
    if (!/^[1-9]\d*$/.test(trimmed)) return false;
    const n = Number(trimmed);
    return (n >= 100 && n <= 199) || (n >= 2000 && n <= 2699);
  }
  // Named ACL: must start with ASCII letter, strictly [A-Za-z0-9_-], no whitespace or CLI metachars
  return /^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(trimmed);
}

/**
 * Validates a safe CLI identifier across vendors (no spaces, braces, semicolons, hashes, quotes, CRLF).
 */
export function isValidSafeIdentifier(identifier) {
  if (typeof identifier !== 'string') return false;
  return /^[A-Za-z0-9_-]{1,63}$/.test(identifier.trim());
}

/**
 * Sanitizes an identifier to safe ASCII [A-Za-z0-9_-] tokens (blocks JunOS { } ; # and CRLF injection).
 */
export function sanitizeCliIdentifier(identifier, fallback = 'MY_ACL', maxLen = 63, requireAlphaStart = false) {
  const ascii = sanitizeCliAscii(identifier, maxLen);
  let clean = ascii.replace(/[^A-Za-z0-9_-]/g, '_').replace(/_+/g, '_').replace(/^_+|_+$/g, '');
  if (!clean) return fallback;
  if (requireAlphaStart && !/^[A-Za-z]/.test(clean)) {
    clean = `ACL_${clean}`;
  }
  return clean.slice(0, maxLen);
}

/**
 * Validates an interface name (e.g. GigabitEthernet0/0/1, ge-0/0/0.10, Vlan110, Loopback0).
 * Rejects whitespace, newlines, braces, semicolons, quotes, and '?'.
 */
export function isValidInterfaceName(name) {
  if (typeof name !== 'string') return false;
  const trimmed = name.trim();
  if (!trimmed) return false;
  return /^[A-Za-z][A-Za-z0-9./:_-]{0,63}$/.test(trimmed);
}

export function sanitizeInterfaceName(name) {
  if (typeof name !== 'string') return '';
  const trimmed = name.trim();
  if (!trimmed) return '';
  // Reject multi-line or metacharacter injection attempts outright
  if (/[\r\n{};#?"'`]/.test(trimmed)) return '';
  const clean = trimmed.replace(/\s+/g, '');
  return isValidInterfaceName(clean) ? clean : '';
}

export function getCommonPorts() {
  return [
    { name: t('ports.http'), value: 80 },
    { name: t('ports.https'), value: 443 },
    { name: t('ports.ssh'), value: 22 },
    { name: t('ports.telnet'), value: 23 },
    { name: t('ports.ftp'), value: 21 },
    { name: t('ports.dns'), value: 53 },
    { name: t('ports.dhcpServer'), value: 67 },
    { name: t('ports.dhcpClient'), value: 68 },
    { name: t('ports.ntp'), value: 123 },
    { name: t('ports.snmp'), value: 161 },
    { name: t('ports.bgp'), value: 179 },
    { name: t('ports.rdp'), value: 3389 }
  ];
}

export function getIcmpTypes() {
  return [
    { name: t('icmp.echo'), value: 'echo' },
    { name: t('icmp.echoReply'), value: 'echo-reply' },
    { name: t('icmp.unreachable'), value: 'unreachable' },
    { name: t('icmp.timeExceeded'), value: 'time-exceeded' },
    { name: t('icmp.parameterProblem'), value: 'parameter-problem' },
    { name: t('icmp.redirect'), value: 'redirect' },
    { name: t('icmp.any'), value: 'any' }
  ];
}

export function createDefaultRule(id = 1) {
  return {
    id: id.toString(),
    enabled: true,
    action: ACTIONS.PERMIT,
    protocol: PROTOCOLS.IP,
    srcType: ADDRESS_TYPES.ANY,
    srcIp: '',
    srcMask: '',
    srcWildcard: '',
    srcPortOperator: PORT_OPERATORS.ANY,
    srcPort: '',
    srcPortEnd: '',
    dstType: ADDRESS_TYPES.ANY,
    dstIp: '',
    dstMask: '',
    dstWildcard: '',
    dstPortOperator: PORT_OPERATORS.ANY,
    dstPort: '',
    dstPortEnd: '',
    icmpType: 'any',
    established: false,
    log: false,
    remark: ''
  };
}
