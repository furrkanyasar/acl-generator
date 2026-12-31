/**
 * Internationalization (i18n) Module - TR / EN (100% Key & Placeholder Parity)
 */

export const LANGUAGES = Object.freeze({
  TR: 'tr',
  EN: 'en'
});

const STORAGE_KEY = 'acl_gen_lang';

export const translations = {
  tr: {
    pageTitle: 'ACL Generator - Cisco, Juniper ve Huawei ACL Konsolu',
    // Header
    appName: 'ACL Generator',
    appSubtitle: 'Ağ ACL Yapılandırma ve Analiz Konsolu',
    languageGroupLabel: 'Dil Seçimi',
    consoleViewsLabel: 'Konsol Görünümleri',
    invalidBadge: 'GEÇERSİZ',
    emptyValueLabel: 'boş',
    vendorLabel: 'Üretici (Vendor)',
    starterTemplates: 'Şablonlar',
    importCli: 'CLI İçe Aktar',
    resetApp: 'Sıfırla',
    resetConfirm: 'ACL yapılandırmasını sıfırlamak istediğinize emin misiniz?',

    // Settings
    settingsTitle: 'ACL VE ARABİRİM YAPILANDIRMASI',
    aclTypeLabel: 'ACL TİPİ',
    aclIdentifierLabel: 'ACL ADI / NUMARASI',
    interfaceNameLabel: 'ARABİRİM (INTERFACE)',
    directionLabel: 'TRAFİK YÖNÜ',
    dirInbound: 'INBOUND (Giriş)',
    dirOutbound: 'OUTBOUND (Çıkış)',

    // ACL Types
    extNamed: 'Extended Named',
    extNum: 'Extended Numbered',
    stdNamed: 'Standard Named',
    stdNum: 'Standard Numbered',

    // Rule Form
    constructRuleTitle: 'ERİŞİM KURALI TANIMLA (ACE)',
    editRuleTitle: 'ERİŞİM KURALINI DÜZENLE',
    actionLabel: 'İŞLEM (ACTION)',
    permitAction: 'PERMIT',
    denyAction: 'DENY',
    protocolLabel: 'PROTOKOL',
    extendedOnly: '(Sadece Extended)',
    srcAddrLabel: 'KAYNAK ADRESİ (SOURCE)',
    dstAddrLabel: 'HEDEF ADRESİ (DESTINATION)',
    anyAddr: 'ANY (0.0.0.0/0)',
    singleHost: 'HOST (Tekil IP)',
    subnetNet: 'SUBNET (Alt Ağ)',
    hostIpLabel: 'HOST IP ADRESİ',
    subnetIpLabel: 'SUBNET IP ADRESİ',
    maskLabel: 'SUBNET MASK / CIDR',
    wildcardPreview: 'WILDCARD MASK',
    srcPortOpLabel: 'KAYNAK PORT OPERATÖRÜ',
    dstPortOpLabel: 'HEDEF PORT OPERATÖRÜ',
    portAny: 'ANY',
    portEq: 'eq (Eşittir)',
    portNeq: 'neq (Eşit Değil)',
    portGt: 'gt (Büyük)',
    portLt: 'lt (Küçük)',
    portRange: 'range (Aralık)',
    portPresetLabel: 'PORT ŞABLONU',
    presetSelect: 'Seçiniz...',
    icmpTypeLabel: 'ICMP TİPİ',
    remarkLabel: 'AÇIKLAMA (REMARK)',
    remarkPlaceholder: 'Açıklama / yorum',
    logMatchesLabel: 'EŞLEŞMELERİ LOGLA',
    tcpEstablishedLabel: 'TCP ESTABLISHED (ACK/RST)',
    addRuleBtn: 'Kural Ekle',
    updateRuleBtn: 'Kuralı Güncelle',
    cancelBtn: 'İptal',

    // Rule Table
    activeRulesTitle: 'ACE KURAL LİSTESİ (BUFFER)',
    orderWarning: 'Yukarıdan aşağıya sıralı çalışma aktif',
    noRulesYet: 'Tampon bellekte tanımlı kural bulunmuyor',
    colNum: '#',
    colAction: 'İŞLEM',
    colProto: 'PROTO',
    colSrc: 'KAYNAK',
    colDst: 'HEDEF',
    colLog: 'LOG',
    colActions: 'İŞLEMLER',
    moveUp: 'Yukarı',
    moveDown: 'Aşağı',
    editRule: 'Düzenle',
    duplicateRule: 'Kopyala',
    deleteRule: 'Sil',
    toggleEnable: 'Etkinleştir',
    toggleDisable: 'Devre Dışı Bırak',
    disabledBadge: 'PASİF',
    shadowedRuleTooltip: 'Gölgede Kalan / Çakışan Kural',
    partialRuleTooltip: 'Kısmi Politika Çakışması',
    riskRuleTooltip: 'Yüksek Güvenlik Riski',

    // Right Column Tabs
    cliBufferTab: 'CLI TAMPONU',
    trafficSimTab: 'PAKET SİMÜLATÖRÜ',
    syslogTab: 'SYSLOG KONSOLU',

    // Preview
    cliTitle: 'CLI YAPILANDIRMA TAMPONU',
    copyScript: 'Kopyala',
    copied: 'Kopyalandı',
    copyFailed: 'Kopyalama Başarısız',
    downloadScript: 'İndir (.cfg)',

    // Traffic Simulator
    simSrcIp: 'KAYNAK IP',
    simDstIp: 'HEDEF IP',
    simSrcPort: 'KAYNAK PORT',
    simDstPort: 'HEDEF PORT',
    simEstablishedLabel: 'TCP ESTABLISHED (ACK/RST)',
    testPacketBtn: 'Paket Eşleşmesini Test Et',
    matchResultTitle: 'EŞLEŞME SONUCU',
    explainableTitle: 'Açıklanabilir Politika Teşhisi (Neden?)',
    laterConflictingAce: 'Sonraki Çatışan ACE:',
    decisionLogicMsg: 'ACE #{matchedIndex} bu paketi ilk eşleştiren kural oldu. İlk eşleşme kuralı gereği değerlendirme burada durdu ve alt sıradaki ACE #{overriddenIndex} ({action}) işlenmedi.',
    shadowedPacketSpace: 'Gölgede Kalan Paket Uzayı:',
    decisionLogicHeader: 'Karar Mantığı:',
    matchedLineHdr: '[EŞLEŞME - {action}] Eşleşen Satır #{index}',
    implicitDenyHdr: '[IMPLICIT DENY] Eşleşme bulunamadı.',
    implicitDenyDetail: 'Paket varsayılan implicit deny kuralıyla düşürüldü.',
    invalidPacketHdr: '[GEÇERSİZ PAKET GİRDİSİ]',
    huaweiDefaultPermitHdr: '[DEFAULT PERMIT - HUAWEI VRP TRAFFIC-FILTER]',
    huaweiDefaultPermitMsg: 'Huawei VRP traffic-filter eşleşmeyen paketlere varsayılan olarak İZİN VERİR (fail-open). Açık bir son "deny ip" kuralı ekleyin.',
    portStart: 'Başlangıç Portu',
    portEnd: 'Bitiş Portu',
    deleteRuleConfirm: 'Bu erişim kuralını silmek istediğinize emin misiniz?',
    invalidFormWarning: 'Lütfen geçerli IP adresleri, alt ağ maskeleri ve port numaraları (0-65535) giriniz.',

    // Import Modal
    importModalTitle: 'RAW CISCO CLI İÇE AKTAR VE PARSE ET',
    parseBtn: 'İçe Aktar ve Yükle',
    importPlaceholder: 'Cisco IOS access-list komutlarını buraya yapıştırın...\nÖrnek:\nip access-list extended MY_ACL\n permit tcp host 192.168.1.50 any eq 80\n deny ip 192.168.1.0 0.0.0.255 any',
    importNoRulesWarning: 'Girilen metinde geçerli access-list kuralı bulunamadı.',
    importWarningsPrefix: 'İçe aktarma uyarıları:',

    // Educational / Syslog Buffer & Analyzer Diagnostics
    proTipsTitle: 'SYSLOG & TANI KONSOLU',
    implicitDenyTitle: '[SYS-WARN] [IMPLICIT-DENY]',
    implicitDenyMsg: 'ACL sonunda otomatik "deny ip any any" kuralı çalışır. Eşleşmeyen trafik düşürülür.',
    huaweiExplicitDenyTitle: '[SYS-INFO] [HUAWEI-EXPLICIT-DENY]',
    huaweiExplicitDenyMsg: 'Huawei VRP traffic-filter için açık son "deny ip" kuralı mevcut.',
    huaweiFailOpenTitle: '[SYS-CRIT] [HUAWEI-FAIL-OPEN]',
    standardPlacementTitle: '[SYS-INFO] [STANDARD-PLACEMENT]',
    standardPlacementMsg: 'Standard ACL yalnızca Kaynak IP denetler. Erken engellemeyi önlemek için HEDEFE en yakın arabirime uygulanmalıdır.',
    extendedPlacementTitle: '[SYS-INFO] [EXTENDED-PLACEMENT]',
    extendedPlacementMsg: 'Extended ACL Kaynak, Hedef, Protokol ve Port denetler. Bant genişliğini korumak için KAYNAĞA en yakın arabirime uygulanmalıdır.',
    interfaceDirTitle: '[SYS-INFO] [INTERFACE-BINDING]',
    inboundDesc: 'INBOUND: Arabirime giren paketleri yönlendirme kararı öncesinde denetler.',
    outboundDesc: 'OUTBOUND: Arabirimden çıkan paketleri yönlendirme kararı sonrasında denetler.',
    shadowedTitle: '[SYS-ALERT] [SHADOWED-RULE]',
    shadowedMsg: 'Kural #{next} ({nextProto}), üstteki Kural #{prev} ({prevProto}) kapsama alanında kaldığı için çalışmayacaktır.',
    riskAnyAnyTitle: 'YÜKSEK RİSK / ÇOK GENİŞ İZİN (ACE #{index})',
    riskAnyAnyMsg: 'ACE #{index} sınırsız {scope} trafiğine izin veriyor. Kuralı daraltmanız önerilir.',
    riskMgmtTitle: 'YÜKSEK RİSK / YÖNETİM AĞI ERİŞİMİ (ACE #{index})',
    riskMgmtMsg: 'ACE #{index} Yönetim VLAN 10.20.40.0/24 ağına doğrudan yönetimsel erişime ({port}) izin veriyor.',
    riskExposedTitle: 'YÜKSEK RİSKLİ SERVİS AÇIĞI (ACE #{index})',
    riskExposedMsg: 'ACE #{index} ANY kaynaktan kritik servis port(lar)ına ({ports}) izin veriyor.',
    dupAceTitle: 'DUPLICATE ACE (ACE #{index})',
    redundantAceTitle: 'REDUNDANT ACE (ACE #{index})',
    redundantAceMsg: 'ACE #{index} gereksizdir; üstteki ACE #{prev} ({action} {proto}) bu trafiği zaten kapsıyor.',
    fullShadowTitle: 'TAM GÖLGELENMİŞ KURAL (ACE #{index})',
    partialShadowTitle: 'KISMİ ÇAKIŞAN POLİTİKA (ACE #{index})',
    partialShadowMsg: 'ACE #{index} ({nextAction} {nextProto}), üstteki ACE #{prev} ({prevAction}) ile kısmen çakışıyor. Örtüşen trafik ACE #{index} satırına ulaşmadan {prevAction} kararı alır.',

    // Templates Modal
    templatesModalTitle: 'HAZIR ACL ŞABLONLARI',
    closeBtn: 'Kapat',

    // Port Presets
    ports: {
      http: 'HTTP (80)',
      https: 'HTTPS (443)',
      ssh: 'SSH (22)',
      telnet: 'Telnet (23)',
      ftp: 'FTP (21)',
      dns: 'DNS (53)',
      dhcpServer: 'DHCP Server (67)',
      dhcpClient: 'DHCP Client (68)',
      ntp: 'NTP (123)',
      snmp: 'SNMP (161)',
      bgp: 'BGP (179)',
      rdp: 'RDP (3389)'
    },

    // ICMP Presets
    icmp: {
      echo: 'Echo Request (8)',
      echoReply: 'Echo Reply (0)',
      unreachable: 'Unreachable (3)',
      timeExceeded: 'Time Exceeded (11)',
      parameterProblem: 'Parameter Problem (12)',
      redirect: 'Redirect (5)',
      any: 'Any ICMP'
    }
  },

  en: {
    pageTitle: 'ACL Generator - Cisco, Juniper & Huawei Access Control List Builder',
    // Header
    appName: 'ACL Generator',
    appSubtitle: 'Network ACL Console',
    languageGroupLabel: 'Language',
    consoleViewsLabel: 'Console Views',
    invalidBadge: 'INVALID',
    emptyValueLabel: 'empty',
    vendorLabel: 'Vendor',
    starterTemplates: 'Templates',
    importCli: 'Import CLI',
    resetApp: 'Reset',
    resetConfirm: 'Are you sure you want to reset all rules and settings?',

    // Settings
    settingsTitle: 'ACL & INTERFACE CONFIGURATION',
    aclTypeLabel: 'ACL TYPE',
    aclIdentifierLabel: 'ACL NAME / NUMBER',
    interfaceNameLabel: 'INTERFACE',
    directionLabel: 'DIRECTION',
    dirInbound: 'INBOUND',
    dirOutbound: 'OUTBOUND',

    // ACL Types
    extNamed: 'Extended Named',
    extNum: 'Extended Numbered',
    stdNamed: 'Standard Named',
    stdNum: 'Standard Numbered',

    // Rule Form
    constructRuleTitle: 'CONSTRUCT ACE RULE',
    editRuleTitle: 'EDIT ACE RULE',
    actionLabel: 'ACTION',
    permitAction: 'PERMIT',
    denyAction: 'DENY',
    protocolLabel: 'PROTOCOL',
    extendedOnly: '(Extended Only)',
    srcAddrLabel: 'SOURCE ADDRESS',
    dstAddrLabel: 'DESTINATION ADDRESS',
    anyAddr: 'ANY (0.0.0.0/0)',
    singleHost: 'HOST',
    subnetNet: 'SUBNET',
    hostIpLabel: 'HOST IP',
    subnetIpLabel: 'SUBNET IP',
    maskLabel: 'SUBNET MASK / CIDR',
    wildcardPreview: 'WILDCARD MASK',
    srcPortOpLabel: 'SRC PORT OPERATOR',
    dstPortOpLabel: 'DST PORT OPERATOR',
    portAny: 'ANY',
    portEq: 'eq',
    portNeq: 'neq',
    portGt: 'gt',
    portLt: 'lt',
    portRange: 'range',
    portPresetLabel: 'PORT PRESET',
    presetSelect: 'Select...',
    icmpTypeLabel: 'ICMP TYPE',
    remarkLabel: 'REMARK',
    remarkPlaceholder: 'Description / comment',
    logMatchesLabel: 'LOG MATCHES',
    tcpEstablishedLabel: 'TCP ESTABLISHED (ACK/RST)',
    addRuleBtn: 'Add Rule',
    updateRuleBtn: 'Update Rule',
    cancelBtn: 'Cancel',

    // Rule Table
    activeRulesTitle: 'ACE RULE BUFFER',
    orderWarning: 'Top-to-bottom evaluation active',
    noRulesYet: 'No ACE rules in buffer',
    colNum: '#',
    colAction: 'ACTION',
    colProto: 'PROTO',
    colSrc: 'SOURCE',
    colDst: 'DESTINATION',
    colLog: 'LOG',
    colActions: 'ACTIONS',
    moveUp: 'Up',
    moveDown: 'Down',
    editRule: 'Edit',
    duplicateRule: 'Clone',
    deleteRule: 'Delete',
    toggleEnable: 'Enable',
    toggleDisable: 'Disable',
    disabledBadge: 'OFF',
    shadowedRuleTooltip: 'Shadowed / Conflicting Rule',
    partialRuleTooltip: 'Partial Policy Overlap',
    riskRuleTooltip: 'High Security Risk',

    // Right Column Tabs
    cliBufferTab: 'CLI BUFFER',
    trafficSimTab: 'TRAFFIC SIMULATOR',
    syslogTab: 'SYSLOG CONSOLE',

    // Preview
    cliTitle: 'CLI CONFIGURATION BUFFER',
    copyScript: 'Copy CLI',
    copied: 'Copied',
    copyFailed: 'Copy Failed',
    downloadScript: 'Export (.cfg)',

    // Traffic Simulator
    simSrcIp: 'SOURCE IP',
    simDstIp: 'DESTINATION IP',
    simSrcPort: 'SOURCE PORT',
    simDstPort: 'DESTINATION PORT',
    simEstablishedLabel: 'TCP ESTABLISHED (ACK/RST)',
    testPacketBtn: 'Simulate Packet Match',
    matchResultTitle: 'SIMULATION MATCH RESULT',
    explainableTitle: 'Explainable Policy Diagnostics (Why?)',
    laterConflictingAce: 'Later Conflicting ACE:',
    decisionLogicMsg: 'ACE #{matchedIndex} matched this packet first. First-match ACL evaluation stops here, so lower ACE #{overriddenIndex} ({action}) was not evaluated.',
    shadowedPacketSpace: 'Shadowed Packet-Space:',
    decisionLogicHeader: 'Decision Logic:',
    matchedLineHdr: '[MATCH - {action}] Matched Line #{index}',
    implicitDenyHdr: '[IMPLICIT DENY] No match found.',
    implicitDenyDetail: 'Packet dropped by default implicit deny rule.',
    invalidPacketHdr: '[INVALID PACKET INPUT]',
    huaweiDefaultPermitHdr: '[DEFAULT PERMIT - HUAWEI VRP TRAFFIC-FILTER]',
    huaweiDefaultPermitMsg: 'Huawei VRP traffic-filter PERMITS unmatched packets by default (fail-open). Add an explicit final "deny ip" rule.',
    portStart: 'Port Start',
    portEnd: 'Port End',
    deleteRuleConfirm: 'Are you sure you want to delete this rule?',
    invalidFormWarning: 'Please provide valid IP addresses, subnet masks, and port numbers (0-65535).',

    // Import Modal
    importModalTitle: 'IMPORT & PARSE RAW CISCO CLI',
    parseBtn: 'Parse & Load Rules',
    importPlaceholder: 'Paste raw Cisco IOS ACL commands here...\nExample:\nip access-list extended MY_ACL\n permit tcp host 192.168.1.50 any eq 80\n deny ip 192.168.1.0 0.0.0.255 any',
    importNoRulesWarning: 'No valid access-list rules found in the input text.',
    importWarningsPrefix: 'Import warnings:',

    // Educational / Syslog Buffer & Analyzer Diagnostics
    proTipsTitle: 'SYSLOG & DIAGNOSTIC CONSOLE',
    implicitDenyTitle: '[SYS-WARN] [IMPLICIT-DENY]',
    implicitDenyMsg: 'Implicit "deny ip any any" active at sequence end. Unmatched traffic will be dropped.',
    huaweiExplicitDenyTitle: '[SYS-INFO] [HUAWEI-EXPLICIT-DENY]',
    huaweiExplicitDenyMsg: 'Explicit final catch-all DENY rule is present for Huawei VRP traffic-filter.',
    huaweiFailOpenTitle: '[SYS-CRIT] [HUAWEI-FAIL-OPEN]',
    standardPlacementTitle: '[SYS-INFO] [STANDARD-PLACEMENT]',
    standardPlacementMsg: 'Standard ACL evaluates Source IP only. Apply as close to DESTINATION as possible.',
    extendedPlacementTitle: '[SYS-INFO] [EXTENDED-PLACEMENT]',
    extendedPlacementMsg: 'Extended ACL evaluates Src/Dst IP, Proto, Ports. Apply as close to SOURCE as possible.',
    interfaceDirTitle: '[SYS-INFO] [INTERFACE-BINDING]',
    inboundDesc: 'INBOUND: Evaluates traffic entering interface prior to routing lookup.',
    outboundDesc: 'OUTBOUND: Evaluates traffic exiting interface post routing decision.',
    shadowedTitle: '[SYS-ALERT] [SHADOWED-RULE]',
    shadowedMsg: 'Rule #{next} ({nextProto}) is shadowed by Rule #{prev} ({prevProto}) and will never be reached.',
    riskAnyAnyTitle: 'HIGH RISK / VERY BROAD PERMIT (ACE #{index})',
    riskAnyAnyMsg: 'ACE #{index} permits unrestricted {scope} traffic. Narrowing this rule is recommended.',
    riskMgmtTitle: 'HIGH RISK / MANAGEMENT ACCESS PERMIT (ACE #{index})',
    riskMgmtMsg: 'ACE #{index} permits direct administrative access ({port}) reaching Management VLAN 10.20.40.0/24.',
    riskExposedTitle: 'HIGH RISK SERVICE EXPOSURE (ACE #{index})',
    riskExposedMsg: 'ACE #{index} permits high-risk service port(s) ({ports}) from ANY source address.',
    dupAceTitle: 'DUPLICATE ACE (ACE #{index})',
    redundantAceTitle: 'REDUNDANT ACE (ACE #{index})',
    redundantAceMsg: 'ACE #{index} is redundant because ACE #{prev} ({action} {proto}) already covers this traffic.',
    fullShadowTitle: 'FULLY SHADOWED (ACE #{index})',
    partialShadowTitle: 'PARTIALLY SHADOWED POLICY (ACE #{index})',
    partialShadowMsg: 'ACE #{index} ({nextAction} {nextProto}) partially overlaps with ACE #{prev} ({prevAction}). Overlapping traffic receives {prevAction} before reaching ACE #{index}.',

    // Templates Modal
    templatesModalTitle: 'PRESET ACL TEMPLATES',
    closeBtn: 'Close',

    // Port Presets
    ports: {
      http: 'HTTP (80)',
      https: 'HTTPS (443)',
      ssh: 'SSH (22)',
      telnet: 'Telnet (23)',
      ftp: 'FTP (21)',
      dns: 'DNS (53)',
      dhcpServer: 'DHCP Server (67)',
      dhcpClient: 'DHCP Client (68)',
      ntp: 'NTP (123)',
      snmp: 'SNMP (161)',
      bgp: 'BGP (179)',
      rdp: 'RDP (3389)'
    },

    // ICMP Presets
    icmp: {
      echo: 'Echo Request (8)',
      echoReply: 'Echo Reply (0)',
      unreachable: 'Unreachable (3)',
      timeExceeded: 'Time Exceeded (11)',
      parameterProblem: 'Parameter Problem (12)',
      redirect: 'Redirect (5)',
      any: 'Any ICMP'
    }
  }
};

function safeGetStorage(key, fallback) {
  try {
    return localStorage.getItem(key) || fallback;
  } catch (e) {
    return fallback;
  }
}

function safeSetStorage(key, val) {
  try {
    localStorage.setItem(key, val);
  } catch (e) {
    // Ignore storage quota or security restriction exceptions
  }
}

function syncDocumentMeta(lang) {
  if (typeof document !== 'undefined') {
    if (document.documentElement) {
      document.documentElement.lang = lang;
    }
    if (translations[lang] && translations[lang].pageTitle) {
      document.title = translations[lang].pageTitle;
    }
  }
}

const storedLang = safeGetStorage(STORAGE_KEY, LANGUAGES.TR);
let currentLang = Object.prototype.hasOwnProperty.call(translations, storedLang) ? storedLang : LANGUAGES.TR;
syncDocumentMeta(currentLang);

export function getLanguage() {
  return currentLang;
}

export function setLanguage(lang) {
  if (Object.prototype.hasOwnProperty.call(translations, lang)) {
    currentLang = lang;
    safeSetStorage(STORAGE_KEY, lang);
    syncDocumentMeta(lang);
  }
}

export function t(keyPath) {
  const parts = keyPath.split('.');
  let curr = translations[currentLang] || translations[LANGUAGES.TR];
  for (const p of parts) {
    if (curr && Object.prototype.hasOwnProperty.call(curr, p)) {
      curr = curr[p];
    } else {
      return keyPath;
    }
  }
  return curr;
}
