# ACL Generator - Kurumsal Ağ ACL Yapılandırma, Güvenlik Analiz ve Simülasyon Konsolu

> **Ağ Mühendisleri, Siber Güvenlik Uzmanları ve Ağ Öğrencileri İçin Yerel, Çevrimdışı (Air-Gapped) Çalışabilen Çok-Üreticili ACL Oluşturma, Statik Analiz ve Paket Simülasyon Konsolu**

<img width="1916" height="927" alt="image" src="https://github.com/user-attachments/assets/d845ec33-db54-4b75-98d0-3e099f469b14" />

---

## Ne İşe Yarar ve Hangi Sorunları Çözer?

Cisco IOS, Juniper JunOS ve Huawei VRP cihazlarında Erişim Kontrol Listeleri (ACL) oluşturmak manuel yapıldığında zaman alıcı ve hataya açıktır. `ACL Generator` şu temel ihtiyaçları karşılar:

1. **Bit Düzeyinde Doğru Wildcard & CIDR Hesaplama:**  
   Bitişik alt ağ maskelerinden (`255.255.240.0`, `/24`, `/0`) Wildcard maskelere (`0.0.15.255`, `255.255.255.255`) dönüşümleri bit düzeyinde hesaplar; bitişik olmayan (non-contiguous) wildcard maskelerini sessizce bozmadan korur.
2. **Politika Gölgeleme (Shadowing) & Güvenlik Risk Analizi:**  
   İlk-eşleşme değerlendirmesi altında üst kurallar tarafından tam/kısmi gölgelenen veya yinelenen kuralları tespit eder; standart whitelist (Generalization) kurallarını gerçek kısmi çakışmalardan (Correlation) ayırır, TCP `established` farkındalığını korur ve yüksek riskli yönetim/geniş erişimleri uyarır.
3. **Canlı Tek-Paket İlk-Eşleşme Simülasyonu:**  
   Kuralları canlı cihaza yüklemeden önce IPv4, protokol, port, ICMP ve TCP `established` parametreleriyle tek-paket ilk-eşleşme (first-match) değerlendirmesini ve alt sıradaki çatışan ACE teşhisini simüle eder (Huawei VRP default-permit farkındalığı dâhil).
4. **Tersine Cisco CLI Ayrıştırıcı (Reverse ACL Parser):**  
   Hem `show running-config` hem `show access-lists` (sequence numaraları, `(N matches)` sayaçları, `, wildcard bits` söz dizimi, kanonik Standard ACL tek-host kuralları) çıktılarını ayrıştırır; desteklenmeyen kısıtları sessizce genişletmek yerine fail-closed uyarı/hata olarak bildirir.
5. **Çoklu Üretici (Multi-Vendor) CLI Üretimi:**  
   **Cisco IOS / IOS-XE**, **Juniper JunOS** (hiyerarşik `firewall` + `interfaces` bloğu) ve **Huawei VRP** (`system-view`, Basic/Advanced, explicit final `deny ip`, `neq` → `lt`+`gt` dönüşümü, çok-kodlu ICMP eşleme notları) yapılandırmaları üretir.
6. **Sıfır Telemetri & Air-Gapped NOC Hazırlığı:**  
   Hiçbir üçüncü parti analitik (Google Analytics) veya dış font isteği içermez; yerel izole ağlarda harici internet erişimi olmadan çalışır.

---

## İnternet Üzerinden Kullanım (GitHub Pages)

👉 **[https://furrkanyasar.github.io/acl-generator/](https://furrkanyasar.github.io/acl-generator/)**

---

## Yerel Kurulum ve Çalıştırma

### Gereksinimler
- Modern bir web tarayıcısı (Chrome, Edge, Firefox, Safari).
- Python 3.8+ (yalnızca yerel geliştirme sunucusu ve sunucu güvenlik testleri için).
- Node.js >= 20.19 (otomatik JavaScript test, V8 kapsama ve E2E paketleri için).

### Adımlar

1. **Projeyi Klonlayın:**
   ```bash
   git clone https://github.com/furrkanyasar/acl-generator.git
   cd acl-generator
   ```

2. **Sertleştirilmiş Yerel Geliştirme Sunucusunu Başlatın:**
   ```bash
   python server.py
   ```
   > **Güvenlik Notu:** `server.py` yalnızca yerel loopback (`127.0.0.1:8000`) kullanımına yöneliktir; strict origin-form URL ve `Host` başlığını doğrular, yalnızca `/` (`/index.html`) ve `/src/` altındaki allowlist uzantılı ön yüz dosyalarını doğrudan akıtır (`.git/`, `server.py`, symlink kaçışları, URI şema bypass'ları ve `GET`/`HEAD` dışı metotlar HTTP `403`/`405` ile engellenir) ve CSP / `nosniff` / `X-Frame-Options: DENY` başlıklarını ekler. Doğrudan `file://` açılışı tarayıcı ES Module CORS kısıtı nedeniyle desteklenmez.

3. **Tarayıcıda Açın:**
   ```text
   http://127.0.0.1:8000
   ```

---

## Proje Dosya Yapısı

```text
acl-generator/
├── .gitattributes               # Tutarlı LF satır sonu politikası
├── .github/workflows/ci.yml     # SHA-pinlenmiş CI (Node 20/22 + V8 Coverage + Python + Playwright E2E)
├── .gitignore                   # Git yoksayma kuralları
├── .nojekyll                    # GitHub Pages statik servis kilidi
├── index.html                   # Sıkı CSP'li, sıfır dış bağımlılıklı ana HTML girişi
├── LICENSE                      # GNU GPL-3.0 lisansı
├── package.json                 # ES Module paketi ve test/coverage/E2E komutları
├── README.md                    # Proje dokümantasyonu (TR / EN)
├── run_all_release_tests.js     # Gerçek sürüm kapısı (1000 Property, 100 Differential, 50 Fuzz & 15 Mutasyon)
├── server.py                    # Sertleştirilmiş yerel loopback HTTP sunucusu
├── test_runner_node.js          # Birim & entegrasyon test paketi (63 test)
├── test/
│   └── setup_env.js             # Node.js ESM preload localStorage shim'i
├── tests/
│   ├── check_coverage.mjs       # Sıfır bağımlılıklı yerleşik V8 Inspector kapsam kapısı
│   ├── e2e_playwright.mjs       # Canlı Chromium E2E, klavye A11y ve responsive regresyon testi
│   └── test_server.py           # Python unittest sunucu güvenlik/symlink/başlık/MIME testleri
└── src/
    ├── app.js                   # Uygulama durum yöneticisi ve arayüz kontrolcüsü
    ├── styles.css               # Koyu NOC tema CSS ve WCAG AA/AAA düzen kuralları
    ├── components/
    │   ├── ACLSettings.js       # ACL tipi, kimliği ve arabirim ayarları
    │   ├── EducationalPanel.js  # XSS-korumalı Syslog & tanı konsolu
    │   ├── Header.js            # Üst navigasyon çubuğu ve dil/vendor seçiciler
    │   ├── ImportModal.js       # Tersine Cisco CLI içe aktarma penceresi
    │   ├── PreviewPanel.js      # CLI yapılandırma önizleme, kopyalama ve dışa aktarım
    │   ├── RuleForm.js          # Doğrulamalı ACE kural oluşturma/düzenleme formu (TCP established dâhil)
    │   ├── RuleTable.js         # Monospaced ACE kural tablosu
    │   ├── TemplatesModal.js    # Zero-Trust hazır kurumsal ACL şablonları
    │   └── TrafficSimulator.js  # Doğrulamalı canlı paket eşleşme simülatörü
    └── core/
        ├── analyzer.js          # Shadowing, Generalization/Correlation & güvenlik risk motoru
        ├── exporter.js          # Çoklu üretici CLI yönlendiricisi
        ├── i18n.js              # Çoklu dil (TR/EN) sözlüğü
        ├── parser.js            # Sertleştirilmiş tersine Cisco IOS/IOS-XE CLI ayrıştırıcısı
        ├── simulator.js         # Vendor & Standard-ACL farkındalıklı paket simülatörü
        ├── types.js             # Sabitler, sıkı port normalizasyonu ve CLI/HTML sanitizasyonu
        ├── wildcard.js          # Bit bazlı CIDR, subnet mask ve wildcard hesaplayıcı
        └── generators/
            ├── cisco.js         # Cisco IOS / IOS-XE CLI üreticisi (fail-closed, 7-bit ASCII)
            ├── huawei.js        # Huawei VRP CLI üreticisi (explicit deny ip, neq dönüşümü)
            └── juniper.js       # Juniper JunOS hiyerarşik firewall filter üreticisi
```

---

## Otomatik Testleri Çalıştırma

Tüm sayaçlar fiilen çalışan gerçek testlerden dinamik olarak hesaplanır (sabit kodlu skor bulunmaz):

```bash
# Birim & entegrasyon test paketi (63 test: çekirdek, 3 üretici, parser, şablonlar, güvenlik, i18n)
npm run test:unit

# Tam sürüm kapısı (1000 çok-alanlı property, 100 differential, 50 fuzz, 15 gerçek mutasyon, self-test)
npm run test:release

# Sıfır bağımlılıklı yerleşik V8 Inspector kapsam kapısı (>=%80 satır, >=%85 fonksiyon)
npm run test:coverage

# Yerel Python sunucu güvenlik, allowlist, symlink, Host ve başlık testleri
python -m unittest discover -s tests -v

# Canlı Chromium Playwright E2E testi (server.py çalışırken)
npm run test:e2e
```

### Kapsam ve Sınırlamalar
- Mevcut kapsam: IPv4 Standard/Extended ACL'ler, statik tek-paket ilk-eşleşme simülasyonu, çok boyutlu gölgeleme analizi ve Cisco IOS / Juniper JunOS / Huawei VRP CLI üretimi.
- IPv6 ACL'ler, `object-group` genişletmesi, `time-range`/`dscp` çalışma zamanı değerlendirmesi ve durumlu (stateful) oturum tablosu simülasyonu kapsam dışındadır.

---

## Lisans

Bu proje **GNU General Public License v3.0 (GPL-3.0)** ile lisanslanmıştır. Ayrıntılar için [LICENSE](./LICENSE) dosyasına bakınız.

---

<details>
<summary><b>English Documentation (Click to expand)</b></summary>

<br>

# ACL Generator - Enterprise Network ACL Builder, Security Analyzer & Simulator

> **Zero-Telemetry, Air-Gap Ready Multi-Vendor ACL Builder, Static Policy Analyzer, Reverse Parser, and Packet Simulator for Network Engineers, Security Specialists, and Students**

### Core Capabilities

1. **Bit-Accurate Wildcard & CIDR Math:** Converts contiguous subnet masks (`255.255.240.0`, `/24`, `/0`) and wildcards accurately while rejecting silent widening of non-contiguous masks.
2. **Policy Shadowing & Static Security Risk Analysis:** Detects full/partial shadowing, duplicates, and high-risk permits while separating intentional specific-before-general whitelist ordering (Generalization) from true partial conflicts (Correlation) with TCP `established` awareness.
3. **Live Single-Packet First-Match Simulator:** Validates packet IPv4/port/ICMP/TCP `established` inputs and simulates first-match evaluation with explainable overridden-ACE diagnostics (including Huawei VRP default-permit fail-open awareness).
4. **Hardened Reverse Cisco CLI Parser:** Parses both `show running-config` and `show access-lists` (sequence numbers, `(N matches)`, `, wildcard bits`, canonical bare Standard host rules) with fail-closed warnings/errors on unsupported constraints.
5. **Multi-Vendor CLI Generation:** Generates fail-closed **Cisco IOS / IOS-XE**, hierarchical **Juniper JunOS**, and **Huawei VRP** (with explicit final `deny ip`, `neq` → `lt`+`gt` expansion, and multi-code ICMP mapping notes) configurations.
6. **Zero Telemetry & Offline Ready:** No Google Analytics, no external Google Fonts, strict Content-Security-Policy, and hardened loopback-only `server.py`.

### Running Locally

```bash
git clone https://github.com/furrkanyasar/acl-generator.git
cd acl-generator
python server.py
```

Open `http://127.0.0.1:8000` in your browser. (`server.py` is strictly loopback-only with strict origin-form path allowlisting, symlink containment, and security headers; direct `file://` loading is not supported due to browser ES Module CORS restrictions.)

### Automated Verification

```bash
npm run test:unit
npm run test:release
npm run test:coverage
python -m unittest discover -s tests -v
npm run test:e2e
```

### License

Distributed under the **GNU General Public License v3.0 (GPL-3.0)**. See [LICENSE](./LICENSE).

</details>
