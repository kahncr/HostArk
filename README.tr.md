<p align="center">
  <img src="app/ui/assets/hostark.png" alt="HostArk Logo" width="84" />
</p>

<h1 align="center">HostArk</h1>

<p align="center">
  WHM üzerinden yetkili olduğunuz çok sayıda cPanel web sitesini ve hesabını tek tek cPanel'e giriş yapmadan güvenli, doğrulanmış ve hızlı şekilde bilgisayarınıza yedekleyen açık kaynaklı, çapraz platform (Windows / macOS / Linux) masaüstü uygulamasıdır.
</p>

<p align="center">
  <a href="https://github.com/kahncr/HostArk/releases">Sürümler (Releases)</a> ·
  <a href="README.md">English Documentation</a> ·
  <a href="SECURITY.md">Güvenlik Politikası</a> ·
  <a href="ROADMAP.md">Yol Haritası</a> ·
  <a href="CHANGELOG.md">Değişiklik Geçmişi</a> ·
  <a href="CONTRIBUTING.md">Katkı Rehberi</a>
</p>

<p align="center">
  <img src="docs/screenshot-tr.png" alt="HostArk Masaüstü Arayüzü" width="100%" />
</p>

---

## Temel Özellikler (`v1.0.0`)

- **İki Ayrı Yedekleme Modu**
  - **Website Backup (Varsayılan):** Yalnızca `public_html` klasörünü (gizli `.htaccess` vb. dosyalar dahil) `public_html.zip` olarak ve MySQL/MariaDB veritabanlarını ayrı ayrı `.sql` (veya isteğe bağlı, **varsayılanı kapalı** `.sql.gz`) formatında yedekler. E-posta, DNS, SSL, FTP, log veya `public_html` dışındaki dosyaları kesinlikle almaz.
  - **Full cPanel Account Backup (İsteğe Bağlı):** cPanel'in resmi UAPI `Backup::fullbackup_to_homedir` mekanizmasını (**Root** ve yetkili **Reseller** uyumlu) kullanarak tam hesap `.tar.gz` arşivini değiştirilmeden yerel bilgisayara indirir. İşlemler **kesinlikle sırayla (`Eş Zamanlı: 1`)** yürütülür; başlamadan önce sunucu disk alanı, kullanıcı kotası ve yerel disk alanı kontrol edilir; sunucu tarafındaki yedek oluşumu tamamlanmadan indirmeye başlanmaz; `.tar.gz` bütünlüğü ve SHA-256 doğrulanır; yalnızca uygulamanın oluşturduğu geçici sunucu arşivi başarılı indirme ve doğrulama sonrasında temizlenir.
- **Resmi WHM API 1 + cPanel UAPI / SSO Desteği:** Root ve Reseller yetkilerini otomatik tespit eder (`myprivs`) ve yalnızca erişim yetkisi bulunan cPanel hesaplarını listeler.
- **İsteğe Bağlı Yetkili SSH Desteği:** Website Backup modunda yetkili SSH varsa düşük sunucu yüküyle yedekleme yapılabilir (`RejectPolicy` host key doğrulaması ile).
- **SHA-256 Doğrulama, Manifest ve Güvenli Geri Yükleme Rehberi:** Başarıyla doğrulanan her yedek klasöründe şu dosyalar üretilir:
  - `checksums.sha256` (`sha256sum` / `shasum -a 256` uyumlu)
  - `backup_manifest.json` (hiçbir token/şifre içermez)
  - `RESTORE.txt` (TR/EN güvenli manuel geri yükleme rehberi — **otomatik restore yapılmaz**)
- **TR / EN Dil Desteği:** Ana ekrandan anlık Türkçe / İngilizce geçişi (SQLite'ta saklanır).
- **Güvenlik Duvarı Dostu Varsayılanlar:** Varsayılan eş zamanlı işlem sayısı `1`, site arası bekleme `2 sn`'dir.
- **Koyu Temalı, Donmayan Arayüz:** Kuyruk tabanlı arka plan iş parçacıkları, renkli monospace canlı loglar, site bazlı ilerleme çubukları, anlık hız, kalan süre ve SQLite işlem geçmişi.

> **SHA-256 Doğrulaması Hakkında Önemli Uyarı:** SHA-256 doğrulamasının başarılı olması dosyaların indirme sonrasında bozulmadığını veya değiştirilmediğini gösterir; ancak **tek başına yedeğin eksiksiz veya geri yüklenebilir olduğunu kanıtlamaz**. Geri yükleme testlerini düzenli olarak bir test ortamında yapın.

> **Hassas Veri Uyarısı (Full Account Backup Modu):** İsteğe bağlı Tam Hesap Yedeği; e-posta hesapları/mesajları, FTP hesapları, DNS kayıtları, SSL sertifikaları/özel anahtarları, cron görevleri ve ana dizindeki tüm dosyaları içerir. Bu `.tar.gz` arşivlerini güvenli şekilde saklayın.

---

## Klasör Yapısı

Eski yedeklerin üzerine hiçbir zaman yazılmaz; tarih/saat klasörleri otomatik oluşturulur.

### Website Backup (Varsayılan)

```text
Backups/
└── example.com/
    └── 2026-12-11_13-00/
        ├── public_html.zip
        ├── sql/
        │   ├── wordpress.sql          # veya .sql.gz (isteğe bağlı)
        │   └── database2.sql
        ├── checksums.sha256
        ├── backup_manifest.json
        └── RESTORE.txt
```

### Full Account Backup (İsteğe Bağlı)

```text
Backups/
└── example.com/
    └── 2026-12-11_13-00/
        ├── backup-12.11.2026_13-00-00_example.tar.gz
        ├── checksums.sha256
        ├── backup_manifest.json
        └── RESTORE.txt
```

---

## Compatibility & Tested Environments

HostArk, **gerçek sunucu testleri** ile **otomatik mock (simülasyon) testlerini** birbirinden kesin olarak ayırır. Gerçek ortamda doğrulanmamış WHM/cPanel sürümleri veya sunucu yapılandırmaları destekleniyor ya da doğrulanmış olarak gösterilmez.

### Gerçek Ortamda Test Edilen Ortamlar

| WHM / cPanel Sürümü | Hesap Türü | Bağlantı Yöntemi | Doğrulanan Yedekleme Modu | Test Türü |
| --- | --- | --- | --- | --- |
| `11.134.x` (`WHM 134`) | `Reseller` | `WHM API 1 + cPanel UAPI / SSO` (`HTTPS`, zorunlu TLS) | `Website Backup` (`public_html` + SQL) | **Gerçek sunucu testi** |

### Otomatik Mock Test Kapsamı

Aşağıdaki senaryolar **yalnızca yerel HTTP mock sunucuları (`httpx.MockTransport`) ve çevrimdışı test stub'ları ile** doğrulanmıştır; **gerçek üretim sunucularında test edilmemiştir**:

| Senaryo / Simüle Edilen Sürüm | Simüle Edilen Hesap / Mod | Test Türü | Açıklama |
| --- | --- | --- | --- |
| `11.124.0.10`, `11.134.0.78`, build ekli sürümler | `Reseller` ve `Root` (`Website Backup`) | Otomatik mock testi | Sürüm ayrıştırma, yetki tespiti ve yedekleme akışını doğrular |
| `Unknown` geri dönüşü (`404`, HTTP hatası, zaman aşımı, bozuk JSON) | `Reseller` (`Website Backup`) | Otomatik mock testi | Uygulamanın çökmeden `Unknown` kaydettiğini doğrular |
| Full cPanel Account Backup (`.tar.gz`) | Mock `Reseller` ve `Root` (`cPanel UAPI`) | Otomatik mock testi | Tamamlanma kontrolü, sahiplik doğrulaması, SHA-256 ve temizlik |
| SSH fallback ve SQL sıkıştırma | Yerel SSH mock / yerel `.sql.gz` | Otomatik mock testi | Yol doğrulama, `.sql.gz` başlığı ve manifest üretimini doğrular |

### Test Edilmemiş Sürümler ve Doğrulama Politikası

- **Test edilmemiş WHM/cPanel sürümleri** (ör. `11.110`, `11.118`, `11.120`, `11.126` veya gelecek sürümler) gerçek ortamda test edilmediği sürece **doğrulanmış veya destekleniyor olarak gösterilmez**.
- **Gerçek sunucuda henüz test edilmeyenler:** `Root` WHM hesapları, `SSH + WHM API` taşıma modu ve canlı `Full Account Backup (.tar.gz)` akışı yalnızca otomatik mock testlerinde çalıştırılmıştır; gerçek barındırma ortamında doğrulanmamıştır.
- Dokümantasyonda veya testlerde hiçbir gerçek sunucu adresi, IP, müşteri domaini ya da kimlik bilgisi yer almaz.

### Otomatik Sürüm Tespiti ve `Unknown` Geri Dönüşü

- HostArk; bağlantı testi, site listeleme ve yedekleme başlatma sırasında WHM API 1 (`/json-api/version`) üzerinden WHM/cPanel sürümünü otomatik tespit eder.
- Tespit edilen sürüm SQLite yedekleme geçmişine (`backup_runs` ve `site_backups`), `backup_manifest.json` (`site.whm_cpanel_version`), `RESTORE.txt` dosyasına ve Geçmiş penceresine kaydedilir.
- Sürüm tespiti ağ hatası, zaman aşımı, yetki kısıtı veya beklenmeyen yanıt nedeniyle başarısız olursa uygulama çökmez ve sürüm bilgisini güvenli biçimde `Unknown` olarak kaydeder.

---

## Kurulum ve Çalıştırma

### Windows (PowerShell)

```powershell
git clone https://github.com/kahncr/HostArk.git
cd HostArk
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\pip.exe install -r requirements.txt
.\.venv\Scripts\python.exe main.py
```

### Windows `.exe` Paketleme

```powershell
.\.venv\Scripts\pip.exe install -r requirements-dev.txt
.\.venv\Scripts\pyinstaller.exe --noconfirm --clean build\hostark.spec
# Çıktı: dist\HostArk\HostArk.exe
```

> **İmzasız Paket Notu (Windows):** CI/kaynak koddan derlenen `.exe` ikili dosyaları kod imzalama sertifikası içermez; Windows SmartScreen uyarısı çıkabilir. Yayın arşivlerini `SHA256SUMS.txt` ile doğrulayın veya doğrudan kaynak koddan çalıştırın.

### macOS / Linux

```bash
git clone https://github.com/kahncr/HostArk.git
cd HostArk
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
python main.py
```

### macOS `.app` Paketleme

```bash
pip install -r requirements-dev.txt
pyinstaller --noconfirm --clean build/hostark.spec
# Çıktı: dist/HostArk.app
```

> **İmzasız Paket Notu (macOS):** Derlenen `.app` paketi Apple Developer ID ile imzalanmadığı/notarize edilmediği için ilk açılışta macOS Gatekeeper uyarısı verir. `SHA256SUMS.txt` ile doğruladıktan sonra **Sistem Ayarları → Gizlilik ve Güvenlik → Yine de Aç** seçeneğini kullanabilir veya bir kez `xattr -dr com.apple.quarantine HostArk.app` komutunu çalıştırabilirsiniz.

---

## Testler ve Güvenlik Taramaları

Otomatik testler yerel sahte (mock) HTTP aktarımları kullanır ve gerçek üretim sunucularına bağlanmaz.

```bash
QT_QPA_PLATFORM=offscreen pytest -v
ruff check app main.py tests
bandit -c pyproject.toml -r app main.py -ll
pip-audit -r requirements.txt
pip-audit -r requirements-dev.txt
```

---

## Lisans

MIT Lisansı — ayrıntılar için [LICENSE](LICENSE) dosyasına bakın.
