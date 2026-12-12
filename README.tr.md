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
