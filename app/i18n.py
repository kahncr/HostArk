"""Lightweight Turkish (tr) and English (en) internationalization module."""

from __future__ import annotations

import threading
from typing import Any

from app.config import DEFAULT_LANGUAGE, SUPPORTED_LANGUAGES
from app.models import BackupMode, BackupScope, BackupStatus

_LOCK = threading.RLock()
_CURRENT_LANG = DEFAULT_LANGUAGE

TRANSLATIONS: dict[str, dict[str, str]] = {
    "tr": {
        # Main window - Server bar
        "whm_server": "WHM Sunucusu:",
        "add_server": "Sunucu Ekle",
        "edit": "Düzenle",
        "delete": "Sil",
        "test_connection": "Bağlantıyı Test Et",
        "history": "Geçmiş",
        "language": "Dil:",
        "badge_disconnected": "Bağlı Değil",
        "badge_no_server": "Sunucu Yok",
        "badge_selected_unrefreshed": "Seçili ({role}) — Yenilenmedi",
        "badge_testing": "Test ediliyor...",
        "badge_connected": "Bağlı: {role} (WHM {version})",
        "badge_missing_privs": "Eksik Yetki ({role})",
        "badge_limited_privs": "Kısıtlı Yetki: {role}",
        "badge_conn_error": "Bağlantı Hatası",
        "badge_fetching": "Siteler alınıyor...",
        "role_unknown": "Bilinmiyor",
        # KPIs
        "kpi_total": "TOPLAM SİTE",
        "kpi_selected": "SEÇİLEN SİTE",
        "kpi_completed": "TAMAMLANAN",
        "kpi_failed": "BAŞARISIZ",
        "kpi_downloaded": "TOPLAM VERİ",
        "kpi_speed": "ANLIK HIZ",
        "kpi_eta": "TAHMİNİ KALAN",
        # Controls bar
        "target_dir": "Yedekleme Hedef Klasörü:",
        "choose_folder": "Klasör Seç...",
        "open_backup_dir": "Yedekleme Klasörünü Aç",
        "backup_mode": "Yedekleme Modu:",
        "mode_website": "Website Backup (public_html + SQL)",
        "mode_full_account": "Full Account Backup (.tar.gz — Tüm Hesap)",
        "mode_full_warn_banner": (
            "⚠ Tam cPanel Hesap Yedeği: E-posta hesapları/mesajları, FTP, DNS, SSL, loglar ve tüm ana dizin dosyaları "
            "(hassas hesap verileri) dahildir. İşlemler kesinlikle sırayla (1 site) yürütülür."
        ),
        "scope": "Kapsam:",
        "scope_public_html": "public_html",
        "scope_sql": "SQL Veritabanları",
        "scope_compress_sql": ".sql.gz",
        "scope_compress_sql_tip": "İsteğe bağlı: Doğrulanan SQL çıktılarını gzip (.sql.gz) olarak sıkıştırır (varsayılan kapalı).",
        "concurrency": "Eş Zamanlı:",
        "concurrency_tip": "Aynı anda yedeklenecek site sayısı (Varsayılan: 1). Sunucu yükünü ve güvenlik duvarı limitlerini korumak için 1–2 önerilir.",
        "concurrency_locked_full_tip": "Full Account Backup işlemleri sunucu sağlığı ve disk güvenliği için kesinlikle sırayla (1) yürütülür.",
        "delay": "Bekleme:",
        "delay_suffix": " sn",
        "delay_tip": "Siteler arası bekleme süresi (Varsayılan: 2 sn). CSF/Imunify360/cPHulk hız limitlerine takılmamak için 2–5 sn önerilir.",
        "refresh_sites": "Siteleri Yenile",
        "select_all": "Tümünü Seç",
        "clear_selection": "Seçimi Temizle",
        "backup_selected": "Seçilenleri Yedekle",
        "backup_all": "Tüm Siteleri Yedekle",
        "retry_failed": "Başarısızları Tekrar Dene",
        "stop_backup": "İşlemi Durdur",
        # Overall progress
        "overall_progress": "Genel İlerleme:",
        "waiting": "Bekleniyor",
        "progress_summary": "{completed} başarılı, {failed} başarısız / {total} site",
        "stopping_cleanup": "Durduruluyor, geçici dosyalar temizleniyor...",
        "batch_summary": "Tamamlandı: {completed} başarılı, {failed} başarısız",
        "batch_summary_cancelled": ", {cancelled} iptal",
        # Search & filter
        "search_placeholder": "Domain veya cPanel kullanıcı adı ara...",
        "filter_all": "Filtre: Tümü",
        "filter_selected": "Filtre: Seçilenler",
        "filter_active": "Filtre: Aktif Hesaplar",
        "filter_suspended": "Filtre: Askıdaki Hesaplar",
        "filter_completed": "Filtre: Tamamlananlar",
        "filter_failed": "Filtre: Başarısızlar",
        "visible_sites": "{visible} / {total} site",
        # Table columns
        "col_domain": "Domain",
        "col_user": "cPanel Kullanıcısı",
        "col_disk": "Disk Kullanımı",
        "col_dbs": "Veritabanı",
        "col_last": "Son Yedekleme",
        "col_status": "Yedekleme Durumu",
        "col_progress": "İlerleme",
        "suspended_tag": "{domain} (Askıda)",
        "never": "Hiç",
        "disk_tooltip": "Kullanılan: {used} / Limit: {limit}",
        "dbs_tooltip": "Veritabanları:\n{dbs}",
        "dbs_error_tooltip": "Sorgulanamadı: {err}",
        "empty_table_no_server": "Bağlı WHM sunucusu yok. Başlamak için üst çubuktan 'Sunucu Ekle' ile bir sunucu tanımlayın.",
        "empty_table_not_loaded": "Sunucu seçildi ancak siteler henüz yüklenmedi. Hesapları listelemek için 'Siteleri Yenile'ye tıklayın.",
        "empty_table_no_match": "Arama veya filtre kriterlerine uyan site bulunamadı.",
        # Logs & status bar
        "live_logs": "Canlı İşlem Kayıtları",
        "clear_logs": "Kayıtları Temizle",
        "status_ready": "Hazır — Başlamak için bir WHM sunucusu ekleyin veya seçin.",
        "status_testing": "{host}:{port} bağlantısı test ediliyor...",
        "status_connected": "Bağlı: {hostname} ({role})",
        "status_conn_failed": "Bağlantı başarısız.",
        "status_sites_listed": "{count} site listelendi ({hostname}).",
        "status_sites_failed": "Siteler alınamadı.",
        # Scope labels
        "scope_both": "public_html + SQL",
        "scope_both_gz": "public_html + SQL (.sql.gz)",
        "scope_pub_only": "Yalnızca public_html",
        "scope_sql_only": "Yalnızca SQL",
        "scope_sql_gz_only": "Yalnızca SQL (.sql.gz)",
        "scope_full_account": "Full Account Backup (.tar.gz)",
        "scope_none": "Seçilmedi",
        # Dialogs & confirmations
        "confirm_delete_title": "Sunucuyu Sil",
        "confirm_delete_body": "'{name}' ({host}) sunucu profili ve kayıtlı API tokenı silinsin mi?\n(Alınmış yerel yedekler ve yedekleme geçmişi silinmez.)",
        "keyring_error": "Kimlik Deposu Hatası",
        "keyring_warning": "Keyring Uyarısı",
        "token_not_found": "Token Bulunamadı",
        "token_error": "Token Hatası",
        "conn_ok_title": "Bağlantı Başarılı",
        "conn_ok_body": "Sunucu: {hostname}\nYetki: {role} ({username}) | Aktif ACL: {acl_count}\nWHM: {version}\nTLS: Doğrulandı",
        "conn_warn_title": "WHM Yetki Uyarısı",
        "conn_warn_body": "Bağlantı kuruldu ({role} - WHM {version}, Aktif ACL: {acl_count}), ancak şu zorunlu ACL yetkileri eksik:\n\n• {missing}",
        "conn_fail_title": "Bağlantı Başarısız",
        "no_server_title": "Sunucu Seçilmedi",
        "no_server_body": "Önce 'Sunucu Ekle' ile bir WHM sunucusu ekleyin.",
        "sites_fail_title": "Site Listesi Alınamadı",
        "choose_dir_title": "Yedekleme Hedef Klasörünü Seç",
        "no_site_selected_title": "Site Seçilmedi",
        "no_site_selected_body": "Lütfen yedeklenecek en az bir site seçin.",
        "no_sites_title": "Site Yok",
        "no_sites_body": "Önce 'Siteleri Yenile' ile siteleri listeleyin.",
        "no_failed_title": "Başarısız Site Yok",
        "no_failed_body": "Tekrar denenecek başarısız yedekleme bulunmuyor.",
        "no_active_server_title": "Sunucu Yok",
        "no_active_server_body": "Aktif WHM sunucusu seçili değil.",
        "no_scope_title": "Kapsam Seçilmedi",
        "no_scope_body": "Lütfen en az bir yedekleme kapsamı seçin (public_html ve/veya SQL Veritabanları).",
        "insufficient_privs_title": "Yetki Yetersiz",
        "insufficient_privs_body": "Bu WHM tokenında yedekleme için gerekli yetkiler eksik:\n\n• {missing}\n\nLütfen WHM üzerinden ilgili ACL yetkilerini tanımlayın veya yetkili bir hesap kullanın.",
        "cred_error_title": "Kimlik Bilgisi Hatası",
        "confirm_backup_title": "Toplu Yedeklemeyi Onayla",
        "confirm_backup_body": (
            "Sunucu: {name} ({host})\n"
            "Mod: Website Backup (public_html / SQL)\n"
            "Yedeklenecek Site Sayısı: {count}\n"
            "Kapsam: {scope}\n"
            "Eş Zamanlı İşlem: {concurrency} | Site Arası Bekleme: {delay} sn\n"
            "Hedef Klasör: {target_dir}\n\n"
            "Orijinal site dosyaları ve veritabanları değiştirilmeyecektir.\n"
            "Yedekleme işlemini başlatmak istiyor musunuz?"
        ),
        "confirm_full_backup_title": "Full cPanel Account Backup Onayı",
        "confirm_full_backup_body": (
            "Sunucu: {name} ({host})\n"
            "Mod: Full cPanel Account Backup (.tar.gz)\n"
            "Yedeklenecek Hesap Sayısı: {count}\n"
            "Çalışma Düzeni: Sırayla (Eş Zamanlılık: 1) | Hesap Arası Bekleme: {delay} sn\n"
            "Hedef Klasör: {target_dir}\n\n"
            "HASSAS VERİ UYARISI:\n"
            "• Bu mod e-posta hesaplarını/mesajlarını, FTP hesaplarını, DNS kayıtlarını, "
            "SSL sertifikalarını/özel anahtarlarını ve tüm ana dizin dosyalarını içerir.\n"
            "• Kullanıcı kotası ve yerel disk alanı her zaman, sunucu disk bölümü doluluğu (getdiskusage) ise WHM yetkisi izin verdiğinde kontrol edilir (reseller kısıtlıysa uyarı kaydedilir).\n"
            "• Sunucudaki geçici .tar.gz arşivi yalnızca başarılı indirme ve bütünlük doğrulaması sonrasında silinir.\n"
            "• Otomatik geri yükleme yapılmaz; yalnızca güvenli geri yükleme rehberi (RESTORE.txt) oluşturulur.\n\n"
            "Full Account Backup işlemini başlatmak istiyor musunuz?"
        ),
        "backup_error_title": "Yedekleme Hatası",
        "close_running_title": "Yedekleme Devam Ediyor",
        "close_running_body": "Aktif yedekleme işlemi devam ediyor. Durdurup çıkmak istiyor musunuz?",
        # Server Dialog
        "srv_dlg_title_edit": "WHM Sunucu Ayarları",
        "srv_dlg_title_add": "Yeni WHM Sunucusu Ekle",
        "srv_whm_group": "WHM API Bağlantısı (HTTPS + Zorunlu TLS Doğrulaması)",
        "srv_name": "Sunucu Adı:",
        "srv_name_ph": "Örn: Üretim WHM - 01",
        "srv_host": "Sunucu Adresi:",
        "srv_host_ph": "Örn: whm.example.com",
        "srv_ports": "HTTPS Portları:",
        "srv_user": "WHM Kullanıcı Adı:",
        "srv_user_ph": "root veya reseller kullanıcı adı",
        "srv_token": "WHM API Token:",
        "srv_token_ph_edit": "Mevcut tokenı korumak için boş bırakın",
        "srv_token_ph_new": "WHM Manage API Tokens üzerinden alınan token",
        "srv_transport": "Aktarım Yöntemi:",
        "srv_transport_api": "WHM API + cPanel SSO (Root & Reseller)",
        "srv_transport_auto": "Otomatik (SSH yetkiliyse SSH, yoksa API)",
        "srv_transport_ssh": "Yetkili SSH + WHM API (Düşük sunucu yükü)",
        "srv_ca": "Özel CA Bundle:",
        "srv_ca_ph": "İsteğe bağlı: Güvenilen özel CA PEM dosyası (TLS kapatılamaz)",
        "srv_browse": "Seç...",
        "srv_ssh_group": "İsteğe Bağlı Yetkili SSH Bağlantısı",
        "srv_ssh_enable": "Yetkili SSH bağlantısını etkinleştir (Sadece root/yetkili SSH mevcutsa)",
        "srv_ssh_host": "SSH Host:",
        "srv_ssh_host_ph": "Boş bırakılırsa WHM sunucu adresi kullanılır",
        "srv_ssh_port": "SSH Port:",
        "srv_ssh_user": "SSH Kullanıcısı:",
        "srv_ssh_user_ph": "Boş bırakılırsa WHM kullanıcı adı kullanılır",
        "srv_ssh_key": "Özel Anahtar:",
        "srv_ssh_key_ph": "Örn: ~/.ssh/id_ed25519",
        "srv_ssh_use_pass": "Anahtar yerine SSH parolası kullan",
        "srv_ssh_secret": "Parola / Passphrase:",
        "srv_ssh_secret_ph": "Anahtar parolası (passphrase) veya SSH parolası (Keyring'de saklanır)",
        "srv_ssh_hostkey_lbl": "Host Key Güvenliği:",
        "srv_ssh_hostkey_btn": "SSH Parmak İzini Al ve Güven...",
        "srv_test_ph": "Bağlantı testi ve yetki (Root/Reseller ACL) sonuçları burada görünür...",
        "srv_cancel": "Vazgeç",
        "srv_save": "Kaydet",
        "srv_testing_msg": "WHM HTTPS bağlantısı ve hesap yetkileri test ediliyor...",
        "srv_validation_err": "Doğrulama Hatası",
        "srv_missing_info": "Eksik veya Hatalı Bilgi",
        "srv_ssh_fp_fail": "SSH Parmak İzi Alınamadı",
        "srv_ssh_fp_title": "SSH Sunucu Parmak İzini Onayla",
        "srv_ssh_fp_body": "Sunucu: {host}:{port}\nParmak İzi:\n{fp}\n\nBu parmak izi yetkili sunucunuza aitse onaylayıp güvenilen anahtarlara (known_hosts) kaydedin.",
        "srv_test_ok_header": "BAĞLANTI BAŞARILI (TLS Doğrulandı)",
        "srv_test_ok_server": "Sunucu: {hostname} | WHM Sürümü: {version}",
        "srv_test_ok_role": "Tespit Edilen Yetki Seviyesi: {role} ({username}) | Aktif ACL: {acl_count}",
        "srv_test_missing_hdr": "EKSİK ZORUNLU ACL YETKİLERİ:",
        "srv_test_missing_note": "Not: WHM > Manage API Tokens ekranından bu tokenı düzenleyip eksik yetkileri işaretleyebilirsiniz.",
        "srv_test_all_ok": "Tüm gerekli WHM/cPanel yedekleme yetkileri mevcut (list-accts, cpanel-api, create-user-session).",
        "srv_test_warn": "Uyarı: {warn}",
        "srv_test_fail_header": "BAĞLANTI BAŞARISIZ:\n{err}",
        # History dialog
        "hist_title": "Yedekleme Geçmişi (SQLite)",
        "hist_search": "Ara:",
        "hist_search_ph": "Domain, kullanıcı, WHM sürümü, durum veya hata ara...",
        "hist_refresh": "Yenile",
        "hist_open_folder": "Seçili Yedek Klasörünü Aç",
        "hist_col_date": "Tarih",
        "hist_col_server": "Sunucu",
        "hist_col_whm_version": "WHM / cPanel",
        "hist_col_domain": "Domain",
        "hist_col_user": "Kullanıcı",
        "hist_col_scope": "Kapsam",
        "hist_col_status": "Durum",
        "hist_col_size": "Boyut",
        "hist_col_db": "DB",
        "hist_col_detail": "Süre / Detay",
        "hist_count": "Toplam {count} kayıt gösteriliyor.",
        "hist_close": "Kapat",
        "hist_folder_missing_title": "Klasör Bulunamadı",
        "hist_folder_missing_body": "Seçili kayda ait yedek klasörü diskte bulunamadı.",
        # Status translations
        "status_IDLE": "Hazır",
        "status_QUEUED": "Sırada",
        "status_RUNNING": "Yedekleniyor",
        "status_VERIFYING": "Doğrulanıyor",
        "status_CLEANING": "Temizleniyor",
        "status_COMPLETED": "Tamamlandı",
        "status_FAILED": "Başarısız",
        "status_CANCELLED": "İptal Edildi",
    },
    "en": {
        # Main window - Server bar
        "whm_server": "WHM Server:",
        "add_server": "Add Server",
        "edit": "Edit",
        "delete": "Delete",
        "test_connection": "Test Connection",
        "history": "History",
        "language": "Lang:",
        "badge_disconnected": "Disconnected",
        "badge_no_server": "No Server",
        "badge_selected_unrefreshed": "Selected ({role}) — Not Loaded",
        "badge_testing": "Testing...",
        "badge_connected": "Connected: {role} (WHM {version})",
        "badge_missing_privs": "Missing ACLs ({role})",
        "badge_limited_privs": "Limited ACLs: {role}",
        "badge_conn_error": "Connection Error",
        "badge_fetching": "Loading sites...",
        "role_unknown": "Unknown",
        # KPIs
        "kpi_total": "TOTAL SITES",
        "kpi_selected": "SELECTED",
        "kpi_completed": "COMPLETED",
        "kpi_failed": "FAILED",
        "kpi_downloaded": "DOWNLOADED",
        "kpi_speed": "SPEED",
        "kpi_eta": "ETA",
        # Controls bar
        "target_dir": "Backup Destination:",
        "choose_folder": "Browse...",
        "open_backup_dir": "Open Backup Folder",
        "backup_mode": "Backup Mode:",
        "mode_website": "Website Backup (public_html + SQL)",
        "mode_full_account": "Full Account Backup (.tar.gz — Entire Account)",
        "mode_full_warn_banner": (
            "⚠ Full cPanel Account Backup: Includes email accounts/messages, FTP, DNS, SSL, logs, and all home directory "
            "files (sensitive account data). Always runs strictly sequentially (1 account at a time)."
        ),
        "scope": "Scope:",
        "scope_public_html": "public_html",
        "scope_sql": "SQL Databases",
        "scope_compress_sql": ".sql.gz",
        "scope_compress_sql_tip": "Optional: Gzip-compress verified SQL dumps (.sql.gz). Disabled by default.",
        "concurrency": "Concurrency:",
        "concurrency_tip": "Number of simultaneous site backups (Default: 1). Recommended 1–2 to protect server resources and firewalls.",
        "concurrency_locked_full_tip": "Full Account Backup always runs strictly sequentially (1) to protect server I/O and disk space.",
        "delay": "Delay:",
        "delay_suffix": " s",
        "delay_tip": "Cool-down delay between site starts (Default: 2 s). Recommended 2–5 s to stay gentle on CSF/Imunify360/cPHulk.",
        "refresh_sites": "Refresh Sites",
        "select_all": "Select All",
        "clear_selection": "Clear Selection",
        "backup_selected": "Backup Selected",
        "backup_all": "Backup All Sites",
        "retry_failed": "Retry Failed",
        "stop_backup": "Stop",
        # Overall progress
        "overall_progress": "Overall Progress:",
        "waiting": "Idle",
        "progress_summary": "{completed} completed, {failed} failed / {total} sites",
        "stopping_cleanup": "Stopping, cleaning up temporary files...",
        "batch_summary": "Finished: {completed} completed, {failed} failed",
        "batch_summary_cancelled": ", {cancelled} cancelled",
        # Search & filter
        "search_placeholder": "Search domain or cPanel username...",
        "filter_all": "Filter: All",
        "filter_selected": "Filter: Selected",
        "filter_active": "Filter: Active Accounts",
        "filter_suspended": "Filter: Suspended Accounts",
        "filter_completed": "Filter: Completed",
        "filter_failed": "Filter: Failed",
        "visible_sites": "{visible} / {total} sites",
        # Table columns
        "col_domain": "Domain",
        "col_user": "cPanel User",
        "col_disk": "Disk Usage",
        "col_dbs": "Databases",
        "col_last": "Last Backup",
        "col_status": "Backup Status",
        "col_progress": "Progress",
        "suspended_tag": "{domain} (Suspended)",
        "never": "Never",
        "disk_tooltip": "Used: {used} / Limit: {limit}",
        "dbs_tooltip": "Databases:\n{dbs}",
        "dbs_error_tooltip": "Unavailable: {err}",
        "empty_table_no_server": "No WHM server connected. Click 'Add Server' above to configure a server.",
        "empty_table_not_loaded": "Server selected, but sites are not loaded yet. Click 'Refresh Sites' to list accounts.",
        "empty_table_no_match": "No sites match the current search or filter.",
        # Logs & status bar
        "live_logs": "Live Operation Logs",
        "clear_logs": "Clear Logs",
        "status_ready": "Ready — Add or select a WHM server to begin.",
        "status_testing": "Testing connection to {host}:{port}...",
        "status_connected": "Connected: {hostname} ({role})",
        "status_conn_failed": "Connection failed.",
        "status_sites_listed": "Loaded {count} accessible sites ({hostname}).",
        "status_sites_failed": "Failed to load sites.",
        # Scope labels
        "scope_both": "public_html + SQL",
        "scope_both_gz": "public_html + SQL (.sql.gz)",
        "scope_pub_only": "public_html only",
        "scope_sql_only": "SQL only",
        "scope_sql_gz_only": "SQL (.sql.gz) only",
        "scope_full_account": "Full Account Backup (.tar.gz)",
        "scope_none": "None",
        # Dialogs & confirmations
        "confirm_delete_title": "Delete Server",
        "confirm_delete_body": "Delete server profile '{name}' ({host}) and its saved API token?\n(Local backup files and SQLite history will be kept.)",
        "keyring_error": "Credential Store Error",
        "keyring_warning": "Keyring Warning",
        "token_not_found": "Token Not Found",
        "token_error": "Token Error",
        "conn_ok_title": "Connection Successful",
        "conn_ok_body": "Server: {hostname}\nRole: {role} ({username}) | Active ACLs: {acl_count}\nWHM: {version}\nTLS: Verified",
        "conn_warn_title": "WHM Privilege Warning",
        "conn_warn_body": "Connected ({role} - WHM {version}, Active ACLs: {acl_count}), but required ACL privileges are missing:\n\n• {missing}",
        "conn_fail_title": "Connection Failed",
        "no_server_title": "No Server Selected",
        "no_server_body": "Please add a WHM server first using 'Add Server'.",
        "sites_fail_title": "Failed to Load Sites",
        "choose_dir_title": "Select Backup Destination Folder",
        "no_site_selected_title": "No Site Selected",
        "no_site_selected_body": "Please select at least one site to back up.",
        "no_sites_title": "No Sites Loaded",
        "no_sites_body": "Click 'Refresh Sites' first to list accessible accounts.",
        "no_failed_title": "No Failed Sites",
        "no_failed_body": "There are no failed backups to retry.",
        "no_active_server_title": "No Server",
        "no_active_server_body": "No active WHM server selected.",
        "no_scope_title": "No Scope Selected",
        "no_scope_body": "Select at least one backup scope (public_html and/or SQL Databases).",
        "insufficient_privs_title": "Insufficient Privileges",
        "insufficient_privs_body": "This WHM token is missing required ACL privileges:\n\n• {missing}\n\nEnable these ACLs in WHM Manage API Tokens or use an authorized account.",
        "cred_error_title": "Credential Error",
        "confirm_backup_title": "Confirm Bulk Backup",
        "confirm_backup_body": (
            "Server: {name} ({host})\n"
            "Mode: Website Backup (public_html / SQL)\n"
            "Sites to Back Up: {count}\n"
            "Scope: {scope}\n"
            "Concurrency: {concurrency} | Inter-site Delay: {delay} s\n"
            "Destination: {target_dir}\n\n"
            "Original site files and databases will NOT be modified or deleted.\n"
            "Start the backup now?"
        ),
        "confirm_full_backup_title": "Confirm Full cPanel Account Backup",
        "confirm_full_backup_body": (
            "Server: {name} ({host})\n"
            "Mode: Full cPanel Account Backup (.tar.gz)\n"
            "Accounts to Back Up: {count}\n"
            "Execution: Strictly Sequential (Concurrency: 1) | Inter-account Delay: {delay} s\n"
            "Destination: {target_dir}\n\n"
            "SENSITIVE DATA WARNING:\n"
            "• This mode includes email accounts/messages, FTP accounts, DNS zones, "
            "SSL certificates/private keys, and all home directory files.\n"
            "• User quota and local disk space are always checked before starting; server partition free space (getdiskusage) is checked when WHM permissions permit (a warning is logged if restricted on reseller accounts).\n"
            "• The temporary remote .tar.gz archive is deleted ONLY after successful download and verification.\n"
            "• No automatic restore is performed; a safe restore guide (RESTORE.txt) is generated.\n\n"
            "Start the Full Account Backup now?"
        ),
        "backup_error_title": "Backup Error",
        "close_running_title": "Backup In Progress",
        "close_running_body": "A backup batch is currently running. Stop it and exit?",
        # Server Dialog
        "srv_dlg_title_edit": "WHM Server Settings",
        "srv_dlg_title_add": "Add WHM Server",
        "srv_whm_group": "WHM API Connection (HTTPS + Enforced TLS Verification)",
        "srv_name": "Server Name:",
        "srv_name_ph": "e.g. Production WHM - 01",
        "srv_host": "Hostname / IP:",
        "srv_host_ph": "e.g. whm.example.com",
        "srv_ports": "HTTPS Ports:",
        "srv_user": "WHM Username:",
        "srv_user_ph": "root or reseller username",
        "srv_token": "WHM API Token:",
        "srv_token_ph_edit": "Leave blank to keep existing token",
        "srv_token_ph_new": "Token generated in WHM Manage API Tokens",
        "srv_transport": "Transport Mode:",
        "srv_transport_api": "WHM API + cPanel SSO (Root & Reseller)",
        "srv_transport_auto": "Auto (Use SSH if authorized, fallback to API)",
        "srv_transport_ssh": "Authorized SSH + WHM API (Low server load)",
        "srv_ca": "Custom CA Bundle:",
        "srv_ca_ph": "Optional trusted CA PEM file (TLS verification cannot be disabled)",
        "srv_browse": "Browse...",
        "srv_ssh_group": "Optional Authorized SSH Connection",
        "srv_ssh_enable": "Enable authorized SSH transport (only if root/authorized SSH is available)",
        "srv_ssh_host": "SSH Host:",
        "srv_ssh_host_ph": "Defaults to WHM hostname if blank",
        "srv_ssh_port": "SSH Port:",
        "srv_ssh_user": "SSH Username:",
        "srv_ssh_user_ph": "Defaults to WHM username if blank",
        "srv_ssh_key": "Private Key:",
        "srv_ssh_key_ph": "e.g. ~/.ssh/id_ed25519",
        "srv_ssh_use_pass": "Use SSH password instead of private key",
        "srv_ssh_secret": "Password / Passphrase:",
        "srv_ssh_secret_ph": "Key passphrase or SSH password (stored in OS keyring)",
        "srv_ssh_hostkey_lbl": "Host Key Trust:",
        "srv_ssh_hostkey_btn": "Fetch & Trust SSH Host Key...",
        "srv_test_ph": "Connection test and privilege (Root/Reseller ACL) results appear here...",
        "srv_cancel": "Cancel",
        "srv_save": "Save",
        "srv_testing_msg": "Testing WHM HTTPS connection and account privileges...",
        "srv_validation_err": "Validation Error",
        "srv_missing_info": "Invalid or Missing Information",
        "srv_ssh_fp_fail": "Failed to Fetch SSH Fingerprint",
        "srv_ssh_fp_title": "Verify SSH Server Fingerprint",
        "srv_ssh_fp_body": "Server: {host}:{port}\nFingerprint:\n{fp}\n\nApprove and save to known_hosts only if this fingerprint matches your authorized server.",
        "srv_test_ok_header": "CONNECTION SUCCESSFUL (TLS Verified)",
        "srv_test_ok_server": "Server: {hostname} | WHM Version: {version}",
        "srv_test_ok_role": "Detected Role: {role} ({username}) | Active ACLs: {acl_count}",
        "srv_test_missing_hdr": "MISSING REQUIRED ACL PRIVILEGES:",
        "srv_test_missing_note": "Note: Edit this token in WHM > Manage API Tokens and enable the missing ACLs.",
        "srv_test_all_ok": "All required WHM/cPanel backup privileges are enabled (list-accts, cpanel-api, create-user-session).",
        "srv_test_warn": "Warning: {warn}",
        "srv_test_fail_header": "CONNECTION FAILED:\n{err}",
        # History dialog
        "hist_title": "Backup History (SQLite)",
        "hist_search": "Search:",
        "hist_search_ph": "Search domain, user, WHM version, status, or error...",
        "hist_refresh": "Refresh",
        "hist_open_folder": "Open Selected Backup Folder",
        "hist_col_date": "Date",
        "hist_col_server": "Server",
        "hist_col_whm_version": "WHM / cPanel",
        "hist_col_domain": "Domain",
        "hist_col_user": "User",
        "hist_col_scope": "Scope",
        "hist_col_status": "Status",
        "hist_col_size": "Size",
        "hist_col_db": "DBs",
        "hist_col_detail": "Duration / Details",
        "hist_count": "Showing {count} records.",
        "hist_close": "Close",
        "hist_folder_missing_title": "Folder Not Found",
        "hist_folder_missing_body": "The backup folder for this record no longer exists on disk.",
        # Status translations
        "status_IDLE": "Ready",
        "status_QUEUED": "Queued",
        "status_RUNNING": "Backing Up",
        "status_VERIFYING": "Verifying",
        "status_CLEANING": "Cleaning Up",
        "status_COMPLETED": "Completed",
        "status_FAILED": "Failed",
        "status_CANCELLED": "Cancelled",
    },
}


def get_language() -> str:
    with _LOCK:
        return _CURRENT_LANG


def set_language(lang: str) -> str:
    global _CURRENT_LANG
    normalized = (lang or DEFAULT_LANGUAGE).strip().lower()
    if normalized not in SUPPORTED_LANGUAGES:
        normalized = DEFAULT_LANGUAGE
    with _LOCK:
        _CURRENT_LANG = normalized
    return normalized


def tr(key: str, lang: str | None = None, **kwargs: Any) -> str:
    """Translate a key into the active (or specified) language."""
    active = lang if (lang in SUPPORTED_LANGUAGES) else get_language()
    table = TRANSLATIONS.get(active, TRANSLATIONS[DEFAULT_LANGUAGE])
    template = table.get(key) or TRANSLATIONS["en"].get(key) or key
    if kwargs:
        try:
            return template.format(**kwargs)
        except Exception:
            return template
    return template


def translate_status(status: BackupStatus | str, lang: str | None = None) -> str:
    """Return localized display label for a BackupStatus enum or stored value."""
    if isinstance(status, BackupStatus):
        return tr(f"status_{status.name}", lang=lang)
    for member in BackupStatus:
        if member.value == status or member.name == status:
            return tr(f"status_{member.name}", lang=lang)
    return str(status)


def translate_scope(scope: BackupScope, lang: str | None = None) -> str:
    """Return localized display label for a BackupScope."""
    if scope.mode == BackupMode.FULL_ACCOUNT:
        return tr("scope_full_account", lang=lang)
    if scope.include_public_html and scope.include_databases:
        return tr("scope_both_gz" if scope.compress_sql else "scope_both", lang=lang)
    if scope.include_public_html:
        return tr("scope_pub_only", lang=lang)
    if scope.include_databases:
        return tr("scope_sql_gz_only" if scope.compress_sql else "scope_sql_only", lang=lang)
    return tr("scope_none", lang=lang)
