"""Official WHM API 1 client with strict TLS verification and cPanel UAPI/API2 proxy.

Verified against official cPanel & WHM API documentation:
- Auth header: `Authorization: whm <username>:<api_token>` over HTTPS (port 2087)
- WHM API 1:
  * `myprivs` (basic-whm-functions) - auto-detect Root (`all=1`) vs Reseller ACLs
  * `version` & `gethostname` (basic-system-info)
  * `getdiskusage` (basic-system-info) - server drive partition free space check
  * `listaccts` (list-accts) - list ONLY accounts accessible to authenticated user
  * `list_mysql_databases_and_users` (mysql-info) - optional fallback DB listing
  * `cpanel` (cpanel-api) - execute UAPI (`apiversion=3`) & cPanel API 2 (`apiversion=2`)
  * `create_user_session` (create-user-session) - generate SSO session for downloads
- cPanel UAPI (via WHM `cpanel` with `cpanel_jsonapi_apiversion=3`):
  * `Mysql::list_databases`
  * `Fileman::list_files`
  * `Fileman::get_file_information`
  * `Fileman::trash_file`
  * `Trash::remove`
  * `Features::has_feature` (check `backup` feature access for optional Full Account Backup)
  * `Quota::get_quota_info` / `Quota::get_local_quota_info` (user quota check)
  * `Backup::fullbackup_to_homedir` (optional Full cPanel Account Backup — Root & Reseller)
  * `Backup::list_backups` (poll full backup completion status)
- cPanel API 2 (via WHM `cpanel` with `cpanel_jsonapi_apiversion=2`, officially documented
  as having no UAPI equivalent or legacy fallback):
  * `Fileman::fileop` (`op=compress`, `op=unlink`)
  * `Backups::listfullbackups` (fallback if `Backup::list_backups` unavailable)
"""

from __future__ import annotations

import logging
import ssl
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlparse

import certifi
import httpx

from app.api.errors import (
    ValidationError,
    WHMAuthenticationError,
    WHMConnectionError,
    WHMError,
    WHMPermissionError,
    WHMTLSVerificationError,
)
from app.config import DEFAULT_COMPRESS_TIMEOUT, DEFAULT_HTTP_TIMEOUT, UNKNOWN_WHM_VERSION
from app.models import PrivilegeInfo, ServerConfig, SiteInfo
from app.security.logging_utils import redact_secrets, register_secret_for_redaction
from app.security.validators import (
    normalize_and_validate_host,
    normalize_whm_version,
    parse_disk_usage_mb,
    validate_cpanel_username,
    validate_database_name,
    validate_domain_name,
    validate_full_backup_filename,
    validate_port,
    validate_temp_archive_filename,
    validate_whm_username,
)

logger = logging.getLogger("whm_backup.whm_api")

COMPLETED_BACKUP_STATUSES = frozenset({"complete", "completed", "done", "success", "finished"})
IN_PROGRESS_BACKUP_STATUSES = frozenset(
    {"pending", "inprogress", "in_progress", "running", "active", "queued", "preparing"}
)
FAILED_BACKUP_STATUSES = frozenset({"failed", "error", "aborted", "cancelled", "canceled", "timeout"})
ALL_KNOWN_BACKUP_STATUSES = COMPLETED_BACKUP_STATUSES | IN_PROGRESS_BACKUP_STATUSES | FAILED_BACKUP_STATUSES


def build_strict_ssl_context(ca_bundle_path: str = "") -> ssl.SSLContext:
    """Create a strict TLS SSLContext (certificate verification is NEVER disabled)."""
    cafile = ca_bundle_path.strip() if ca_bundle_path else certifi.where()
    if ca_bundle_path and not Path(cafile).is_file():
        raise WHMTLSVerificationError(f"Özel CA sertifika dosyası bulunamadı: {cafile}")
    ctx = ssl.create_default_context(cafile=cafile)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    if hasattr(ssl, "TLSVersion"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _is_truthy_flag(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return int(value) == 1
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes")
    return False


class WHMClient:
    """Thread-safe WHM API 1 client enforcing HTTPS + TLS verification."""

    def __init__(
        self,
        server: ServerConfig,
        api_token: str,
        timeout: float = DEFAULT_HTTP_TIMEOUT,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.host = normalize_and_validate_host(server.host)
        self.port = validate_port(server.whm_port, "WHM Portu")
        self.cpanel_port = validate_port(server.cpanel_port, "cPanel Portu")
        self.username = validate_whm_username(server.username)
        self.ca_bundle_path = (server.ca_bundle_path or "").strip()
        self.api_token = (api_token or "").strip()
        if not self.api_token:
            raise WHMAuthenticationError("WHM API token boş olamaz.")

        register_secret_for_redaction(self.api_token)
        self.base_url = f"https://{self.host}:{self.port}"
        self.ssl_context = build_strict_ssl_context(self.ca_bundle_path)
        self._timeout = timeout
        self._transport = transport

        headers = {
            "Authorization": f"whm {self.username}:{self.api_token}",
            "Accept": "application/json",
            "User-Agent": "HostArk/1.0",
        }
        client_kwargs: dict[str, Any] = {
            "base_url": self.base_url,
            "headers": headers,
            "timeout": httpx.Timeout(timeout, connect=20.0),
            "follow_redirects": False,
        }
        if transport is not None:
            client_kwargs["transport"] = transport
        else:
            client_kwargs["verify"] = self.ssl_context

        self._client = httpx.Client(**client_kwargs)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> WHMClient:
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Low-level WHM API 1 invocation
    # ------------------------------------------------------------------
    def _classify_http_error(self, exc: Exception, endpoint: str) -> WHMError:
        msg = redact_secrets(str(exc))
        lower = msg.lower()
        if isinstance(exc, ssl.SSLCertVerificationError) or "certificate_verify_failed" in lower or "ssl" in lower:
            return WHMTLSVerificationError(
                f"SSL/TLS sertifika doğrulaması başarısız ({self.host}:{self.port}). "
                f"Sertifika doğrulaması güvenlik nedeniyle devre dışı bırakılamaz. "
                f"Geçerli bir TLS sertifikası kullanın veya güvenilen CA dosyasını belirtin. Detay: {msg}"
            )
        if isinstance(exc, httpx.TimeoutException):
            return WHMConnectionError(f"WHM API isteği zaman aşımına uğradı ({endpoint}): {msg}")
        if isinstance(exc, httpx.HTTPError):
            return WHMConnectionError(f"WHM sunucusuna bağlanılamadı ({self.host}:{self.port}): {msg}")
        return WHMError(f"Beklenmeyen WHM API hatası ({endpoint}): {msg}")

    def call_whm(
        self,
        function: str,
        params: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        """Execute a WHM API 1 JSON function (`GET /json-api/<function>?api.version=1`)."""
        query: dict[str, Any] = {"api.version": "1"}
        if params:
            query.update(params)

        endpoint = f"/json-api/{function}"
        try:
            response = self._client.get(endpoint, params=query, timeout=timeout or self._timeout)
        except Exception as exc:
            raise self._classify_http_error(exc, function) from exc

        if response.status_code in (401, 403):
            detail = self._extract_error_reason(response)
            if response.status_code == 401 or "invalid" in detail.lower() or "token" in detail.lower():
                raise WHMAuthenticationError(
                    f"WHM kimlik doğrulaması başarısız (HTTP {response.status_code}): {detail}"
                )
            raise WHMPermissionError(
                f"WHM erişim yetkisi reddedildi (HTTP 403) [{function}]: {detail}"
            )

        if response.status_code >= 400:
            detail = self._extract_error_reason(response)
            raise WHMError(f"WHM API HTTP {response.status_code} hatası [{function}]: {detail}")

        try:
            payload = response.json()
        except ValueError as exc:
            raise WHMError(
                f"WHM sunucusundan geçersiz JSON yanıtı alındı [{function}] "
                f"(HTTP {response.status_code}, Content-Type: {response.headers.get('content-type', '')})."
            ) from exc

        # WHM API 1 error envelope (`metadata.result == 0`) or legacy `cpanelresult`
        metadata = payload.get("metadata")
        if isinstance(metadata, dict):
            result_flag = metadata.get("result")
            if result_flag is not None and not _is_truthy_flag(result_flag):
                reason = redact_secrets(str(metadata.get("reason") or "Bilinmeyen WHM API hatası"))
                self._raise_for_reason(function, reason)
        elif "status" in payload and not _is_truthy_flag(payload.get("status")):
            reason = redact_secrets(str(payload.get("statusmsg") or payload.get("error") or "Bilinmeyen hata"))
            self._raise_for_reason(function, reason)

        return payload

    @staticmethod
    def _extract_error_reason(response: httpx.Response) -> str:
        try:
            data = response.json()
            if isinstance(data, dict):
                meta = data.get("metadata")
                if isinstance(meta, dict) and meta.get("reason"):
                    return redact_secrets(str(meta["reason"]))
                if data.get("error"):
                    return redact_secrets(str(data["error"]))
                if data.get("cpanelresult", {}).get("error"):
                    return redact_secrets(str(data["cpanelresult"]["error"]))
        except Exception:
            pass
        snippet = response.text[:250].strip()
        return redact_secrets(snippet) or f"HTTP {response.status_code}"

    @staticmethod
    def _raise_for_reason(function: str, reason: str) -> None:
        low = reason.lower()
        if any(k in low for k in ("access denied", "permission", "acl", "privilege", "not permitted", "forbidden")):
            raise WHMPermissionError(f"Yetki yetersiz [{function}]: {reason}")
        if any(k in low for k in ("invalid token", "expired", "authentication", "login failed", "unauthorized")):
            raise WHMAuthenticationError(f"Kimlik doğrulama hatası [{function}]: {reason}")
        raise WHMError(f"WHM API hatası [{function}]: {reason}")

    # ------------------------------------------------------------------
    # Privilege & Connection Detection
    # ------------------------------------------------------------------
    @staticmethod
    def _extract_privileges_map(priv_resp: dict[str, Any]) -> dict[str, bool]:
        """Parse WHM API 1 `myprivs` across official OpenAPI and legacy JSON shapes.

        Official WHM API 1 OpenAPI response (including WHM 134):
        `{"data": {"privileges": [{"all": 0, "list-accts": 1, "cpanel-api": 1, ...}]}}`
        """
        data_node = priv_resp.get("data")
        candidate: Any = None
        for key in ("privileges", "privs", "acls"):
            if isinstance(data_node, dict) and key in data_node:
                candidate = data_node.get(key)
                break
            if key in priv_resp:
                candidate = priv_resp.get(key)
                break
        if candidate is None and isinstance(data_node, dict):
            candidate = data_node

        merged: dict[str, bool] = {}
        if isinstance(candidate, dict):
            for k, v in candidate.items():
                if k in ("privileges", "privs", "acls"):
                    continue
                merged[str(k)] = _is_truthy_flag(v)
        elif isinstance(candidate, list):
            for entry in candidate:
                if isinstance(entry, dict):
                    if ("privilege" in entry or "name" in entry) and ("value" in entry or "enabled" in entry):
                        pname = str(entry.get("privilege") or entry.get("name") or "").strip()
                        pval = entry.get("value") if "value" in entry else entry.get("enabled")
                        if pname:
                            merged[pname] = merged.get(pname, False) or _is_truthy_flag(pval)
                    else:
                        for k, v in entry.items():
                            merged[str(k)] = merged.get(str(k), False) or _is_truthy_flag(v)
                elif isinstance(entry, str) and entry.strip():
                    merged[entry.strip()] = True
        return merged

    def get_whm_version(self) -> str:
        """Auto-detect the WHM/cPanel version via WHM API 1 `version`; return `Unknown` on any failure."""
        try:
            ver_resp = self.call_whm("version")
            raw_ver: Any = None
            if isinstance(ver_resp, dict):
                data_node = ver_resp.get("data")
                if isinstance(data_node, dict) and "version" in data_node:
                    raw_ver = data_node.get("version")
                elif "version" in ver_resp:
                    raw_ver = ver_resp.get("version")
            return normalize_whm_version(raw_ver)
        except Exception as exc:
            logger.warning(
                "WHM/cPanel sürüm tespiti başarısız oldu (%s): %s",
                self.host,
                redact_secrets(str(exc)),
            )
            return UNKNOWN_WHM_VERSION

    def get_privileges(self) -> PrivilegeInfo:
        """Detect Root vs Reseller role and check required WHM ACL privileges."""
        priv_resp = self.call_whm("myprivs")
        privs = self._extract_privileges_map(priv_resp)
        is_root = privs.get("all", False)
        role_label = "Root" if is_root else "Reseller"

        whm_version = self.get_whm_version()
        hostname = self.host
        try:
            host_resp = self.call_whm("gethostname")
            if isinstance(host_resp, dict):
                data_node = host_resp.get("data")
                if isinstance(data_node, dict) and data_node.get("hostname"):
                    hostname = str(data_node["hostname"])
                elif host_resp.get("hostname"):
                    hostname = str(host_resp["hostname"])
        except Exception as exc:
            logger.warning(
                "WHM hostname bilgisi alınamadı (%s): %s",
                self.host,
                redact_secrets(str(exc)),
            )

        missing_required: list[str] = []
        warnings: list[str] = []
        if not is_root:
            if not privs.get("list-accts", False):
                missing_required.append("list-accts (Hesapları Listeleme)")
            if not privs.get("cpanel-api", False):
                missing_required.append("cpanel-api (WHM üzerinden cPanel UAPI/API2 çağrısı)")
            if not privs.get("create-user-session", False):
                missing_required.append("create-user-session (Dosya/SQL indirme için geçici cPanel oturumu)")
            if not privs.get("mysql-info", False):
                warnings.append(
                    "mysql-info ACL yetkisi kapalı (UAPI Mysql::list_databases ile veritabanları listelenecek)."
                )

        return PrivilegeInfo(
            username=self.username,
            is_root=is_root,
            role_label=role_label,
            privileges=privs,
            whm_version=whm_version,
            hostname=hostname,
            missing_required_acls=missing_required,
            warnings=warnings,
        )

    # ------------------------------------------------------------------
    # Account & Site Discovery
    # ------------------------------------------------------------------
    def list_accounts(self) -> list[SiteInfo]:
        """List ONLY cPanel accounts accessible to the authenticated WHM user."""
        resp = self.call_whm("listaccts")
        raw_accts = resp.get("data", {}).get("acct", [])
        if not isinstance(raw_accts, list):
            return []

        sites: list[SiteInfo] = []
        for item in raw_accts:
            if not isinstance(item, dict):
                continue
            raw_domain = str(item.get("domain") or "").strip()
            raw_user = str(item.get("user") or "").strip()
            if not raw_domain or not raw_user:
                continue
            try:
                domain = validate_domain_name(raw_domain)
                user = validate_cpanel_username(raw_user)
            except Exception as exc:
                logger.warning("Güvenlik doğrulamasından geçmeyen hesap atlandı (%s / %s): %s", raw_domain, raw_user, exc)
                continue

            disk_used = str(item.get("diskused") or "0M")
            disk_limit = str(item.get("disklimit") or "unlimited")
            partition = str(item.get("partition") or "home").strip("/") or "home"
            sites.append(
                SiteInfo(
                    domain=domain,
                    username=user,
                    disk_used=disk_used,
                    disk_used_mb=parse_disk_usage_mb(disk_used),
                    disk_limit=disk_limit,
                    owner=str(item.get("owner") or ""),
                    partition=partition,
                    plan=str(item.get("plan") or ""),
                    suspended=_is_truthy_flag(item.get("suspended", 0)),
                )
            )
        return sites

    # ------------------------------------------------------------------
    # cPanel UAPI & API 2 via WHM API 1 `cpanel`
    # ------------------------------------------------------------------
    def run_uapi(
        self,
        cpuser: str,
        module: str,
        func: str,
        params: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        """Execute a cPanel UAPI function through WHM API 1 (`cpanel_jsonapi_apiversion=3`)."""
        safe_user = validate_cpanel_username(cpuser)
        query: dict[str, Any] = {
            "cpanel_jsonapi_user": safe_user,
            "cpanel_jsonapi_apiversion": "3",
            "cpanel_jsonapi_module": module,
            "cpanel_jsonapi_func": func,
        }
        if params:
            query.update(params)

        resp = self.call_whm("cpanel", params=query, timeout=timeout)
        result = resp.get("result")
        if not isinstance(result, dict):
            raise WHMError(f"Beklenmeyen UAPI yanıt formatı ({module}::{func}).")

        if not _is_truthy_flag(result.get("status", 0)):
            errors = result.get("errors") or []
            err_text = "; ".join(str(e) for e in errors) if isinstance(errors, list) else str(errors)
            reason = redact_secrets(err_text or "UAPI çağrısı başarısız oldu.")
            self._raise_for_reason(f"UAPI {module}::{func}", reason)

        return result

    def run_api2(
        self,
        cpuser: str,
        module: str,
        func: str,
        params: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        """Execute a cPanel API 2 function through WHM API 1 (`cpanel_jsonapi_apiversion=2`)."""
        safe_user = validate_cpanel_username(cpuser)
        query: dict[str, Any] = {
            "cpanel_jsonapi_user": safe_user,
            "cpanel_jsonapi_apiversion": "2",
            "cpanel_jsonapi_module": module,
            "cpanel_jsonapi_func": func,
        }
        if params:
            query.update(params)

        resp = self.call_whm("cpanel", params=query, timeout=timeout)
        cpanel_res = resp.get("cpanelresult")
        if not isinstance(cpanel_res, dict):
            raise WHMError(f"Beklenmeyen cPanel API 2 yanıt formatı ({module}::{func}).")

        event_ok = _is_truthy_flag(cpanel_res.get("event", {}).get("result", 1))
        top_error = cpanel_res.get("error")
        if not event_ok or top_error:
            reason = redact_secrets(str(top_error or cpanel_res.get("event", {}).get("reason") or "API 2 hatası"))
            self._raise_for_reason(f"API2 {module}::{func}", reason)

        return cpanel_res

    # ------------------------------------------------------------------
    # Verified High-Level Site Operations (Strictly Scoped)
    # ------------------------------------------------------------------
    def list_account_databases(self, cpuser: str) -> list[str]:
        """Return MySQL/MariaDB database names belonging to a specific cPanel account."""
        safe_user = validate_cpanel_username(cpuser)
        try:
            uapi_res = self.run_uapi(safe_user, "Mysql", "list_databases")
            rows = uapi_res.get("data") or []
            dbs: list[str] = []
            for row in rows:
                if isinstance(row, dict):
                    raw_name = str(row.get("database") or row.get("db") or "").strip()
                else:
                    raw_name = str(row).strip()
                if raw_name:
                    dbs.append(validate_database_name(raw_name))
            return sorted(set(dbs))
        except WHMPermissionError:
            # Fallback to WHM API 1 `list_mysql_databases_and_users` if mysql-info ACL exists
            resp = self.call_whm("list_mysql_databases_and_users", params={"user": safe_user})
            raw_dbs = resp.get("data", {}).get("mysql_databases") or {}
            if isinstance(raw_dbs, dict):
                return sorted({validate_database_name(k) for k in raw_dbs.keys() if k})
            if isinstance(raw_dbs, list):
                return sorted({validate_database_name(str(k)) for k in raw_dbs if k})
            return []

    def get_file_information(self, cpuser: str, path: str) -> dict[str, Any] | None:
        """Query UAPI `Fileman::get_file_information` for a path relative to user's home."""
        safe_user = validate_cpanel_username(cpuser)
        try:
            res = self.run_uapi(
                safe_user,
                "Fileman",
                "get_file_information",
                params={"path": path, "include_mime": "0", "include_hash": "0", "include_permissions": "0"},
            )
            data = res.get("data")
            return data if isinstance(data, dict) else None
        except WHMError:
            return None

    def list_public_html_entries(self, cpuser: str) -> list[dict[str, Any]]:
        """List entries in `public_html` (including hidden files) via UAPI `Fileman::list_files`."""
        safe_user = validate_cpanel_username(cpuser)
        res = self.run_uapi(
            safe_user,
            "Fileman",
            "list_files",
            params={
                "dir": "public_html",
                "show_hidden": "1",
                "include_mime": "0",
                "include_hash": "0",
                "include_permissions": "0",
                "check_for_leaf_directories": "0",
            },
        )
        data = res.get("data")
        return data if isinstance(data, list) else []

    def compress_public_html(self, cpuser: str, temp_archive_filename: str) -> str:
        """Compress ONLY `public_html` into a temporary ZIP in the account home directory.

        Uses cPanel API 2 `Fileman::fileop` (`op=compress`, `metadata=zip`), which is
        officially documented as having no UAPI equivalent.

        Returns:
            The absolute remote path to the newly created temporary ZIP file.
        """
        safe_user = validate_cpanel_username(cpuser)
        safe_archive = validate_temp_archive_filename(temp_archive_filename)

        res = self.run_api2(
            safe_user,
            "Fileman",
            "fileop",
            params={
                "op": "compress",
                "sourcefiles": "public_html",
                "destfiles": safe_archive,
                "metadata": "zip",
                "doubledecode": "1",
            },
            timeout=DEFAULT_COMPRESS_TIMEOUT,
        )
        data = res.get("data") or []
        if isinstance(data, list) and data:
            entry = data[0]
            if isinstance(entry, dict):
                if not _is_truthy_flag(entry.get("result", 1)):
                    err = redact_secrets(str(entry.get("err") or entry.get("output") or "Sıkıştırma başarısız."))
                    raise WHMError(f"public_html sıkıştırma hatası ({safe_user}): {err}")
                dest = str(entry.get("dest") or "").strip()
                if dest:
                    return dest

        # Fallback: query exact absolute path via UAPI Fileman::get_file_information
        info = self.get_file_information(safe_user, safe_archive)
        if info and info.get("fullpath"):
            return str(info["fullpath"])

        raise WHMError(f"Geçici arşiv oluşturulduğu doğrulanamadı: {safe_archive}")

    def delete_temp_archive(self, cpuser: str, temp_archive_filename: str) -> bool:
        """Permanently delete ONLY our temporary backup archive from the account home directory.

        Strict safety guard: rejects any filename not matching `whmbkp_tmp_*.zip`.
        Never touches `public_html` or any user files or user trash items.
        """
        safe_user = validate_cpanel_username(cpuser)
        safe_archive = validate_temp_archive_filename(temp_archive_filename)

        # Primary: Fileman::fileop op=unlink (permanent removal, bypasses .trash)
        try:
            res = self.run_api2(
                safe_user,
                "Fileman",
                "fileop",
                params={
                    "op": "unlink",
                    "sourcefiles": safe_archive,
                    "doubledecode": "1",
                },
            )
            data = res.get("data") or []
            if isinstance(data, list) and data and isinstance(data[0], dict):
                if _is_truthy_flag(data[0].get("result", 0)):
                    return True
        except WHMError as exc:
            logger.debug("Fileman::fileop unlink denemesi başarısız (%s/%s): %s", safe_user, safe_archive, exc)

        # Verify if already deleted
        if self.get_file_information(safe_user, safe_archive) is None:
            return True

        # Fallback: move ONLY our temp file to trash and permanently delete ONLY that exact item
        return self._delete_via_trash_if_unoccupied(safe_user, safe_archive, "Geçici arşiv")

    def _delete_via_trash_if_unoccupied(self, safe_user: str, safe_archive: str, label: str) -> bool:
        """Trash and permanently remove `safe_archive` ONLY if `.trash/<safe_archive>` was not pre-existing."""
        trash_rel = f".trash/{safe_archive}"
        if self.get_file_information(safe_user, trash_rel) is not None:
            logger.warning(
                "Çöp kutusunda aynı adda önceden mevcut bir dosya bulunduğundan %s için Trash::remove atlandı (%s/%s).",
                label.lower(),
                safe_user,
                safe_archive,
            )
            return False
        try:
            self.run_uapi(safe_user, "Fileman", "trash_file", params={"path": safe_archive})
            self.run_uapi(safe_user, "Trash", "remove", params={"path": trash_rel})
            return self.get_file_information(safe_user, safe_archive) is None
        except WHMError as exc:
            logger.warning("%s temizlenemedi (%s/%s): %s", label, safe_user, safe_archive, exc)
            return False

    def create_user_session(self, cpuser: str, service: str = "cpaneld") -> tuple[str, str]:
        """Create a temporary cPanel Single Sign-On session via WHM API 1 `create_user_session`.

        Returns:
            (one_time_login_url, cp_security_token)
        """
        safe_user = validate_cpanel_username(cpuser)
        resp = self.call_whm(
            "create_user_session",
            params={"user": safe_user, "service": service},
        )
        data = resp.get("data") or {}
        url = str(data.get("url") or "").strip()
        sec_token = str(data.get("cp_security_token") or "").strip()
        if not url or not sec_token:
            raise WHMError(f"cPanel geçici oturumu oluşturulamadı ({safe_user}).")
        register_secret_for_redaction(sec_token)
        parsed = urlparse(url)
        if parsed.query:
            for key, values in parse_qs(parsed.query, keep_blank_values=False).items():
                if key.lower() in ("session", "token", "security_token", "cpsession"):
                    for raw_val in values:
                        val = raw_val.strip()
                        if not val:
                            continue
                        register_secret_for_redaction(val)
                        register_secret_for_redaction(unquote(val))
                        register_secret_for_redaction(quote(val, safe=""))
                        if ":" in val:
                            register_secret_for_redaction(val.split(":", 1)[1].strip())
        return url, sec_token

    # ------------------------------------------------------------------
    # Optional Full cPanel Account Backup Official API Operations
    # ------------------------------------------------------------------
    def check_account_feature(self, cpuser: str, feature: str) -> bool | None:
        """Check whether a cPanel feature (e.g. `backup`) is enabled via UAPI `Features::has_feature`.

        Returns True/False when definitively reported, or None if unavailable on the server.
        Propagates `WHMPermissionError` when WHM denies `cpanel-api` access.
        """
        safe_user = validate_cpanel_username(cpuser)
        try:
            res = self.run_uapi(safe_user, "Features", "has_feature", params={"name": feature})
        except WHMPermissionError:
            raise
        except WHMError as exc:
            logger.debug("Features::has_feature kontrolü kullanılamadı (%s/%s): %s", safe_user, feature, exc)
            return None

        data = res.get("data")
        if isinstance(data, dict):
            if feature in data:
                return _is_truthy_flag(data[feature])
            if "enabled" in data:
                return _is_truthy_flag(data["enabled"])
            if "has_feature" in data:
                return _is_truthy_flag(data["has_feature"])
            return None
        if data is None:
            return None
        return _is_truthy_flag(data)

    def get_account_quota_info(self, cpuser: str) -> dict[str, int | None]:
        """Query account disk usage and quota via UAPI `Quota::get_quota_info` / `get_local_quota_info`.

        Returns dict with keys: `bytes_used`, `byte_limit` (None if unlimited), `bytes_remaining` (None if unlimited).
        """
        safe_user = validate_cpanel_username(cpuser)
        data: dict[str, Any] | None = None
        for func in ("get_quota_info", "get_local_quota_info"):
            try:
                res = self.run_uapi(safe_user, "Quota", func)
                raw = res.get("data")
                if isinstance(raw, dict):
                    data = raw
                    break
            except WHMPermissionError:
                raise
            except WHMError as exc:
                logger.debug("Quota::%s kullanılamadı (%s): %s", func, safe_user, exc)

        if not data:
            return {"bytes_used": None, "byte_limit": None, "bytes_remaining": None}

        def _parse_int_or_none(val: Any) -> int | None:
            if val is None:
                return None
            if isinstance(val, bool):
                return None
            if isinstance(val, (int, float)):
                iv = int(val)
                return iv if iv >= 0 else None
            text = str(val).strip().lower()
            if not text or text in ("unlimited", "none", "n/a"):
                return None
            try:
                iv = int(float(text))
                return iv if iv >= 0 else None
            except ValueError:
                return None

        bytes_used = _parse_int_or_none(data.get("bytes_used"))
        if bytes_used is None:
            mb_used = _parse_int_or_none(data.get("megabytes_used"))
            if mb_used is not None:
                bytes_used = mb_used * 1024 * 1024

        byte_limit = _parse_int_or_none(data.get("byte_limit"))
        if byte_limit == 0:
            byte_limit = None
        if byte_limit is None:
            mb_limit = _parse_int_or_none(data.get("megabyte_limit"))
            if mb_limit and mb_limit > 0:
                byte_limit = mb_limit * 1024 * 1024

        bytes_remaining: int | None = None
        if byte_limit is not None and bytes_used is not None:
            bytes_remaining = max(0, byte_limit - bytes_used)

        return {
            "bytes_used": bytes_used,
            "byte_limit": byte_limit,
            "bytes_remaining": bytes_remaining,
        }

    def get_server_disk_usage(self) -> list[dict[str, Any]]:
        """Query server partition disk space via WHM API 1 `getdiskusage`.

        Per official WHM API 1 docs, `available`, `used`, and `total` are returned in KiB (1024-byte blocks).
        """
        resp = self.call_whm("getdiskusage")
        raw_parts = resp.get("data", {}).get("partition", [])
        if not isinstance(raw_parts, list):
            return []

        partitions: list[dict[str, Any]] = []
        for item in raw_parts:
            if not isinstance(item, dict):
                continue
            mount = str(item.get("mount") or "").strip()
            if not mount:
                continue
            try:
                avail_kib = int(float(item.get("available") or 0))
                used_kib = int(float(item.get("used") or 0))
                total_kib = int(float(item.get("total") or 0))
                pct = float(item.get("percentage") or 0.0)
            except (TypeError, ValueError):
                continue
            partitions.append(
                {
                    "mount": mount,
                    "filesystem": str(item.get("filesystem") or ""),
                    "available_bytes": max(0, avail_kib) * 1024,
                    "used_bytes": max(0, used_kib) * 1024,
                    "total_bytes": max(0, total_kib) * 1024,
                    "percentage": pct,
                }
            )
        return partitions

    @staticmethod
    def _normalize_full_backup_rows(raw_data: Any) -> list[dict[str, Any]]:
        """Normalize backup status entries without ever assuming an unrecognized status is complete."""
        rows: list[Any]
        if isinstance(raw_data, list):
            rows = raw_data
        elif isinstance(raw_data, dict):
            if any(k in raw_data for k in ("file", "backup", "filename")):
                rows = [raw_data]
            elif isinstance(raw_data.get("backups"), list):
                rows = raw_data["backups"]
            elif isinstance(raw_data.get("data"), list):
                rows = raw_data["data"]
            else:
                rows = []
        else:
            rows = []

        entries: list[dict[str, Any]] = []
        for row in rows:
            if isinstance(row, str):
                fname = row.strip()
                if fname:
                    entries.append(
                        {
                            "file": fname,
                            "status": "unknown",
                            "status_verified": False,
                            "time": 0,
                            "localtime": "",
                            "pid": "",
                        }
                    )
                continue
            if not isinstance(row, dict):
                continue
            fname = str(row.get("file") or row.get("backup") or row.get("filename") or "").strip()
            if not fname:
                continue
            raw_status = str(row.get("status") or row.get("state") or "").strip().lower()
            status_verified = raw_status in ALL_KNOWN_BACKUP_STATUSES
            status = raw_status if status_verified else (raw_status or "unknown")
            try:
                ts = int(row.get("time") or 0)
            except (TypeError, ValueError):
                ts = 0
            entries.append(
                {
                    "file": fname,
                    "status": status,
                    "status_verified": status_verified,
                    "time": ts,
                    "localtime": str(row.get("localtime") or ""),
                    "pid": str(row.get("pid") or "").strip(),
                }
            )
        return entries

    def list_full_backups(self, cpuser: str) -> list[dict[str, Any]]:
        """List full account backups with authoritative status from Backup::list_backups / BackupInfo / API2."""
        safe_user = validate_cpanel_username(cpuser)
        used_api2_fallback = False
        entries: list[dict[str, Any]] = []

        try:
            res = self.run_uapi(safe_user, "Backup", "list_backups")
            entries = self._normalize_full_backup_rows(res.get("data"))
        except (WHMAuthenticationError, WHMPermissionError):
            raise
        except WHMError:
            used_api2_fallback = True
            res2 = self.run_api2(safe_user, "Backups", "listfullbackups")
            entries = self._normalize_full_backup_rows(res2.get("data"))

        # If list_backups returned no rows or omitted authoritative status, query supplementary cPanel APIs
        if not entries or any(not e["status_verified"] for e in entries):
            by_file: dict[str, dict[str, Any]] = {e["file"]: e for e in entries}
            supp_calls: list[tuple[str, str, str]] = []
            if not used_api2_fallback:
                supp_calls.append(("api2", "Backups", "listfullbackups"))
            supp_calls.append(("uapi", "BackupInfo", "progress"))
            supp_calls.append(("uapi", "BackupInfo", "list"))

            for kind, mod, func in supp_calls:
                try:
                    supp_res = (
                        self.run_api2(safe_user, mod, func)
                        if kind == "api2"
                        else self.run_uapi(safe_user, mod, func)
                    )
                except (WHMAuthenticationError, WHMPermissionError):
                    raise
                except WHMError as exc:
                    logger.debug("Ek yedek durum API sorgusu atlandı (%s::%s, %s): %s", mod, func, safe_user, exc)
                    continue

                for supp in self._normalize_full_backup_rows(supp_res.get("data")):
                    fname = supp["file"]
                    if fname in by_file:
                        existing = by_file[fname]
                        if not existing["status_verified"] and supp["status_verified"]:
                            existing["status"] = supp["status"]
                            existing["status_verified"] = True
                        if not existing["pid"] and supp["pid"]:
                            existing["pid"] = supp["pid"]
                        if not existing["time"] and supp["time"]:
                            existing["time"] = supp["time"]
                        if not existing["localtime"] and supp["localtime"]:
                            existing["localtime"] = supp["localtime"]
                    else:
                        by_file[fname] = supp
                        entries.append(supp)
                if entries and all(e["status_verified"] for e in entries):
                    break

        return entries

    def list_homedir_full_backup_files(self, cpuser: str, *, strict: bool = False) -> set[str]:
        """List existing `backup-*_<user>.tar.gz` filenames in the account home directory."""
        safe_user = validate_cpanel_username(cpuser)
        found: set[str] = set()
        try:
            res = self.run_uapi(
                safe_user,
                "Fileman",
                "list_files",
                params={
                    "dir": "",
                    "show_hidden": "0",
                    "include_mime": "0",
                    "include_hash": "0",
                    "include_permissions": "0",
                    "check_for_leaf_directories": "0",
                },
            )
            rows = res.get("data") or []
            if isinstance(rows, list):
                for row in rows:
                    if not isinstance(row, dict):
                        continue
                    fname = str(row.get("file") or "").strip()
                    if not fname:
                        continue
                    try:
                        found.add(validate_full_backup_filename(fname, safe_user))
                    except ValidationError:
                        continue
        except WHMError as exc:
            if strict:
                raise
            logger.debug("Ana dizin yedek dosyaları listelenemedi (%s): %s", safe_user, exc)
        return found

    def start_full_account_backup(self, cpuser: str) -> dict[str, Any]:
        """Trigger official cPanel UAPI `Backup::fullbackup_to_homedir` for the given account.

        Works for both WHM Root and authorized Reseller accounts (requires `cpanel-api` ACL
        and the cPanel account's `backup` feature enabled).
        """
        safe_user = validate_cpanel_username(cpuser)
        res = self.run_uapi(
            safe_user,
            "Backup",
            "fullbackup_to_homedir",
            params={"homedir": "include"},
            timeout=120.0,
        )
        data = res.get("data")
        return data if isinstance(data, dict) else {}

    def delete_full_backup_archive(self, cpuser: str, archive_filename: str) -> bool:
        """Permanently delete ONLY an app-created full backup `.tar.gz` from the account home directory.

        Strict safety guard: rejects any filename not matching `backup-MM.DD.YYYY_HH-mm-ss_<cpuser>.tar.gz`.
        """
        safe_user = validate_cpanel_username(cpuser)
        safe_archive = validate_full_backup_filename(archive_filename, safe_user)

        try:
            res = self.run_api2(
                safe_user,
                "Fileman",
                "fileop",
                params={
                    "op": "unlink",
                    "sourcefiles": safe_archive,
                    "doubledecode": "1",
                },
            )
            data = res.get("data") or []
            if isinstance(data, list) and data and isinstance(data[0], dict):
                if _is_truthy_flag(data[0].get("result", 0)):
                    return True
        except WHMError as exc:
            logger.debug("Full backup unlink denemesi başarısız (%s/%s): %s", safe_user, safe_archive, exc)

        if self.get_file_information(safe_user, safe_archive) is None:
            return True

        return self._delete_via_trash_if_unoccupied(safe_user, safe_archive, "Tam yedek geçici arşivi")
