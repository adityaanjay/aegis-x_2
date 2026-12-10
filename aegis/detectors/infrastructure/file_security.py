"""File security detectors (category G): backup files, environment config,
source maps, development files, exposed logs, public storage, upload config
and metadata exposure."""
from __future__ import annotations

from ...core.models import FindingStatus, Severity
from ...core.registry import BaseDetector
from .._helpers import attach_evidence, build_finding


class ExposedConfigFilesDetector(BaseDetector):
    id = "file-exposed-config"
    name = "Exposed Configuration / Environment Files"
    category = "file-security"
    description = (
        "Configuration or environment files (.env, web.config, composer.json, "
        ".git/config) are retrievable without authentication. The framework "
        "fetches them once to confirm exposure and never reports their contents."
    )
    default_severity = Severity.CRITICAL
    default_status = FindingStatus.CONFIRMED
    requires_test_mode = True
    input_requirements = ["active probes (test mode)"]
    references = ["https://owasp.org/www-project-web-security-testing-guide/"]
    fp_possibilities = ["Custom 200 error page returned for missing files (verify body is the real config)"]
    tags = ["active", "config", "files"]

    CONFIG_PATHS = (".env", ".env.local", "web.config", "composer.json", ".git/config", "config.php.bak")

    async def detect(self, ctx):
        findings = []
        for endpoint in ctx.endpoints:
            path = endpoint.url.lower().rstrip("/")
            if endpoint.status_code != 200:
                continue
            if not any(path.endswith(p) or f"/{p}" in path for p in self.CONFIG_PATHS):
                continue
            page = next((p for p in ctx.pages if p.url == endpoint.url), None)
            body_text = page.body_excerpt if page else ""
            if not body_text:
                fetched = await ctx.http.get(endpoint.url)
                body_text = fetched.body
            body = body_text.lower()
            looks_real = any(marker in body for marker in ("database", "password", "app_key", "db_", "secret", "<configuration>", "[core]", "require-dev"))
            if not looks_real:
                continue
            finding = build_finding(
                self,
                ctx,
                title=f"Configuration file exposed: {endpoint.url}",
                description="Sensitive configuration file is retrievable without authentication. Contents redacted from the report.",
                endpoint=endpoint.url,
                confidence=0.9,
                remediation="Remove config from the web root; block dotfiles at the server; rotate any credentials that were exposed.",
            )
            attach_evidence(ctx, finding, description="Config file present (contents redacted)", location=endpoint.url, raw_excerpt="[redacted — config file body not reported]")
            findings.append(finding)
        return findings


class BackupFilesDetector(BaseDetector):
    id = "file-backup-files"
    name = "Public Backup / Dump Files"
    category = "file-security"
    description = "Backup archives or database dumps (backup.sql, dump.sql, db.sql) are publicly retrievable."
    default_severity = Severity.CRITICAL
    default_status = FindingStatus.CONFIRMED
    input_requirements = ["active probes (test mode)"]
    fp_possibilities = ["Empty or placeholder file at that path"]
    tags = ["active", "backup", "files"]

    BACKUP_PATHS = ("backup.sql", "dump.sql", "db.sql", "backup.zip", "backup.tar.gz", "site.bak")

    async def detect(self, ctx):
        findings = []
        for endpoint in ctx.endpoints:
            path = endpoint.url.lower().rstrip("/")
            if endpoint.status_code != 200:
                continue
            if not any(path.endswith(p) for p in self.BACKUP_PATHS):
                continue
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"Backup file publicly retrievable: {endpoint.url}",
                    description="Backup/database file served with HTTP 200. Never downloaded beyond confirmation; contents not reported.",
                    endpoint=endpoint.url,
                    confidence=0.85,
                    remediation="Delete backups from the web root; store off-site with encryption and access control.",
                )
            )
        return findings


class SourceMapExposureDetector(BaseDetector):
    id = "file-sourcemap-exposure"
    name = "Exposed Source Maps"
    category = "file-security"
    description = (
        "JavaScript bundles reference sourceMappingURL and the .map files are "
        "retrievable, disclosing original source code to any visitor."
    )
    default_severity = Severity.LOW
    default_status = FindingStatus.CONFIRMED
    input_requirements = ["JavaScript intelligence output", "active probes (test mode)"]
    references = ["https://developer.mozilla.org/en-US/docs/Tools/Debugger/How_to/Use_a_source_map"]
    fp_possibilities = ["Map intentionally published for error tooling (decide policy)"]
    tags = ["passive", "sourcemap", "files"]

    async def detect(self, ctx):
        findings = []
        seen: set[str] = set()
        for intel in ctx.js_intel:
            for ref in intel.sourcemap_refs:
                if ref in seen:
                    continue
                seen.add(ref)
                status = None
                map_url = ref if ref.startswith("http") else None
                if map_url:
                    response = await ctx.http.head(map_url)
                    status = response.status
                findings.append(
                    build_finding(
                        self,
                        ctx,
                        title=f"Source map referenced by {intel.source_url}",
                        description=f"Bundle declares sourceMappingURL '{ref[:120]}'"
                        + (f" (HTTP {status} observed)." if status else ". Verify the .map file is not publicly served."),
                        endpoint=intel.source_url,
                        confidence=0.6 if status == 200 else 0.4,
                        remediation="Do not deploy .map files to production; strip sourceMappingURL comments in build output.",
                        metadata={"ref": ref[:120], "probe_status": status},
                    )
                )
        return findings[:10]


class ExposedLogsDetector(BaseDetector):
    id = "file-exposed-logs"
    name = "Publicly Accessible Log Files"
    category = "file-security"
    description = "Server/application logs (error.log, access.log) retrievable via HTTP."
    default_severity = Severity.HIGH
    default_status = FindingStatus.CONFIRMED
    input_requirements = ["active probes (test mode)"]
    fp_possibilities = ["Custom 404 page returns 200 (verify log-like body)"]
    tags = ["active", "logs", "files"]

    LOG_PATHS = ("error.log", "access.log", "debug.log", "app.log", "laravel.log")

    async def detect(self, ctx):
        findings = []
        for endpoint in ctx.endpoints:
            path = endpoint.url.lower().rstrip("/")
            if endpoint.status_code != 200:
                continue
            if not any(path.endswith(p) for p in self.LOG_PATHS):
                continue
            page = next((p for p in ctx.pages if p.url == endpoint.url), None)
            body = (page.body_excerpt if page else "").lower()
            if not any(marker in body for marker in ("[error]", "[warn]", "get /", "post /", "stack trace", "warning")):
                continue
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"Log file publicly accessible: {endpoint.url}",
                    description="Log file served with HTTP 200 and log-like content. Contents redacted from the report.",
                    endpoint=endpoint.url,
                    confidence=0.85,
                    remediation="Store logs outside the web root; restrict access at the server.",
                )
            )
        return findings


class DevFilesDetector(BaseDetector):
    id = "file-dev-files"
    name = "Development Files Publicly Accessible"
    category = "file-security"
    description = "Development artifacts (phpinfo, .git metadata, IDE files) reachable without authentication."
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.CONFIRMED
    input_requirements = ["active probes (test mode)", "crawled pages"]
    fp_possibilities = ["Intentional documentation pages"]
    tags = ["active", "dev", "files"]

    async def detect(self, ctx):
        findings = []
        for endpoint in ctx.endpoints:
            path = endpoint.url.lower()
            if endpoint.status_code != 200:
                continue
            is_phpinfo = "phpinfo" in path or ("phpinfo()" in (next((p.body_excerpt.lower() for p in ctx.pages if p.url == endpoint.url), "")))
            is_git = ".git/" in path
            if not (is_phpinfo or is_git):
                continue
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"Development artifact exposed: {endpoint.url}",
                    description="Development/debug artifact returned HTTP 200 without authentication.",
                    endpoint=endpoint.url,
                    confidence=0.8,
                    remediation="Remove dev artifacts from production; block .git and tooling paths.",
                )
            )
        return findings


class UploadConfigDetector(BaseDetector):
    id = "file-upload-config"
    name = "Upload Configuration Risk Indicators"
    category = "file-security"
    description = (
        "File upload forms lack visible client-side restriction hints "
        "(accept attribute) or allow executable types. Server-side validation "
        "must be verified manually."
    )
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    input_requirements = ["crawled forms"]
    references = ["https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload"]
    fp_possibilities = ["Server-side validation is strict (client hints absent by design)"]
    tags = ["passive", "upload", "manual"]

    RISKY_ACCEPT = (".php", ".jsp", ".asp", ".exe", ".sh", "")

    async def detect(self, ctx):
        findings = []
        for page in ctx.pages:
            for form in page.forms:
                if form.get("content_type") != "multipart/form-data":
                    continue
                file_fields = [f for f in form.get("fields", []) if f.get("type") == "file"]
                if not file_fields:
                    continue
                for field in file_fields:
                    accept = str(field.get("value") or "")
                    risky = not accept or any(ext in accept.lower() for ext in (".php", ".jsp", ".asp", ".exe", ".sh"))
                    if not risky:
                        continue
                    findings.append(
                        build_finding(
                            self,
                            ctx,
                            title=f"Upload field '{field.get('name')}' without restrictive accept at {form.get('action') or page.url}",
                            description="Upload form accepts arbitrary file types client-side. Verify server-side type/size/content validation and storage isolation.",
                            endpoint=form.get("action") or page.url,
                            method=form.get("method", "GET"),
                            parameter=field.get("name"),
                            confidence=0.4,
                            remediation="Validate file type/size/content server-side; store outside the web root with random names; virus-scan.",
                        )
                    )
        return findings[:10]


class MetadataExposureDetector(BaseDetector):
    id = "file-metadata-exposure"
    name = "Sensitive Metadata Exposure"
    category = "file-security"
    description = "OS/editor metadata files (.DS_Store, Thumbs.db, .svn entries) publicly retrievable leak directory structure."
    default_severity = Severity.LOW
    default_status = FindingStatus.POTENTIAL
    input_requirements = ["active probes (test mode)"]
    fp_possibilities = ["Custom 200 page for missing files"]
    tags = ["passive", "metadata", "files"]

    METADATA_PATHS = (".ds_store", "thumbs.db", ".svn/entries", ".hg/requires", ".babelrc", ".DS_Store")

    async def detect(self, ctx):
        findings = []
        for endpoint in ctx.endpoints:
            path = endpoint.url.lower().rstrip("/")
            if endpoint.status_code != 200:
                continue
            if not any(path.endswith(p) for p in self.METADATA_PATHS):
                continue
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"Metadata file accessible: {endpoint.url}",
                    description="Editor/OS metadata file is retrievable, potentially leaking directory structure.",
                    endpoint=endpoint.url,
                    confidence=0.6,
                    remediation="Remove metadata files from deployments; add server rules denying hidden files.",
                )
            )
        return findings


class PublicStorageDetector(BaseDetector):
    id = "file-public-storage"
    name = "Public Storage Directory Indicators"
    category = "file-security"
    description = "Storage/upload directories are browsable or return directory listings."
    default_severity = Severity.MEDIUM
    default_status = FindingStatus.NEEDS_MANUAL_VERIFICATION
    input_requirements = ["active probes (test mode)", "crawled pages"]
    fp_possibilities = ["Directory listing disabled and default page returned"]
    tags = ["passive", "storage", "files"]

    STORAGE_PATHS = ("/uploads", "/files", "/storage", "/media", "/static/uploads", "/backup")

    async def detect(self, ctx):
        findings = []
        for endpoint in ctx.endpoints:
            path = endpoint.url.lower().rstrip("/")
            if endpoint.status_code != 200:
                continue
            if not any(path.endswith(p) for p in self.STORAGE_PATHS):
                continue
            page = next((p for p in ctx.pages if p.url == endpoint.url), None)
            is_listing = page and ("index of" in page.body_excerpt.lower() or "parent directory" in page.body_excerpt.lower())
            findings.append(
                build_finding(
                    self,
                    ctx,
                    title=f"Storage directory browsable: {endpoint.url}",
                    description="Storage-style directory returned 200" + (" with a directory listing." if is_listing else "; verify whether contents are enumerable."),
                    endpoint=endpoint.url,
                    confidence=0.7 if is_listing else 0.35,
                    remediation="Disable listing; serve files through authenticated, access-checked routes.",
                )
            )
        return findings
