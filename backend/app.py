"""LabDrop — secure file share for lab submissions.

One feature only: upload a file/folder, get a password-protected,
expiring download link (+ QR code).

Hosting: Supabase (Postgres metadata + Storage blobs) + Render free
(stateless FastAPI backend) + Vercel free (static frontend).
See README.md for setup and the free-tier limits.

Security model (read README.md for the honest notes):
- Server validates the upload (extension allowlist, real MIME check,
  known-malware hash check), THEN encrypts with
  AES-256-GCM. The server therefore sees plaintext briefly.
- The AES key is derived from the user's password with Argon2id +
  a random salt. Neither the password nor the key is ever stored.
  A wrong password makes GCM decryption fail.
- Link IDs are 32 hex chars from secrets.token_hex(16) (128 bits).
- 5 failed password attempts locks the link.

Env vars (never hardcode, never commit — see backend/.env):
    SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, SUPABASE_BUCKET (default "blobs"),
    PUBLIC_BASE_URL (public frontend origin, for links/QR codes),
    CORS_ORIGINS (comma-separated; unset = same-origin only, no CORS),
    TRUSTED_HOSTS (comma-separated proxy hosts for X-Forwarded-For,
        default "*" — trust the Render proxy),
    CLEANUP_SECRET (required as X-Cleanup-Secret on POST /api/cleanup;
        unset = endpoint refuses everything),
    RESEND_API_KEY (optional; enables emailing the download link to
        receivers and a first-download notification to the sender.
        Unset = emails are skipped gracefully, uploads still work),
    EMAIL_FROM (optional sender for those emails, default
        "LabDrop <onboarding@resend.dev>").

Run locally:
    uvicorn app:app --host 0.0.0.0 --port 8000
Cleanup (delete expired blobs + rows):
    python app.py cleanup
    # or: POST /api/cleanup
"""

import hashlib
import html
import io
import json
import os
import re
import secrets
import sys
import urllib.request
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

import qrcode
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, Response
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent
PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "http://localhost:8000").rstrip("/")


def _fix_no_proxy_env():
    """httpx 0.28 cannot parse bracketed IPv6 entries ([::1], [fd8b:...])
    in NO_PROXY and raises InvalidURL when building any Client.
    This VM's shell env contains them, so drop bracketed entries before
    supabase-py (which builds several httpx Clients) is ever used.
    Harmless on hosts without such entries (e.g. Render)."""
    for name in ("NO_PROXY", "no_proxy"):
        raw = os.environ.get(name)
        if raw:
            kept = [p for p in raw.split(",") if not p.strip().startswith("[")]
            os.environ[name] = ",".join(kept)


_fix_no_proxy_env()

MAX_UPLOAD_BYTES = 5 * 1024 * 1024           # 5 MB
MAX_UPLOAD_CONTENT_LENGTH = MAX_UPLOAD_BYTES + 1024 * 1024  # +1 MB slack for multipart overhead
MAX_ZIP_UNCOMPRESSED = 50 * 1024 * 1024      # 50 MB
MAX_ZIP_ENTRIES = 500
MAX_FAILED_ATTEMPTS = 5
MAX_DOWNLOAD_BODY_BYTES = 4 * 1024           # a password needs only a few KB
UPLOAD_LIMIT_PER_HOUR = 10
DOWNLOAD_LIMIT_PER_HOUR = 20
EMAIL_LIMIT_PER_HOUR = 10
MAX_RECEIVERS = 5
MAX_MESSAGE_CHARS = 1000
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
LINK_ID_RE = re.compile(r"^[0-9a-f]{32}$")
CLEANUP_SECRET = os.environ.get("CLEANUP_SECRET", "")
ALLOWED_EXTENSIONS = {
    "pdf", "docx", "zip",
    "py", "c", "cpp", "h", "hpp",
    "html", "css", "js", "ts", "jsx", "tsx",
    "json", "ipynb", "java", "go", "rs", "php", "rb", "sh",
    "sql", "md", "txt", "xml", "yaml", "yml", "csv",
    "png", "jpg",
}

from contextlib import asynccontextmanager


# ---------------------------------------------------------------- store
class SupabaseStore:
    """Metadata in the Postgres `shares` table, blobs in Storage.

    Row shape (all values plain JSON-serialisable):
        id, salt (hex), nonce (hex), sha256, filename, size,
        scan_status, expires_at (ISO 8601), failed_attempts.
    A link is locked when failed_attempts >= MAX_FAILED_ATTEMPTS.
    """

    def __init__(self, url: str, key: str, bucket: str):
        from supabase import create_client

        self.client = create_client(url, key)
        self.bucket = bucket

    # -- metadata ------------------------------------------------------
    def get_share(self, link_id: str) -> dict | None:
        res = self.client.table("shares").select("*").eq("id", link_id).execute()
        rows = res.data or []
        return rows[0] if rows else None

    def insert_share(self, record: dict) -> None:
        self.client.table("shares").insert(record).execute()

    def update_share(self, link_id: str, fields: dict) -> None:
        self.client.table("shares").update(fields).eq("id", link_id).execute()

    def increment_failed_attempts(self, link_id: str) -> int | None:
        """Atomically +1 failed_attempts via the Postgres RPC
        public.increment_failed_attempts(p_link_id). Returns the new
        count, or None when the RPC did not return one (caller then
        re-reads the row). See backend/supabase_schema.sql."""
        res = self.client.rpc(
            "increment_failed_attempts", {"p_link_id": link_id}
        ).execute()
        data = res.data
        if isinstance(data, int):
            return data
        if isinstance(data, list) and data:
            first = data[0]
            if isinstance(first, int):
                return first
            if isinstance(first, dict):
                for key in ("failed_attempts", "increment_failed_attempts"):
                    if isinstance(first.get(key), int):
                        return first[key]
        return None

    def delete_share(self, link_id: str) -> None:
        self.client.table("shares").delete().eq("id", link_id).execute()

    def list_expired(self, now_iso: str) -> list[dict]:
        res = (
            self.client.table("shares")
            .select("id")
            .lte("expires_at", now_iso)
            .execute()
        )
        return res.data or []

    # -- email registry ------------------------------------------------
    def get_email_registry(self, emails: list[str]) -> list[dict]:
        res = (
            self.client.table("email_registry")
            .select("*")
            .in_("email", emails)
            .execute()
        )
        return res.data or []

    def upsert_email_registry(self, rows: list[dict]) -> None:
        self.client.table("email_registry").upsert(
            rows, on_conflict="email"
        ).execute()

    # -- blobs ---------------------------------------------------------
    def upload_blob(self, link_id: str, data: bytes) -> None:
        self.client.storage.from_(self.bucket).upload(
            f"{link_id}.bin", data,
            {"content-type": "application/octet-stream", "upsert": "true"},
        )

    def download_blob(self, link_id: str) -> bytes | None:
        try:
            return self.client.storage.from_(self.bucket).download(f"{link_id}.bin")
        except Exception:
            return None

    def delete_blob(self, link_id: str) -> None:
        try:
            self.client.storage.from_(self.bucket).remove([f"{link_id}.bin"])
        except Exception:
            pass


# The store is built lazily (no network at import) and can be replaced
# in tests by assigning app._STORE = FakeStore().
_STORE = None


def get_store() -> SupabaseStore:
    global _STORE
    if _STORE is not None:
        return _STORE
    url = os.environ.get("SUPABASE_URL")
    key = os.environ.get("SUPABASE_SERVICE_ROLE_KEY")
    if not url or not key:
        raise RuntimeError(
            "SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY must be set "
            "(see README.md / backend/.env)."
        )
    _STORE = SupabaseStore(url, key, os.environ.get("SUPABASE_BUCKET", "blobs"))
    return _STORE


def parse_ts(value: str) -> datetime:
    """Parse an ISO 8601 timestamp (Supabase timestamptz) to aware datetime."""
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def delete_share(store, link_id: str):
    """Delete one share's blob and its metadata row."""
    store.delete_blob(link_id)
    store.delete_share(link_id)


def cleanup_expired() -> int:
    """Delete all expired shares (blob + row). Returns number deleted."""
    store = get_store()
    now_iso = datetime.now(timezone.utc).isoformat()
    expired = store.list_expired(now_iso)
    for row in expired:
        delete_share(store, row["id"])
    return len(expired)


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        cleanup_expired()
    except Exception as exc:  # noqa: BLE001 - a store outage must not kill boot
        print(f"[warn] startup cleanup skipped: {exc}")
    yield


app = FastAPI(title="LabDrop — Secure File Share", lifespan=lifespan)

# CORS: same-origin only by default. The Vercel rewrites proxy /api/*
# and /f/* to this backend, so browser calls are same-origin and no
# CORS is needed. Set CORS_ORIGINS to the frontend origin ONLY if the
# frontend is ever hosted on a different origin than the API.
_cors = os.environ.get("CORS_ORIGINS", "")
if _cors:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[o.strip() for o in _cors.split(",") if o.strip()],
        allow_methods=["GET", "POST"],
        allow_headers=["*"],
    )

# Trust the Render proxy's X-Forwarded-For so per-IP rate limits key on
# the real client, not the shared proxy address. TRUSTED_HOSTS="*" trusts
# the (single) Render proxy; set it to the proxy hosts when they are known.
# The first X-Forwarded-For hop is taken as the client.
app.add_middleware(
    ProxyHeadersMiddleware,
    trusted_hosts=os.environ.get("TRUSTED_HOSTS", "*"),
)

CSP_SCRIPT_SRC = "'self' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com"


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Content-Security-Policy on every response. Pages that render an
    inline script set request.state.csp_nonce first; the nonce is added
    to script-src so only that script may run inline."""
    response = await call_next(request)
    nonce = getattr(request.state, "csp_nonce", None)
    script_src = CSP_SCRIPT_SRC + (f" 'nonce-{nonce}'" if nonce else "")
    response.headers["Content-Security-Policy"] = (
        f"default-src 'self'; script-src {script_src}; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'"
    )
    return response


def validate_link_id(link_id: str) -> str:
    """Link IDs are exactly 32 lowercase hex chars. Anything else is
    not a link — 404, never reflected into a page."""
    if not link_id or not LINK_ID_RE.match(link_id):
        raise HTTPException(404, "Link not found.")
    return link_id


def content_disposition(filename: str) -> str:
    """RFC 6266 + RFC 5987: a sanitized ASCII filename="..." plus a
    percent-encoded filename*=UTF-8''... so quotes/newlines in a stored
    filename cannot break out of the header."""
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", filename).strip("._") or "download"
    return (
        f'attachment; filename="{safe}"; '
        f"filename*=UTF-8''{quote(filename, safe='')}"
    )


# The frontend (index.html at the repo root) is served by the / route
# below. There used to be a StaticFiles mount serving the whole repo
# root here; it is gone — no unauthenticated directory listing of the
# repository is exposed. Only the small public assets/ directory
# (creator photo, support QR) is served, nothing else.
from fastapi.staticfiles import StaticFiles

app.mount("/assets", StaticFiles(directory=ROOT_DIR / "assets"), name="assets")


# ------------------------------------------------------- crypto helpers
def derive_key(password: str, salt: bytes) -> bytes:
    return hash_secret_raw(
        secret=password.encode(),
        salt=salt,
        time_cost=3,
        memory_cost=65536,
        parallelism=2,
        hash_len=32,
        type=Type.ID,
    )


def encrypt_file(data: bytes, password: str):
    salt, nonce = os.urandom(16), os.urandom(12)
    key = derive_key(password, salt)
    blob = AESGCM(key).encrypt(nonce, data, None)
    return {"blob": blob, "salt": salt, "nonce": nonce,
            "sha256": hashlib.sha256(data).hexdigest()}


def decrypt_file(blob: bytes, password: str, salt: bytes, nonce: bytes) -> bytes:
    key = derive_key(password, salt)
    return AESGCM(key).decrypt(nonce, blob, None)  # raises on wrong password


# ------------------------------------------------------- validation
def sniff_mime(data: bytes, ext: str) -> str | None:
    """Real content sniffing (magic bytes). Returns a MIME string or None."""
    if data.startswith(b"%PDF"):
        return "application/pdf"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith(b"PK\x03\x04"):
        return "application/zip"
    # Source files must be plain UTF-8 text.
    try:
        data.decode("utf-8")
        return "text/plain"
    except UnicodeDecodeError:
        return None


EXPECTED_MIME = {
    "pdf": "application/pdf",
    "docx": "application/zip",   # docx is a zip container
    "zip": "application/zip",
    # All source/text formats must be plain UTF-8 text.
    "py": "text/plain",
    "c": "text/plain",
    "cpp": "text/plain",
    "h": "text/plain",
    "hpp": "text/plain",
    "html": "text/plain",
    "css": "text/plain",
    "js": "text/plain",
    "ts": "text/plain",
    "jsx": "text/plain",
    "tsx": "text/plain",
    "json": "text/plain",
    "ipynb": "text/plain",
    "java": "text/plain",
    "go": "text/plain",
    "rs": "text/plain",
    "php": "text/plain",
    "rb": "text/plain",
    "sh": "text/plain",
    "sql": "text/plain",
    "md": "text/plain",
    "txt": "text/plain",
    "xml": "text/plain",
    "yaml": "text/plain",
    "yml": "text/plain",
    "csv": "text/plain",
    "png": "image/png",
    "jpg": "image/jpeg",
}


def check_zip_safety(data: bytes):
    """Reject zip bombs and path traversal in zip entries."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise HTTPException(400, "File is not a valid zip archive.")
    infos = zf.infolist()
    if len(infos) > MAX_ZIP_ENTRIES:
        raise HTTPException(400, f"Zip has too many entries (max {MAX_ZIP_ENTRIES}).")
    total = 0
    for info in infos:
        # Normalize Windows separators BEFORE the check: on Linux
        # "..\\..\\evil" is a single path part and would otherwise pass.
        name = info.filename.replace("\\", "/")
        # Reject symlink entries (Unix file-type bits 0o120000).
        if (info.external_attr >> 16) & 0o170000 == 0o120000:
            raise HTTPException(400, f"Symlink entry not allowed: {name!r}")
        # Reject absolute paths, Windows drive paths (C:/...), and
        # any ".." segment after normalization.
        if (
            name.startswith("/")
            or re.match(r"^[A-Za-z]:", name)
            or ".." in Path(name).parts
        ):
            raise HTTPException(400, f"Unsafe path in zip entry: {name!r}")
        total += info.file_size
        if total > MAX_ZIP_UNCOMPRESSED:
            raise HTTPException(400, "Zip uncompressed size exceeds 50 MB (zip bomb protection).")


EICAR_TEST_STRING = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

_DOH_RESOLVERS = (
    "https://dns.google/resolve",
    "https://cloudflare-dns.com/dns-query",
)


def _cymru_lookup(hash_hex: str) -> bool | None:
    """Check one file hash against Team Cymru's Malware Hash Registry.

    Only the hash is sent, never the file itself. The registry is
    queried over DNS-over-HTTPS (plain DNS is unreliable behind
    proxies). Returns True if the hash is a known malware sample,
    False if it is not listed, None if the lookup itself failed."""
    name = f"{hash_hex}.malware.hash.cymru.com"
    for base in _DOH_RESOLVERS:
        try:
            req = urllib.request.Request(
                f"{base}?name={name}&type=A",
                headers={"Accept": "application/dns-json"},
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                payload = json.loads(resp.read())
        except Exception:
            continue  # try the next resolver
        if payload.get("Status") == 0:  # NOERROR
            return any(
                a.get("data") == "127.0.0.2" for a in payload.get("Answer", [])
            )
        if payload.get("Status") == 3:  # NXDOMAIN — hash not listed
            return False
        return None
    return None


def scan_malware(data: bytes) -> str:
    """Known-malware check. Returns clean/infected/unavailable.

    Fast path: the EICAR test string. Then MD5 + SHA-1 of the file
    are looked up in Team Cymru's Malware Hash Registry (free, no
    API key, no file upload — only hashes leave the server). A hit
    means a known malware sample; no hit means no known match, which
    is not a guarantee against new or unknown malware."""
    if not data:
        return "clean"  # empty file, nothing to run; also avoids a
        # false hit (Cymru lists the empty-file MD5 as a known sample)
    if EICAR_TEST_STRING in data:
        return "infected"
    for algo in ("md5", "sha1"):
        digest = hashlib.new(algo, data).hexdigest()
        hit = _cymru_lookup(digest)
        if hit is True:
            return "infected"
        if hit is None:
            return "unavailable"
    return "clean"


# ------------------------------------------------------- rate limiting
_uploads: dict[str, list[float]] = {}   # ip -> [epoch seconds of uploads]
_downloads: dict[str, list[float]] = {}  # ip -> [epoch seconds of download attempts]


def _client_ip(request: Request) -> str:
    # With ProxyHeadersMiddleware, request.client.host is the first
    # trusted X-Forwarded-For hop (the real client behind the proxy).
    return request.client.host if request.client else "unknown"


def _check_rate_limit(
    buckets: dict[str, list[float]], ip: str, limit: int, message: str
):
    import time
    now = time.time()
    stamps = [t for t in buckets.get(ip, []) if now - t < 3600]
    if len(stamps) >= limit:
        raise HTTPException(429, message)
    stamps.append(now)
    buckets[ip] = stamps


def check_upload_rate_limit(request: Request):
    _check_rate_limit(
        _uploads, _client_ip(request), UPLOAD_LIMIT_PER_HOUR,
        "Upload limit reached: 10 uploads per hour per IP.",
    )


def check_download_rate_limit(request: Request):
    _check_rate_limit(
        _downloads, _client_ip(request), DOWNLOAD_LIMIT_PER_HOUR,
        "Download limit reached: 20 attempts per hour per IP.",
    )


_emails: dict[str, list[float]] = {}  # ip -> [epoch seconds of email batches]


def check_email_rate_limit(request: Request):
    _check_rate_limit(
        _emails, _client_ip(request), EMAIL_LIMIT_PER_HOUR,
        "Email limit reached: 10 email sends per hour per IP.",
    )


# ------------------------------------------------------- email (Resend)
def parse_emails(raw: str) -> list[str]:
    """Split a receiver field on commas/semicolons/newlines, validate,
    dedupe, cap at MAX_RECEIVERS. Raises HTTPException on bad input."""
    parts = [p.strip() for p in re.split(r"[,;\n]+", raw or "") if p.strip()]
    seen: list[str] = []
    for addr in parts:
        if not EMAIL_RE.match(addr) or len(addr) > 254:
            raise HTTPException(400, f"Invalid email address: {addr}")
        if addr.lower() not in [a.lower() for a in seen]:
            seen.append(addr)
    if len(seen) > MAX_RECEIVERS:
        raise HTTPException(400, f"At most {MAX_RECEIVERS} receiver emails.")
    return seen


def validate_sender_email(raw: str) -> str:
    addr = (raw or "").strip()
    if addr and (not EMAIL_RE.match(addr) or len(addr) > 254):
        raise HTTPException(400, "Invalid sender email address.")
    return addr


# ------------------------------------------------- email registry
def build_registry_rows(existing: list[dict], sender_email: str,
                        receivers: list[str], marketing_consent: bool,
                        now_iso: str) -> list[dict]:
    """Merge one transfer into email_registry rows (pure, testable).

    Counts: sender +1 times_sent, each receiver +1 times_received.
    Consent: only a sender who ticked the updates box grants it.
    Receivers are stored with consent false and are never marketed to.
    Existing consent is never cleared by an unticked box; ticking the
    box again after unsubscribing counts as fresh consent.
    """
    deltas: dict[str, dict] = {}
    if sender_email:
        deltas[sender_email.lower()] = {
            "sent": 1, "received": 0, "consent": bool(marketing_consent)}
    for addr in receivers:
        entry = deltas.setdefault(
            addr.lower(), {"sent": 0, "received": 0, "consent": False})
        entry["received"] += 1
    old = {row["email"].lower(): row for row in existing}
    rows = []
    for email, delta in deltas.items():
        prev = old.get(email, {})
        consent = bool(prev.get("marketing_consent")) or delta["consent"]
        consent_at = prev.get("consent_at")
        unsubscribed = bool(prev.get("unsubscribed"))
        if delta["consent"]:
            if not prev.get("marketing_consent") or unsubscribed:
                consent_at = now_iso
            unsubscribed = False
        rows.append({
            "email": email,
            "times_sent": int(prev.get("times_sent") or 0) + delta["sent"],
            "times_received": int(prev.get("times_received") or 0)
            + delta["received"],
            "first_seen": prev.get("first_seen") or now_iso,
            "last_seen": now_iso,
            "marketing_consent": consent,
            "consent_at": consent_at if consent else None,
            "unsubscribed": unsubscribed,
        })
    return rows


def record_emails(store, sender_email: str, receivers: list[str],
                  marketing_consent: bool) -> str:
    """Best-effort registry write. Returns recorded/skipped/failed.

    Never raises: the transfer is the product, the registry is a list.
    If the email_registry table has not been created yet, the upload
    still succeeds and the miss is logged.
    """
    emails = sorted(({sender_email.lower()} if sender_email else set())
                    | {addr.lower() for addr in receivers})
    if not emails:
        return "skipped"
    try:
        existing = store.get_email_registry(emails)
        rows = build_registry_rows(
            existing, sender_email, receivers, marketing_consent,
            datetime.now(timezone.utc).isoformat())
        store.upsert_email_registry(rows)
        return "recorded"
    except Exception as exc:  # noqa: BLE001 - registry must not break uploads
        print(f"[registry] write failed (table missing?): {exc}")
        return "failed"


def send_email(to: list[str], subject: str, html_body: str,
               text_body: str, reply_to: str = "") -> str:
    """Send one email via the Resend API. Returns sent/skipped/failed.

    Never raises: email is a notification, not the product. With no
    RESEND_API_KEY configured it logs and returns "skipped" so uploads
    and downloads keep working before email is activated."""
    api_key = os.environ.get("RESEND_API_KEY", "").strip()
    if not api_key:
        print("[email] RESEND_API_KEY not set, skipping email to", to)
        return "skipped"
    payload = {
        "from": os.environ.get("EMAIL_FROM", "LabDrop <onboarding@resend.dev>"),
        "to": to,
        "subject": subject,
        "html": html_body,
        "text": text_body,
    }
    if reply_to:
        payload["reply_to"] = reply_to
    try:
        req = urllib.request.Request(
            "https://api.resend.com/emails",
            data=json.dumps(payload).encode(),
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
                "User-Agent": "LabDrop/1.0",
                "Accept": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            resp.read()
        return "sent"
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            body = json.loads(exc.read().decode(errors="replace"))
            detail = str(body.get("message") or body.get("name") or "")[:300]
        except Exception:
            detail = "non-json error body"
        print(f"[email] send failed: HTTP {exc.code} {detail}")
        return "failed"
    except Exception as exc:  # noqa: BLE001 - notification must not break flow
        print(f"[email] send failed: {exc}")
        return "failed"


def email_receivers(receivers: list[str], sender_email: str, message: str,
                    filename: str, size: int, url: str,
                    expires_at: datetime) -> str:
    """Email receivers the download link. Never the file, never the
    password: the sender shares the password separately."""
    expiry = expires_at.strftime("%d %b %Y, %H:%M UTC")
    size_kb = max(1, round(size / 1024))
    note_html = ""
    note_text = ""
    if message:
        note_html = (
            '<p style="margin:16px 0;padding:12px 16px;background:#f4f6f3;'
            'border-radius:12px;color:#14201b">'
            + html.escape(message).replace("\n", "<br>") + "</p>"
        )
        note_text = "\nMessage from the sender:\n" + message + "\n"
    from_line = f" from {html.escape(sender_email)}" if sender_email else ""
    html_body = f"""<div style="font-family:Arial,sans-serif;max-width:520px;margin:0 auto;padding:24px;color:#14201b">
<h1 style="font-size:20px;margin:0 0 8px">You received a file on LabDrop</h1>
<p style="color:#64706a;margin:0">A file was shared with you{from_line}.</p>
{note_html}
<p style="margin:16px 0"><span style="font-weight:bold">{html.escape(filename)}</span>
<span style="color:#64706a">({size_kb} KB, link expires {expiry})</span></p>
<p><a href="{html.escape(url, quote=True)}" style="display:inline-block;background:#0b5c40;color:#ffffff;text-decoration:none;padding:12px 24px;border-radius:999px;font-weight:bold">Download file</a></p>
<p style="color:#64706a;font-size:13px">You will need the password the sender set. It is never sent by email, ask the sender for it separately. After 5 wrong password tries the link locks.</p>
<p style="color:#64706a;font-size:13px">LabDrop, free secure file sharing for students.</p>
</div>"""
    text_body = (
        "You received a file on LabDrop.\n"
        + (f"Sender: {sender_email}\n" if sender_email else "")
        + note_text
        + f"\nFile: {filename} ({size_kb} KB)\n"
        + f"Download: {url}\nLink expires: {expiry}\n"
        + "You will need the password the sender set. It is never sent "
          "by email, ask the sender for it separately.\n"
    )
    return send_email(receivers, f"LabDrop: {filename} shared with you",
                      html_body, text_body, reply_to=sender_email)


def email_download_notification(sender_email: str, filename: str) -> str:
    """Tell the sender their file was downloaded (first time only,
    tracked by the download_notified flag on the share row)."""
    html_body = f"""<div style="font-family:Arial,sans-serif;max-width:520px;margin:0 auto;padding:24px;color:#14201b">
<h1 style="font-size:20px;margin:0 0 8px">Your LabDrop file was downloaded</h1>
<p style="color:#64706a">Good news: <span style="font-weight:bold;color:#14201b">{html.escape(filename)}</span> was just downloaded from your LabDrop link.</p>
<p style="color:#64706a;font-size:13px">This notification is sent once, on the first download. LabDrop, free secure file sharing for students.</p>
</div>"""
    text_body = (f"Your LabDrop file {filename} was just downloaded.\n"
                 "This notification is sent once, on the first download.\n")
    return send_email([sender_email], f"LabDrop: {filename} was downloaded",
                      html_body, text_body)


# ------------------------------------------------------- routes
@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    # The page has one inline script; give it a per-response nonce and
    # let the CSP middleware allow exactly that nonce in script-src.
    html = (ROOT_DIR / "index.html").read_text()
    nonce = secrets.token_urlsafe(16)
    request.state.csp_nonce = nonce
    html = html.replace("<script>", f'<script nonce="{nonce}">', 1)
    return HTMLResponse(content=html)


@app.post("/api/upload")
async def upload(
    request: Request,
    file: UploadFile = File(...),
    password: str = Form(...),
    expiry_days: int = Form(7),
    sender_email: str = Form(""),
    receiver_emails: str = Form(""),
    message: str = Form(""),
    marketing_consent: bool = Form(False),
):
    check_upload_rate_limit(request)

    # Reject an oversized request before reading anything. The +1 MB
    # slack covers multipart framing (boundaries, the password field);
    # the chunked read below is the hard enforcement.
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > MAX_UPLOAD_CONTENT_LENGTH:
                raise HTTPException(413, "File exceeds the 5 MB limit.")
        except ValueError:
            pass

    if not password or len(password) < 4:
        raise HTTPException(400, "Password must be at least 4 characters.")
    # Uploader chooses link lifetime: 1, 3 or 7 days (default 7).
    if expiry_days not in (1, 3, 7):
        raise HTTPException(400, "Expiry must be 1, 3 or 7 days.")
    sender_email = validate_sender_email(sender_email)
    receivers = parse_emails(receiver_emails)
    message = (message or "").strip()
    if len(message) > MAX_MESSAGE_CHARS:
        raise HTTPException(400, f"Message is too long (max {MAX_MESSAGE_CHARS} characters).")
    if receivers:
        check_email_rate_limit(request)

    filename = Path(file.filename or "upload").name
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(400, f"File type .{ext} is not allowed.")

    # Stream the upload in 64 KB chunks and abort the moment the file
    # itself passes 5 MB — never buffer an unbounded body in memory.
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await file.read(64 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_UPLOAD_BYTES:
            raise HTTPException(413, "File exceeds the 5 MB limit.")
        chunks.append(chunk)
    data = b"".join(chunks)
    if not data:
        raise HTTPException(400, "Empty file.")

    mime = sniff_mime(data, ext)
    if mime is None or mime != EXPECTED_MIME[ext]:
        raise HTTPException(400, "File content does not match its extension.")

    if ext in ("zip", "docx"):
        check_zip_safety(data)

    scan_status = scan_malware(data)
    if scan_status == "infected":
        raise HTTPException(400, "File failed the malware scan.")

    enc = encrypt_file(data, password)
    link_id = secrets.token_hex(16)  # 32 hex chars, 128 bits
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(days=expiry_days)

    store = get_store()
    store.upload_blob(link_id, enc["blob"])
    record = {
        "id": link_id,
        "salt": enc["salt"].hex(),
        "nonce": enc["nonce"].hex(),
        "sha256": enc["sha256"],
        "filename": filename,
        "size": len(data),
        "scan_status": scan_status,
        "expires_at": expires_at.isoformat(),
        "failed_attempts": 0,
    }
    # Email fields live in columns added later (see supabase_schema.sql).
    # If the live table has not been migrated yet, retry without them so
    # uploads never break; email still sends for this upload, only the
    # first-download notification needs the stored sender address.
    email_record = dict(record)
    email_record.update({
        "sender_email": sender_email or None,
        "receiver_emails": ",".join(receivers) or None,
        "message": message or None,
        "download_notified": False,
    })
    try:
        store.insert_share(email_record)
    except Exception:
        try:
            store.insert_share(record)
        except Exception:
            store.delete_blob(link_id)  # don't leave an orphaned blob
            raise

    # Lasting email list, separate from the expiring share row.
    # Sender recorded even on link-only uploads when provided.
    registry_status = record_emails(
        store, sender_email, receivers, marketing_consent)

    url = f"{PUBLIC_BASE_URL}/f/{link_id}"
    email_status = "not_requested"
    if receivers:
        email_status = email_receivers(
            receivers, sender_email, message, filename, len(data), url,
            expires_at,
        )
    return {
        "id": link_id,
        "url": url,
        "filename": filename,
        "size": len(data),
        "sha256": enc["sha256"],
        "scan_status": scan_status,
        "expires_at": expires_at.isoformat(),
        "email_status": email_status,
        "receivers": len(receivers),
        "email_registry": registry_status,
    }


@app.get("/api/info/{link_id}")
async def info(link_id: str):
    validate_link_id(link_id)
    row = get_store().get_share(link_id)
    if row is None:
        raise HTTPException(404, "Link not found.")
    if parse_ts(row["expires_at"]) <= datetime.now(timezone.utc):
        raise HTTPException(410, "Link has expired.")
    if row.get("failed_attempts", 0) >= MAX_FAILED_ATTEMPTS:
        raise HTTPException(403, "Link is locked after too many failed attempts.")
    return {
        "filename": row["filename"],
        "size": row["size"],
        "expires_at": row["expires_at"],
        "scan_status": row["scan_status"],
    }


@app.post("/api/download/{link_id}")
async def download(link_id: str, request: Request):
    # Validate the id and rate-limit BEFORE reading the body, so a
    # malformed id or a flooding IP never gets a body parsed for it.
    validate_link_id(link_id)
    check_download_rate_limit(request)

    # Read the body ourselves, capped at 4 KB — a password needs only
    # a few KB. FastAPI would otherwise buffer and parse an unbounded
    # JSON body before this handler ever runs.
    body_bytes = bytearray()
    async for chunk in request.stream():
        body_bytes += chunk
        if len(body_bytes) > MAX_DOWNLOAD_BODY_BYTES:
            raise HTTPException(413, "Request body too large.")
    if body_bytes:
        try:
            body = json.loads(bytes(body_bytes))
        except Exception:
            raise HTTPException(400, "Invalid JSON body.")
        if not isinstance(body, dict):
            raise HTTPException(400, "Invalid JSON body.")
    else:
        body = {}
    password = body.get("password", "")

    store = get_store()
    row = store.get_share(link_id)
    if row is None:
        raise HTTPException(404, "Link not found.")
    if parse_ts(row["expires_at"]) <= datetime.now(timezone.utc):
        delete_share(store, link_id)
        raise HTTPException(410, "Link has expired.")
    if row.get("failed_attempts", 0) >= MAX_FAILED_ATTEMPTS:
        raise HTTPException(403, "Link is locked after too many failed attempts.")

    blob = store.download_blob(link_id)
    if blob is None:
        raise HTTPException(404, "File data is missing.")
    try:
        data = decrypt_file(
            blob, password,
            bytes.fromhex(row["salt"]), bytes.fromhex(row["nonce"]),
        )
    except Exception:
        # Atomic increment via RPC: concurrent wrong guesses can no
        # longer all read the same stale count and count as one.
        attempts = None
        try:
            attempts = store.increment_failed_attempts(link_id)
        except Exception:
            attempts = None
        if attempts is None:
            row = store.get_share(link_id)
            attempts = row.get("failed_attempts", MAX_FAILED_ATTEMPTS) if row else MAX_FAILED_ATTEMPTS
        locked = attempts >= MAX_FAILED_ATTEMPTS
        raise HTTPException(
            403,
            "Wrong password. Link locks after 5 failed attempts."
            if not locked else "Wrong password. Link is now locked.",
        )
    if hashlib.sha256(data).hexdigest() != row["sha256"]:
        raise HTTPException(500, "File failed its integrity check.")

    # First-download notification to the sender, once. Only marked
    # notified when the email actually sent, so a transient failure
    # or unconfigured email retries on a later download instead of
    # being lost. Missing column (pre-migration row) is fine.
    sender = row.get("sender_email")
    if sender and not row.get("download_notified"):
        if email_download_notification(sender, row["filename"]) == "sent":
            try:
                store.update_share(link_id, {"download_notified": True})
            except Exception:
                pass

    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={"Content-Disposition": content_disposition(row["filename"])},
    )


@app.get("/api/qr/{link_id}")
async def qr(link_id: str):
    validate_link_id(link_id)
    row = get_store().get_share(link_id)
    if row is None:
        raise HTTPException(404, "Link not found.")
    url = f"{PUBLIC_BASE_URL}/f/{link_id}"
    img = qrcode.make(url)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return Response(content=buf.getvalue(), media_type="image/png")


@app.get("/f/{link_id}", response_class=HTMLResponse)
async def download_page(link_id: str, request: Request):
    """Password page for a share link. Posts the password to /api/download/<id>.

    The id is validated as 32 hex chars and interpolated with
    json.dumps — never a raw f-string — so a crafted /f/ URL cannot
    break out of the script string (reflected XSS). The inline script
    gets a per-response nonce allowed by the CSP middleware."""
    validate_link_id(link_id)
    nonce = secrets.token_urlsafe(16)
    request.state.csp_nonce = nonce
    safe_id = json.dumps(link_id)
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="robots" content="noindex, nofollow">
<title>Download — LabDrop</title>
<script src="https://cdn.jsdelivr.net/npm/@tailwindcss/browser@4.3.5/dist/index.global.js" integrity="sha384-t+qLIxS5zM/KF99/doWY+dxTsavdvgayaZt8A9ntLsUjEkiXzYl5M3Ij8zVFPL9j" crossorigin="anonymous"></script></head>
<body class="min-h-screen bg-[#f4f6f3] font-sans text-[#14201b] antialiased">
<main class="mx-auto max-w-md px-5 py-16">
<div class="rounded-2xl border border-[#d8dfda] bg-white p-6 shadow">
<h1 class="text-xl font-extrabold">LabDrop</h1>
<p id="meta" class="mt-1 text-sm text-[#64706a]">Loading file info…</p>
<form id="dlForm" class="mt-5 flex flex-col gap-3">
<label class="flex flex-col gap-1.5 text-sm font-semibold">Password
<input id="pw" type="password" required autocomplete="current-password"
 class="w-full rounded-xl border border-[#d8dfda] px-3 py-2.5 text-sm outline-none focus:border-[#0e7a54] focus:ring-2 focus:ring-[#0e7a54]/25"></label>
<button class="rounded-full bg-[#0b5c40] px-4 py-2.5 text-sm font-semibold text-white hover:bg-[#07382a]">Download</button>
</form>
<p id="err" class="mt-3 hidden text-sm font-semibold text-red-700"></p>
</div></main>
<script nonce="{nonce}">
const id = {safe_id};
fetch("/api/info/" + id).then(r => r.json().then(d => {{
  document.getElementById("meta").textContent = r.ok
    ? d.filename + " · " + (d.size / 1024).toFixed(1) + " KB · expires " + new Date(d.expires_at).toLocaleString()
    : (d.detail || "Link unavailable.");
}}));
document.getElementById("dlForm").addEventListener("submit", async (e) => {{
  e.preventDefault();
  const err = document.getElementById("err");
  const pw = document.getElementById("pw").value;
  const res = await fetch("/api/download/" + id, {{
    method: "POST", headers: {{"Content-Type": "application/json"}},
    body: JSON.stringify({{password: pw}})
  }});
  if (!res.ok) {{
    const d = await res.json().catch(() => ({{}}));
    err.textContent = d.detail || "Download failed.";
    err.classList.remove("hidden");
    return;
  }}
  const blob = await res.blob();
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = document.getElementById("meta").textContent.split(" · ")[0] || "download";
  a.click();
  URL.revokeObjectURL(a.href);
}});
</script></body></html>"""


@app.post("/api/cleanup")
async def cleanup_endpoint(request: Request):
    # Administrative endpoint: requires the X-Cleanup-Secret header.
    # Fails closed — if CLEANUP_SECRET is unset, every request is refused.
    # The CLI path (python app.py cleanup) bypasses this and keeps working.
    provided = request.headers.get("x-cleanup-secret", "")
    if not CLEANUP_SECRET or not secrets.compare_digest(provided, CLEANUP_SECRET):
        raise HTTPException(
            403, "Cleanup requires a valid X-Cleanup-Secret header."
        )
    deleted = cleanup_expired()
    return {"deleted": deleted}


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "cleanup":
        print(f"Deleted {cleanup_expired()} expired share(s).")
    else:
        import uvicorn
        uvicorn.run(app, host="0.0.0.0", port=8000)
