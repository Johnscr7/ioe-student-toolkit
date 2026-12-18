"""Tests for the Supabase-backed file-share app — no real Supabase needed.

A FakeStore implements the exact interface of app.SupabaseStore
(table rows in a dict, blobs in a dict). The tests inject it as
app._STORE and exercise the real FastAPI routes end to end:
upload -> encrypt -> store -> download -> decrypt round-trip,
lockout, validation, zip-bomb guard, expiry, cleanup, QR.

Run:  python test_supabase_store.py
"""
import io
import sys
import zipfile
from datetime import datetime, timedelta, timezone

sys.path.insert(0, __file__.rsplit("/", 1)[0])

import app as app_module
from fastapi.testclient import TestClient


class FakeStore:
    """In-memory stand-in for SupabaseStore (same method signatures)."""

    def __init__(self):
        self.rows = {}
        self.blobs = {}
        self.registry = {}
        self.registry_broken = False

    def get_share(self, link_id):
        return self.rows.get(link_id)

    def insert_share(self, record):
        self.rows[record["id"]] = dict(record)

    def update_share(self, link_id, fields):
        self.rows[link_id].update(fields)

    def increment_failed_attempts(self, link_id):
        """Atomic increment (single-threaded dict — trivially atomic)."""
        row = self.rows.get(link_id)
        if row is None:
            return None
        row["failed_attempts"] = row.get("failed_attempts", 0) + 1
        return row["failed_attempts"]

    def delete_share(self, link_id):
        self.rows.pop(link_id, None)

    def list_expired(self, now_iso):
        return [r for r in self.rows.values() if r["expires_at"] <= now_iso]

    def upload_blob(self, link_id, data):
        self.blobs[link_id] = data

    def download_blob(self, link_id):
        return self.blobs.get(link_id)

    def delete_blob(self, link_id):
        self.blobs.pop(link_id, None)

    def get_email_registry(self, emails):
        if self.registry_broken:
            raise RuntimeError("relation email_registry does not exist")
        return [dict(self.registry[e]) for e in emails if e in self.registry]

    def upsert_email_registry(self, rows):
        if self.registry_broken:
            raise RuntimeError("relation email_registry does not exist")
        for row in rows:
            self.registry[row["email"]] = dict(row)


PASSED = []


def check(name, cond, detail=""):
    assert cond, f"FAIL: {name} {detail}"
    PASSED.append(name)
    print(f"  PASS {name}")


def main():
    app_module._STORE = FakeStore()
    app_module.CLEANUP_SECRET = "test-cleanup-secret"
    # TestClient triggers the lifespan (startup cleanup) — the fake store
    # makes that a no-op over an empty table.
    with TestClient(app_module.app) as client:
        store = app_module._STORE

        print("upload + download round-trip")
        data = b'print("hello lab")\n'
        r = client.post("/api/upload",
                        files={"file": ("lab.py", data, "text/plain")},
                        data={"password": "ram@2026"})
        check("upload 200", r.status_code == 200, r.text)
        body = r.json()
        check("id is 32 hex chars", len(body["id"]) == 32
              and all(c in "0123456789abcdef" for c in body["id"]))
        check("expires ~7d out by default",
              abs((datetime.fromisoformat(body["expires_at"])
                   - datetime.now(timezone.utc)).total_seconds() - 7 * 86400) < 120)
        r1 = client.post("/api/upload",
                         files={"file": ("lab.py", data, "text/plain")},
                         data={"password": "ram@2026", "expiry_days": "1"})
        check("expiry_days=1 honoured", r1.status_code == 200 and abs(
            (datetime.fromisoformat(r1.json()["expires_at"])
             - datetime.now(timezone.utc)).total_seconds() - 86400) < 120, r1.text)
        rbad = client.post("/api/upload",
                           files={"file": ("lab.py", data, "text/plain")},
                           data={"password": "ram@2026", "expiry_days": "30"})
        check("expiry_days=30 rejected", rbad.status_code == 400, rbad.text)
        check("scan_status recorded", body["scan_status"] in ("clean", "unavailable"))
        check("blob stored encrypted (not plaintext)",
              store.blobs[body["id"]] != data)
        check("salt/nonce stored as hex",
              len(store.rows[body["id"]]["salt"]) == 32
              and len(store.rows[body["id"]]["nonce"]) == 24)
        check("password not stored",
              "ram@2026" not in str(store.rows[body["id"]]))

        link_id = body["id"]
        r = client.get(f"/api/info/{link_id}")
        check("info 200", r.status_code == 200, r.text)
        check("info filename", r.json()["filename"] == "lab.py")

        r = client.post(f"/api/download/{link_id}", json={"password": "ram@2026"})
        check("download 200", r.status_code == 200, r.text)
        check("download bytes match original", r.content == data)
        check("download is attachment",
              "attachment" in r.headers.get("content-disposition", ""))

        print("wrong password + lockout")
        for i in range(1, 6):
            r = client.post(f"/api/download/{link_id}", json={"password": "wrong"})
            check(f"wrong password attempt {i} -> 403", r.status_code == 403, r.text)
        check("failed_attempts == 5", store.rows[link_id]["failed_attempts"] == 5)
        r = client.post(f"/api/download/{link_id}", json={"password": "ram@2026"})
        check("locked link rejects even correct password", r.status_code == 403, r.text)
        check("lock message", "locked" in r.json()["detail"].lower())
        r = client.get(f"/api/info/{link_id}")
        check("locked link info -> 403", r.status_code == 403)

        print("validation (no storage touched)")
        big = b"x" * (6 * 1024 * 1024)
        r = client.post("/api/upload",
                        files={"file": ("big.py", big, "text/plain")},
                        data={"password": "ram@2026"})
        check("oversize 6 MB -> 413", r.status_code == 413, r.text)
        r = client.post("/api/upload",
                        files={"file": ("evil.exe", b"MZ" + b"\x00" * 10, "application/octet-stream")},
                        data={"password": "ram@2026"})
        check("disallowed .exe -> 400", r.status_code == 400, r.text)
        r = client.post("/api/upload",
                        files={"file": ("fake.py", b"\xff\xfe\x00\x01binary", "text/plain")},
                        data={"password": "ram@2026"})
        check("content/MIME mismatch -> 400", r.status_code == 400, r.text)
        r = client.post("/api/upload",
                        files={"file": ("a.py", b"print(1)\n", "text/plain")},
                        data={"password": "abc"})
        check("short password -> 400", r.status_code == 400, r.text)
        r = client.post("/api/upload",
                        files={"file": ("empty.py", b"", "text/plain")},
                        data={"password": "ram@2026"})
        check("empty file -> 400", r.status_code == 400, r.text)

        print("zip bomb guard")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            # Declares 60 MB uncompressed but compresses to ~60 KB on the
            # wire, so it passes the 5 MB upload limit and must be caught
            # by the zip-bomb guard instead.
            zf.writestr("big.bin", b"\x00" * (60 * 1024 * 1024))
        r = client.post("/api/upload",
                        files={"file": ("bomb.zip", buf.getvalue(), "application/zip")},
                        data={"password": "ram@2026"})
        check("zip bomb -> 400", r.status_code == 400, r.text)
        check("zip bomb mentions uncompressed size",
              "uncompressed" in r.json()["detail"].lower())

        print("real zip upload + QR")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("main.py", 'print("lab")\n')
            zf.writestr("notes.txt", "lab notes\n")
        r = client.post("/api/upload",
                        files={"file": ("lab.zip", buf.getvalue(), "application/zip")},
                        data={"password": "ram@2026"})
        check("zip upload 200", r.status_code == 200, r.text)
        zip_id = r.json()["id"]
        r = client.post(f"/api/download/{zip_id}", json={"password": "ram@2026"})
        check("zip download bytes match", r.status_code == 200 and r.content == buf.getvalue())
        r = client.get(f"/api/qr/{zip_id}")
        check("QR 200 png", r.status_code == 200
              and r.headers["content-type"] == "image/png"
              and r.content.startswith(b"\x89PNG"))
        r = client.get("/api/qr/" + "0" * 32)
        check("QR unknown id -> 404", r.status_code == 404)
        r = client.get("/api/info/" + "0" * 32)
        check("info unknown id -> 404", r.status_code == 404)

        print("expiry + cleanup deletes blob AND row")
        past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        store.rows[zip_id]["expires_at"] = past
        r = client.get(f"/api/info/{zip_id}")
        check("expired info -> 410", r.status_code == 410, r.text)
        r = client.post("/api/cleanup")
        check("cleanup without secret -> 403", r.status_code == 403, r.text)
        r = client.post("/api/cleanup",
                        headers={"x-cleanup-secret": "test-cleanup-secret"})
        check("cleanup with secret -> 200", r.status_code == 200, r.text)
        check("cleanup deleted 1", r.json()["deleted"] == 1)
        check("expired row gone", zip_id not in store.rows)
        check("expired blob gone", zip_id not in store.blobs)
        check("live share survives cleanup", link_id in store.rows)

        print("link-id validation, CSP, SRI, capped download body")
        r = client.get('/api/info/"><svg onload=alert(1)>')
        check("malformed id info -> 404", r.status_code == 404, r.text)
        r = client.get("/f/\"><svg onload=alert(1)>")
        check("malformed id /f/ -> 404", r.status_code == 404, r.text)
        check("no payload reflected", "svg" not in r.text.lower()
              and "alert" not in r.text.lower())
        r = client.get(f"/f/{link_id}")
        check("download page 200", r.status_code == 200, r.text)
        check("download page id is JSON-encoded",
              f'const id = "{link_id}";' in r.text)
        check("download page script has nonce",
              'nonce="' in r.text)
        check("CSP header on /f/",
              "content-security-policy" in r.headers
              and "cdn.jsdelivr.net" in r.headers["content-security-policy"])
        check("CSP header carries the page nonce",
              "nonce-" in r.headers["content-security-policy"])
        r = client.get("/")
        check("CSP header on /",
              "content-security-policy" in r.headers)
        check("index scripts carry integrity hashes",
              r.text.count('integrity="sha384-') == 2)
        check("index tailwind pinned to 4.3.5",
              "@tailwindcss/browser@4.3.5" in r.text)
        check("no /static mount (repo root not served)",
              client.get("/static/backend/app.py").status_code == 404)
        big_body = b"x" * (8 * 1024)
        r = client.post(f"/api/download/{link_id}", content=big_body,
                        headers={"Content-Type": "application/json"})
        check("oversize download body -> 413", r.status_code == 413, r.text)


        print("email sending (mocked, no real emails)")
        # Fresh rate-limit buckets for this section.
        app_module._uploads.clear()
        app_module._downloads.clear()
        app_module._emails.clear()
        sent_mail = []
        real_send = app_module.send_email
        def fake_send(to, subject, html_body, text_body, reply_to=""):
            sent_mail.append({"to": to, "subject": subject, "html": html_body,
                              "text": text_body, "reply_to": reply_to})
            return "sent"
        app_module.send_email = fake_send
        try:
            r = client.post("/api/upload",
                            files={"file": ("lab.py", data, "text/plain")},
                            data={"password": "ram@2026",
                                  "sender_email": "sender@college.edu",
                                  "receiver_emails": "friend@college.edu, teacher@college.edu",
                                  "message": "Here is <b>my lab</b> & notes"})
            check("email upload 200", r.status_code == 200, r.text)
            check("email_status sent", r.json()["email_status"] == "sent")
            check("receivers counted", r.json()["receivers"] == 2)
            check("one email batch sent", len(sent_mail) == 1)
            check("email addressed to both receivers",
                  sent_mail[0]["to"] == ["friend@college.edu", "teacher@college.edu"])
            check("email contains download link", "/f/" in sent_mail[0]["html"]
                  and "/f/" in sent_mail[0]["text"])
            check("email never contains password",
                  "ram@2026" not in sent_mail[0]["html"]
                  and "ram@2026" not in sent_mail[0]["text"])
            check("message escaped in html",
                  "&lt;b&gt;my lab&lt;/b&gt; &amp; notes" in sent_mail[0]["html"]
                  and "<b>my lab</b>" not in sent_mail[0]["html"])
            check("reply_to is sender", sent_mail[0]["reply_to"] == "sender@college.edu")
            email_id = r.json()["id"]
            check("sender stored on share",
                  store.rows[email_id]["sender_email"] == "sender@college.edu")
            check("download_notified starts false",
                  store.rows[email_id]["download_notified"] is False)

            print("first-download notification, once only")
            r = client.post(f"/api/download/{email_id}", json={"password": "ram@2026"})
            check("download with sender 200", r.status_code == 200, r.text)
            check("notification emailed to sender", len(sent_mail) == 2
                  and sent_mail[1]["to"] == ["sender@college.edu"])
            check("download_notified now true",
                  store.rows[email_id]["download_notified"] is True)
            r = client.post(f"/api/download/{email_id}", json={"password": "ram@2026"})
            check("second download sends no notification", len(sent_mail) == 2)

            print("email validation")
            r = client.post("/api/upload",
                            files={"file": ("lab.py", data, "text/plain")},
                            data={"password": "ram@2026",
                                  "receiver_emails": "not-an-email"})
            check("bad receiver email -> 400", r.status_code == 400, r.text)
            r = client.post("/api/upload",
                            files={"file": ("lab.py", data, "text/plain")},
                            data={"password": "ram@2026",
                                  "sender_email": "nope"})
            check("bad sender email -> 400", r.status_code == 400, r.text)
            many = ", ".join(f"u{i}@college.edu" for i in range(6))
            r = client.post("/api/upload",
                            files={"file": ("lab.py", data, "text/plain")},
                            data={"password": "ram@2026", "receiver_emails": many})
            check("6 receivers -> 400", r.status_code == 400, r.text)
            r = client.post("/api/upload",
                            files={"file": ("lab.py", data, "text/plain")},
                            data={"password": "ram@2026", "message": "x" * 1001})
            check("overlong message -> 400", r.status_code == 400, r.text)
            r = client.post("/api/upload",
                            files={"file": ("lab.py", data, "text/plain")},
                            data={"password": "ram@2026"})
            check("no receivers -> email not_requested",
                  r.status_code == 200 and r.json()["email_status"] == "not_requested")
        finally:
            app_module.send_email = real_send

        print("email unconfigured skips gracefully")
        import os
        saved_key = os.environ.pop("RESEND_API_KEY", None)
        try:
            check("send_email without key -> skipped",
                  app_module.send_email(["a@b.edu"], "s", "<p>h</p>", "t") == "skipped")
            app_module._uploads.clear()
            app_module._emails.clear()
            r = client.post("/api/upload",
                            files={"file": ("lab.py", data, "text/plain")},
                            data={"password": "ram@2026",
                                  "receiver_emails": "friend@college.edu"})
            check("upload still works, email skipped",
                  r.status_code == 200 and r.json()["email_status"] == "skipped", r.text)
        finally:
            if saved_key is not None:
                os.environ["RESEND_API_KEY"] = saved_key

        print("email registry + marketing consent")
        app_module._uploads.clear()
        app_module._emails.clear()
        app_module.send_email = fake_send
        try:
            r = client.post("/api/upload",
                            files={"file": ("lab.py", data, "text/plain")},
                            data={"password": "ram@2026",
                                  "sender_email": "Sender@College.edu",
                                  "receiver_emails": "friend@college.edu",
                                  "marketing_consent": "true"})
            check("registry recorded", r.json()["email_registry"] == "recorded")
            srow = store.registry["sender@college.edu"]
            # sender@college.edu already sent once in the email section.
            check("sender counted + consent true",
                  srow["times_sent"] == 2 and srow["marketing_consent"] is True
                  and srow["consent_at"] is not None
                  and srow["unsubscribed"] is False)
            frow = store.registry["friend@college.edu"]
            check("receiver counted + consent false",
                  frow["times_received"] >= 1
                  and frow["marketing_consent"] is False
                  and frow["consent_at"] is None)
            # Second send, box unticked: counts grow, consent kept.
            app_module._uploads.clear()
            r = client.post("/api/upload",
                            files={"file": ("lab.py", data, "text/plain")},
                            data={"password": "ram@2026",
                                  "sender_email": "sender@college.edu",
                                  "receiver_emails": "sender@college.edu"})
            srow = store.registry["sender@college.edu"]
            check("counts increment, self-receive both roles",
                  srow["times_sent"] == 3 and srow["times_received"] == 1)
            check("unticked box keeps existing consent",
                  srow["marketing_consent"] is True)
            # Link-only upload with sender still records sender.
            app_module._uploads.clear()
            r = client.post("/api/upload",
                            files={"file": ("lab.py", data, "text/plain")},
                            data={"password": "ram@2026",
                                  "sender_email": "linkonly@college.edu"})
            check("link-only sender recorded",
                  r.json()["email_registry"] == "recorded"
                  and store.registry["linkonly@college.edu"]["times_sent"] == 1
                  and store.registry["linkonly@college.edu"]["marketing_consent"] is False)
            # No emails at all: skipped, upload fine.
            app_module._uploads.clear()
            r = client.post("/api/upload",
                            files={"file": ("lab.py", data, "text/plain")},
                            data={"password": "ram@2026"})
            check("no emails -> registry skipped",
                  r.status_code == 200 and r.json()["email_registry"] == "skipped")
            # Table missing: upload still succeeds, status failed.
            store.registry_broken = True
            app_module._uploads.clear()
            r = client.post("/api/upload",
                            files={"file": ("lab.py", data, "text/plain")},
                            data={"password": "ram@2026",
                                  "sender_email": "sender@college.edu",
                                  "receiver_emails": "friend@college.edu"})
            check("registry table missing -> upload ok, failed status",
                  r.status_code == 200 and r.json()["email_registry"] == "failed")
            store.registry_broken = False
            # Pure payload logic: unsubscribed + fresh tick re-consents.
            rows = app_module.build_registry_rows(
                [{"email": "a@b.edu", "times_sent": 3, "times_received": 0,
                  "first_seen": "2026-01-01T00:00:00+00:00",
                  "marketing_consent": True,
                  "consent_at": "2026-01-01T00:00:00+00:00",
                  "unsubscribed": True}],
                "a@b.edu", [], True, "2026-12-18T00:00:00+00:00")
            check("re-tick after unsubscribe re-consents",
                  rows[0]["marketing_consent"] is True
                  and rows[0]["unsubscribed"] is False
                  and rows[0]["consent_at"] == "2026-12-18T00:00:00+00:00"
                  and rows[0]["times_sent"] == 4
                  and rows[0]["first_seen"] == "2026-01-01T00:00:00+00:00")
        finally:
            app_module.send_email = real_send

        print("index page serves")
        r = client.get("/")
        check("GET / 200 + has API_BASE", r.status_code == 200
              and "API_BASE" in r.text and "window.__API_BASE__" in r.text)

    print(f"\nAll {len(PASSED)} checks passed.")


if __name__ == "__main__":
    main()
