# LabDrop — Secure Lab File Share for College Students

A free, open-source tool for college students.

The problem: after a lab, students have one week to submit the lab assignment. The lab computers don't have their social media apps logged in, so getting files off the lab PC means photographing the screen — tedious and boring.

The fix: upload the lab files (or a whole folder) here, set a password, and get a short link + QR code. Open the link on your phone, scan the QR, enter the password, download the file. The link expires automatically after 1, 3 or 7 days, chosen by the uploader (default 7).

## Created by

John Dhakal — Computer Engineering student, building free tools for college students around the world.

- Facebook: https://www.facebook.com/AslJohn1
- Instagram: https://www.instagram.com/johndhakal/
- TikTok: https://www.tiktok.com/@_johndhakal
- Email (collaborations, bugs, ideas): johndhakaldai@gmail.com

Support LabDrop: the site shows QR codes for Khalti and NIC Asia MoBank — scan either with your banking app to support the project. LabDrop is free and runs on free hosting.

## How it works

1. Drop a zipped lab folder (max 5 MB). Zip the folder on the lab PC first, or drop a whole folder here and it gets zipped in your browser before upload.
2. Set a password. Choose link expiry: 1, 3 or 7 days (default 7).
3. Send by email to up to 5 receivers (they get the download link and your message, never the file or the password), or get a link like `https://your-host/f/9f2c…a41b` plus a QR code. Share the password separately. If you add your own email, you get one notification when the file is first downloaded.
4. Anyone with the link + password can download. After 5 wrong password tries the link locks. Expired links are deleted automatically.

## Security

- Link ID: 32 random hex characters (`secrets.token_hex(16)`, 128 bits) — not guessable.
- Encryption: AES-256-GCM. The key is derived from your password with Argon2id (time_cost=3, memory_cost=64 MiB, parallelism=2) + a random 16-byte salt, with a random 12-byte nonce. The password and the key are never stored. A wrong password makes GCM decryption fail.
- Integrity: a SHA-256 of the original file is stored and checked on download.
- Upload validation: extension allowlist (`pdf, docx, zip, png, jpg` + programming files: `py, c, cpp, h, hpp, html, css, js, ts, jsx, tsx, json, ipynb, java, go, rs, php, rb, sh, sql, md, txt, xml, yaml, yml, csv`), real content (magic-byte) check, and a known-malware hash check (Team Cymru Malware Hash Registry, free, no API key). Zip bombs are rejected (uncompressed cap 50 MB, max 500 entries) and path traversal (`../`) in zip entries is stripped/rejected.
- Downloads: served with `Content-Disposition: attachment` — files are never executed or rendered in the browser.
- Rate limits: 10 uploads/hour per IP; 5 failed password attempts locks a link.

### Honest notes — read this

- The server sees your file in plain text briefly. Scanning and encryption happen on the server *after* upload (encrypt-after-scan), because the server can't scan a file it can't read. If the browser encrypted first, malware scanning would be impossible. For a college tool this is the practical choice — but don't upload anything you wouldn't trust the server operator with.
- Passwords travel in requests. Use HTTPS in production so the password and the file can't be sniffed on the network.
- Malware scan is a known-malware hash check, not a full antivirus engine. Each upload's MD5 and SHA-1 are looked up in Team Cymru's Malware Hash Registry over DNS-over-HTTPS (Google, falling back to Cloudflare). Only the hashes leave the server — the file itself is never sent to any third party. A hash match means a known malware sample and the upload is rejected. No match means "Clean". This catches known malware, not new or unknown malware; a full engine scan would need a paid API or a host that can run a ClamAV daemon. If the lookup itself fails (network error), the upload still works and records `scan_status="unavailable"`.

## Architecture (free tier, $0)

| Piece | Host | Notes |
|---|---|---|
| Frontend (`index.html`) | Vercel (free) | Static page, Tailwind via CDN. `/api/*` and `/f/*` are rewritten to the backend (see `vercel.json`). |
| Backend (FastAPI) | Render (free web service) | Stateless — no local disk or SQLite. See `backend/render.yaml`. Sleeps after 15 min idle; first request after a quiet spell takes ~30–60 s to wake. |
| Metadata + encrypted blobs | Supabase (free) | Postgres table `public.shares` + private Storage bucket `blobs`. Schema in `backend/supabase_schema.sql`. 1 GB storage — about 200 max-size (5 MB) files at once, with up to 7-day expiry and auto-cleanup. Free projects pause after 7 days of inactivity and can be resumed from the dashboard. |

## Run it locally

```bash
cd backend
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env   # fill in your Supabase credentials — never commit .env
.venv/bin/uvicorn app:app --host 127.0.0.1 --port 8000
```

Required environment variables (see `backend/.env.example`):

| Variable | Purpose |
|---|---|
| `SUPABASE_URL` | Your Supabase project URL |
| `SUPABASE_SERVICE_ROLE_KEY` | Service-role key — server-side only, bypasses RLS. Never expose it in the frontend or commit it. |
| `SUPABASE_BUCKET` | Storage bucket name (default `blobs`) |
| `PUBLIC_BASE_URL` | Public address used in links and QR codes, e.g. `https://labdrop.example.com` |
| `CORS_ORIGINS` | Allowed frontend origins. Unset = same-origin only (no CORS). Set it ONLY if the frontend is ever hosted on a different origin than the API — the Vercel rewrites proxy `/api/*` and `/f/*` to the backend, so browser calls are same-origin and no CORS is needed. |
| `TRUSTED_HOSTS` | Proxy hosts trusted for `X-Forwarded-For` (default `"*"`). The per-IP rate limits key on the first forwarded hop; behind Render's proxy that is the real client. Set it to the proxy hosts when they are known. |
| `CLEANUP_SECRET` | Secret required as the `X-Cleanup-Secret` header on `POST /api/cleanup`. Unset = the endpoint refuses every request (fail closed). Render generates one via `backend/render.yaml`. |

## Deploy

1. Supabase: create a free project, a private Storage bucket (`blobs`), and run `backend/supabase_schema.sql` in the SQL Editor. Grant the service role access: `GRANT ALL ON public.shares TO service_role;` (the schema file also creates the `increment_failed_attempts` RPC used for the atomic lockout counter — run the whole file).
2. Render: connect the GitHub repo and deploy from `backend/render.yaml` (free plan), setting the env vars above in the dashboard (`CLEANUP_SECRET` is generated by Render).
3. Vercel: deploy the repo root, set the real Render backend URL in `vercel.json` rewrites first.

## API

| Endpoint | Method | Description |
|---|---|---|
| `/api/upload` | POST | Multipart `file` + `password` + optional `expiry_days` (1, 3 or 7, default 7), `sender_email`, `receiver_emails` (up to 5, comma-separated), `message` (max 1000 chars). Returns the link, id, filename, size, SHA-256, scan status, expiry, `email_status` (sent/skipped/failed/not_requested) and receiver count. |
| `/api/info/<id>` | GET | Filename, size, expiry, scan status. No sensitive data. |
| `/api/download/<id>` | POST | JSON `{"password": "..."}`. Returns the file as an attachment. Wrong password → 403 and counts toward the 5-attempt lockout. |
| `/api/qr/<id>` | GET | PNG QR code of the full download URL. |
| `/api/cleanup` | POST | Deletes expired shares (blob + row). Requires header `X-Cleanup-Secret: <CLEANUP_SECRET>`. Returns `{"deleted": n}`. |
| `/f/<id>` | GET | Password page for a share link. |

## Email sending (optional, Resend)

Email is off until configured, and uploads work fine without it
(`email_status: "skipped"`). To turn it on:

1. Create a free account at resend.com and create an API key.
2. In the Render dashboard, add env vars `RESEND_API_KEY` (the key)
   and `EMAIL_FROM` (for example `LabDrop <noreply@johndhakal.com.np>`).
3. Run the new column statements at the end of
   `backend/supabase_schema.sql` in the Supabase SQL editor, so the
   sender address is stored for the first-download notification.
   Uploads still work before this step, only the notification needs it.
4. Note: Resend's default sender `onboarding@resend.dev` only delivers
   to the Resend account owner's own email. Verify your domain in
   Resend (DNS records) to email anyone.

Receivers are emailed the download link and the sender's message only.
The file and the password are never emailed.

Sender and receiver emails are also saved in an `email_registry`
table (see `backend/supabase_schema.sql`) with send/receive counts.
Marketing consent is only recorded when a sender ticks the updates
box on the upload form; receivers are stored with consent false.
No marketing email is sent by this code, the table is a list only.
Uploads work fine before the table is created, the registry write
just logs and reports `email_registry: "failed"`.

## Cleanup of expired files

Expired blobs + database rows are deleted on server startup. To run cleanup on demand:

```bash
python app.py cleanup        # from backend/ — CLI, no secret needed
# or: curl -X POST http://localhost:8000/api/cleanup -H "X-Cleanup-Secret: $CLEANUP_SECRET"
```

On Render, add a free cron job hitting `POST /api/cleanup` hourly with the `X-Cleanup-Secret` header set to the generated value — the backend keeps no local scheduler.

## Security hardening (post-audit)

The code passed a Cloudflare security-audit skill review (see `~/security-audit-skill/ioe-student-toolkit/run-1/`); these controls come from it:

- Uploads are rejected on an oversized `Content-Length` before reading, then streamed in 64 KB chunks with a hard 5 MB abort — no unbounded body is ever buffered.
- Download bodies are read via `request.stream()` with a 4 KB cap; the link id is validated (`^[0-9a-f]{32}$`) before the body is read.
- Failed download attempts increment atomically via the `increment_failed_attempts` Postgres RPC, so concurrent guesses can't bypass the 5-attempt lock; downloads are also rate-limited to 20/hour per IP.
- `ProxyHeadersMiddleware` (`TRUSTED_HOSTS`) plus `uvicorn --proxy-headers` make per-IP limits work behind Render's proxy.
- CORS is same-origin only unless `CORS_ORIGINS` is set; CDN scripts are pinned (`@tailwindcss/browser@4.3.5`, JSZip 3.10.1) with sha384 SRI hashes; every response carries a Content-Security-Policy, and inline scripts use a per-response nonce.
- Zip entries are checked after normalizing `\` to `/`, and symlink / drive-letter / absolute paths are rejected. Filenames in `Content-Disposition` are sanitized plus RFC 5987-encoded.
- The old `StaticFiles` mount that served the whole repo root is removed; only `/` (the frontend) and the API routes exist.

## Tech

- Backend: Python + FastAPI, `cryptography` (AES-256-GCM), `argon2-cffi`, `qrcode`, `supabase-py`.
- Frontend: single `index.html`, Tailwind CSS v4 via CDN, JSZip (browser-side folder zipping). Nothing is stored in the browser — uploads go to the server above, and only the encrypted blob is kept there.

## Roadmap / possible extras

- One-time download mode (link dies after the first successful download).
- Teacher view: one link that collects submissions from a whole class.
- Optional CAPTCHA / stricter per-IP upload limits.
- A full antivirus engine scan (the hash check catches known malware samples only).

Ideas and pull requests are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT — see [LICENSE](LICENSE). Copyright 2026 John Dhakal.

*Not affiliated with any college or university.*
