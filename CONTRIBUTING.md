# Contributing to LabDrop

Thanks for helping make this useful for college students. A few ground rules:

## How to contribute

1. Fork the repo and create a branch for your change.
2. Keep changes small and focused — one problem per pull request.
3. Describe the problem your change solves, not just what you changed.
4. Test with the backend running locally (`backend/.venv/bin/uvicorn app:app --port 8001`) and exercise the feature you touched.

## What we accept

- Bug fixes and small features from the roadmap in `README.md`.
- Better mobile layout, accessibility improvements, and clearer wording.
- Translations — keep the English strings as fallback.

## What we don't accept

- **No tracking or analytics of any kind.**
- **No changes that weaken the security controls** (encryption, password lockout, upload validation, expiry) without a clear reason.
- **No invented data.** Never hard-code names, dates, or file contents as if they were real.

## Code style

- Plain, commented JavaScript. If something is non-obvious, add a short comment.
- Keep IDs in `index.html` and the backend API in sync, and run `backend/test_supabase_store.py` after backend changes.
- Match the existing styling (Tailwind via CDN, forest-green/gold theme).
