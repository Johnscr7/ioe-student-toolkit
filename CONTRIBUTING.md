# Contributing to IOE Student Toolkit

Thanks for helping make this useful for IOE students. A few ground rules:

## How to contribute

1. Fork the repo and create a branch for your change.
2. Keep changes small and focused — one problem per pull request.
3. Describe the problem your change solves, not just what you changed.
4. Test by opening `index.html` in a browser (no build step) and exercising the feature you touched.

## What we accept

- Bug fixes and small features from the roadmap in `README.md`.
- Better mobile layout, accessibility improvements, and clearer wording.
- Translations (Nepali) — keep the English strings as fallback.

## What we don't accept

- **No build tools, no CDNs, no external dependencies.** The app must keep working offline from `file://`.
- **No tracking, analytics, or network calls of any kind.**
- **No invented data.** Never hard-code a routine, exam date, or teacher name as if it were real. Real data belongs in the user's own localStorage, not in the repo.
- No changes to the seeded real entries (the Communication English assignment) without a verifiable source.

## Code style

- Plain, commented JavaScript. If something is non-obvious, add a short comment.
- Keep IDs in `index.html` and `app.js` in sync — the app has no tests, so check by hand.
- Match the existing CSS (custom properties in `styles.css`).
