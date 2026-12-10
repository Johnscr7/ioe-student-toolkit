# IOE Student Toolkit

A free, open-source, **offline-first** web app for BCT (Computer Engineering) students at IOE Pulchowk, Nepal.

No account. No server. No tracking. Open `index.html` and it works — your data never leaves your device.

## The problem it solves

IOE students juggle a Sunday–Friday routine, assignment deadlines across subjects, exam dates, and GPA math — usually across scattered screenshots, group-chat messages, and memory. Miss one deadline and it costs marks.

This toolkit puts it all in one place that works even with no internet:

- **Weekly routine** — Sunday–Friday grid (the Nepal teaching week). Add, edit, and delete classes with subject, teacher, time, and room.
- **Assignment tracker** — subject, title, due date, and status (to do / doing / done). Shows days-left countdowns, highlights overdue work, sorts by due date.
- **Exam countdown** — add exams with dates and see days remaining at a glance.
- **Subjects** — an editable list for the semester.
- **GPA calculator** — enter marks and credit hours, get your GPA on the IOE-style 4.0 scale.
- **"Up next" hint** — looks at your routine and the current time to show your next class.
- **Backup** — export everything as JSON, import it on another device.

## How to use

**Option 1 — open the file (works offline):**

```text
Download this folder, then double-click index.html.
```

**Option 2 — GitHub Pages (free hosting):**

1. Fork or clone this repo.
2. In the repo settings, enable GitHub Pages from the `main` branch.
3. Open the published URL — the built CSS (`tailwind.css`) is committed, so there's no build step to deploy.

**Then:**

1. Go to **Weekly Routine**, delete the example row, and add your real classes.
2. Go to **Subjects** and add your subjects for the semester.
3. Add your assignments and exams as they are announced.
4. Use **Export backup** before clearing browser data or switching devices.

## What comes pre-filled (and what doesn't)

Only facts that were verified are pre-filled:

- **Assignment:** Communication English — Assignment I (Technical Communication, Unit I), due **2026-12-13**.
- **Subject:** Communication English.
- **Routine:** one row, clearly labelled **EXAMPLE**, so you can see the format.

Everything else — your routine, other subjects, exam dates, teacher names — is **yours to fill in**. Nothing about your timetable was guessed. If a date in the app looks wrong, it is a placeholder: correct it.

## Tech

- Plain HTML and JavaScript, styled with **Tailwind CSS v4 via CDN** (`cdn.jsdelivr.net/npm/@tailwindcss/browser@4`) — the theme and component styles live in a `<style type="text/tailwindcss">` block in `index.html`, so there is no build step to deploy. Note: the styling needs internet on first load; your data (localStorage) still works offline.
- The local build files (`src/input.css`, `tailwind.css`, `package.json`) are kept as a backup — `npm run build:css` rebuilds the same design into `tailwind.css` if you ever want to go back to fully offline styling.
- Data is stored in `localStorage` under the key `ioe-toolkit-v1`.
- Works from `file://` and any static host.
- Mobile-friendly, single-page app.

## Roadmap

- [ ] Bikram Sambat (BS) date display alongside AD
- [ ] Routine templates per semester (BCT 2082 batch, etc.)
- [ ] Import routine from a CSV
- [ ] Optional reminders via browser notifications
- [ ] Nepali language toggle

Ideas and pull requests are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

## Contributing

Short version: fork, make a small focused change, open a pull request, describe what problem it solves. Please don't add CDNs or tracking — the app must stay offline-first. Full guide in [CONTRIBUTING.md](CONTRIBUTING.md).

## Privacy

There is no server, no analytics, and no account. Your routine, assignments, and exams are stored only in your own browser's localStorage. Exporting a backup downloads a JSON file to your device — nothing is uploaded anywhere.

## License

MIT — see [LICENSE](LICENSE). Copyright 2026 John Dhakal.

*Not affiliated with IOE, Pulchowk Campus, or Tribhuvan University.*
