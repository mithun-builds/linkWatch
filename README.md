# linkWatch

Per-recipient tracked links for your resume and LinkedIn, on one free Cloudflare Worker + D1.

You write each job email by hand in Gmail. Instead of attaching a PDF (which can't be tracked), you paste that person's unique link:

- `https://<you>.workers.dev/cv/acme` → logs the open, redirects to your resume PDF
- `https://<you>.workers.dev/in/acme` → logs the open, redirects to your LinkedIn

Then `/dashboard` shows who opened your resume, when, how many times, and whether it looks forwarded. No pixel, no extension, nothing sent on your behalf.

## What it tells you

- **Opened or not** — who looked at the resume and when. Your cue to follow up.
- **Repeat opens** — several opens over a few days usually means it was forwarded internally (shown as a `forwarded?` pill when opens come from more than one source).
- **LinkedIn clicks** — captured per recipient, which the free LinkedIn "who viewed you" list won't reliably show.

Mail-security scanners (Proofpoint, Mimecast, Microsoft SafeLinks, etc.) and link unfurlers are filtered out by user-agent, and opens in the first 60 seconds after you mark a link **sent** are ignored as scanner noise — so the counts reflect real humans.

---

## Setup (about 10 minutes, all free tier)

You need a Cloudflare account and the Wrangler CLI.

### 1. Install deps

```bash
npm install
```

### 2. Create the D1 database

```bash
npx wrangler d1 create linkwatch
```

Copy the `database_id` it prints into `wrangler.toml` (replace `REPLACE_WITH_D1_DATABASE_ID`).

### 3. Create the tables

```bash
npm run db:init
```

### 4. (Optional) Fallback URLs in config

You'll normally set the resume and LinkedIn links **from the dashboard** after deploy
(see step 7) — no redeploy needed to change them. The `RESUME_URL` / `LINKEDIN_URL`
values in `wrangler.toml` are only fallbacks used until you save links in the dashboard,
so you can leave them as-is for now.

### 5. Set your secrets

```bash
npx wrangler secret put ADMIN_TOKEN   # a long random password — guards the dashboard
npx wrangler secret put IP_SALT       # any random string — salts the one-way IP hash
```

### 6. Deploy

```bash
npm run deploy
```

Wrangler prints your URL, e.g. `https://linkwatch.<you>.workers.dev`.

### 7. Open the dashboard and set your links

Go to `https://linkwatch.<you>.workers.dev/dashboard` and enter your `ADMIN_TOKEN`.

In the **⚙ Resume & LinkedIn links** panel at the top, paste:

- **Resume link** — your Google Drive share URL. In Drive: right-click the PDF → Share →
  *Anyone with the link* → *Viewer* → Copy link. Paste it as-is (the `.../view` link opens
  Google's in-browser PDF viewer; or use `https://drive.google.com/uc?export=download&id=FILE_ID`
  to hand over the file directly).
- **LinkedIn URL** — your profile.

Save. Every `/cv` and `/in` link now points there — change it anytime from this panel, no
redeploy. Then add your first recipient below.

---

## Daily use

1. In the dashboard, **+ Add recipient** → company + role. You get a `/cv/<slug>` and `/in/<slug>` link (copy buttons on each row).
2. Compose the email in Gmail as normal. Paste that person's `/cv` link where you'd mention your resume, and the `/in` link for LinkedIn.
3. Send, then click **Mark sent** on that row. (This starts the 60-second scanner-filter window — do it right when you send.)
4. Watch the **CV opens** column. When it moves, that's your follow-up cue. When they reply, click **Replied**.

Export anytime via **Export CSV** (or `/export.csv`) if you'd rather track company/role/replied in a Google Sheet.

## Local development

```bash
cp .dev.vars.example .dev.vars   # fill in ADMIN_TOKEN + IP_SALT
npm run db:init:local
npm run dev
```

## Notes & trade-offs

- **Link-only vs attachment.** For cold outreach to hiring managers and founders, go link-only — an attached PDF can't be tracked and will undercount your opens. For formal application portals that expect a file, attach the PDF there; those opens just won't show up here.
- **Custom domain.** A `workers.dev` address works fine. To use your own (e.g. `mithun.xyz/cv/...`), add the domain to Cloudflare and a route in `wrangler.toml` — no code changes.
- **Privacy.** Viewer IPs are never stored raw; only a short salted hash, used to tell distinct sources apart (the forwarded-signal). No cookies are set on the public `/cv` and `/in` links.
- **False opens.** Corporate scanners that fetch links are filtered by user-agent and by the sent-time window. A clever scanner can still slip through, so treat a single open within seconds of sending with mild suspicion; repeat opens are the reliable signal.

## How it works

- `src/index.js` — the whole Worker: redirect handlers, D1 logging, bot filtering, the dashboard, and admin actions.
- `schema.sql` — the two tables (`recipients`, `events`).
- `wrangler.toml` — bindings, the two redirect URLs, D1 binding.

Secrets (`ADMIN_TOKEN`, `IP_SALT`) live in Cloudflare, never in the repo.
