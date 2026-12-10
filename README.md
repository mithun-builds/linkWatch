# linkWatch

Tracked links with open analytics, on one free Cloudflare Worker + D1.

Make a short link to **any** destination URL, share it (email, DM, a doc, a profile — anywhere you paste a link), and see who opened it, when, how often, and whether it looks forwarded. No pixel, no tracking script on the destination, nothing sent on your behalf.

- `https://<you>.workers.dev/l/acme-deck` → logs the open, redirects to whatever URL you pointed it at
- `/dashboard` → password-protected view of every link and its opens

## Run your own — free, ~5 minutes

Anyone can host their own copy. You just need a (free) **Cloudflare account** and **Node.js** — no servers, no credit card, no monthly cost on the free tier.

**One command.** Fork or clone this repo, then from the project folder run:

```bash
npm run setup
```

It installs dependencies, logs you into Cloudflare, creates the database, generates an `IP_SALT`, asks you to set a dashboard password (`ADMIN_TOKEN`), creates the tables, and deploys. At the end you get your own `https://linkwatch.<you>.workers.dev` — open `/dashboard`, sign in, and create your first link.

> Prefer to click? (the repo must be public for this)
>
> [![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/mithun-builds/linkWatch)
>
> After the button finishes, set the `ADMIN_TOKEN` and `IP_SALT` secrets in the Cloudflare dashboard and run the one-time DB init (`npm run db:init`).

Rather do it by hand? The step-by-step is below.

### Example uses

- A **resume / portfolio PDF** sent to different companies (one link each → see who opened it)
- A **pitch deck or proposal** per prospect
- A **pricing page, Calendly, or signup link** across channels (compare which gets opened)
- A **file download** you want delivery confirmation for

Because the destination is just a URL you set per link, the tool doesn't care what it points to.

## What it tells you

- **Opened or not** — who opened the link and when. Your cue to follow up.
- **Repeat opens / multiple sources** — opens from more than one source or across several days usually means the link was forwarded (shown as a `forwarded?` flag).
- **Human vs noise** — mail-security scanners (Proofpoint, Mimecast, Microsoft SafeLinks…) and link unfurlers are filtered out by user-agent, and opens in the first 60 seconds after you mark a link **shared** are ignored as scanner noise. The "Opens" count reflects real people.
- **Privacy** — viewer IPs are never stored raw, only a short salted hash used to tell distinct sources apart.

---

## Setup (about 10 minutes, all free tier)

You need a Cloudflare account and the Wrangler CLI.

### 1. Install deps

```bash
npm install
```

### 2. Log in to Cloudflare (first time only)

```bash
npx wrangler login
```

### 3. Create the D1 database

```bash
npx wrangler d1 create linkwatch
```

Copy the printed `database_id` into `wrangler.toml` (replace `REPLACE_WITH_D1_DATABASE_ID`).

### 4. Create the tables

```bash
npm run db:init
```

### 5. Set your secrets

```bash
npx wrangler secret put ADMIN_TOKEN   # a long random password — guards the dashboard
npx wrangler secret put IP_SALT       # any random string — salts the one-way IP hash
```

Optionally, set `DEFAULT_URL` in `wrangler.toml` — where an unknown or retired `/l/<slug>` sends people (leave blank to return 404).

### 6. Deploy

```bash
npm run deploy
```

Wrangler prints your URL, e.g. `https://linkwatch.<you>.workers.dev`.

### 7. Open the dashboard

Go to `https://linkwatch.<you>.workers.dev/dashboard`, enter your `ADMIN_TOKEN`, and create your first link.

---

## Daily use

1. **+ New tracked link** → give it a **label** (what/who it's for) and the **destination URL**. Optionally a group and a note. You get a `/l/<slug>` link (copy button on the row).
2. Paste that link wherever you're sharing it. Then click **Mark shared** on the row — this starts the 60-second scanner-filter window, so do it right when you send.
3. Watch the **Opens** column. When it moves, that's your follow-up cue.
4. Need to repoint a link? Edit the **Destination** inline on the row and Save — no redeploy.

Export anytime via **Export CSV** (or `/export.csv`).

### Hosting a file you link to (e.g. a PDF)

The destination is any public URL. For a PDF on **Google Drive**: right-click → Share → *Anyone with the link* → *Viewer* → Copy link. Paste the `.../view` link (opens Google's in-browser viewer) or use `https://drive.google.com/uc?export=download&id=FILE_ID` to hand over the file directly. Dropbox, R2, or any static host works too.

## Local development

```bash
cp .dev.vars.example .dev.vars   # fill in ADMIN_TOKEN + IP_SALT
npm run db:init:local
npm run dev
```

## Notes & trade-offs

- **Custom domain.** A `workers.dev` address works fine. To use your own (e.g. `go.mydomain.com/l/...`), add the domain to Cloudflare and a route in `wrangler.toml` — no code changes.
- **Link-only tracking.** You can only track a link, not an attachment. If you attach a file *and* link it, opens of the attachment won't show up here.
- **False opens.** Scanners are filtered by user-agent and by the shared-time window, but a clever one can slip through. Treat a single open seconds after sharing with mild suspicion; repeat opens across sources are the reliable signal.

## How it works

- `src/index.js` — the whole Worker: the `/l/<slug>` redirect, D1 logging, bot filtering, the dashboard, and admin actions.
- `schema.sql` — two tables: `links` (slug → destination) and `events` (one row per open).
- `wrangler.toml` — bindings, the optional `DEFAULT_URL`, D1 binding.

Secrets (`ADMIN_TOKEN`, `IP_SALT`) live in Cloudflare, never in the repo.
