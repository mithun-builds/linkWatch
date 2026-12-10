// linkWatch — per-recipient tracked links for your resume + LinkedIn.
// One Cloudflare Worker + D1. GET /cv/<slug> logs the open and redirects to your
// resume PDF; GET /in/<slug> does the same for LinkedIn. /dashboard shows who
// opened what, when, and how often (a password you set guards it).

const SCANNER_WINDOW_MS = 60_000; // hits within 60s of "sent" are treated as mail-scanner noise

// User-agent substrings that mean "a machine opened this", not a person.
// Corporate mail security (Proofpoint, Mimecast, Microsoft SafeLinks, Barracuda),
// link unfurlers (Slack, WhatsApp, Telegram), and crawlers.
const BOT_UA = [
  "bot", "crawler", "spider", "slurp", "crawl", "fetch",
  "preview", "scanner", "monitor", "healthcheck", "pingdom", "uptime",
  "proofpoint", "mimecast", "barracuda", "safelinks", "forcepoint", "symantec",
  "microsoft office", "ms-office", "msoffice", "outlook", "office365",
  "googlebot", "applebot", "bingbot", "bingpreview", "yandex", "duckduck",
  "facebookexternalhit", "facebot", "twitterbot", "slackbot", "slack-imgproxy",
  "discordbot", "telegrambot", "whatsapp", "linkedinbot", "skypeuripreview",
  "curl", "wget", "python-requests", "python-urllib", "go-http-client",
  "java/", "okhttp", "axios", "node-fetch", "libwww", "headless", "phantomjs",
];

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;

    try {
      // --- Tracked redirects -------------------------------------------------
      let m;
      if ((m = path.match(/^\/cv\/([A-Za-z0-9_-]+)\/?$/))) {
        return await handleHit(request, env, ctx, m[1], "cv");
      }
      if ((m = path.match(/^\/in\/([A-Za-z0-9_-]+)\/?$/))) {
        return await handleHit(request, env, ctx, m[1], "in");
      }

      // --- Admin surface (auth required) ------------------------------------
      if (path === "/dashboard" || path.startsWith("/admin") || path === "/export.csv") {
        const auth = checkAuth(request, env);
        if (!auth.ok) return loginPage(url);

        if (path === "/admin/init" && request.method === "GET") {
          return await initDb(env, auth);
        }
        if (path === "/admin/settings" && request.method === "POST") {
          return await saveSettings(request, env, auth);
        }
        if (path === "/dashboard" && request.method === "GET") {
          return await dashboard(env, auth);
        }
        if (path === "/export.csv" && request.method === "GET") {
          return await exportCsv(env, auth);
        }
        if (path === "/admin/recipients" && request.method === "POST") {
          return await addRecipient(request, env, auth);
        }
        if ((m = path.match(/^\/admin\/recipients\/([A-Za-z0-9_-]+)\/(sent|replied|delete)$/)) && request.method === "POST") {
          return await recipientAction(env, auth, m[1], m[2]);
        }
        return withAuthCookie(new Response("Not found", { status: 404 }), auth);
      }

      // --- Root -------------------------------------------------------------
      if (path === "/" || path === "") {
        return new Response("linkWatch is running. The dashboard is at /dashboard.", {
          status: 200,
          headers: { "content-type": "text/plain; charset=utf-8" },
        });
      }

      return new Response("Not found", { status: 404 });
    } catch (err) {
      return new Response("linkWatch error: " + (err && err.message ? err.message : String(err)), {
        status: 500,
        headers: { "content-type": "text/plain; charset=utf-8" },
      });
    }
  },
};

// ---------------------------------------------------------------------------
// Hit handling
// ---------------------------------------------------------------------------

async function handleHit(request, env, ctx, slug, kind) {
  // Default targets come from the dashboard Settings panel (stored in D1),
  // falling back to wrangler.toml vars if you never set them in the UI.
  const settings = await getSettings(env);
  const defResume = settings.resume_url || env.RESUME_URL;
  const defLinkedin = settings.linkedin_url || env.LINKEDIN_URL;

  const rec = await env.DB.prepare("SELECT * FROM recipients WHERE slug = ?")
    .bind(slug)
    .first();

  // Unknown slug: redirect to the default target anyway (so a stray/old link still
  // lands somewhere sensible) but log nothing.
  const fallback = kind === "cv" ? defResume : defLinkedin;
  if (!rec) return redirect(fallback || "/");

  const target =
    kind === "cv"
      ? rec.resume_url || defResume
      : rec.linkedin_url || defLinkedin;

  // Log in the background so the redirect is instant.
  ctx.waitUntil(logEvent(request, env, slug, kind));

  return redirect(target || "/");
}

async function logEvent(request, env, slug, kind) {
  try {
    const ua = request.headers.get("user-agent") || "";
    const referer = request.headers.get("referer") || "";
    const country = request.headers.get("cf-ipcountry") || "";
    const purpose =
      (request.headers.get("purpose") || request.headers.get("x-purpose") || "").toLowerCase();

    const isBot = isBotRequest(ua, purpose) ? 1 : 0;
    const ipHash = await hashIp(request, env);

    await env.DB.prepare(
      "INSERT INTO events (slug, kind, ts, ip_hash, ua, referer, country, is_bot) VALUES (?,?,?,?,?,?,?,?)"
    )
      .bind(slug, kind, Date.now(), ipHash, ua.slice(0, 400), referer.slice(0, 300), country, isBot)
      .run();
  } catch (_) {
    // Never let logging failures affect the redirect path.
  }
}

function isBotRequest(ua, purpose) {
  if (!ua) return true; // no UA at all is almost always a scanner
  if (purpose === "prefetch" || purpose === "preview") return true;
  const low = ua.toLowerCase();
  return BOT_UA.some((sig) => low.includes(sig));
}

async function hashIp(request, env) {
  const ip = request.headers.get("cf-connecting-ip") || "";
  if (!ip) return null;
  const salt = env.IP_SALT || env.ADMIN_TOKEN || "linkwatch";
  const data = new TextEncoder().encode(salt + "|" + ip);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)]
    .slice(0, 8) // 16 hex chars is plenty to tell sources apart
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function redirect(location) {
  return new Response(null, {
    status: 302,
    headers: {
      location,
      // Never let a proxy cache the redirect, so every real open is logged.
      "cache-control": "no-store, no-cache, must-revalidate, private",
      pragma: "no-cache",
      "referrer-policy": "no-referrer",
    },
  });
}

// ---------------------------------------------------------------------------
// Auth (one shared password = ADMIN_TOKEN; stored in an HttpOnly cookie)
// ---------------------------------------------------------------------------

function checkAuth(request, env) {
  const token = env.ADMIN_TOKEN || "";
  const url = new URL(request.url);
  const qToken = url.searchParams.get("token");
  const cookieToken = parseCookie(request.headers.get("cookie") || "")["lw_admin"];

  if (token && qToken && timingSafeEqual(qToken, token)) {
    return { ok: true, setCookie: true, token };
  }
  if (token && cookieToken && timingSafeEqual(cookieToken, token)) {
    return { ok: true, setCookie: false, token };
  }
  return { ok: false };
}

function withAuthCookie(response, auth) {
  if (auth && auth.setCookie && auth.token) {
    const r = new Response(response.body, response);
    r.headers.append(
      "set-cookie",
      `lw_admin=${encodeURIComponent(auth.token)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=2592000`
    );
    return r;
  }
  return response;
}

function parseCookie(str) {
  const out = {};
  str.split(";").forEach((part) => {
    const i = part.indexOf("=");
    if (i > -1) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  });
  return out;
}

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function loginPage(url) {
  const body = page(
    "linkWatch — sign in",
    `<div class="card" style="max-width:420px;margin:12vh auto;">
      <h1>linkWatch</h1>
      <p class="muted">Enter your admin password to see the tracker.</p>
      <form method="GET" action="/dashboard">
        <input class="in" type="password" name="token" placeholder="Admin password" autofocus required />
        <button class="btn primary" type="submit" style="margin-top:10px;width:100%;">Open dashboard</button>
      </form>
    </div>`
  );
  return new Response(body, {
    status: 401,
    headers: { "content-type": "text/html; charset=utf-8" },
  });
}

// ---------------------------------------------------------------------------
// Admin actions
// ---------------------------------------------------------------------------

async function initDb(env, auth) {
  const stmts = [
    `CREATE TABLE IF NOT EXISTS recipients (
      slug TEXT PRIMARY KEY, company TEXT NOT NULL DEFAULT '', role TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL, sent_at INTEGER, replied INTEGER NOT NULL DEFAULT 0,
      resume_url TEXT, linkedin_url TEXT, notes TEXT)`,
    `CREATE TABLE IF NOT EXISTS events (
      id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT NOT NULL, kind TEXT NOT NULL, ts INTEGER NOT NULL,
      ip_hash TEXT, ua TEXT, referer TEXT, country TEXT, is_bot INTEGER NOT NULL DEFAULT 0)`,
    `CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)`,
    `CREATE INDEX IF NOT EXISTS idx_events_slug ON events (slug)`,
    `CREATE INDEX IF NOT EXISTS idx_events_ts ON events (ts)`,
  ];
  for (const s of stmts) await env.DB.prepare(s).run();
  return withAuthCookie(redirectTo("/dashboard"), auth);
}

async function getSettings(env) {
  try {
    const rows = (await env.DB.prepare("SELECT key, value FROM settings").all()).results || [];
    const out = {};
    for (const r of rows) out[r.key] = r.value;
    return out;
  } catch (_) {
    return {};
  }
}

async function saveSettings(request, env, auth) {
  const form = await request.formData();
  const resume = (form.get("resume_url") || "").toString().trim();
  const linkedin = (form.get("linkedin_url") || "").toString().trim();
  const upsert =
    "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value";
  await env.DB.prepare(upsert).bind("resume_url", resume).run();
  await env.DB.prepare(upsert).bind("linkedin_url", linkedin).run();
  return withAuthCookie(redirectTo("/dashboard"), auth);
}

async function addRecipient(request, env, auth) {
  const form = await request.formData();
  const company = (form.get("company") || "").toString().trim();
  const role = (form.get("role") || "").toString().trim();
  let slug = (form.get("slug") || "").toString().trim();
  const resume_url = (form.get("resume_url") || "").toString().trim() || null;
  const linkedin_url = (form.get("linkedin_url") || "").toString().trim() || null;
  const notes = (form.get("notes") || "").toString().trim() || null;

  slug = slug ? slugify(slug) : slugify(company) || randomSlug();
  if (!slug) slug = randomSlug();

  // Avoid collisions by suffixing.
  const exists = await env.DB.prepare("SELECT 1 FROM recipients WHERE slug = ?").bind(slug).first();
  if (exists) slug = `${slug}-${randomSlug(3)}`;

  await env.DB.prepare(
    "INSERT INTO recipients (slug, company, role, created_at, resume_url, linkedin_url, notes) VALUES (?,?,?,?,?,?,?)"
  )
    .bind(slug, company, role, Date.now(), resume_url, linkedin_url, notes)
    .run();

  return withAuthCookie(redirectTo("/dashboard"), auth);
}

async function recipientAction(env, auth, slug, action) {
  if (action === "sent") {
    await env.DB.prepare("UPDATE recipients SET sent_at = ? WHERE slug = ?").bind(Date.now(), slug).run();
  } else if (action === "replied") {
    await env.DB.prepare("UPDATE recipients SET replied = CASE replied WHEN 1 THEN 0 ELSE 1 END WHERE slug = ?")
      .bind(slug)
      .run();
  } else if (action === "delete") {
    await env.DB.prepare("DELETE FROM events WHERE slug = ?").bind(slug).run();
    await env.DB.prepare("DELETE FROM recipients WHERE slug = ?").bind(slug).run();
  }
  return withAuthCookie(redirectTo("/dashboard"), auth);
}

function slugify(s) {
  return s
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40);
}

function randomSlug(len = 6) {
  const chars = "abcdefghjkmnpqrstuvwxyz23456789";
  let out = "";
  const bytes = crypto.getRandomValues(new Uint8Array(len));
  for (let i = 0; i < len; i++) out += chars[bytes[i] % chars.length];
  return out;
}

function redirectTo(location) {
  return new Response(null, { status: 303, headers: { location } });
}

// ---------------------------------------------------------------------------
// Dashboard
// ---------------------------------------------------------------------------

async function dashboard(env, auth) {
  const recipients = (await env.DB.prepare("SELECT * FROM recipients ORDER BY created_at DESC").all()).results || [];
  const settings = await getSettings(env);
  const needLinks = !settings.resume_url;

  // Aggregate events per (slug, kind). "Human" excludes bots and the first-minute
  // scanner window after you mark a link sent.
  const scannerClause =
    "(r.sent_at IS NOT NULL AND e.ts >= r.sent_at AND e.ts < r.sent_at + " + SCANNER_WINDOW_MS + ")";
  const humanClause = "e.is_bot = 0 AND NOT " + scannerClause;

  const aggRows =
    (
      await env.DB.prepare(
        `SELECT e.slug AS slug, e.kind AS kind,
           SUM(CASE WHEN ${humanClause} THEN 1 ELSE 0 END) AS human,
           COUNT(*) AS total,
           SUM(CASE WHEN e.is_bot = 1 OR ${scannerClause} THEN 1 ELSE 0 END) AS filtered,
           MAX(CASE WHEN ${humanClause} THEN e.ts ELSE NULL END) AS last_human,
           COUNT(DISTINCT CASE WHEN e.is_bot = 0 THEN e.ip_hash ELSE NULL END) AS sources,
           COUNT(DISTINCT CASE WHEN e.is_bot = 0 THEN date(e.ts/1000,'unixepoch') ELSE NULL END) AS days
         FROM events e JOIN recipients r ON r.slug = e.slug
         GROUP BY e.slug, e.kind`
      ).all()
    ).results || [];

  const agg = {};
  for (const row of aggRows) {
    agg[row.slug] = agg[row.slug] || {};
    agg[row.slug][row.kind] = row;
  }

  const rows = recipients.map((r) => renderRow(r, agg[r.slug] || {})).join("");

  const totalPeople = recipients.length;
  const opened = recipients.filter((r) => (agg[r.slug]?.cv?.human || 0) > 0).length;

  const body = page(
    "linkWatch",
    `<div class="wrap">
      <div class="head">
        <h1>linkWatch</h1>
        <div class="stats">
          <span><b>${totalPeople}</b> recipients</span>
          <span><b>${opened}</b> opened the resume</span>
        </div>
      </div>

      <details class="card addbox"${needLinks ? " open" : ""}>
        <summary>⚙ Resume &amp; LinkedIn links${needLinks ? ' <span class="pill warn">set these first</span>' : ""}</summary>
        <form method="POST" action="/admin/settings" class="grid">
          <label>Resume link <span class="muted">(paste your Google Drive share link)</span><input class="in" name="resume_url" value="${esc(settings.resume_url || "")}" placeholder="https://drive.google.com/file/d/.../view"></label>
          <label>LinkedIn URL<input class="in" name="linkedin_url" value="${esc(settings.linkedin_url || "")}" placeholder="https://www.linkedin.com/in/you"></label>
          <button class="btn primary" type="submit">Save links</button>
        </form>
        <p class="muted small" style="margin:10px 0 0">These are the defaults every /cv and /in link points to. Paste a Drive "Anyone with the link" share URL — no need to redeploy. Override per person in Add recipient below.</p>
      </details>

      <details class="card addbox">
        <summary>+ Add recipient</summary>
        <form method="POST" action="/admin/recipients" class="grid">
          <label>Company<input class="in" name="company" placeholder="Acme Corp" required></label>
          <label>Role<input class="in" name="role" placeholder="Senior PM"></label>
          <label>Custom slug <span class="muted">(optional)</span><input class="in" name="slug" placeholder="auto from company"></label>
          <label>Resume URL override <span class="muted">(optional)</span><input class="in" name="resume_url" placeholder="defaults to global"></label>
          <label>LinkedIn URL override <span class="muted">(optional)</span><input class="in" name="linkedin_url" placeholder="defaults to global"></label>
          <label>Notes<input class="in" name="notes" placeholder="met at meetup / referred by X"></label>
          <button class="btn primary" type="submit">Create links</button>
        </form>
      </details>

      ${recipients.length === 0
        ? `<div class="card empty">No recipients yet. Add one above to get your first tracked link.</div>`
        : `<div class="tablewrap"><table>
            <thead><tr>
              <th>Recipient</th><th>Links</th><th class="num">CV opens</th>
              <th>Last opened</th><th class="num">Sources</th><th class="num">LinkedIn</th>
              <th>Status</th><th></th>
            </tr></thead>
            <tbody>${rows}</tbody>
          </table></div>`
      }

      <p class="foot muted">
        "CV opens" counts human opens only — mail scanners and link unfurlers are filtered out,
        as are hits in the first ${SCANNER_WINDOW_MS / 1000}s after you mark a link <b>sent</b>.
        Several opens across multiple <b>sources</b> or days usually means it was forwarded internally.
        <a href="/export.csv">Export CSV</a>
      </p>
    </div>`
  );

  return withAuthCookie(
    new Response(body, { headers: { "content-type": "text/html; charset=utf-8" } }),
    auth
  );
}

function renderRow(r, a) {
  const cv = a.cv || {};
  const ln = a.in || {};
  const human = cv.human || 0;
  const sources = cv.sources || 0;
  const forwarded = sources > 1;
  const cvPath = `/cv/${r.slug}`;
  const inPath = `/in/${r.slug}`;

  const statusBits = [];
  if (r.sent_at) statusBits.push(`<span class="pill">sent ${fmtDate(r.sent_at)}</span>`);
  if (r.replied) statusBits.push(`<span class="pill ok">replied</span>`);
  if (forwarded) statusBits.push(`<span class="pill warn">forwarded?</span>`);

  return `<tr>
    <td>
      <div class="who"><b>${esc(r.company) || "(no company)"}</b></div>
      <div class="muted small">${esc(r.role)}${r.notes ? " · " + esc(r.notes) : ""}</div>
    </td>
    <td class="links">
      <button class="copy" data-copy="${esc(cvPath)}" title="Copy resume link">CV ⧉</button>
      <button class="copy" data-copy="${esc(inPath)}" title="Copy LinkedIn link">in ⧉</button>
    </td>
    <td class="num"><b class="${human ? "hit" : "muted"}">${human}</b>${
      cv.filtered ? `<div class="muted small">${cv.filtered} filtered</div>` : ""
    }</td>
    <td>${cv.last_human ? fmtDateTime(cv.last_human) : '<span class="muted">—</span>'}${
      cv.days > 1 ? `<div class="muted small">${cv.days} days</div>` : ""
    }</td>
    <td class="num">${sources || '<span class="muted">0</span>'}</td>
    <td class="num">${ln.human || '<span class="muted">0</span>'}</td>
    <td>${statusBits.join(" ") || '<span class="muted">—</span>'}</td>
    <td class="actions">
      <form method="POST" action="/admin/recipients/${r.slug}/sent"><button class="btn tiny" title="Set sent time (starts the scanner filter window)">${r.sent_at ? "Re-mark sent" : "Mark sent"}</button></form>
      <form method="POST" action="/admin/recipients/${r.slug}/replied"><button class="btn tiny">${r.replied ? "Unreply" : "Replied"}</button></form>
      <form method="POST" action="/admin/recipients/${r.slug}/delete" onsubmit="return confirm('Delete ${esc(r.company)} and its view history?')"><button class="btn tiny danger">Del</button></form>
    </td>
  </tr>`;
}

async function exportCsv(env, auth) {
  const recipients = (await env.DB.prepare("SELECT * FROM recipients ORDER BY created_at DESC").all()).results || [];
  const scannerClause =
    "(r.sent_at IS NOT NULL AND e.ts >= r.sent_at AND e.ts < r.sent_at + " + SCANNER_WINDOW_MS + ")";
  const humanClause = "e.is_bot = 0 AND NOT " + scannerClause;
  const aggRows =
    (
      await env.DB.prepare(
        `SELECT e.slug AS slug, e.kind AS kind,
           SUM(CASE WHEN ${humanClause} THEN 1 ELSE 0 END) AS human,
           MAX(CASE WHEN ${humanClause} THEN e.ts ELSE NULL END) AS last_human,
           COUNT(DISTINCT CASE WHEN e.is_bot = 0 THEN e.ip_hash ELSE NULL END) AS sources
         FROM events e JOIN recipients r ON r.slug = e.slug GROUP BY e.slug, e.kind`
      ).all()
    ).results || [];
  const agg = {};
  for (const row of aggRows) (agg[row.slug] = agg[row.slug] || {})[row.kind] = row;

  const header = ["company", "role", "slug", "cv_link", "in_link", "sent_at", "replied", "cv_opens", "last_opened", "sources", "linkedin_opens", "notes"];
  const lines = [header.join(",")];
  for (const r of recipients) {
    const cv = agg[r.slug]?.cv || {};
    const ln = agg[r.slug]?.in || {};
    lines.push(
      [
        r.company, r.role, r.slug,
        `/cv/${r.slug}`, `/in/${r.slug}`,
        r.sent_at ? new Date(r.sent_at).toISOString() : "",
        r.replied ? "yes" : "no",
        cv.human || 0,
        cv.last_human ? new Date(cv.last_human).toISOString() : "",
        cv.sources || 0,
        ln.human || 0,
        r.notes || "",
      ]
        .map(csv)
        .join(",")
    );
  }
  return withAuthCookie(
    new Response(lines.join("\n"), {
      headers: {
        "content-type": "text/csv; charset=utf-8",
        "content-disposition": 'attachment; filename="linkwatch.csv"',
      },
    }),
    auth
  );
}

function csv(v) {
  const s = v == null ? "" : String(v);
  return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}

// ---------------------------------------------------------------------------
// View helpers
// ---------------------------------------------------------------------------

function fmtDate(ms) {
  return new Date(ms).toISOString().slice(0, 10);
}
function fmtDateTime(ms) {
  const d = new Date(ms);
  return d.toISOString().slice(0, 10) + " " + d.toISOString().slice(11, 16) + "Z";
}
function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])
  );
}

function page(title, inner) {
  return `<!doctype html><html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>${esc(title)}</title>
<style>
  :root{
    --bg:#0f1115; --panel:#171a21; --panel2:#1d212b; --line:#2a2f3a;
    --fg:#e8eaed; --muted:#9aa3b2; --accent:#4f8cff; --ok:#39c08a; --warn:#e0a53b; --danger:#e05a5a;
  }
  @media (prefers-color-scheme: light){
    :root:not([data-theme="dark"]){
      --bg:#f6f7f9; --panel:#ffffff; --panel2:#f0f2f6; --line:#e2e5ea;
      --fg:#1a1d24; --muted:#6b7280; --accent:#2563eb; --ok:#13936a; --warn:#b4791a; --danger:#c23b3b;
    }
  }
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;padding:16px}
  h1{font-size:20px;margin:0}
  a{color:var(--accent)}
  .muted{color:var(--muted)}
  .small{font-size:12px}
  .wrap{max-width:1040px;margin:0 auto}
  .head{display:flex;align-items:baseline;justify-content:space-between;gap:16px;flex-wrap:wrap;margin:4px 0 16px}
  .stats{display:flex;gap:16px;color:var(--muted);font-size:13px}
  .stats b{color:var(--fg)}
  .card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px;margin-bottom:16px}
  .addbox summary{cursor:pointer;font-weight:600}
  .grid{display:grid;grid-template-columns:repeat(2,1fr);gap:12px;margin-top:14px}
  .grid label{display:flex;flex-direction:column;gap:4px;font-size:13px;color:var(--muted)}
  .grid button{grid-column:1/-1;justify-self:start}
  .in{background:var(--panel2);border:1px solid var(--line);border-radius:8px;color:var(--fg);padding:9px 10px;font-size:14px;width:100%}
  .in:focus{outline:2px solid var(--accent);outline-offset:0}
  .btn{background:var(--panel2);border:1px solid var(--line);color:var(--fg);border-radius:8px;padding:8px 12px;font-size:13px;cursor:pointer}
  .btn:hover{border-color:var(--accent)}
  .btn.primary{background:var(--accent);border-color:var(--accent);color:#fff;font-weight:600}
  .btn.tiny{padding:4px 8px;font-size:12px}
  .btn.danger:hover{border-color:var(--danger);color:var(--danger)}
  .tablewrap{overflow-x:auto;border:1px solid var(--line);border-radius:12px}
  table{border-collapse:collapse;width:100%;min-width:760px;background:var(--panel)}
  th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top}
  th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);font-weight:600}
  tr:last-child td{border-bottom:none}
  .num{text-align:right}
  .hit{color:var(--ok)}
  .who b{font-size:14px}
  .links{white-space:nowrap}
  .copy{background:var(--panel2);border:1px solid var(--line);color:var(--fg);border-radius:6px;padding:3px 7px;font-size:12px;cursor:pointer;margin-right:4px}
  .copy:hover{border-color:var(--accent)}
  .copy.done{border-color:var(--ok);color:var(--ok)}
  .actions{white-space:nowrap}
  .actions form{display:inline-block;margin-right:4px}
  .pill{display:inline-block;background:var(--panel2);border:1px solid var(--line);border-radius:999px;padding:2px 8px;font-size:11px;color:var(--muted);white-space:nowrap}
  .pill.ok{color:var(--ok);border-color:var(--ok)}
  .pill.warn{color:var(--warn);border-color:var(--warn)}
  .empty{text-align:center;color:var(--muted)}
  .foot{margin-top:16px;font-size:12px}
  @media (max-width:560px){ .grid{grid-template-columns:1fr} }
</style></head><body>${inner}
<script>
  // Build absolute links on the client so copy buttons carry the real origin.
  document.querySelectorAll(".copy").forEach(function(b){
    b.addEventListener("click", function(){
      var url = location.origin + b.getAttribute("data-copy");
      navigator.clipboard.writeText(url).then(function(){
        var t = b.textContent; b.textContent = "copied"; b.classList.add("done");
        setTimeout(function(){ b.textContent = t; b.classList.remove("done"); }, 1200);
      });
    });
  });
</script></body></html>`;
}
