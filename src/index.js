// linkWatch — tracked links with open analytics, on one Cloudflare Worker + D1.
//
// Make a short link to ANY destination URL. Share it (email, DM, doc, anywhere).
// GET /l/<slug> logs the open and redirects to the destination. The /dashboard
// (password-protected) shows who opened each link, when, how often, and whether
// it looks forwarded. No pixel, no tracking script on the destination.
//
// Common uses: a resume or portfolio PDF, a pitch deck, a proposal, a pricing
// page, a Calendly link, a download — anything you'd want to know was opened.

const SCANNER_WINDOW_MS = 60_000; // opens within 60s of "shared" are treated as mail-scanner noise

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
      // --- Tracked redirect --------------------------------------------------
      let m;
      if ((m = path.match(/^\/l\/([A-Za-z0-9_-]+)\/?$/))) {
        return await handleHit(request, env, ctx, m[1]);
      }

      // --- Admin surface (auth required) ------------------------------------
      if (path === "/dashboard" || path.startsWith("/admin") || path === "/export.csv") {
        const auth = checkAuth(request, env);
        if (!auth.ok) return loginPage();

        if (path === "/admin/init" && request.method === "GET") {
          return await initDb(env, auth);
        }
        if (path === "/dashboard" && request.method === "GET") {
          return await dashboard(env, auth);
        }
        if (path === "/export.csv" && request.method === "GET") {
          return await exportCsv(env, auth);
        }
        if (path === "/admin/links" && request.method === "POST") {
          return await addLink(request, env, auth);
        }
        if ((m = path.match(/^\/admin\/links\/([A-Za-z0-9_-]+)\/(shared|delete)$/)) && request.method === "POST") {
          return await linkAction(env, auth, m[1], m[2]);
        }
        if ((m = path.match(/^\/admin\/links\/([A-Za-z0-9_-]+)\/destination$/)) && request.method === "POST") {
          return await updateDestination(request, env, auth, m[1]);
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

async function handleHit(request, env, ctx, slug) {
  const row = await env.DB.prepare("SELECT destination FROM links WHERE slug = ?").bind(slug).first();

  // Unknown slug: send to the configured fallback if there is one, else 404.
  if (!row) {
    return env.DEFAULT_URL
      ? redirect(env.DEFAULT_URL)
      : new Response("Unknown link", { status: 404, headers: { "content-type": "text/plain" } });
  }

  // Log in the background so the redirect is instant.
  ctx.waitUntil(logEvent(request, env, slug));

  return redirect(row.destination || env.DEFAULT_URL || "/");
}

async function logEvent(request, env, slug) {
  try {
    const ua = request.headers.get("user-agent") || "";
    const referer = request.headers.get("referer") || "";
    const country = request.headers.get("cf-ipcountry") || "";
    const purpose =
      (request.headers.get("purpose") || request.headers.get("x-purpose") || "").toLowerCase();

    const isBot = isBotRequest(ua, purpose) ? 1 : 0;
    const ipHash = await hashIp(request, env);

    await env.DB.prepare(
      "INSERT INTO events (slug, ts, ip_hash, ua, referer, country, is_bot) VALUES (?,?,?,?,?,?,?)"
    )
      .bind(slug, Date.now(), ipHash, ua.slice(0, 400), referer.slice(0, 300), country, isBot)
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

function loginPage() {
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
  return new Response(body, { status: 401, headers: { "content-type": "text/html; charset=utf-8" } });
}

// ---------------------------------------------------------------------------
// Admin actions
// ---------------------------------------------------------------------------

async function initDb(env, auth) {
  const stmts = [
    `CREATE TABLE IF NOT EXISTS links (
      slug TEXT PRIMARY KEY, label TEXT NOT NULL DEFAULT '', destination TEXT NOT NULL DEFAULT '',
      grp TEXT, created_at INTEGER NOT NULL, shared_at INTEGER, note TEXT)`,
    `CREATE TABLE IF NOT EXISTS events (
      id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT NOT NULL, ts INTEGER NOT NULL,
      ip_hash TEXT, ua TEXT, referer TEXT, country TEXT, is_bot INTEGER NOT NULL DEFAULT 0)`,
    `CREATE INDEX IF NOT EXISTS idx_events_slug ON events (slug)`,
    `CREATE INDEX IF NOT EXISTS idx_events_ts ON events (ts)`,
  ];
  for (const s of stmts) await env.DB.prepare(s).run();
  return withAuthCookie(redirectTo("/dashboard"), auth);
}

async function addLink(request, env, auth) {
  const form = await request.formData();
  const label = (form.get("label") || "").toString().trim();
  const destination = (form.get("destination") || "").toString().trim();
  const grp = (form.get("group") || "").toString().trim() || null;
  const note = (form.get("note") || "").toString().trim() || null;
  let slug = (form.get("slug") || "").toString().trim();

  slug = slug ? slugify(slug) : slugify(label) || randomSlug();
  if (!slug) slug = randomSlug();

  const exists = await env.DB.prepare("SELECT 1 FROM links WHERE slug = ?").bind(slug).first();
  if (exists) slug = `${slug}-${randomSlug(3)}`;

  await env.DB.prepare(
    "INSERT INTO links (slug, label, destination, grp, created_at, note) VALUES (?,?,?,?,?,?)"
  )
    .bind(slug, label, destination, grp, Date.now(), note)
    .run();

  return withAuthCookie(redirectTo("/dashboard"), auth);
}

async function linkAction(env, auth, slug, action) {
  if (action === "shared") {
    await env.DB.prepare("UPDATE links SET shared_at = ? WHERE slug = ?").bind(Date.now(), slug).run();
  } else if (action === "delete") {
    await env.DB.prepare("DELETE FROM events WHERE slug = ?").bind(slug).run();
    await env.DB.prepare("DELETE FROM links WHERE slug = ?").bind(slug).run();
  }
  return withAuthCookie(redirectTo("/dashboard"), auth);
}

async function updateDestination(request, env, auth, slug) {
  const form = await request.formData();
  const destination = (form.get("destination") || "").toString().trim();
  await env.DB.prepare("UPDATE links SET destination = ? WHERE slug = ?").bind(destination, slug).run();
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
  const links = (await env.DB.prepare("SELECT * FROM links ORDER BY created_at DESC").all()).results || [];
  const agg = await aggregate(env);

  const rows = links.map((l) => renderRow(l, agg[l.slug] || {})).join("");
  const total = links.length;
  const opened = links.filter((l) => (agg[l.slug]?.human || 0) > 0).length;

  const body = page(
    "linkWatch",
    `<div class="wrap">
      <div class="head">
        <h1>linkWatch</h1>
        <div class="stats">
          <span><b>${total}</b> links</span>
          <span><b>${opened}</b> opened</span>
        </div>
      </div>

      <details class="card addbox"${links.length === 0 ? " open" : ""}>
        <summary>+ New tracked link</summary>
        <form method="POST" action="/admin/links" class="grid">
          <label>Label <span class="muted">(what / who it's for)</span><input class="in" name="label" placeholder="Acme — pitch deck" required></label>
          <label>Destination URL<input class="in" name="destination" type="url" placeholder="https://..." required></label>
          <label>Group <span class="muted">(optional)</span><input class="in" name="group" placeholder="Q4 outreach"></label>
          <label>Custom slug <span class="muted">(optional)</span><input class="in" name="slug" placeholder="auto from label"></label>
          <label>Note <span class="muted">(optional)</span><input class="in" name="note" placeholder="referred by X / follow up Fri"></label>
          <button class="btn primary" type="submit">Create link</button>
        </form>
      </details>

      ${links.length === 0
        ? `<div class="card empty">No links yet. Create one above to get your first tracked link.</div>`
        : `<div class="tablewrap"><table>
            <thead><tr>
              <th>Link</th><th>Destination</th><th>Share</th><th class="num">Opens</th>
              <th>Last opened</th><th class="num">Sources</th><th>Status</th><th></th>
            </tr></thead>
            <tbody>${rows}</tbody>
          </table></div>`
      }

      <p class="foot muted">
        "Opens" counts human opens only — mail scanners and link unfurlers are filtered out,
        as are opens in the first ${SCANNER_WINDOW_MS / 1000}s after you mark a link <b>shared</b>.
        Opens from more than one <b>source</b> or across several days usually means the link was forwarded.
        <a href="/export.csv">Export CSV</a>
      </p>
    </div>`
  );

  return withAuthCookie(
    new Response(body, { headers: { "content-type": "text/html; charset=utf-8" } }),
    auth
  );
}

// Per-link aggregate. "Human" excludes bots and the first-minute scanner window
// after a link is marked shared.
async function aggregate(env) {
  const scannerClause =
    "(r.shared_at IS NOT NULL AND e.ts >= r.shared_at AND e.ts < r.shared_at + " + SCANNER_WINDOW_MS + ")";
  const humanClause = "e.is_bot = 0 AND NOT " + scannerClause;
  const aggRows =
    (
      await env.DB.prepare(
        `SELECT e.slug AS slug,
           SUM(CASE WHEN ${humanClause} THEN 1 ELSE 0 END) AS human,
           SUM(CASE WHEN e.is_bot = 1 OR ${scannerClause} THEN 1 ELSE 0 END) AS filtered,
           MAX(CASE WHEN ${humanClause} THEN e.ts ELSE NULL END) AS last_human,
           COUNT(DISTINCT CASE WHEN e.is_bot = 0 THEN e.ip_hash ELSE NULL END) AS sources,
           COUNT(DISTINCT CASE WHEN e.is_bot = 0 THEN date(e.ts/1000,'unixepoch') ELSE NULL END) AS days
         FROM events e JOIN links r ON r.slug = e.slug
         GROUP BY e.slug`
      ).all()
    ).results || [];
  const agg = {};
  for (const row of aggRows) agg[row.slug] = row;
  return agg;
}

function renderRow(l, a) {
  const human = a.human || 0;
  const sources = a.sources || 0;
  const forwarded = sources > 1;
  const linkPath = `/l/${l.slug}`;

  const statusBits = [];
  if (l.grp) statusBits.push(`<span class="pill">${esc(l.grp)}</span>`);
  if (l.shared_at) statusBits.push(`<span class="pill">shared ${fmtDate(l.shared_at)}</span>`);
  if (forwarded) statusBits.push(`<span class="pill warn">forwarded?</span>`);

  return `<tr>
    <td>
      <div class="who"><b>${esc(l.label) || "(no label)"}</b></div>
      <div class="muted small">/l/${esc(l.slug)}${l.note ? " · " + esc(l.note) : ""}</div>
    </td>
    <td class="destcell">
      <form method="POST" action="/admin/links/${l.slug}/destination" class="editdest">
        <input class="in dest" name="destination" value="${esc(l.destination)}" title="${esc(l.destination)}">
        <button class="btn tiny" title="Save destination">Save</button>
      </form>
    </td>
    <td class="links"><button class="copy" data-copy="${esc(linkPath)}" title="Copy tracked link">copy ⧉</button></td>
    <td class="num"><b class="${human ? "hit" : "muted"}">${human}</b>${
      a.filtered ? `<div class="muted small">${a.filtered} filtered</div>` : ""
    }</td>
    <td>${a.last_human ? fmtDateTime(a.last_human) : '<span class="muted">—</span>'}${
      a.days > 1 ? `<div class="muted small">${a.days} days</div>` : ""
    }</td>
    <td class="num">${sources || '<span class="muted">0</span>'}</td>
    <td>${statusBits.join(" ") || '<span class="muted">—</span>'}</td>
    <td class="actions">
      <form method="POST" action="/admin/links/${l.slug}/shared"><button class="btn tiny" title="Set shared time (starts the scanner filter window)">${l.shared_at ? "Re-mark shared" : "Mark shared"}</button></form>
      <form method="POST" action="/admin/links/${l.slug}/delete" onsubmit="return confirm('Delete &quot;${esc(l.label)}&quot; and its open history?')"><button class="btn tiny danger">Del</button></form>
    </td>
  </tr>`;
}

async function exportCsv(env, auth) {
  const links = (await env.DB.prepare("SELECT * FROM links ORDER BY created_at DESC").all()).results || [];
  const agg = await aggregate(env);

  const header = ["label", "group", "slug", "tracked_link", "destination", "shared_at", "opens", "last_opened", "sources", "note"];
  const lines = [header.join(",")];
  for (const l of links) {
    const a = agg[l.slug] || {};
    lines.push(
      [
        l.label, l.grp || "", l.slug, `/l/${l.slug}`, l.destination,
        l.shared_at ? new Date(l.shared_at).toISOString() : "",
        a.human || 0,
        a.last_human ? new Date(a.last_human).toISOString() : "",
        a.sources || 0,
        l.note || "",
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
  .wrap{max-width:1100px;margin:0 auto}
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
  table{border-collapse:collapse;width:100%;min-width:860px;background:var(--panel)}
  th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top}
  th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);font-weight:600}
  tr:last-child td{border-bottom:none}
  .num{text-align:right}
  .hit{color:var(--ok)}
  .who b{font-size:14px}
  .destcell{min-width:220px}
  .editdest{display:flex;gap:6px;align-items:center}
  .in.dest{font-size:12px;padding:5px 7px}
  .links{white-space:nowrap}
  .copy{background:var(--panel2);border:1px solid var(--line);color:var(--fg);border-radius:6px;padding:3px 7px;font-size:12px;cursor:pointer}
  .copy:hover{border-color:var(--accent)}
  .copy.done{border-color:var(--ok);color:var(--ok)}
  .actions{white-space:nowrap}
  .actions form{display:inline-block;margin-right:4px}
  .pill{display:inline-block;background:var(--panel2);border:1px solid var(--line);border-radius:999px;padding:2px 8px;font-size:11px;color:var(--muted);white-space:nowrap;margin-bottom:2px}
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
