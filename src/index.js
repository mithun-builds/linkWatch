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
    `<div class="login">
      <div class="card login-card">
        <div class="brand center"><span class="logo lg">${LOGO}</span><span class="wm">linkWatch</span></div>
        <p class="muted center" style="margin:0 0 18px">Enter your admin password to open the tracker.</p>
        <form method="GET" action="/dashboard">
          <input class="in" type="password" name="token" placeholder="Admin password" autofocus required />
          <button class="btn primary block" type="submit" style="margin-top:12px">Open dashboard</button>
        </form>
      </div>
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
  const totalOpens = links.reduce((s, l) => s + (agg[l.slug]?.human || 0), 0);
  const forwarded = links.filter((l) => (agg[l.slug]?.sources || 0) > 1).length;

  const body = page(
    "linkWatch",
    `<div class="wrap">
      <header class="top">
        <div class="brand">
          <span class="logo">${LOGO}</span>
          <div class="brandtext">
            <div class="wm">linkWatch</div>
            <div class="tag">tracked links · open analytics</div>
          </div>
        </div>
        <button class="icon-btn ghost" id="themeToggle" title="Toggle light / dark" aria-label="Toggle theme">
          <span class="t-sun">${ICON.sun}</span><span class="t-moon">${ICON.moon}</span>
        </button>
      </header>

      <section class="tiles">
        ${tile(total, "Links")}
        ${tile(opened, "Opened")}
        ${tile(totalOpens, "Total opens", totalOpens ? "good" : "")}
        ${tile(forwarded, "Forwarded", forwarded ? "warn" : "")}
      </section>

      <details class="newlink"${links.length === 0 ? " open" : ""}>
        <summary class="newbtn">${ICON.plus}<span>New tracked link</span></summary>
        <div class="card form-card">
          <form method="POST" action="/admin/links" class="grid">
            <label class="f-wide">Label <span class="hint">what or who it's for</span><input class="in" name="label" placeholder="Acme — pitch deck" required></label>
            <label class="f-wide">Destination URL <span class="hint">where the link redirects</span><input class="in" name="destination" type="url" placeholder="https://..." required></label>
            <label>Group <span class="hint">optional</span><input class="in" name="group" placeholder="Q4 outreach"></label>
            <label>Custom slug <span class="hint">optional</span><input class="in" name="slug" placeholder="auto from label"></label>
            <label class="f-wide">Note <span class="hint">optional</span><input class="in" name="note" placeholder="referred by X / follow up Fri"></label>
            <div class="f-actions"><button class="btn primary" type="submit">${ICON.plus}<span>Create link</span></button></div>
          </form>
        </div>
      </details>

      ${links.length === 0
        ? `<div class="card empty"><div class="empty-ic">${ICON.eye}</div><div class="empty-t">No links yet</div><div class="muted">Create one above to get your first tracked link.</div></div>`
        : `<div class="tablewrap"><table>
            <thead><tr>
              <th>Link</th><th>Destination</th><th class="num">Opens</th>
              <th>Last open</th><th class="num">Sources</th><th>Status</th><th class="r">Actions</th>
            </tr></thead>
            <tbody>${rows}</tbody>
          </table></div>`
      }

      <footer class="foot">
        <a class="btn ghost sm" href="/export.csv">${ICON.download}<span>Export CSV</span></a>
        <p class="muted small">
          <b>Opens</b> count humans only — mail scanners and link unfurlers are filtered out,
          as are opens in the first ${SCANNER_WINDOW_MS / 1000}s after you mark a link <b>shared</b>.
          Opens from more than one <b>source</b> or across several days usually mean the link was forwarded.
        </p>
      </footer>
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
  const dest = esc(l.destination || "");

  const statusBits = [];
  if (l.grp) statusBits.push(`<span class="chip">${esc(l.grp)}</span>`);
  if (l.shared_at) statusBits.push(`<span class="chip">shared ${fmtDate(l.shared_at)}</span>`);
  if (forwarded) statusBits.push(`<span class="chip warn">forwarded?</span>`);

  return `<tr>
    <td class="c-link">
      <div class="lbl">${esc(l.label) || "(no label)"}</div>
      <button class="copy" data-copy="${esc(linkPath)}" title="Copy tracked link">
        <span class="ci">${ICON.copy}</span><span class="ck">${ICON.check}</span><code>/l/${esc(l.slug)}</code>
      </button>
      ${l.note ? `<div class="note">${esc(l.note)}</div>` : ""}
    </td>
    <td class="c-dest">
      <div class="destview">
        <a class="destlink" href="${dest}" target="_blank" rel="noreferrer noopener" title="${dest}">${esc(hostOf(l.destination))}${ICON.external}</a>
        <button type="button" class="icon-btn sm" data-edit title="Edit destination">${ICON.edit}</button>
      </div>
      <form method="POST" action="/admin/links/${l.slug}/destination" class="editform">
        <input class="in dest" name="destination" value="${dest}">
        <button class="icon-btn sm on" title="Save destination">${ICON.check}</button>
      </form>
    </td>
    <td class="num"><span class="opens ${human ? "hit" : "zero"}">${human}</span>${
      a.filtered ? `<div class="xs muted">${a.filtered} filtered</div>` : ""
    }</td>
    <td>${
      a.last_human
        ? `<span class="rel" data-ts="${a.last_human}">${fmtDateTime(a.last_human)}</span>`
        : '<span class="muted">—</span>'
    }${a.days > 1 ? `<div class="xs muted">${a.days} days</div>` : ""}</td>
    <td class="num">${sources || '<span class="muted">0</span>'}</td>
    <td class="c-status">${statusBits.join(" ") || '<span class="muted">—</span>'}</td>
    <td class="c-act">
      <form method="POST" action="/admin/links/${l.slug}/shared"><button class="icon-btn${l.shared_at ? " on" : ""}" title="${l.shared_at ? "Re-mark shared" : "Mark shared — starts the 60s scanner filter"}">${ICON.send}</button></form>
      <form method="POST" action="/admin/links/${l.slug}/delete" onsubmit="return confirm('Delete &quot;${esc(l.label)}&quot; and its open history?')"><button class="icon-btn danger" title="Delete">${ICON.trash}</button></form>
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

// Line icons (feather-style), inherit currentColor.
const SVG = (p, w) =>
  `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="${w || 1.8}" stroke-linecap="round" stroke-linejoin="round">${p}</svg>`;
const ICON = {
  copy: SVG('<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/>'),
  external: SVG('<path d="M14 4h6v6"/><path d="M20 4 11 13"/><path d="M19 13v5a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2h5"/>'),
  edit: SVG('<path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/>'),
  send: SVG('<path d="m22 2-7 20-4-9-9-4Z"/><path d="M22 2 11 13"/>'),
  trash: SVG('<path d="M3 6h18"/><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/>'),
  check: SVG('<path d="M20 6 9 17l-5-5"/>', 2.2),
  eye: SVG('<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/>'),
  download: SVG('<path d="M12 3v12"/><path d="m7 10 5 5 5-5"/><path d="M5 21h14"/>'),
  sun: SVG('<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M6.3 17.7l-1.4 1.4M19.1 4.9l-1.4 1.4"/>'),
  moon: SVG('<path d="M21 12.8A9 9 0 1 1 11.2 3 7 7 0 0 0 21 12.8Z"/>'),
  plus: SVG('<path d="M12 5v14M5 12h14"/>', 2),
};

// Brand mark: an eye inside a gradient badge — "watching your links".
const LOGO = `<svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
  <defs><linearGradient id="lwg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#6366f1"/><stop offset="1" stop-color="#a855f7"/></linearGradient></defs>
  <rect x="1.5" y="1.5" width="29" height="29" rx="8.5" fill="url(#lwg)"/>
  <path d="M6.5 16s3.4-6.2 9.5-6.2S25.5 16 25.5 16s-3.4 6.2-9.5 6.2S6.5 16 6.5 16Z" fill="none" stroke="#fff" stroke-width="2" stroke-linejoin="round"/>
  <circle cx="16" cy="16" r="2.6" fill="#fff"/>
</svg>`;

// Same mark as a tab favicon (data URI).
const FAVICON =
  "data:image/svg+xml," +
  encodeURIComponent(
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#6366f1"/><stop offset="1" stop-color="#a855f7"/></linearGradient></defs><rect x="1.5" y="1.5" width="29" height="29" rx="8.5" fill="url(#g)"/><path d="M6.5 16s3.4-6.2 9.5-6.2S25.5 16 25.5 16s-3.4 6.2-9.5 6.2S6.5 16 6.5 16Z" fill="none" stroke="#fff" stroke-width="2"/><circle cx="16" cy="16" r="2.6" fill="#fff"/></svg>'
  );

function tile(value, label, cls) {
  return `<div class="tile ${cls || ""}"><div class="tile-n">${value}</div><div class="tile-l">${label}</div></div>`;
}

function hostOf(u) {
  try {
    const x = new URL(u);
    const p = x.pathname && x.pathname !== "/" ? x.pathname : "";
    return (x.hostname.replace(/^www\./, "") + p).slice(0, 48);
  } catch (_) {
    return u || "—";
  }
}

function page(title, inner) {
  return `<!doctype html><html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<meta name="theme-color" content="#6366f1">
<title>${esc(title)}</title>
<link rel="icon" href="${FAVICON}">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>
  :root{
    --bg:#0b0d13; --surface:#13161f; --elev:#191d28; --line:#262b38; --line2:#2f3545;
    --fg:#e7eaf0; --muted:#8b93a6; --accent:#818cf8; --accent-bg:#6366f1; --accent-bg2:#a855f7;
    --ok:#34d399; --warn:#fbbf24; --danger:#f87171; --chip:#1b2030; --shadow:0 1px 2px rgba(0,0,0,.4),0 8px 24px rgba(0,0,0,.28);
  }
  :root[data-theme="dark"]{
    --bg:#0b0d13; --surface:#13161f; --elev:#191d28; --line:#262b38; --line2:#2f3545;
    --fg:#e7eaf0; --muted:#8b93a6; --accent:#818cf8; --accent-bg:#6366f1; --accent-bg2:#a855f7;
    --ok:#34d399; --warn:#fbbf24; --danger:#f87171; --chip:#1b2030; --shadow:0 1px 2px rgba(0,0,0,.4),0 8px 24px rgba(0,0,0,.28);
  }
  @media (prefers-color-scheme: light){
    :root:not([data-theme="dark"]){
      --bg:#f5f6fb; --surface:#ffffff; --elev:#ffffff; --line:#e7e9f2; --line2:#dcdfec;
      --fg:#111522; --muted:#667085; --accent:#4f46e5; --accent-bg:#4f46e5; --accent-bg2:#7c3aed;
      --ok:#059669; --warn:#b45309; --danger:#dc2626; --chip:#f1f2f9; --shadow:0 1px 2px rgba(16,24,40,.06),0 8px 24px rgba(16,24,40,.08);
    }
  }
  :root[data-theme="light"]{
    --bg:#f5f6fb; --surface:#ffffff; --elev:#ffffff; --line:#e7e9f2; --line2:#dcdfec;
    --fg:#111522; --muted:#667085; --accent:#4f46e5; --accent-bg:#4f46e5; --accent-bg2:#7c3aed;
    --ok:#059669; --warn:#b45309; --danger:#dc2626; --chip:#f1f2f9; --shadow:0 1px 2px rgba(16,24,40,.06),0 8px 24px rgba(16,24,40,.08);
  }
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--fg);
    font-family:"Inter",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
    font-size:14.5px;line-height:1.5;padding:24px 16px;-webkit-font-smoothing:antialiased}
  a{color:var(--accent);text-decoration:none}
  a:hover{text-decoration:underline}
  .muted{color:var(--muted)}
  .small{font-size:12.5px}.xs{font-size:11.5px}
  svg{width:1em;height:1em;display:block}
  code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
  .wrap{max-width:1120px;margin:0 auto}

  /* Header */
  .top{display:flex;align-items:center;justify-content:space-between;gap:16px;margin-bottom:22px}
  .brand{display:flex;align-items:center;gap:12px}
  .brand.center{justify-content:center;margin-bottom:6px}
  .logo{width:38px;height:38px;flex:0 0 auto;filter:drop-shadow(0 4px 10px rgba(99,102,241,.35))}
  .logo svg{width:100%;height:100%}
  .logo.lg{width:46px;height:46px}
  .wm{font-size:19px;font-weight:700;letter-spacing:-.02em}
  .tag{font-size:12px;color:var(--muted)}

  /* Buttons */
  .btn{display:inline-flex;align-items:center;gap:7px;background:var(--elev);border:1px solid var(--line);color:var(--fg);
    border-radius:9px;padding:9px 14px;font-size:13.5px;font-weight:500;cursor:pointer;transition:.14s;font-family:inherit}
  .btn svg{width:15px;height:15px}
  .btn:hover{border-color:var(--line2);transform:translateY(-1px)}
  .btn.primary{background:linear-gradient(135deg,var(--accent-bg),var(--accent-bg2));border-color:transparent;color:#fff;font-weight:600;box-shadow:0 4px 14px rgba(99,102,241,.3)}
  .btn.primary:hover{filter:brightness(1.05)}
  .btn.ghost{background:transparent}
  .btn.sm{padding:6px 11px;font-size:12.5px}
  .btn.block{width:100%;justify-content:center}
  .icon-btn{display:inline-flex;align-items:center;justify-content:center;width:34px;height:34px;border-radius:9px;
    background:var(--elev);border:1px solid var(--line);color:var(--muted);cursor:pointer;transition:.14s;padding:0}
  .icon-btn svg{width:16px;height:16px}
  .icon-btn:hover{color:var(--fg);border-color:var(--line2);background:var(--chip)}
  .icon-btn.ghost{background:transparent}
  .icon-btn.sm{width:28px;height:28px}
  .icon-btn.on{color:#fff;background:linear-gradient(135deg,var(--accent-bg),var(--accent-bg2));border-color:transparent}
  .icon-btn.danger:hover{color:#fff;background:var(--danger);border-color:var(--danger)}
  .t-moon{display:none}
  @media (prefers-color-scheme: light){ :root:not([data-theme="dark"]) .t-sun{display:none} :root:not([data-theme="dark"]) .t-moon{display:block} }
  :root[data-theme="light"] .t-sun{display:none} :root[data-theme="light"] .t-moon{display:block}
  :root[data-theme="dark"] .t-sun{display:block} :root[data-theme="dark"] .t-moon{display:none}

  /* Stat tiles */
  .tiles{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:18px}
  .tile{background:var(--surface);border:1px solid var(--line);border-radius:14px;padding:16px 18px;box-shadow:var(--shadow)}
  .tile-n{font-size:28px;font-weight:700;letter-spacing:-.03em;line-height:1}
  .tile-l{font-size:12px;color:var(--muted);margin-top:6px;text-transform:uppercase;letter-spacing:.05em}
  .tile.good .tile-n{color:var(--ok)}
  .tile.warn .tile-n{color:var(--warn)}

  /* Cards + new-link */
  .card{background:var(--surface);border:1px solid var(--line);border-radius:14px;padding:18px;box-shadow:var(--shadow)}
  .newlink{margin-bottom:18px}
  .newlink>summary{list-style:none;display:inline-flex;align-items:center;gap:8px;cursor:pointer;
    background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:10px 15px;font-weight:600;font-size:13.5px;box-shadow:var(--shadow)}
  .newlink>summary::-webkit-details-marker{display:none}
  .newlink>summary svg{width:16px;height:16px;color:var(--accent)}
  .newlink>summary:hover{border-color:var(--line2)}
  .newlink[open]>summary{margin-bottom:12px}
  .form-card{padding:20px}
  .grid{display:grid;grid-template-columns:1fr 1fr;gap:14px}
  .grid label{display:flex;flex-direction:column;gap:6px;font-size:12.5px;font-weight:500;color:var(--muted)}
  .grid .f-wide{grid-column:1/-1}
  .grid .hint{font-weight:400;opacity:.8}
  .f-actions{grid-column:1/-1}
  .in{background:var(--bg);border:1px solid var(--line);border-radius:9px;color:var(--fg);padding:10px 12px;font-size:14px;width:100%;font-family:inherit;transition:.12s}
  .in::placeholder{color:var(--muted);opacity:.7}
  .in:focus{outline:none;border-color:var(--accent);box-shadow:0 0 0 3px color-mix(in srgb,var(--accent) 22%,transparent)}

  /* Table */
  .tablewrap{overflow-x:auto;border:1px solid var(--line);border-radius:14px;background:var(--surface);box-shadow:var(--shadow)}
  table{border-collapse:collapse;width:100%;min-width:880px}
  th,td{text-align:left;padding:13px 16px;border-bottom:1px solid var(--line);vertical-align:middle}
  thead th{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);font-weight:600;background:var(--elev)}
  th.num,td.num{text-align:right}th.r{text-align:right}
  tbody tr{transition:background .12s}
  tbody tr:hover{background:var(--elev)}
  tbody tr:last-child td{border-bottom:none}
  .c-link .lbl{font-weight:600;font-size:14px;margin-bottom:5px}
  .c-link .note{font-size:11.5px;color:var(--muted);margin-top:5px}
  .copy{display:inline-flex;align-items:center;gap:6px;background:var(--chip);border:1px solid var(--line);color:var(--muted);
    border-radius:7px;padding:3px 8px;font-size:12px;cursor:pointer;transition:.12s;font-family:inherit}
  .copy:hover{color:var(--fg);border-color:var(--line2)}
  .copy svg{width:13px;height:13px}
  .copy .ck{display:none;color:var(--ok)}
  .copy.done{color:var(--ok);border-color:var(--ok)}
  .copy.done .ci{display:none}.copy.done .ck{display:block}
  .c-dest{min-width:220px;max-width:300px}
  .destview{display:flex;align-items:center;gap:8px}
  .destlink{display:inline-flex;align-items:center;gap:5px;max-width:230px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;color:var(--fg)}
  .destlink svg{width:12px;height:12px;color:var(--muted);flex:0 0 auto}
  .destlink:hover{color:var(--accent);text-decoration:none}
  .editform{display:none;align-items:center;gap:6px}
  tr.editing .destview{display:none}
  tr.editing .editform{display:flex}
  .in.dest{font-size:12.5px;padding:6px 9px}
  .opens{font-size:18px;font-weight:700;letter-spacing:-.02em}
  .opens.hit{color:var(--ok)}.opens.zero{color:var(--muted)}
  .rel{white-space:nowrap}
  .c-act{white-space:nowrap;text-align:right}
  .c-act form{display:inline-block;margin-left:6px}
  .c-status{white-space:nowrap}
  .chip{display:inline-flex;align-items:center;background:var(--chip);border:1px solid var(--line);border-radius:999px;
    padding:3px 9px;font-size:11px;color:var(--muted);white-space:nowrap;margin:0 2px 2px 0}
  .chip.warn{color:var(--warn);border-color:color-mix(in srgb,var(--warn) 40%,transparent)}

  /* Empty + footer + login */
  .empty{text-align:center;padding:40px 20px}
  .empty-ic{width:40px;height:40px;margin:0 auto 12px;color:var(--muted);opacity:.6}
  .empty-ic svg{width:100%;height:100%}
  .empty-t{font-weight:600;font-size:16px;margin-bottom:4px}
  .foot{margin-top:18px;display:flex;flex-direction:column;gap:12px;align-items:flex-start}
  .foot p{margin:0;max-width:760px;line-height:1.6}
  .login{min-height:82vh;display:flex;align-items:center;justify-content:center}
  .login-card{width:100%;max-width:400px;padding:28px}

  @media (max-width:720px){ .tiles{grid-template-columns:repeat(2,1fr)} .grid{grid-template-columns:1fr} }
</style></head><body>${inner}
<script>
(function(){
  var r=document.documentElement, KEY="lw-theme";
  try{var s=localStorage.getItem(KEY); if(s) r.setAttribute("data-theme",s);}catch(e){}
  function sysDark(){try{return matchMedia("(prefers-color-scheme: dark)").matches}catch(e){return true}}
  var tb=document.getElementById("themeToggle");
  if(tb) tb.addEventListener("click",function(){
    var now=r.getAttribute("data-theme")||(sysDark()?"dark":"light");
    var next=now==="dark"?"light":"dark";
    r.setAttribute("data-theme",next);
    try{localStorage.setItem(KEY,next)}catch(e){}
  });

  // Copy tracked links with the real origin.
  document.querySelectorAll(".copy").forEach(function(b){
    b.addEventListener("click",function(){
      var url=location.origin+b.getAttribute("data-copy");
      navigator.clipboard.writeText(url).then(function(){
        b.classList.add("done");
        setTimeout(function(){b.classList.remove("done")},1300);
      });
    });
  });

  // Inline destination edit toggle.
  document.querySelectorAll("[data-edit]").forEach(function(b){
    b.addEventListener("click",function(){
      var tr=b.closest("tr"); tr.classList.add("editing");
      var inp=tr.querySelector(".editform .in"); if(inp){inp.focus();inp.select();}
    });
  });

  // Relative, localized timestamps.
  function rel(ms){
    var s=Math.round((Date.now()-ms)/1000);
    if(s<60) return "just now";
    var m=Math.round(s/60); if(m<60) return m+"m ago";
    var h=Math.round(m/60); if(h<24) return h+"h ago";
    var d=Math.round(h/24); if(d<30) return d+"d ago";
    return new Date(ms).toLocaleDateString();
  }
  document.querySelectorAll(".rel[data-ts]").forEach(function(e){
    var ms=+e.getAttribute("data-ts");
    e.textContent=rel(ms); e.title=new Date(ms).toLocaleString();
  });
})();
</script></body></html>`;
}
