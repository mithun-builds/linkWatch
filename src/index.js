// LinkWatch — tracked links with open analytics, on one Cloudflare Worker + D1.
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
          return await dashboard(request, env, auth);
        }
        if (path === "/export.csv" && request.method === "GET") {
          return await exportCsv(env, auth);
        }
        if (path === "/admin/links" && request.method === "POST") {
          return await addLink(request, env, auth);
        }
        if ((m = path.match(/^\/admin\/links\/([A-Za-z0-9_-]+)\/(shared|unshared|delete|duplicate)$/)) && request.method === "POST") {
          return await linkAction(env, auth, m[1], m[2]);
        }
        if ((m = path.match(/^\/admin\/links\/([A-Za-z0-9_-]+)\/update$/)) && request.method === "POST") {
          return await updateLink(request, env, auth, m[1]);
        }
        if ((m = path.match(/^\/admin\/links\/([A-Za-z0-9_-]+)\/group$/)) && request.method === "POST") {
          return await updateGroup(request, env, auth, m[1]);
        }
        if ((m = path.match(/^\/admin\/links\/([A-Za-z0-9_-]+)\/destination$/)) && request.method === "POST") {
          return await updateDestination(request, env, auth, m[1]);
        }
        if (path === "/admin/exclude" && request.method === "POST") {
          return await addExclude(request, env, auth);
        }
        if ((m = path.match(/^\/admin\/exclude\/([a-f0-9]+)\/delete$/)) && request.method === "POST") {
          return await removeExclude(env, auth, m[1]);
        }
        if (path === "/admin/clear-views" && request.method === "POST") {
          return await clearViews(request, env, auth);
        }
        return withAuthCookie(new Response("Not found", { status: 404 }), auth);
      }

      // --- Root -------------------------------------------------------------
      if (path === "/" || path === "") {
        return new Response("LinkWatch is running. The dashboard is at /dashboard.", {
          status: 200,
          headers: { "content-type": "text/plain; charset=utf-8" },
        });
      }

      return new Response("Not found", { status: 404 });
    } catch (err) {
      return new Response("LinkWatch error: " + (err && err.message ? err.message : String(err)), {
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
    // Cloudflare geo (present in production; absent locally).
    const cf = request.cf || {};
    const city = (cf.city || "").toString();
    const purpose =
      (request.headers.get("purpose") || request.headers.get("x-purpose") || "").toLowerCase();

    const isBot = isBotRequest(ua, purpose) ? 1 : 0;
    const ipHash = await hashIp(request, env);

    // Skip opens from IPs you've chosen to exclude (e.g. your own devices).
    if (ipHash) {
      const excluded = await env.DB.prepare("SELECT 1 FROM excludes WHERE ip_hash = ?").bind(ipHash).first();
      if (excluded) return;
    }

    await env.DB.prepare(
      "INSERT INTO events (slug, ts, ip_hash, ua, referer, country, is_bot, city) VALUES (?,?,?,?,?,?,?,?)"
    )
      .bind(
        slug, Date.now(), ipHash, ua.slice(0, 400), referer.slice(0, 300), country, isBot,
        city.slice(0, 120)
      )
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
    "LinkWatch — sign in",
    `<div class="login">
      <div class="card login-card">
        <div class="brand center"><span class="logo-chip sm"><span class="logo">${LOGO}</span></span><span class="wm">LinkWatch</span></div>
        <p class="muted center" style="margin:0 0 20px">Enter your admin password to open the tracker.</p>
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
      ip_hash TEXT, ua TEXT, referer TEXT, country TEXT, is_bot INTEGER NOT NULL DEFAULT 0,
      city TEXT)`,
    `CREATE TABLE IF NOT EXISTS excludes (ip_hash TEXT PRIMARY KEY, note TEXT, created_at INTEGER NOT NULL)`,
    `CREATE INDEX IF NOT EXISTS idx_events_slug ON events (slug)`,
    `CREATE INDEX IF NOT EXISTS idx_events_ts ON events (ts)`,
  ];
  for (const s of stmts) await env.DB.prepare(s).run();
  // Idempotent column migration for databases created before this field existed.
  for (const col of ["city TEXT"]) {
    try {
      await env.DB.prepare(`ALTER TABLE events ADD COLUMN ${col}`).run();
    } catch (_) {
      // Column already exists — ignore.
    }
  }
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
  } else if (action === "unshared") {
    await env.DB.prepare("UPDATE links SET shared_at = NULL WHERE slug = ?").bind(slug).run();
  } else if (action === "delete") {
    await env.DB.prepare("DELETE FROM events WHERE slug = ?").bind(slug).run();
    await env.DB.prepare("DELETE FROM links WHERE slug = ?").bind(slug).run();
  } else if (action === "duplicate") {
    // Clone destination, group and description; the copy gets a "<label> Copy#N"
    // name and a matching slug suffix (N = lowest free number), e.g.
    // "Globex resume" -> "Globex resume Copy#2" at globex-resume-2.
    const src = await env.DB.prepare(
      "SELECT label, destination, grp, note FROM links WHERE slug = ?"
    ).bind(slug).first();
    if (src) {
      let n = 1;
      let newSlug = slug;
      while (await env.DB.prepare("SELECT 1 FROM links WHERE slug = ?").bind(newSlug).first()) {
        n++;
        newSlug = `${slug}-${n}`;
      }
      const newLabel = src.label ? `${src.label} Copy#${n}` : `Copy#${n}`;
      await env.DB.prepare(
        "INSERT INTO links (slug, label, destination, grp, created_at, note) VALUES (?,?,?,?,?,?)"
      ).bind(newSlug, newLabel, src.destination, src.grp, Date.now(), src.note).run();
    }
  }
  return withAuthCookie(redirectTo("/dashboard"), auth);
}

async function updateDestination(request, env, auth, slug) {
  const form = await request.formData();
  const destination = (form.get("destination") || "").toString().trim();
  await env.DB.prepare("UPDATE links SET destination = ? WHERE slug = ?").bind(destination, slug).run();
  return withAuthCookie(redirectTo("/dashboard"), auth);
}

// Re-file a link into another group (or clear it) from the card's dropdown.
async function updateGroup(request, env, auth, slug) {
  const form = await request.formData();
  const grp = (form.get("group") || "").toString().trim() || null;
  await env.DB.prepare("UPDATE links SET grp = ? WHERE slug = ?").bind(grp, slug).run();
  return withAuthCookie(redirectTo("/dashboard"), auth);
}

// Edit an existing link's details (label, destination, group, note) from the
// same pop-out used to create one. Slug and open history are unchanged.
async function updateLink(request, env, auth, slug) {
  const form = await request.formData();
  const label = (form.get("label") || "").toString().trim();
  const destination = (form.get("destination") || "").toString().trim();
  const grp = (form.get("group") || "").toString().trim() || null;
  const note = (form.get("note") || "").toString().trim() || null;
  await env.DB.prepare("UPDATE links SET label = ?, destination = ?, grp = ?, note = ? WHERE slug = ?")
    .bind(label, destination, grp, note, slug)
    .run();
  // Optional rename: if a new link name is given and differs, move the slug
  // (and its open history) to the new name, kept unique.
  let newSlug = (form.get("slug") || "").toString().trim();
  newSlug = newSlug ? slugify(newSlug) : "";
  if (newSlug && newSlug !== slug) {
    const taken = await env.DB.prepare("SELECT 1 FROM links WHERE slug = ?").bind(newSlug).first();
    if (taken) newSlug = `${newSlug}-${randomSlug(3)}`;
    await env.DB.prepare("UPDATE links SET slug = ? WHERE slug = ?").bind(newSlug, slug).run();
    await env.DB.prepare("UPDATE events SET slug = ? WHERE slug = ?").bind(newSlug, slug).run();
  }
  return withAuthCookie(redirectTo("/dashboard"), auth);
}

// Stop counting the current viewer's future opens. Reversible and
// non-destructive — past opens stay until you "Clear my views".
async function addExclude(request, env, auth) {
  const ipHash = await hashIp(request, env);
  if (ipHash) {
    const ua = (request.headers.get("user-agent") || "").slice(0, 80);
    await env.DB.prepare("INSERT OR IGNORE INTO excludes (ip_hash, note, created_at) VALUES (?,?,?)")
      .bind(ipHash, ua, Date.now())
      .run();
  }
  return withAuthCookie(redirectTo("/dashboard"), auth);
}

async function removeExclude(env, auth, ipHash) {
  await env.DB.prepare("DELETE FROM excludes WHERE ip_hash = ?").bind(ipHash).run();
  return withAuthCookie(redirectTo("/dashboard"), auth);
}

// Permanently remove past opens recorded from the current viewer's IP —
// the explicit, destructive counterpart to the exclude toggle.
async function clearViews(request, env, auth) {
  const ipHash = await hashIp(request, env);
  if (ipHash) {
    await env.DB.prepare("DELETE FROM events WHERE ip_hash = ?").bind(ipHash).run();
  }
  return withAuthCookie(redirectTo("/dashboard"), auth);
}

// Human-readable device summary from a user-agent string.
function parseUA(ua) {
  if (!ua) return "Unknown device";
  const u = ua.toLowerCase();
  // Tablet: iPads, and Android tablets (Android phones carry "mobile" in the
  // UA, tablets don't). Everything else with a mobile token is a phone.
  const device = /ipad|tablet|playbook|silk|kindle/.test(u) || (/android/.test(u) && !/mobile/.test(u))
    ? "Tablet"
    : /mobi|iphone|ipod/.test(u)
    ? "Mobile"
    : "Desktop";
  const br = /edg/.test(u)
    ? "Edge"
    : /chrome|crios/.test(u)
    ? "Chrome"
    : /firefox|fxios/.test(u)
    ? "Firefox"
    : /safari/.test(u)
    ? "Safari"
    : "";
  return br ? `${device} · ${br}` : device;
}

// Pretty source host from a referer URL, e.g. "https://mail.google.com/…" → "mail.google.com".
function sourceOf(ref) {
  if (!ref) return "";
  try {
    return new URL(ref).hostname.replace(/^www\./, "");
  } catch (_) {
    return "";
  }
}

function botName(ua) {
  const low = (ua || "").toLowerCase();
  const hit = BOT_UA.find((s) => low.includes(s));
  return hit ? hit.replace(/\b\w/g, (c) => c.toUpperCase()) : "Bot / scanner";
}

// All events grouped by slug, oldest-first (so viewer numbers are first-seen order).
async function eventsBySlug(env) {
  const rows =
    (
      await env.DB.prepare(
        `SELECT e.slug, e.ts, e.ip_hash, e.ua, e.country, e.is_bot, e.referer, e.city, r.shared_at,
           (CASE WHEN x.ip_hash IS NOT NULL THEN 1 ELSE 0 END) AS excluded
         FROM events e JOIN links r ON r.slug = e.slug
         LEFT JOIN excludes x ON x.ip_hash = e.ip_hash
         ORDER BY e.ts ASC`
      ).all()
    ).results || [];
  const bySlug = {};
  for (const r of rows) (bySlug[r.slug] || (bySlug[r.slug] = [])).push(r);
  return bySlug;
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

async function dashboard(request, env, auth) {
  const links = (await env.DB.prepare("SELECT * FROM links ORDER BY created_at DESC").all()).results || [];
  const agg = await aggregate(env);
  const evs = await eventsBySlug(env);
  const myHash = await hashIp(request, env);
  const myExcluded = myHash
    ? !!(await env.DB.prepare("SELECT 1 FROM excludes WHERE ip_hash = ?").bind(myHash).first())
    : false;

  const groups = [...new Set(links.map((l) => l.grp).filter(Boolean))].sort();
  const cards = links.map((l) => renderCard(l, agg[l.slug] || {}, evs[l.slug] || [], groups, myHash)).join("");
  const total = links.length;
  const opened = links.filter((l) => (agg[l.slug]?.human || 0) > 0).length;
  const totalOpens = links.reduce((s, l) => s + (agg[l.slug]?.human || 0), 0);
  const forwarded = links.filter((l) => (agg[l.slug]?.sources || 0) > 1).length;

  const body = page(
    "LinkWatch",
    `<div class="wrap">
      <header class="hero">
        <div class="brand">
          <span class="logo-chip"><span class="logo">${LOGO}</span></span>
          <div>
            <div class="wm">LinkWatch</div>
            <div class="tag">Tracked links · Open analytics</div>
          </div>
        </div>
        <div class="hero-actions">
          <button type="button" class="btn primary" data-open-new>${ICON.plus}<span>New link</span></button>
          <a class="btn ghost sm" href="/export.csv" title="Export opens as CSV">${ICON.download}<span>Export CSV</span></a>
          ${myExcluded
            ? `<form method="POST" action="/admin/exclude/${myHash}/delete"><button class="btn sm excluded" title="Count your own opens again"><span>Excluded</span></button></form>`
            : `<form method="POST" action="/admin/exclude"><button class="btn sm" title="Stop counting your own opens, going forward (reversible)"><span>Exclude my views</span></button></form>`}
          ${myHash
            ? `<form method="POST" action="/admin/clear-views" onsubmit="return confirm('Delete all opens recorded from your current device? This cannot be undone.')"><button class="btn ghost sm" title="Permanently delete past opens recorded from your current IP"><span>Clear my views</span></button></form>`
            : ""}
        </div>
      </header>

      <section class="tiles">
        ${tile(total, "Links", "", ICON.link)}
        ${tile(opened, "Opened", "", ICON.eye)}
        ${tile(totalOpens, "Total opens", totalOpens ? "good" : "", ICON.activity)}
        ${tile(forwarded, "Forwarded", forwarded ? "warn" : "", ICON.send)}
      </section>

      <div class="modal" id="newModal" aria-hidden="true">
        <div class="modal-backdrop" data-close></div>
        <div class="modal-card" role="dialog" aria-modal="true" aria-label="New tracked link">
          <div class="modal-head"><h2 id="modalTitle">New tracked link</h2><button type="button" class="icon-btn" data-close aria-label="Close">${ICON.close}</button></div>
          <form method="POST" action="/admin/links" class="grid" id="newForm">
            <label class="f-wide"><span class="fhead">Label <span class="req">required</span></span><span class="hint">what or who it's for</span><input class="in" name="label" placeholder="Acme — pitch deck" required></label>
            <label class="f-wide"><span class="fhead">Destination URL <span class="req">required</span></span><span class="hint">where the link redirects</span><input class="in" name="destination" type="url" placeholder="https://..." required></label>
            <label class="f-wide" id="slugField"><span class="fhead">Link name <span class="opt">optional</span></span><span class="hint">the <code>/l/…</code> part — leave blank to auto-generate</span><input class="in" name="slug" autocomplete="off" placeholder="acme-pitch-deck"></label>
            <label class="f-wide"><span class="fhead">Group <span class="opt">optional</span></span><input class="in" name="group" list="lw-groups" autocomplete="off" placeholder="Q4 outreach"></label>
            ${groups.length ? `<datalist id="lw-groups">${groups.map((g) => `<option value="${esc(g)}"></option>`).join("")}</datalist>` : ""}
            <label class="f-wide"><span class="fhead">Description <span class="opt">optional</span></span><span class="hint">a note to yourself — who it's for, when you sent it</span><textarea class="in" name="note" rows="2" placeholder="e.g. application to Smallest; sent 12 Dec"></textarea></label>
            <div class="f-actions"><button class="btn primary" type="submit">${ICON.plus}<span id="modalSubmit">Create link</span></button></div>
          </form>
        </div>
      </div>

      ${links.length === 0
        ? `<div class="card empty"><div class="empty-ic">${ICON.eye}</div><div class="empty-t">No links yet</div><div class="muted">Create your first tracked link to start tracking opens.</div><div style="margin-top:16px"><button type="button" class="btn primary" data-open-new>${ICON.plus}<span>New tracked link</span></button></div></div>`
        : `<div class="toolbar">
            <div class="search">${ICON.search}<input class="in" id="q" placeholder="Search links…" autocomplete="off"></div>
            <div class="filters">
              <div class="segs" id="fstatus">
                <button class="seg on" data-f="all">All</button>
                <button class="seg" data-f="opened">Opened</button>
                <button class="seg" data-f="new">Not opened</button>
                <button class="seg" data-f="fwd">Forwarded</button>
              </div>
              ${groups.length ? `<div class="selwrap"><select id="fgroup"><option value="">All groups</option>${groups
                .map((g) => `<option value="${esc(g)}">${esc(g)}</option>`)
                .join("")}</select></div>` : ""}
            </div>
          </div>
          <div class="cards" id="cards">${cards}</div>
          <div class="noresult" id="noresult" style="display:none">No links match your filters.</div>`
      }

      <footer class="foot">
        <div class="legend">${ICON.info}
          <p class="muted small">
            <b>Opens</b> count humans only — mail scanners and link unfurlers are filtered out,
            as are opens in the first ${SCANNER_WINDOW_MS / 1000}s after you mark a link <b>shared</b>.
            Opens from more than one <b>source</b> or across several days usually mean the link was forwarded.
          </p>
        </div>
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
  // Opens from an excluded IP (your own devices) never count, past ones included.
  const excludedClause = "EXISTS (SELECT 1 FROM excludes x WHERE x.ip_hash = e.ip_hash)";
  const humanClause = "e.is_bot = 0 AND NOT " + scannerClause + " AND NOT " + excludedClause;
  const aggRows =
    (
      await env.DB.prepare(
        `SELECT e.slug AS slug,
           SUM(CASE WHEN ${humanClause} THEN 1 ELSE 0 END) AS human,
           SUM(CASE WHEN e.is_bot = 1 OR ${scannerClause} OR ${excludedClause} THEN 1 ELSE 0 END) AS filtered,
           MAX(CASE WHEN ${humanClause} THEN e.ts ELSE NULL END) AS last_human,
           COUNT(DISTINCT CASE WHEN e.is_bot = 0 AND NOT ${excludedClause} THEN e.ip_hash ELSE NULL END) AS sources,
           COUNT(DISTINCT CASE WHEN e.is_bot = 0 AND NOT ${excludedClause} THEN date(e.ts/1000,'unixepoch') ELSE NULL END) AS days
         FROM events e JOIN links r ON r.slug = e.slug
         GROUP BY e.slug`
      ).all()
    ).results || [];
  const agg = {};
  for (const row of aggRows) agg[row.slug] = row;
  return agg;
}

function renderCard(l, a, events, groups, myHash) {
  const human = a.human || 0;
  const sources = a.sources || 0;
  const forwarded = sources > 1;
  const linkPath = `/l/${l.slug}`;
  const dest = esc(l.destination || "");
  const activity = renderActivity(l, events || [], myHash);
  const grpOptions =
    `<option value=""${l.grp ? "" : " selected"}>No group</option>` +
    (groups || [])
      .map((g) => `<option value="${esc(g)}"${g === l.grp ? " selected" : ""}>${esc(g)}</option>`)
      .join("");
  return `<article class="lcard" data-label="${esc((l.label || "").toLowerCase())}" data-dest="${esc(
    (l.destination || "").toLowerCase()
  )}" data-slug="${esc((l.slug || "").toLowerCase())}" data-group="${esc(l.grp || "")}" data-opened="${
    human > 0 ? 1 : 0
  }" data-forwarded="${forwarded ? 1 : 0}">
    <div class="lcard-head">
      <div class="lcard-title"><span class="dot${human ? " on" : ""}"></span><span class="lbl">${esc(l.label) || "(no label)"}</span></div>
      <div class="lcard-act">
        <form method="POST" action="/admin/links/${l.slug}/group" class="grpform"><select name="group" class="grpsel${l.grp ? " set" : ""}" title="Group — change to re-file this link" onchange="this.form.submit()">${grpOptions}</select></form>
        <div class="actbtns">
          ${l.note ? `<button type="button" class="icon-btn" data-desc-toggle aria-expanded="false" title="Show description">${ICON.note}</button>` : ""}
          <form method="POST" action="/admin/links/${l.slug}/${l.shared_at ? "unshared" : "shared"}"><button class="icon-btn${l.shared_at ? " on" : ""}" title="${
    l.shared_at ? "Shared — click to unmark" : "Mark shared — starts the 60s scanner filter"
  }">${ICON.send}</button></form>
          <button type="button" class="icon-btn" data-edit-link data-slug="${esc(l.slug)}" data-label="${esc(l.label || "")}" data-dest="${esc(l.destination || "")}" data-group="${esc(l.grp || "")}" data-note="${esc(l.note || "")}" title="Edit details">${ICON.edit}</button>
          <form method="POST" action="/admin/links/${l.slug}/duplicate"><button class="icon-btn" title="Duplicate this link">${ICON.copy}</button></form>
          <form method="POST" action="/admin/links/${l.slug}/delete" onsubmit="return confirm('Delete &quot;${esc(l.label)}&quot; and its open history?')"><button class="icon-btn danger" title="Delete">${ICON.trash}</button></form>
        </div>
      </div>
    </div>
    ${l.note ? `<div class="lcard-desc" data-desc hidden><span class="desc-l">Description</span>${esc(l.note)}</div>` : ""}
    <div class="lcard-rule"></div>
    <div class="lcard-mid">
      <div class="linkchip">
        <span class="chip-l">Tracked link</span>
        <div class="chip-val">
          <code>/l/${esc(l.slug)}</code>
          <span class="chip-acts">
            <button type="button" class="chipbtn" data-copy="${esc(linkPath)}" title="Copy tracked link"><span class="ci">${ICON.copy}</span><span class="ck">${ICON.check}</span></button>
            <a class="chipbtn" href="${esc(linkPath)}" target="_blank" rel="noreferrer noopener" title="Open tracked link">${ICON.external}</a>
          </span>
        </div>
      </div>
      <span class="mid-arrow">${ICON.arrowRight}</span>
      <div class="linkchip">
        <span class="chip-l">Destination</span>
        <div class="chip-val">
          <span class="dhost" title="${dest}">${esc(hostOf(l.destination))}</span>
          <span class="chip-acts">
            <button type="button" class="chipbtn" data-copy="${dest}" title="Copy destination"><span class="ci">${ICON.copy}</span><span class="ck">${ICON.check}</span></button>
            <a class="chipbtn" href="${dest}" target="_blank" rel="noreferrer noopener" title="Open destination">${ICON.external}</a>
          </span>
        </div>
      </div>
    </div>
    <div class="lcard-stats">
      <div class="stat"><div class="s-n ${human ? "hit" : "zero"}">${human}</div><div class="s-l">Opens</div></div>
      <div class="stat"><div class="s-n">${sources}</div><div class="s-l">Unique</div></div>
      <div class="stat"><div class="s-n sm rel"${a.last_human ? ` data-ts="${a.last_human}"` : ""}>${
    a.last_human ? fmtDateTime(a.last_human) : "—"
  }</div><div class="s-l">Last open</div></div>
      <div class="stat"><div class="s-n sm">${forwarded ? "Yes" : "No"}</div><div class="s-l">Forwarded</div></div>
    </div>
    ${activity}
  </article>`;
}

// Inline per-link activity: one row per open, newest first. Distinct viewers get
// a stable "Viewer N" label; scanners and first-minute noise are shown muted.
function renderActivity(l, events, myHash) {
  if (!events.length) return `<div class="act-empty">No opens recorded yet.</div>`;
  const viewerNo = {};
  let n = 0;
  for (const e of events) {
    // Your own opens show as "You", so they don't consume a viewer number.
    if (e.ip_hash && !e.is_bot && !e.excluded && e.ip_hash !== myHash && !(e.ip_hash in viewerNo)) viewerNo[e.ip_hash] = ++n;
  }
  const SHOWN = 3; // cap the visible rows; the rest fold behind "Show more"
  let real = 0,
    filtered = 0;
  const ordered = events.slice().reverse();
  const items = ordered
    .map((e, i) => {
      const inWindow =
        l.shared_at && e.ts >= l.shared_at && e.ts < l.shared_at + SCANNER_WINDOW_MS;
      const isExcluded = !!e.excluded;
      const isFiltered = e.is_bot || inWindow || isExcluded;
      if (isFiltered) filtered++;
      else real++;
      const mine = isExcluded || (e.ip_hash && e.ip_hash === myHash);
      const who = e.is_bot
        ? botName(e.ua)
        : inWindow
        ? "Scanner window"
        : mine
        ? "You"
        : `Viewer ${viewerNo[e.ip_hash] || "?"}`;
      const place = [e.city, e.country].filter(Boolean).join(" · ");
      const meta = e.is_bot
        ? "filtered · not counted"
        : isExcluded
        ? [parseUA(e.ua), place, "excluded · not counted"].filter(Boolean).join(" · ")
        : [parseUA(e.ua), place].filter(Boolean).join(" · ");
      const src = e.is_bot ? "" : sourceOf(e.referer);
      const extras = e.is_bot || isExcluded ? "" : (src ? "via " + src : "");
      return `<li class="ev${isFiltered ? " filtered" : ""}${i >= SHOWN ? " ev-extra" : ""}"><span class="ev-dot"></span>
        <div class="ev-main"><span class="ev-who">${esc(who)}</span><span class="ev-meta">${esc(meta)}</span>${extras ? `<span class="ev-meta2">${esc(extras)}</span>` : ""}</div>
        <span class="ev-time rel" data-ts="${e.ts}">${fmtDateTime(e.ts)}</span></li>`;
    })
    .join("");
  const extra = ordered.length - SHOWN;
  const summary = `${real} real open${real === 1 ? "" : "s"}${filtered ? ` · ${filtered} filtered` : ""}`;
  return `<div class="act">
    <div class="act-head"><span class="act-t">${ICON.activity}<span>Activity</span></span><span class="ev-count">${summary}</span></div>
    <ul class="actlist">${items}</ul>
    ${extra > 0 ? `<button type="button" class="showmore" data-n="${extra}">Show ${extra} more</button>` : ""}
  </div>`;
}

function renderRow(l, a) {
  const human = a.human || 0;
  const sources = a.sources || 0;
  const forwarded = sources > 1;
  const linkPath = `/l/${l.slug}`;
  const dest = esc(l.destination || "");

  const statusBits = [];
  if (l.grp) statusBits.push(`<span class="chip grp">${esc(l.grp)}</span>`);
  if (l.shared_at) statusBits.push(`<span class="chip">shared ${fmtDate(l.shared_at)}</span>`);
  if (forwarded) statusBits.push(`<span class="chip warn">forwarded?</span>`);

  return `<tr>
    <td class="c-link">
      <div class="lblrow"><span class="dot${human ? " on" : ""}"></span><span class="lbl">${esc(l.label) || "(no label)"}</span></div>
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
  link: SVG('<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>'),
  activity: SVG('<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>', 2),
  info: SVG('<circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/>'),
  note: SVG('<path d="M14 3v4a1 1 0 0 0 1 1h4"/><path d="M17 21H7a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h7l5 5v11a2 2 0 0 1-2 2Z"/><path d="M9 13h6M9 17h3"/>'),
  search: SVG('<circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/>'),
  arrowRight: SVG('<path d="M5 12h14"/><path d="m13 6 6 6-6 6"/>'),
  shield: SVG('<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/>'),
  close: SVG('<path d="M18 6 6 18M6 6l12 12"/>', 2),
};

// Brand mark: a tilted "link" pill with a click spark — the pill colour follows
// the theme (var --logo-mark), the spark stays brand crimson.
// Link-pill with a pulse running through it: the pill is the link, the pulse
// line is the opens/activity over time.
const LOGO = `<svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
  <rect x="2.5" y="9" width="27" height="14" rx="7" fill="none" stroke="currentColor" stroke-width="2.6" transform="rotate(45 16 16)"/>
  <path d="M7.5 16 L11 16 L13.25 13.2 L16 16 L18.75 18.8 L21 16 L24.5 16" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" transform="rotate(45 16 16)"/>
</svg>`;

// A legible badge version for the tab favicon (dark green badge, white mark).
const FAVICON =
  "data:image/svg+xml," +
  encodeURIComponent(
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect x="1.5" y="1.5" width="29" height="29" rx="8.5" fill="#36513c"/><rect x="5" y="11" width="22" height="10" rx="5" fill="none" stroke="#ffffff" stroke-width="2.4" transform="rotate(45 16 16)"/><path d="M8 16 L12 16 L14 13.6 L16 16 L18 18.4 L20 16 L24 16" fill="none" stroke="#ffffff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" transform="rotate(45 16 16)"/></svg>'
  );

function tile(value, label, cls, icon) {
  return `<div class="tile ${cls || ""}"><div class="tile-ic">${icon || ICON.eye}</div><div><div class="tile-n">${value}</div><div class="tile-l">${label}</div></div></div>`;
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
<meta name="theme-color" content="#588157">
<title>${esc(title)}</title>
<link rel="icon" href="${FAVICON}">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Instrument+Sans:wght@400;500;600;700&family=Plus+Jakarta+Sans:wght@500;600;700&family=Space+Grotesk:wght@500;600;700&display=swap" rel="stylesheet">
<style>
  /* Single light theme — sage/fern palette (DAD7CD · A3B18A · 588157) on white. */
  :root{
    --bg:#ffffff; --surface:#ffffff; --elev:#ffffff; --line:#dfe6d6; --line2:#cfd8c2;
    --fg:#2f4537; --muted:#6b7a6e; --accent:#588157; --accent-bg:#588157; --accent-bg2:#44683f;
    --ok:#588157; --warn:#6f7d3b; --danger:#344e41; --chip:#eaf0e2; --tile:#f4f8f0; --logo-mark:#3a5a40;
    --shadow:0 1px 2px rgba(52,78,65,.06),0 10px 28px rgba(52,78,65,.10);
    --shadow-sm:0 1px 2px rgba(52,78,65,.05);
    --shadow-lg:0 2px 4px rgba(52,78,65,.05),0 18px 40px rgba(52,78,65,.12);
    --accent-soft:#eef3e9; --accent-ring:rgba(88,129,87,.18);
    --hero:linear-gradient(120deg,#f1f6ec,#ffffff 62%);
    --r-lg:11px; --r-md:9px; --r-sm:7px;
  }
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--fg);
    font-family:"Instrument Sans",-apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif;
    font-size:14.5px;line-height:1.55;padding:28px 20px 56px;-webkit-font-smoothing:antialiased;
    background-image:radial-gradient(1100px 380px at 50% -150px,#e9f2e2 0%,rgba(255,255,255,0) 68%);background-repeat:no-repeat}
  a{color:var(--accent);text-decoration:none}
  a:hover{text-decoration:underline}
  .muted{color:var(--muted)} .center{text-align:center}
  .small{font-size:12.5px}.xs{font-size:11.5px}
  svg{width:1em;height:1em;display:block}
  code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
  .wrap{max-width:1140px;margin:0 auto}

  /* Hero header */
  .hero{display:flex;align-items:center;justify-content:space-between;gap:18px;
    padding:22px 24px;border-radius:var(--r-lg);background:linear-gradient(135deg,#588157,#36513c);
    border:1px solid transparent;box-shadow:var(--shadow-lg);color:#fff;margin-bottom:22px}
  .brand{display:flex;align-items:center;gap:14px}
  .logo-chip{width:52px;height:52px;border-radius:11px;flex:0 0 auto;display:flex;align-items:center;justify-content:center;
    background:var(--accent-soft);border:1px solid var(--line);box-shadow:inset 0 1px 0 #fff,0 0 0 4px var(--accent-ring)}
  .logo-chip.sm{width:46px;height:46px;border-radius:10px}
  .logo{width:30px;height:30px;flex:0 0 auto;color:var(--logo-mark)}
  .logo svg{width:100%;height:100%}
  .logo-chip.sm .logo{width:27px;height:27px}
  .wm{font-family:"Space Grotesk",-apple-system,sans-serif;font-size:22px;font-weight:700;letter-spacing:-.025em;line-height:1.1}
  .tag{font-size:12.5px;color:var(--muted);margin-top:3px;letter-spacing:.01em}
  .hero-actions{display:grid;grid-template-columns:repeat(2,132px);gap:8px;align-content:center}
  .hero-actions form{display:contents}
  .hero-actions .btn{width:100%;min-height:38px;justify-content:center;padding:8px 12px;font-size:12.5px;gap:6px}
  .hero-actions .btn svg{width:14px;height:14px}
  .hero .wm{color:#fff}
  .hero .tag{color:rgba(255,255,255,.82)}
  .hero .logo-chip{background:#fff;border-color:rgba(255,255,255,.5);box-shadow:0 2px 8px rgba(0,0,0,.16)}
  .hero-actions .btn{background:rgba(255,255,255,.15);border-color:rgba(255,255,255,.32);color:#fff;box-shadow:none}
  .hero-actions .btn:hover{background:rgba(255,255,255,.26);border-color:rgba(255,255,255,.5);transform:translateY(-1px)}
  .hero-actions .btn.primary{background:#fff;color:#2f4537;border-color:transparent;box-shadow:0 2px 10px rgba(0,0,0,.14)}
  .hero-actions .btn.primary:hover{background:#eef3ea;filter:none}
  .hero-actions .btn.excluded{background:rgba(255,255,255,.26);color:#fff;border-color:rgba(255,255,255,.5)}

  /* Pop-out modal */
  .modal{position:fixed;inset:0;z-index:60;display:none;align-items:flex-start;justify-content:center;padding:48px 16px}
  .modal.open{display:flex}
  .modal-backdrop{position:fixed;inset:0;background:rgba(18,38,28,.45)}
  .modal-card{position:relative;width:100%;max-width:560px;background:var(--surface);border:1px solid var(--line);border-radius:var(--r-lg);box-shadow:0 24px 64px rgba(18,38,28,.28);padding:22px 22px 24px;max-height:calc(100dvh - 96px);overflow:auto;animation:lwpop .16s ease}
  @keyframes lwpop{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
  .modal-head{display:flex;align-items:center;justify-content:space-between;margin-bottom:16px}
  .modal-head h2{margin:0;font-size:17px;font-weight:700;letter-spacing:-.02em}
  body.modal-open{overflow:hidden}

  /* Buttons */
  .btn{display:inline-flex;align-items:center;gap:8px;background:#fff;border:1px solid var(--line);color:var(--fg);
    border-radius:var(--r-sm);padding:9px 15px;font-size:13.5px;font-weight:500;cursor:pointer;transition:.16s ease;font-family:inherit;box-shadow:var(--shadow-sm)}
  .btn svg{width:15px;height:15px}
  .btn:hover{border-color:var(--line2);transform:translateY(-1px);box-shadow:var(--shadow)}
  .btn.primary{background:linear-gradient(135deg,var(--accent-bg),var(--accent-bg2));border-color:transparent;color:#fff;font-weight:600;box-shadow:0 6px 16px rgba(88,129,87,.30)}
  .btn.primary:hover{filter:brightness(1.04);box-shadow:0 8px 22px rgba(88,129,87,.38)}
  .btn.ghost{background:transparent;box-shadow:none}
  .btn.sm{padding:7px 12px;font-size:12.5px}
  .btn.block{width:100%;justify-content:center}
  .icon-btn{display:inline-flex;align-items:center;justify-content:center;width:34px;height:34px;border-radius:7px;
    background:#fff;border:1px solid var(--line);color:var(--muted);cursor:pointer;transition:.16s;padding:0;box-shadow:var(--shadow-sm)}
  .icon-btn svg{width:16px;height:16px}
  .icon-btn:hover{color:var(--accent);border-color:var(--line2);transform:translateY(-1px)}
  .icon-btn.ghost{background:transparent;box-shadow:none}
  .icon-btn.sm{width:29px;height:29px;border-radius:6px}
  .icon-btn.on{color:#fff;background:linear-gradient(135deg,var(--accent-bg),var(--accent-bg2));border-color:transparent}
  .icon-btn.on:hover{color:#fff;filter:brightness(1.05)}
  .icon-btn.danger:hover{color:#fff;background:var(--danger);border-color:var(--danger)}

  /* Stat tiles */
  .tiles{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:22px}
  .tile{display:flex;align-items:flex-start;gap:13px;background:#fff;border:1px solid var(--line);
    border-radius:var(--r-md);padding:17px 18px;box-shadow:var(--shadow);transition:.16s}
  .tile:hover{transform:translateY(-2px);box-shadow:var(--shadow-lg)}
  .tile-ic{width:38px;height:38px;flex:0 0 auto;border-radius:8px;display:flex;align-items:center;justify-content:center;
    background:var(--accent-soft);color:var(--accent)}
  .tile-ic svg{width:18px;height:18px}
  .tile-n{font-family:"Space Grotesk",-apple-system,sans-serif;font-size:30px;font-weight:700;letter-spacing:-.035em;line-height:1}
  .tile-l{font-size:11.5px;color:var(--muted);margin-top:6px;text-transform:uppercase;letter-spacing:.07em;font-weight:500}
  .tile.good .tile-n{color:var(--ok)} .tile.good .tile-ic{background:#e7f0e1;color:var(--ok)}
  .tile.warn .tile-n{color:var(--warn)} .tile.warn .tile-ic{background:#f0f0dc;color:var(--warn)}

  /* Cards + new-link */
  .card{background:var(--surface);border:1px solid var(--line);border-radius:var(--r-md);padding:20px;box-shadow:var(--shadow)}
  .newlink{margin-bottom:22px}
  .newlink>summary{list-style:none;display:inline-flex;align-items:center;gap:10px;cursor:pointer;
    background:#fff;border:1px solid var(--line);border-radius:var(--r-sm);padding:10px 16px 10px 10px;font-weight:600;font-size:13.5px;box-shadow:var(--shadow-sm);transition:.16s}
  .newlink>summary::-webkit-details-marker{display:none}
  .newlink>summary .pls{width:28px;height:28px;border-radius:8px;background:var(--accent-soft);color:var(--accent);display:flex;align-items:center;justify-content:center}
  .newlink>summary .pls svg{width:16px;height:16px}
  .newlink>summary:hover{border-color:var(--line2);transform:translateY(-1px);box-shadow:var(--shadow)}
  .newlink[open]>summary{margin-bottom:14px}
  .grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}
  .grid label{display:flex;flex-direction:column;gap:7px;font-size:11.5px;font-weight:600;color:var(--fg);text-transform:uppercase;letter-spacing:.04em}
  .grid .f-wide{grid-column:1/-1}
  .grid .fhead{display:flex;align-items:center;gap:8px}
  .req,.opt{font-size:9px;font-weight:700;letter-spacing:.05em;padding:2px 7px;border-radius:999px;text-transform:uppercase;line-height:1}
  .req{color:var(--accent);background:var(--accent-soft)}
  .opt{color:var(--muted);background:var(--chip)}
  .grid .hint{font-weight:400;text-transform:none;letter-spacing:0;color:var(--muted);font-size:11.5px}
  .f-actions{grid-column:1/-1;margin-top:2px}
  .in{background:#fff;border:1px solid var(--line);border-radius:var(--r-sm);color:var(--fg);padding:11px 13px;font-size:14px;width:100%;font-family:inherit;transition:.14s}
  .in::placeholder{color:var(--muted);opacity:.65}
  .in:focus{outline:none;border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-ring)}
  textarea.in{resize:vertical;line-height:1.45;min-height:42px}

  /* Table */
  .tablewrap{overflow-x:auto;border:1px solid var(--line);border-radius:var(--r-md);background:var(--surface);box-shadow:var(--shadow)}
  table{border-collapse:separate;border-spacing:0;width:100%;min-width:900px}
  th,td{text-align:left;padding:15px 18px;border-bottom:1px solid var(--line);vertical-align:middle}
  thead th{font-size:10.5px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);font-weight:600;background:var(--tile);padding-top:13px;padding-bottom:13px}
  th.num,td.num{text-align:right}th.r{text-align:right}
  tbody tr{transition:background .14s}
  tbody tr:hover{background:var(--tile)}
  tbody tr:last-child td{border-bottom:none}
  .c-link{min-width:210px}
  .c-link .lblrow{display:flex;align-items:center;gap:9px;margin-bottom:8px}
  .dot{width:8px;height:8px;border-radius:50%;flex:0 0 auto;background:var(--line2)}
  .dot.on{background:var(--ok);box-shadow:0 0 0 3px rgba(88,129,87,.16)}
  .c-link .lbl{font-weight:600;font-size:14px}
  .c-link .note{font-size:11.5px;color:var(--muted);margin-top:7px}
  .linkchip{display:flex;flex-direction:column;align-items:stretch;gap:4px;flex:1 1 0;min-width:0;background:var(--chip);border:1px solid var(--line);border-radius:6px;padding:7px 11px;font-size:12px}
  .chip-val{display:flex;align-items:center;gap:6px;min-width:0}
  .chip-val code{flex:1 1 auto;font-size:11.5px;color:var(--fg);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}
  .dhost{flex:1 1 auto;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px;color:var(--fg);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}
  .chip-acts{display:flex;align-items:center;gap:1px;flex:0 0 auto;margin-right:-4px}
  .chipbtn{display:inline-flex;align-items:center;justify-content:center;width:23px;height:23px;border:none;background:transparent;color:var(--muted);cursor:pointer;border-radius:5px;padding:0;transition:.14s}
  .chipbtn:hover{color:var(--accent);background:rgba(88,129,87,.12)}
  .chipbtn svg{width:13px;height:13px}
  .chipbtn .ck{display:none;color:var(--ok)}
  .chipbtn.done{color:var(--ok)}
  .chipbtn.done .ci{display:none}.chipbtn.done .ck{display:inline-flex}
  .c-dest{min-width:220px;max-width:310px}
  .editform{display:none;align-items:center;gap:6px}
  .editing .destview{display:none}
  .editing .editform{display:flex}
  .in.dest{font-size:12.5px;padding:7px 10px}
  .opens{font-size:20px;font-weight:700;letter-spacing:-.03em}
  .opens.hit{color:var(--ok)}.opens.zero{color:var(--line2)}
  .rel{white-space:nowrap;font-size:13px}
  .c-act{white-space:nowrap;text-align:right}
  .c-act form{display:inline-block;margin-left:6px}
  .c-status{white-space:nowrap}
  .chip{display:inline-flex;align-items:center;gap:5px;background:var(--chip);border:1px solid transparent;border-radius:999px;
    padding:4px 10px;font-size:11px;font-weight:500;color:var(--muted);white-space:nowrap;margin:0 3px 3px 0}
  .chip.warn{color:#fff;background:var(--warn)}
  .chip.grp{color:var(--accent);background:var(--accent-soft)}

  /* Toolbar + filters */
  .toolbar{display:flex;flex-wrap:wrap;align-items:center;gap:10px;margin-bottom:18px}
  .search{position:relative;flex:1 1 300px;min-width:200px}
  .search svg{position:absolute;left:13px;top:50%;transform:translateY(-50%);width:16px;height:16px;color:var(--muted);pointer-events:none}
  .search .in{height:42px;padding:0 14px 0 38px;border-radius:11px}
  .filters{display:flex;align-items:center;gap:10px;flex:1 1 100%;justify-content:space-between;flex-wrap:wrap}
  .segs{display:inline-flex;align-items:center;height:42px;box-sizing:border-box;background:var(--tile);border:1px solid var(--line);border-radius:8px;padding:4px;gap:3px;flex:1 1 auto}
  .seg{border:none;background:transparent;color:var(--muted);font-family:inherit;font-size:12.5px;font-weight:500;padding:0 13px;height:100%;border-radius:6px;cursor:pointer;transition:.14s;white-space:nowrap;display:inline-flex;align-items:center;justify-content:center;flex:1 1 0}
  .seg:hover{color:var(--fg)}
  .seg.on{background:#fff;color:var(--accent);box-shadow:var(--shadow-sm)}
  .selwrap{position:relative;display:inline-flex}
  .selwrap select{appearance:none;-webkit-appearance:none;height:42px;box-sizing:border-box;max-width:220px;background:#fff;border:1px solid var(--line);border-radius:11px;padding:0 34px 0 14px;font-family:inherit;font-size:12.5px;color:var(--fg);cursor:pointer;box-shadow:var(--shadow-sm);text-overflow:ellipsis}
  .selwrap::after{content:"";position:absolute;right:14px;top:50%;width:6px;height:6px;border-right:2px solid var(--muted);border-bottom:2px solid var(--muted);transform:translateY(-75%) rotate(45deg);pointer-events:none}
  @media (max-width:640px){
    .filters{flex:1 1 100%}
    .segs{flex:1 1 100%}
    .seg{flex:1 1 0;justify-content:center;padding:0 6px}
    .selwrap{flex:1 1 100%}
    .selwrap select{width:100%;max-width:none}
  }

  /* Link cards (masonry positioned by JS; block fallback without JS) */
  .cards{position:relative}
  .cards>.lcard{margin-bottom:14px}
  .lcard{display:flex;flex-direction:column;gap:13px;background:var(--surface);border:1px solid var(--line);border-radius:var(--r-md);padding:18px;box-shadow:var(--shadow);transition:.16s}
  .lcard:hover{box-shadow:var(--shadow-lg);transform:translateY(-2px)}
  .lcard.hidden{display:none}
  .lcard-head{display:flex;flex-direction:column;gap:11px}
  .lcard-title{display:block;overflow-wrap:anywhere;font-family:"Plus Jakarta Sans",-apple-system,BlinkMacSystemFont,sans-serif;letter-spacing:-.01em}
  .lcard-title .dot{display:inline-block;vertical-align:middle;margin:0 9px 2px 0}
  .lcard .lbl{font-weight:600;font-size:15px;line-height:1.35}
  .lcard-desc{font-size:12.5px;color:#555b61;line-height:1.5;overflow-wrap:anywhere;background:#f1f2f4;border:1px solid #e6e8eb;border-radius:8px;padding:9px 12px}
  .desc-l{display:block;font-size:9.5px;text-transform:uppercase;letter-spacing:.07em;color:var(--muted);font-weight:600;margin-bottom:3px}
  .icon-btn[data-desc-toggle][aria-expanded="true"]{color:var(--accent);border-color:var(--accent);background:var(--accent-soft)}
  .lcard-rule{height:1px;background:var(--line);margin:-1px 0}
  .lcard-act{display:flex;align-items:center;justify-content:space-between;gap:10px}
  .actbtns{display:flex;align-items:center;gap:6px;flex:0 0 auto}
  .grpform{margin:0;display:flex;flex:1 1 auto;min-width:0}
  .grpsel{appearance:none;-webkit-appearance:none;height:34px;box-sizing:border-box;width:100%;min-width:0;border:1px solid var(--line);border-radius:10px;color:var(--muted);background-color:#fff;font-family:inherit;font-size:12px;font-weight:500;padding:0 26px 0 12px;cursor:pointer;transition:.16s;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;box-shadow:var(--shadow-sm);background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='10' height='10' viewBox='0 0 10 10'%3E%3Cpath d='M2.5 4L5 6.5L7.5 4' fill='none' stroke='%236b7a6e' stroke-width='1.5' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E");background-repeat:no-repeat;background-position:right 9px center}
  .grpsel.set{color:var(--fg)}
  .grpsel:hover{border-color:var(--line2);color:var(--accent)}
  .grpsel:focus{outline:none;border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-ring)}
  .lcard-chips{display:flex;flex-wrap:wrap}
  .lcard-mid{display:flex;align-items:center;gap:9px;min-width:0}
  .chip-l{font-size:9.5px;text-transform:uppercase;letter-spacing:.07em;color:var(--muted);font-weight:600;text-align:left}
  .mid-arrow{color:var(--muted);display:flex;flex:0 0 auto}
  .mid-arrow svg{width:15px;height:15px}
  .lcard-stats{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;border-top:1px solid var(--line);padding-top:14px}
  .stat .s-n{font-family:"Space Grotesk",-apple-system,sans-serif;font-size:15px;font-weight:600;letter-spacing:-.01em;line-height:1.15;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .stat .s-n.hit{color:var(--ok)}.stat .s-n.zero{color:var(--line2)}
  .stat .s-n.sm{font-size:15px;font-weight:600}
  .stat .s-l{font-size:10px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em;margin-top:5px;font-weight:500}
  .noresult{text-align:center;padding:34px;color:var(--muted)}
  .btn.excluded{color:var(--accent);border-color:var(--accent);background:var(--accent-soft)}

  /* Inline activity */
  .act{border-top:1px solid var(--line);padding-top:12px}
  .act-head{display:flex;align-items:center;justify-content:space-between;gap:10px;font-size:12px;color:var(--muted)}
  .act-t{display:inline-flex;align-items:center;gap:6px;font-weight:600}
  .act-t svg{width:14px;height:14px}
  .ev-count{font-weight:500;white-space:nowrap}
  .actlist{list-style:none;margin:12px 0 0;padding:0;display:flex;flex-direction:column;gap:3px}
  .ev{display:flex;align-items:center;gap:10px;padding:8px 10px;border-radius:9px;background:var(--tile)}
  .ev.ev-extra{display:none}
  .ev.ev-extra.show{display:flex}
  .ev-dot{width:7px;height:7px;border-radius:50%;background:var(--ok);flex:0 0 auto;box-shadow:0 0 0 3px rgba(88,129,87,.14)}
  .ev.filtered{opacity:.7}
  .ev.filtered .ev-dot{background:var(--line2);box-shadow:none}
  .ev-main{flex:1;min-width:0;display:flex;flex-direction:column;gap:1px}
  .ev-who{font-size:12.5px;font-weight:600}
  .ev-meta{font-size:11px;color:var(--muted)}
  .ev-meta2{font-size:10.5px;color:var(--muted);opacity:.8;margin-top:1px}
  .ev-time{font-size:11px;color:var(--muted);white-space:nowrap}
  .showmore{margin-top:8px;border:none;background:none;color:var(--accent);font-family:inherit;font-size:12px;font-weight:600;cursor:pointer;padding:4px 2px}
  .showmore:hover{text-decoration:underline}
  .act-empty{border-top:1px solid var(--line);padding-top:12px;font-size:12px;color:var(--muted)}

  /* Slim form — optional fields tucked away */
  .moreopts{grid-column:1/-1}
  .moreopts>summary{list-style:none;display:inline-flex;align-items:center;gap:6px;cursor:pointer;font-size:12.5px;font-weight:600;color:var(--accent);padding:2px 0}
  .moreopts>summary::-webkit-details-marker{display:none}
  .moreopts>summary::before{content:"+";font-weight:700;font-size:14px;line-height:1}
  .moreopts[open]>summary::before{content:"\\2212"}
  .moreopts[open]>summary{margin-bottom:14px}
  .moreopts .grid{margin:0}

  @media (max-width:860px){ .cards{grid-template-columns:1fr} }

  /* Empty + footer + login */
  .empty{text-align:center;padding:52px 20px}
  .empty-ic{width:52px;height:52px;margin:0 auto 14px;border-radius:15px;background:var(--accent-soft);color:var(--accent);display:flex;align-items:center;justify-content:center}
  .empty-ic svg{width:24px;height:24px}
  .empty-t{font-weight:700;font-size:16px;margin-bottom:4px}
  .foot{margin-top:22px}
  .legend{display:flex;gap:12px;align-items:flex-start;background:var(--tile);border:1px solid var(--line);border-radius:var(--r-md);padding:15px 17px}
  .legend svg{width:17px;height:17px;color:var(--accent);flex:0 0 auto;margin-top:2px}
  .legend p{margin:0;max-width:840px;line-height:1.65}
  .login{min-height:84vh;display:flex;align-items:center;justify-content:center}
  .login-card{width:100%;max-width:410px;padding:32px 30px;text-align:center}
  .login-card .brand{justify-content:center;flex-direction:column;gap:12px;margin-bottom:8px}

  @media (max-width:720px){ .tiles{grid-template-columns:repeat(2,1fr)} .grid{grid-template-columns:1fr} }
  @media (max-width:460px){ .hero{flex-direction:column;align-items:flex-start;gap:14px} .hero-actions{width:100%;grid-template-columns:1fr 1fr} }
</style></head><body>${inner}
<script>
(function(){
  // New-link pop-out modal.
  var newModal=document.getElementById("newModal");
  var newForm=document.getElementById("newForm");
  function setText(id,t){ var el=document.getElementById(id); if(el) el.textContent=t; }
  function showModal(){ if(!newModal) return; newModal.classList.add("open"); newModal.setAttribute("aria-hidden","false"); document.body.classList.add("modal-open"); var f=newModal.querySelector("input,textarea,select"); if(f) f.focus(); }
  function closeNew(){ if(!newModal) return; newModal.classList.remove("open"); newModal.setAttribute("aria-hidden","true"); document.body.classList.remove("modal-open"); }
  function openNew(){
    if(newForm){ newForm.action="/admin/links"; newForm.reset(); var mo=newForm.querySelector(".moreopts"); if(mo) mo.open=false; }
    var sf=document.getElementById("slugField"); if(sf){ sf.style.display=""; var sh=sf.querySelector(".hint"); if(sh) sh.innerHTML='the <code>/l/…</code> part — leave blank to auto-generate'; }
    setText("modalTitle","New tracked link"); setText("modalSubmit","Create link"); showModal();
  }
  function openEdit(b){
    if(newForm){
      newForm.action="/admin/links/"+b.getAttribute("data-slug")+"/update";
      var g=b.getAttribute("data-group")||"", n=b.getAttribute("data-note")||"";
      newForm.querySelector("[name=label]").value=b.getAttribute("data-label")||"";
      newForm.querySelector("[name=destination]").value=b.getAttribute("data-dest")||"";
      newForm.querySelector("[name=group]").value=g;
      newForm.querySelector("[name=note]").value=n;
      var mo=newForm.querySelector(".moreopts"); if(mo) mo.open=true;
    }
    var sf=document.getElementById("slugField"); if(sf){ var si=sf.querySelector("[name=slug]"); if(si) si.value=b.getAttribute("data-slug")||""; sf.style.display=""; var sh=sf.querySelector(".hint"); if(sh) sh.innerHTML='the <code>/l/…</code> part — changing it breaks links you already shared'; }
    setText("modalTitle","Edit link"); setText("modalSubmit","Save changes"); showModal();
  }
  document.querySelectorAll("[data-open-new]").forEach(function(b){ b.addEventListener("click",openNew); });
  document.querySelectorAll("[data-edit-link]").forEach(function(b){ b.addEventListener("click",function(){ openEdit(b); }); });
  if(newModal) newModal.querySelectorAll("[data-close]").forEach(function(b){ b.addEventListener("click",closeNew); });
  document.addEventListener("keydown",function(e){ if(e.key==="Escape") closeNew(); });

  // Toggle the (hidden) description from the note icon in each card's action row.
  document.querySelectorAll("[data-desc-toggle]").forEach(function(b){
    b.addEventListener("click",function(){
      var card=b.closest(".lcard"); if(!card) return;
      var desc=card.querySelector("[data-desc]"); if(!desc) return;
      var show=desc.hasAttribute("hidden");
      if(show){ desc.removeAttribute("hidden"); } else { desc.setAttribute("hidden",""); }
      b.setAttribute("aria-expanded", show ? "true" : "false");
      b.setAttribute("title", show ? "Hide description" : "Show description");
      if(typeof layout==="function") layout();
    });
  });

  // Copy buttons: a leading "/" is a tracked-link path (prepend the real
  // origin); anything else is already a full URL (e.g. a destination).
  document.querySelectorAll("[data-copy]").forEach(function(b){
    b.addEventListener("click",function(){
      var v=b.getAttribute("data-copy")||"";
      var url=v.charAt(0)==="/"?location.origin+v:v;
      navigator.clipboard.writeText(url).then(function(){
        b.classList.add("done");
        setTimeout(function(){b.classList.remove("done")},1300);
      });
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

  // Masonry layout for the cards (block fallback if JS is off).
  var grid=document.getElementById("cards");
  function layout(){
    if(!grid) return;
    var all=[].slice.call(grid.querySelectorAll(".lcard"));
    var w=grid.clientWidth, gap=14, cols=w<720?1:2;
    if(cols===1){
      grid.style.position=""; grid.style.height="";
      all.forEach(function(c){c.style.position="";c.style.width="";c.style.left="";c.style.top="";c.style.marginBottom="";});
      return;
    }
    var colW=(w-gap*(cols-1))/cols, h=[0,0];
    grid.style.position="relative";
    all.forEach(function(c){
      if(c.classList.contains("hidden")) return;
      c.style.position="absolute"; c.style.width=colW+"px"; c.style.marginBottom="0";
      var min=h[0]<=h[1]?0:1;
      c.style.left=(min*(colW+gap))+"px"; c.style.top=h[min]+"px";
      h[min]+=c.offsetHeight+gap;
    });
    grid.style.height=Math.max(h[0],h[1])+"px";
  }
  var _rt; window.addEventListener("resize",function(){clearTimeout(_rt);_rt=setTimeout(layout,120);});
  window.addEventListener("load",layout);
  if(document.fonts&&document.fonts.ready){try{document.fonts.ready.then(layout);}catch(e){}}

  // "Show more" opens the rest of a card's activity list.
  document.querySelectorAll(".showmore").forEach(function(b){
    b.addEventListener("click",function(){
      var card=b.closest(".lcard");
      card.querySelectorAll(".ev-extra").forEach(function(x){x.classList.toggle("show")});
      var open=b.classList.toggle("open");
      b.textContent=open?"Show less":("Show "+b.getAttribute("data-n")+" more");
      layout();
    });
  });

  // Filter bar: search + group + status.
  if(grid){
    var q=document.getElementById("q"), fg=document.getElementById("fgroup"), fs=document.getElementById("fstatus");
    var cards=[].slice.call(grid.querySelectorAll(".lcard")), status="all";
    function apply(){
      var term=(q&&q.value||"").trim().toLowerCase(), grp=(fg&&fg.value||""), shown=0;
      cards.forEach(function(c){
        var ok=true;
        if(term && c.getAttribute("data-label").indexOf(term)<0 && c.getAttribute("data-dest").indexOf(term)<0 && c.getAttribute("data-slug").indexOf(term)<0) ok=false;
        if(grp && c.getAttribute("data-group")!==grp) ok=false;
        if(status==="opened" && c.getAttribute("data-opened")!=="1") ok=false;
        if(status==="new" && c.getAttribute("data-opened")!=="0") ok=false;
        if(status==="fwd" && c.getAttribute("data-forwarded")!=="1") ok=false;
        c.classList.toggle("hidden",!ok); if(ok) shown++;
      });
      var nr=document.getElementById("noresult"); if(nr) nr.style.display=shown?"none":"block";
      layout();
    }
    if(q) q.addEventListener("input",apply);
    if(fg) fg.addEventListener("change",apply);
    if(fs) fs.addEventListener("click",function(e){var b=e.target.closest(".seg"); if(!b) return; fs.querySelectorAll(".seg").forEach(function(x){x.classList.remove("on")}); b.classList.add("on"); status=b.getAttribute("data-f"); apply();});
  }
  layout();
})();
</script></body></html>`;
}
