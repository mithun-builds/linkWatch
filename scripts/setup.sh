#!/usr/bin/env bash
#
# LinkWatch one-command setup — stand up your own tracked-link tool on
# Cloudflare's free tier. Run from the repo root with:  npm run setup
#
set -euo pipefail
cd "$(dirname "$0")/.."

echo "LinkWatch setup — your own link tracker on Cloudflare (free tier)."
echo "You'll need a Cloudflare account and Node.js. Press Ctrl-C to bail anytime."
echo

command -v node >/dev/null 2>&1 || { echo "✗ Node.js is required — install it from https://nodejs.org"; exit 1; }

UUID_RE='[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'

echo "1/6  Installing dependencies…"
npm install

echo
echo "2/6  Signing in to Cloudflare (a browser window will open)…"
npx wrangler login

echo
echo "3/6  Creating the D1 database…"
CREATE_OUT="$(npx wrangler d1 create linkwatch 2>&1 || true)"
echo "$CREATE_OUT"
DB_ID="$(printf '%s\n' "$CREATE_OUT" | grep -oE "$UUID_RE" | head -1 || true)"
if [ -z "${DB_ID:-}" ]; then
  echo "   (database may already exist — looking it up…)"
  DB_ID="$(npx wrangler d1 info linkwatch 2>/dev/null | grep -oE "$UUID_RE" | head -1 || true)"
fi
if [ -z "${DB_ID:-}" ]; then
  echo "✗ Could not detect the database id. Paste it into database_id in wrangler.toml and re-run."
  exit 1
fi
echo "   Using database_id = $DB_ID"
if command -v perl >/dev/null 2>&1; then
  perl -0pi -e "s/database_id = \"[^\"]*\"/database_id = \"$DB_ID\"/" wrangler.toml
else
  sed -i.bak "s/database_id = \"[^\"]*\"/database_id = \"$DB_ID\"/" wrangler.toml && rm -f wrangler.toml.bak
fi

echo
echo "4/6  Setting secrets…"
echo "   • IP_SALT — generating a random one for you."
node -e "process.stdout.write(require('crypto').randomBytes(24).toString('hex'))" | npx wrangler secret put IP_SALT
echo "   • ADMIN_TOKEN — this is your dashboard password. Pick something long."
npx wrangler secret put ADMIN_TOKEN

echo
echo "5/6  Creating the tables…"
npm run db:init

echo
echo "6/6  Deploying…"
npm run deploy

echo
echo "✓ Done! Open the URL printed above, add /dashboard, and sign in with your ADMIN_TOKEN."
