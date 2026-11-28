# Kallos One — Sign on Their Phone

Your clients read and sign their client agreement or Event Agreement on their own phone, in any web browser. They don't need an app or an account.

This is the small web service behind it. It runs on **your own free Cloudflare account**, so the agreements go to your address, not to anyone else's.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/ajunaidm/kallos-sign)

**Step-by-step setup:** see [SETUP.md](SETUP.md). It takes about 5 minutes.

## What it does

- The agreement is locked on your iPhone or iPad before it is sent, so the storage on Cloudflare can't read it. The key that unlocks it is only in the link you send; Cloudflare never receives it.
- Your client types a 6-digit code that you send separately. After 3 wrong codes, the link stops working. (Many guesses sent at the very same moment can get slightly more than 3 tries before the count catches up; the key in the link is the real protection.)
- The signature is locked so that only the Kallos One app that sent the request can open it.
- An unsigned request is deleted when the link expires (7 days by default, 14 at most). A signed one waits up to 30 days for your app and is deleted as soon as your app collects it.
- The signing page loads nothing from other websites: no fonts, no trackers, no analytics.
- Keep your Cloudflare account and the GitHub copy of this code safe (turn on two-step sign-in): whoever controls them controls your signing page.
- Free plan: storage allows 1,000 writes a day, far more than a studio uses. Unknown links and rate-limit counters never write to storage.

## Files

| File | What it is |
|---|---|
| `worker.js` | The whole service, including the signing page |
| `wrangler.jsonc` | Cloudflare settings (name, storage) |
| `.dev.vars.example` | Tells the deploy page to ask for your `SIGN_KEY` |
| `test.mjs` | Automatic checks: `node --test test.mjs` (Node 20 or later) |
| `SETUP.md` | Setup steps in plain words |
