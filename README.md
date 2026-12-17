# SearchGuard Edge · v0.3.0

Browser-first technical SEO audit for aswinasok.com. Paste a public URL, choose a sample of 1, 5, 10, 50 or 100 URLs, then inspect and download findings. No Python server, signup, or paid SEO API. The frontend retains the black/yellow terminal style from the earlier SearchGuard build. MIT licensed.

## Free audit allowance

One successful HTML audit start per public IP in a rolling 60-minute window, across sites. Shared networks share the allowance. Canceling after a successful start counts. Invalid targets and failed first fetches release the reservation. Pending reservations expire after 30 seconds. A SQLite-backed Durable Object tracks the token, landing origin, request count, selected ceiling and expiry. The browser remembers the next eligible time and starts page requests at least 3.5 seconds apart. Keep the tab open. Pages can take longer or be skipped. The limit covers attempted URLs, including the starting URL. Reports stay in the tab and can be exported.

## Architecture

- `public/`: static HTML/CSS/JavaScript. The browser discovers same-origin links, parses inert HTML, computes findings, filters and exports reports. No remote HTML is inserted into the live DOM. No report persistence.
- `src/worker.mjs`: Cloudflare Worker, providing `POST /api/fetch` and `GET /api/health`. Fetches public HTML, checks robots.txt, validates redirects and DNS, and returns a bounded JSON payload. It does not crawl a whole site or compute SEO findings.
- `wrangler.jsonc`: deploys both frontend and fetch endpoint to one new Worker, with public-only fetch compatibility flag, two rate-limit bindings and static assets.

## Deploy (Windows, macOS, Linux)

1. Install Node.js 22+ (https://nodejs.org/). Extract this archive and open its `searchguard-edge` directory in a terminal (VS Code or PowerShell is fine).
2. Run:
   ```sh
   npm install
   npm test
   npx wrangler login
   npm run deploy
   ```
3. Wrangler opens Cloudflare authorization in your browser. Select your account. Do not share an API token or password in chat. The config creates/updates a Worker named `searchguard-edge`; **check the name first** and change it if that name already belongs to an unrelated project. The two rate-limit namespace IDs in the config must be unique within your account unless intentionally shared. Change them if necessary.
4. Open the `https://searchguard-edge.<your-subdomain>.workers.dev` URL that Wrangler actually prints. No endpoint configuration required when using the Worker-hosted UI. If workers.dev is disabled, use a custom domain.
5. In Cloudflare: Workers & Pages → searchguard-edge → Settings → Domains & Routes → Add → Custom Domain. Choose `seo.aswinasok.com` if your domain is managed in that Cloudflare account and the hostname is unused. Do not replace existing DNS/Worker routes without checking them. Link to it from your portfolio.

### Alternative: keep the exact `/labs/searchguard/` path on GitHub Pages

Deploy the Worker using the same steps. Set `API_BASE` in `public/config.mjs` to the exact HTTPS Worker origin (no trailing slash). Copy the contents of `public/` to `labs/searchguard/` in your website repository, then commit. Do not copy the Worker source, `.env`, or Wrangler configuration into the public website directory. The API allows `https://aswinasok.com` and `https://www.aswinasok.com` by default; adjust `ALLOWED_ORIGINS` for other legitimate frontend origins. The Worker-hosted UI is still available; for it, keep a separate copy of config with `API_BASE = ''` or use the same Worker origin. Cloudflare's `_headers` file is optional on GitHub Pages; the frontend also has a CSP meta tag.

### Verify after deployment (before public launch)

- Open `/api/health` on your deployed Worker: expect `{"ok":true,"version":"0.3.0"}`.
- Click **View sample report** (synthetic data, no network fetch), then audit your own website. Confirm the status, metadata findings, URL sample and exported CSV/JSON match source HTML. Test HTTP/HTTPS, robots disallow and redirect behavior on sites you own.
- Monitor Cloudflare metrics, 429/5xx errors and CPU limit errors. Test multiple legitimate audits and verify rate limiting. Free-tier limits are account-wide, not a separate allowance for this app. Stay on Workers Free if avoiding subscription/usage costs is the priority. If using a paid account, set appropriate spending limits before launch.
- `npm test` requires no dependencies beyond Node 22. `npm run dev` uses Wrangler locally (only after `npm install`); upstream DNS/HTTP still need connectivity. Optional Chromium offline fixture: install Python Playwright, install Chromium, set `CHROMIUM_PATH` if needed, run `python tests/browser_smoke.py`. It exercises the UI with synthetic payloads and inlined scripts/styles, not production module loading/CSP or a deployed Worker.

## What the public audit checks

HTTP responses and redirect chains; robots.txt permission to fetch; meta robots and X-Robots-Tag noindex/none signals; titles and descriptions; H1s; canonical declarations; sampled broken internal links and canonical destinations; duplicate titles within sampled pages; missing image alt attributes; JSON-LD syntax; HTTPS. Findings include evidence and recommended fixes. No proprietary health score. Some findings are informational, not guaranteed ranking problems.

## Cost and design decisions

One Worker API invocation per attempted page, normally one to 100 per audit, excluding CORS preflights, asset requests and errors. Each invocation may make additional outbound subrequests for A/AAAA DNS, robots.txt and HTML, with up to three page redirects. DNS and robots are checked independently per request; this increases network traffic. Cloudflare Free currently has 100,000 requests/day and 10 ms CPU per invocation (see official limits). Real capacity is lower than theoretical calculations and depends on usage elsewhere in the account, CPU, errors, preflights and rate limits. No guarantee that any particular page completes under 10 ms. Static assets have separate billing rules. No subscription cost expected within the free tier; existing domain charges are excluded.

## Security and limitations — portfolio beta

- Only public HTTP(S) domain names, standard ports, no credentials, no IP literals, no private/special DNS addresses in preflight, no private network bindings. `global_fetch_strictly_public` avoids same-zone private-origin bypass; DNS checks are not IP pinning and do not by themselves eliminate DNS rebinding. Keep the Worker isolated from any private network or privileged service binding, and have the fetch endpoint independently reviewed before promoting it widely.
- Requests use a dedicated User-Agent; no user cookies, authorization headers or upstream headers are forwarded. Only bounded HTML body and a small set of selected headers are returned in JSON; non-HTML or HTTP error bodies are discarded. 512 KiB HTML and 64 KiB robots limits; 12-second overall fetch timeout; three page redirects. Response bytes may still consume Worker CPU. Robots implementation is deliberately conservative, not a full RFC 9309 implementation: unusual formats, unsupported content types, redirects to other origins, large files, failures and explicit crawl delays can cause skips. HTTP 404/410 robots responses permit crawling; other unavailable responses stop it. Target websites may block the bot.
- CORS is a browser restriction, not authentication. Attackers can forge the Origin header. Per-IP (20/min) and per-target hostname (30/min) rate-limit bindings are approximate and local to each Cloudflare location, not hard global limits. No CAPTCHA included; add Cloudflare Turnstile and stronger global/domain quotas if exposed to significant traffic or abuse. Do not attach this endpoint to a privileged Worker. Account free-tier quotas/spending limits matter. Use `BLOCKED_HOSTS` to exclude domains if needed. No guarantee against all proxy abuse or SSRF.
- Auto-discovery is restricted to up to 100 requested URLs, same initial final origin, no query-string discovery, obvious action URLs and common non-HTML extensions excluded; redirects can lead elsewhere. Audit only sites you have permission to inspect. Do not submit confidential/token-bearing URLs. Targets and Cloudflare see network requests and may log them; the app stores only the final origin and quota metadata for the hourly limit, with no report or page paths retained by the counter. The font is loaded from Google Fonts (fallback monospace if unavailable).
- This is not a full crawl, JavaScript renderer, Googlebot simulator, Search Console integration or ranking prediction. Link checks only cover destinations actually inspected. Canonical and robots signals are observations, not proof of Google index status. No Core Web Vitals measurement. UTF-8 decoding and basic header parsing can misinterpret unusual encodings or complex agent-specific headers. No real Cloudflare deployment or live Internet integration has been validated in this build environment.

Official references: https://developers.cloudflare.com/workers/platform/limits/ ; https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/ ; https://developers.cloudflare.com/workers/static-assets/ ; https://developers.cloudflare.com/workers/configuration/compatibility-flags/ .
