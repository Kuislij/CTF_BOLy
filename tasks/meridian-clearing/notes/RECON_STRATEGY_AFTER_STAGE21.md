# Recon correction after Stage 21 (2026-12-05)

## Why Stage 22 path guessing should not be the default

Stage 21 issued only 11 requests: 10 HTTP 200 on known pages/documents, then HTTP 429 at `GET /robots.txt`. Its candidate auth-route inventory and OPTIONS probes **never ran**. Stage 22's 48-item route list is still mainly a curated URL dictionary, not discovery of actual routes. Larger blind scans would hit the same rate limit and are unlikely to distinguish a backend-only historical reference from an HTTP-accessible resource.

## Better prioritized workflow

1. **Passive inventory first**: save current `/`, `/static/app.js`, linked scripts, MCL compatibility manifest, migration note and known URLs. Extract literal `fetch(` / `XMLHttpRequest` destinations, anchors, references from HTML and JS. DevTools Network while using the site's normal UI is valuable. Deduplicate and avoid replaying known GETs.
2. **Targeted crawling**: use Katana with JS endpoint extraction, depth ≤2, single worker, rate ≤1 req/sec, on the organizer-approved host only. Example:
   ```bash
   katana -u http://89.108.127.99:8097 -d 2 -jc -c 1 -rl 1 -silent -o katana_paths.txt
   ```
   Stop or pause on HTTP 429. Crawling will only discover linked/exposed routes; it cannot enumerate server code or nonlinked private records.
3. **Small, evidence-derived wordlist only**: if actual JS/document terms justify it, build a deduplicated list of 10–30 names and test it using a slow scanner such as `ffuf` or `feroxbuster`; report status, response length, and control 404. Avoid thousands of generic paths, recursive brute forcing, POSTs, authentication attempts, XXE, or commit in the inventory phase.
4. **Investigate history reference mechanism**: distinguish an XML field from a server-side database lookup; inspect exact language of the event instructions, public docs, and valid client workflows. The original signed document itself returns `Historic authorization reference missing`, so no amount of header fiddling solves the prerequisite if it is server-side.
5. Keep one negative-control path to identify catch-all responses. Respect repeated 429; do not use concurrency to evade throttling. Do not upload sensitive XML, cookies, tokens, or XXE-procured data.

Tools: official [Katana](https://github.com/projectdiscovery/katana) and [feroxbuster CLI](https://epi052.github.io/feroxbuster-docs/configuration/command-line/).

## Known current facts

- `/static/app.js` exposes preview, reconcile, commit chain, not a publicly documented historical-authorization API.
- `/api/documents/compatibility/manifest.json` lists three existing docs; no obvious auth ledger endpoint.
- Stage 20: current signature passes signature verification but is blocked on historic authorization. Old signatures fail cryptographic verification.
- Stage 21: 429 means **route guessing wasn't completed**, not that candidate routes were absent.
- Treat any `/static/r.json` or `/static/res.json` regex matches as **unverified** and plausibly regex artifacts.

This note supersedes advice to launch a large Stage 22 guessing run as the default next step. Stage 22 remains in scripts as an optional bounded inventory, not evidence that an authorization API exists.
