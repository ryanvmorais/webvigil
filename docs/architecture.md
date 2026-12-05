# Architecture

WebVigil is organized in layers. Each layer only depends on the ones below it.

```
Web UI            web/  (Next.js dashboard — talks only to the Web API)
Interfaces        CLI (webvigil.cli)   ·   Web API (webvigil.api, extra `web`)
                        \                        /
Scan Engine            webvigil.core  (Orchestrator, Target, Finding, config)
                  webvigil.http · webvigil.crawler · webvigil.checks
Reporting              webvigil.reporting  (JSON · SARIF · HTML · Markdown)
Persistence       webvigil.api.db  (SQLite via SQLModel + Alembic, web only)
```

## Rules

- `webvigil.core` and the other engine packages (`http`, `crawler`, `checks`, `reporting`)
  are a pure library. They must not import Typer, Rich, FastAPI, SQLModel, Alembic, PyJWT,
  argon2 or Uvicorn — a CI `import-linter` contract enforces this. `webvigil.cli` and
  `webvigil.api` do not import each other.
- The CLI and the Web API are thin clients of the same `Orchestrator`.
- `webvigil.checks.deps` adds passive dependency fingerprinting: the orchestrator runs a
  fingerprint pass (not a check) that identifies client-side JS libraries and matches them
  against a vendored Retire.js database; two `deps.*` checks turn the result into findings
  and a technology inventory on the `ScanResult`. Offline by default; an opt-in
  `_osv_lookup` pass (`--osv-online`) additionally queries OSV.dev and merges the result.
  See [dependency-fingerprinting.md](dependency-fingerprinting.md).
- `webvigil.checks.disclosure` adds information-disclosure detection: two passive checks
  read already-crawled responses (stack traces, directory listings), and — only when
  `[disclosure] probe` / `--probe` is on — the orchestrator runs a probe pass that requests
  a curated catalogue of well-known sensitive paths (`.git`, `.env`, backups, debug
  endpoints), content-validates each, and feeds six probe-fed `disclosure.*` checks.
  GET-only, in-scope, off by default; see
  [information-disclosure.md](information-disclosure.md).
- `webvigil.checks.injection` holds the Active-Mode checks (spec 006 onward). The
  orchestrator runs one bounded `InjectionScanner` pass — enumerate injection points (query
  params, `<form>` fields parsed from crawled bodies, and the parameters of an imported
  OpenAPI document), baseline each once, fan the detectors under a shared request budget —
  and thin `injection.*` checks turn its hits into findings. The detectors cover reflected
  XSS, SQL injection (error / boolean / time), path traversal and open redirect (006),
  in-band SSRF (009), OS command injection and SSTI (011), CRLF and opt-in XXE (012), LDAP /
  XPath / SSI injection (014), and expression-language injection (016). When both
  `injection.ssti` and `injection.el` are selected one combined `ssti+el` routine runs, so a
  single proof is never reported twice. Gated by `--mode active --authorized-by`;
  `GET`/`POST` only; in-band detection (no headless browser, no out-of-band collaborator).
  Three more passes sit beside it: `StoredXssScanner` (008, opt-in `--stored-xss`) submits
  `<wvstored…>` markers, then re-crawls (`Crawler.recrawl`, depth 1) to find them rendered
  unescaped on another page; `EnvelopeScanner` (012) covers host-header injection and the
  HTTP-methods check; `UploadScanner` (014, opt-in `--file-upload`) tests file upload. See
  [active-injection.md](active-injection.md).
- The `webvigil.http` client exposes `request(method, …)` for verbs beyond `GET`; a
  non-idempotent request is never retried on a `5xx` or read timeout. Configured `[auth]`
  cookies (spec 007) are attached to target-host requests only, and the client discards
  anything the target sets via `Set-Cookie` so a scan sends exactly what is configured.
- `webvigil.checks.csrf` adds a passive check (spec 007): `csrf.form.no-token` flags a
  state-changing `POST` form with no anti-CSRF token, weighted by the session cookie's
  `SameSite`. It reads `ScanContext.forms` — the `<form>` inventory the crawler now parses
  during `discover()` and also uses to submit safe `GET` forms. Spec 017 adds its active
  counterpart: with `--confirm-csrf` a `CsrfScanner` pass (the last one the orchestrator
  runs, since it changes server state) submits each candidate form as a control and as
  cross-site-shaped replays without a valid token, and `csrf.form.token-not-enforced`
  reports the forms the server accepted. A second passive check, `csrf.form.state-change-over-get`,
  flags a `GET` form that changes a password or names a destructive verb. See
  [authenticated-scanning.md](authenticated-scanning.md).
- The crawler (`webvigil.crawler`) reads by default and writes only on request. With
  `--submit-post-forms` (spec 018, Active Mode) a `POST` phase runs inside
  `Crawler.discover()` after the `GET` queue drains: it submits each candidate form and
  `--openapi` `POST` operation once with benign values, keeps each answer as a `Page` with
  `method="POST"`, and resumes the same BFS on what the answers link to. A `POST` page is
  never re-requested with `GET` by the later passes. See
  [authenticated-scanning.md](authenticated-scanning.md).
- Authentication and API surface (spec 013): `[auth] headers` / `--header` attach a bearer
  token or custom header to target-host requests under the same rules as cookies, and
  `--openapi` (`webvigil.crawler.openapi`) parses an OpenAPI 3.x / Swagger 2.0 JSON document
  to seed the crawl and the injection pass. `webvigil.checks.content` adds two passive
  checks, `content.sri.missing` and `content.mixed`. See [api-scanning.md](api-scanning.md)
  and [content-checks.md](content-checks.md).
- The Web API adds persistence and a single-slot in-process `ScanRunner` (one scan runs at
  a time; the rest queue). It never reimplements crawling, checks, or reporting.
- The Next.js web UI (`web/`) talks only to the Web API, never to the engine directly. In
  every environment the Next server proxies `/api/*` to the API, so the browser stays
  same-origin and no CORS is involved. See [web-ui.md](web-ui.md).

## Scan flow

1. Parse the target URL, build the `Target` (scope + politeness policy). Under
   `--scope subdomains` the scope is the target's registrable domain and every name under it,
   by the [Public Suffix List](https://publicsuffix.org/) vendored in
   `src/webvigil/core/data/` (ICANN and private sections, so `alice.github.io` never reaches
   `bob.github.io`); a target that is a public suffix itself, a one-label name or an IP literal
   stays an exact match. `scripts/update-public-suffix-list.py` refreshes the copy; the engine
   never downloads it.
2. Enforce the Active-Mode gate: `active` mode without an `authorized_by` attestation is
   refused here, in the engine, so every caller is bound by it.
3. The `HttpClient` opens; all requests route through its shared rate limiter (concurrency
   cap + per-host delay), the destination policy and the address guard. The destination policy
   (`core/destination.py`) is the one place that says what a URL may receive: whether it may be
   requested at all (host, port and scheme in scope) and whether it may carry the scan's
   credentials (the target's origin or its `https` upgrade). The client, the session jar and
   every pass ask it, and an inventory test fails on any other destination comparison or
   network opening that is not listed with its reason. The address guard (`http/addresses.py`)
   resolves each name once per scan, connects to the checked address and keeps every host off
   internal addresses when the target is public.
   It also records two facts that become scan warnings: a target with a public name that
   resolves only to internal addresses (the scan still runs against them), and each host whose
   internal addresses were left out next to public ones (ten hosts by name, then one line for
   the rest). When an HTTP proxy is set in the environment, the proxy resolves the names, so the
   guard does not apply and records nothing.
4. The crawler discovers in-scope pages — `<a href>` links plus optional `sitemap.xml` seeds —
   bounded by `max_pages` and gated by `robots.txt`. WebVigil reads `robots.txt` with its own
   RFC 9309 parser (`crawler/robots.py`), so a decision is the same on every Python: the first
   500 KiB count (read in the charset the response declares, as a smaller file is), a file that
   is missing, empty or answers a status other than `200` or `5xx` allows every page, and a URL
   beyond what the parser can evaluate is not fetched, with a warning. A `5xx` after the client's
   retries, or a network error, leaves the crawl with the target URL alone, and a scan warning
   names the cause and says how to turn `follow_robots` off. What the site
   declares is read up to fixed limits: 20 sitemaps and 10,000 sitemap URLs per scan, 20,000
   links per page, a set of seen URLs of at least 10,000 (20 per `max_pages`), 500 forms per
   page, 2,000 forms in all and 1,000 controls per form. The pages fetched are the same as long
   as `max_pages` is within them, and a scan warning says when one was reached. A body is decoded
   in the charset it declares only when that is one of the encodings a browser decodes (the
   WHATWG Encoding Standard), ASCII, Latin-1 or UTF-32; any other charset reads as UTF-8. Every
   HTML parse, in the crawler and in the checks, goes through `core/html.py`: the parser gets
   the first 2 MiB of a page and 5 seconds, and a page it has not parsed by then is read in its
   first 16 KiB, as is every longer page while that parse still runs; a scan warning counts the
   pages read in part. A control inside mis-nested forms belongs to the nearest form around it.
5. The orchestrator runs the passes whose mode or flag is on (dependency fingerprint, path
   probe, the injection, stored-XSS, envelope and upload passes), then selects registered
   checks whose `mode` is allowed and that are not in `checks.disabled`, and runs them
   concurrently against a shared `ScanContext` that carries what the passes observed.
6. Findings are collected, deduplicated by fingerprint, ordered deterministically, and
   returned in a `ScanResult` alongside per-check errors and warnings. A check that reports
   one finding per item a page lists (a resource, a link, a cookie) reports at most 20 per
   page, and no check keeps more than 5,000 distinct findings in a scan; a scan warning says
   when one reached that limit.
7. A reporter renders the result (JSON is canonical; SARIF / HTML / Markdown are pure
   functions of it, so `webvigil report` re-renders any format offline). What the scanned
   site sent (titles, evidence, names) is text in every format: the HTML template escapes
   it, and the Markdown reporter escapes the Markdown and HTML metacharacters and fences the
   evidence with a run of backticks longer than any inside it. Every free-text field of a
   result has a size bound (`core/bounded.py`: 1 Ki characters for a name or a title, 16 Ki for
   a paragraph, 64 Ki for a URL or a traceback, 4 Ki for a piece of evidence); a longer value
   is cut and marked `...[truncated]`. `webvigil report` reads a JSON file of at most 64 MiB,
   1 MiB at a time (parsing a file of many small values at that size can take about 2.2 GiB of
   memory at the peak), refuses a `schema_version` that is not an integer, and recomputes the
   severity counts from the findings, since the file may come from someone else; `scan` warns
   when it writes a JSON report larger than that.

See [writing-checks.md](writing-checks.md) for the check plugin contract,
[web-api.md](web-api.md) for running the Web API, and [stack.md](stack.md) for
every technology in the project — what it does and why it was chosen.

The authoritative designs live under [`specs/`](../specs/) — `001-foundation` (engine + CLI),
`002-web-api` (persistence + API), `003-web-ui` (the Next.js dashboard),
`004-deps-fingerprint` (passive dependency fingerprinting), `005-info-disclosure`
(exposed files, directory listing, stack traces, debug endpoints),
`006-active-injection` (reflected XSS, SQLi, path traversal, open redirect),
`007-auth-flows` (authenticated scanning with static cookies, CSRF detection,
form-driven crawling), `008-stored-xss` (two-phase inject-then-recrawl stored XSS),
`009-ssrf` (in-band SSRF), `010-osv-online` (opt-in OSV.dev online advisory provider for the
dependency fingerprint), `011-rce-injection` (command injection, SSTI),
`012-protocol-injection` (CRLF, host header, XXE, HTTP methods), `013-auth-and-api-surface`
(header auth, OpenAPI import, SRI / mixed-content / session-id-in-URL / private-IP checks),
`014-file-upload` (LDAP / XPath / SSI injection, file upload), `015-web-toolchain-modernization`
(Node 24, Tailwind 4, Next 16) and `016-el-injection` (expression-language injection) and `017-csrf-confirmation` (active
CSRF confirmation) and `018-post-form-crawl` (the crawler's opt-in `POST` phase) and `019-automated-login`
(form login with re-login) and `020-session-security` (weak ids, fixation, logout) and
`021-har-import` (HAR import for single-page apps) and `022-dashboard-csp` (the dashboard's
nonce-based Content-Security-Policy) and `023-httpx2-migration` (the engine's move from httpx
to httpx2) and `024-secret-values` (one type for every credential and session value) and
`025-safe-output` (redaction, size bounds and control-character neutralization for every
output) and `026-destination-policy` (one place decides what each URL may receive) and
`027-security-regression-gates` (inventories of sensitive points and a failure suite for every
scan stage).
