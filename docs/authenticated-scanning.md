# Authenticated scanning, CSRF detection, and form-driven crawling

Spec [`007-auth-flows`](../specs/007-auth-flows/). Three related capabilities: scanning the
target **as a logged-in user** with a cookie you supply, submitting safe `GET` forms during
the crawl to widen coverage, and a passive **CSRF** check over the discovered forms —
plus an opt-in Active confirmation of it (spec 017, below).

## Authenticated scanning

Pass one or more cookies from a browser session where you are already logged in:

```bash
webvigil scan https://app.example.com --cookie "session=<paste from devtools>"
webvigil scan https://app.example.com --cookie "sid=abc" --cookie "csrf=xyz"
```

Or in the config file (a `--cookie` flag replaces this list entirely):

```toml
[auth]
cookies = ["session=abc123"]
```

Each entry is `name=value`. The cookies are attached to every request to the target
**origin** (scheme, host and port), or to its `https` form when the target is `http` on port
80, and to no other — an out-of-scope asset, a redirect that leaves scope, another port of the
same host, or the plain `http` form of an `https` target never receives them. Under `--scope subdomains` the cookies still go to the entry host only (a
`name=value` string carries no `Domain`, so widening it would be a guess); scan each
subdomain separately if you need that.

**Privacy.** A cookie value is held only in memory for the scan and is never written to a
report, a log line, a warning, or the scan metadata. If the target echoes it into a page that a
finding quotes, the result is scrubbed of it (`[redacted]`, as for the login below), and a
malformed `--cookie` is reported by its position, never by its text. A cookie the target sets
shows up in a finding by its name and attributes, with `***` for its value. The JSON report records
`metadata.authenticated: true` (a boolean — no names, no values, no count). The CLI summary
prints the cookie **count** and nothing more.

**Determinism.** WebVigil sends exactly the cookies you configure. It discards anything the
target sets via `Set-Cookie` during the scan, so a run is reproducible and authentication
stays entirely config-driven. (The one exception is a configured automated login, below:
the session cookies it establishes are kept and rotated.)

### Header and bearer authentication

Spec [`013-auth-and-api-surface`](../specs/013-auth-and-api-surface/). Many APIs
authenticate with a bearer token or an API-key header rather than a cookie. Pass any
request header — repeatable — with `--header`:

```bash
webvigil scan https://api.example.com --header "Authorization: Bearer $TOKEN"
webvigil scan https://api.example.com --header "X-API-Key: k1" --header "X-Tenant: acme"
```

Or in the config file (a `--header` flag replaces this list entirely):

```toml
[auth]
headers = ["Authorization: Bearer abc123", "X-Tenant: acme"]
```

Each entry is `Name: Value` (the value may contain `:`). `Host` and `Content-Length` are
rejected — the transport computes them. Headers follow the **exact same rules as cookies**:
attached only to target-host requests, never to an out-of-scope asset or a cross-host
redirect; and a header a check deliberately sets for a request is not overwritten. A
configured header's name and value are never written to a report, a log line, a warning, or
the scan metadata — `metadata.authenticated` is `true` when *either* cookies or headers are
supplied, and the CLI summary prints counts only.

**Command line or config file.** A value given with `--cookie` or `--header` is visible to the
shell history and, while the scan runs, to the process list. The `[auth]` table of a config file
kept out of version control holds the same values without either.

### A credential in a URL is refused

A target with a credential in it (`https://user:password@app.example.com/`, or a user name alone)
is refused: the scan does not start, the exit code is `4`, and the message repeats no part of the
URL. WebVigil never sent such a credential, so a scan of that URL would have run anonymously. The
same refusal applies to every URL setting: `[auth.login]` `url`, `check_url` and `logout_url`,
`[scan] openapi` (and `--openapi`, `--login-url`) and `[deps] osv_base_url`; the error names the
setting, never its value. An `@` in the path, the query or the fragment is not a credential.

For HTTP Basic authentication, send the header instead, which follows the origin rules above:

```toml
[auth]
headers = ["Authorization: Basic <base64 of user:password>"]
```

### Automated login — `--login-url` (opt-in)

Spec [`019-automated-login`](../specs/019-automated-login/). A pasted cookie dies in minutes
and cannot be refreshed. With a login configured, WebVigil logs in **itself**, keeps the
session, and logs in again if it drops:

```bash
export WEBVIGIL_LOGIN_PASSWORD='...'          # never a flag: it would land in shell history
webvigil scan https://app.example.com --mode active --authorized-by "Jane / #42" \
  --login-url https://app.example.com/signin --username scanner@example.com
```

```toml
[auth.login]
url = "https://app.example.com/signin"       # in scope
username = "scanner@example.com"
password_env = "WEBVIGIL_LOGIN_PASSWORD"     # the NAME of the variable; a `password` key is an error
# optional, when the guesses are wrong:
username_field = "email"
password_field = "pass"
form_index = 0                                # among the POST forms with a password input
extra_fields = ["tenant=acme"]
logged_in_marker = "Sign out"                 # regex over the body (first 200,000 chars)
logged_out_marker = "Please sign in"
check_url = "https://app.example.com/account" # answers differently when logged out
max_relogins = 3                              # 0..10, failed attempts included
```

**It makes a real login request, so it is Active Mode only** (`--mode active
--authorized-by`). Outside Active Mode the scan warns that no login was attempted and goes on
unauthenticated. The password comes from the environment variable (default
`WEBVIGIL_LOGIN_PASSWORD`, or the one `--password-env` / `password_env` names) or, on a
terminal, a no-echo prompt. With neither, the CLI exits with a usage error.

**The handshake.** `GET` the login page; take the form with a password input (the one
`form_index` names when there are several); build the body exactly as a browser would — hidden
fields and CSRF tokens included — with the account in the username field (the nearest text or
e-mail input above the password, unless `username_field` says otherwise); submit it **once**
with the target's `Origin` / `Referer`; follow the in-scope redirect chain. Every `Set-Cookie`
of every hop — the pre-login cookie, the session set on a middle hop, the last one — becomes
the session. The session cookies, like the password, go to the target origin only (or its
`https` upgrade).

**Verified, not assumed.** A `302` after the `POST` is also what a failed login returns on
many apps, so the result is checked in this order, the first rule that applies deciding: a
`logged_out_marker` in the body fails the login and a `logged_in_marker` confirms it; then
`check_url` fetched with the new session; then a heuristic (the login form is gone **and** a
cookie is new or changed). A login form still on the page fails it. Both markers, here and in
the re-login below, are searched in the first 200,000 characters of the body only: put them in
something the page shows near the top, such as the navigation bar. Nothing to go on is
*inconclusive*: the scan continues with a warning and the summary says `not confirmed`. A
**failed** login stops the scan before the crawl with a message that says what was seen (the
URL and status, never a body, a cookie or the password) and exit code **4**, so a pipeline
does not go green on a scan that never authenticated.

**One attempt, ever.** No retry after a `5xx`, a timeout or a "wrong password" answer, and
never another credential: an account lockout is a real harm, and varying the password is
brute force. A login that redirects to another host (SSO, OAuth, SAML), whose form action
leaves scope, or that downgrades an `https` target to `http` fails immediately and the
password goes nowhere.

**Re-login.** A response to a target request means the session dropped when it is a `401`, a
redirect to the login page from a page that is not itself a login page, or a body that
matches `logged_out_marker`. A `403` or a `5xx` is **not** a drop: an injection payload that
draws a block page must not cost a login. A suspicion is confirmed first against `check_url`
or, without one, the page the login landed on (an authenticated page by construction), so an
API that answers `401` for other reasons is not mistaken for an expired session. The re-login is serialised (ten requests that notice the drop wait for one
login) and each retries once, with the new session. A page that bounces to the login even with
a fresh session is learned after one wasted attempt and never signals again. After
`max_relogins` the session is reported lost, a warning says so, and the scan continues with
what it has.

**Privacy.** The password is read once, held in memory, and never written to the config (it is
not a field), a report, a log line, a warning or the metadata. The JSON report gains
`metadata.login: {relogins, session_lost, confirmed}` (`null` without a login) and no username.
If a target reflects the password, a configured cookie or header (a bearer token also on its
own), or a session value into a page, an error or a URL, the final result is scrubbed of it
(`[redacted]`, in the raw, JSON-escaped, HTML-escaped, percent-encoded, form-encoded and
Python bytes `repr` spellings, each as the common frameworks write it: the quote references of
Go, Django or PHP, the characters `encodeURIComponent` or PHP's `urlencode` keep, PHP's `\/` and
Go's `<` in JSON) in findings, locations, references, technologies, warnings and
check errors, and a warning counts the fields changed. A session value the target set is
scrubbed only when it looks like a session id (8 or more characters mixing two of lower case,
upper case and digits), so a target cannot blank the report by setting a cookie to a common word.
A configured value shorter than four characters is not scrubbed, since replacing it would shred
the report, and the result says so in a warning. The username and `extra_fields` are not
secrets and are not scrubbed: the CLI summary shows the account on purpose (`as <username>`), and
`extra_fields` are meant for fixed form values such as a tenant, so a secret belongs in neither.

**What it will not do.** CAPTCHA, MFA / TOTP, SSO and delegated logins, forms built by
JavaScript, multi-page logins (the username on one page and the password on the next), JSON /
token logins (`POST /api/login` returning a bearer token), registration or password reset.
For those, keep pasting a cookie or a `--header`. The crawl and the Active passes still skip
login, logout and password forms; the Authenticator is the only thing that logs in.

### Session-security checks

Spec [`020-session-security`](../specs/020-session-security/). Three checks on the session
itself, not on the attributes of its cookie (`http.cookies.flags` owns those) or an id in a URL
(`disclosure.session-id-in-url`). A cookie is a session id by its **name** (`session`, `sid`,
`auth`, `token`, and the framework names `JSESSIONID`, `PHPSESSID`, `connect.sid`…); a JWT-shaped
value is skipped, because it is a signed document and not a random id. The checks never guess or
try an id against the target, and **no finding, evidence item, warning or report ever carries a
cookie value, a prefix or a hash of one**: the evidence is the cookie's name, its length, its
alphabet, an estimated number of bits and the rule that fired.

| Check | Needs | Switch |
|---|---|---|
| `session.id.weak` | the cookies the crawl saw (no request); with sampling, a few fresh visits | none; `--sample-sessions` / `[session] sample_ids` for sampling (`GET`-only, any mode) |
| `session.fixation` | a login (spec 019) | none beyond the login: Active Mode and `[auth.login]` |
| `session.logout.not-invalidated` | a login and a logout endpoint | `--test-logout` / `[session] test_logout`, Active Mode only |

**Weak or predictable ids** (`session.id.weak`, CWE-330/331/340). Each cookie name is judged once,
on the first value the crawl saw, for at most 50 names in a scan (a scan warning says when the
target set more). The rules measure the *capacity* of the alphabet the id uses, so
a finding means "this cannot be good", never "this is a bit short of ideal": shorter than 16
characters, fewer than 64 bits even at the alphabet's full capacity (16 lower-case hex characters
pass), digits only, one character or block repeated, a small number (a counter) or an epoch
timestamp. With `--sample-sessions` the entry URL is visited `sample_count` times (default 10,
3 to 20), **each with no cookie and no carried state**, and the series is judged too: two visits
that got the same id, consecutive numbers, ids that grow like timestamps, most characters equal
in every visit. A target that issues no session cookie to an anonymous visit earns a warning, not
a finding. Severity is `HIGH` for the structural rules and a repeated or sequential series,
`MEDIUM` for the length and entropy floors alone.

The crawl only sees a cookie the target set on a page it fetched. An application that hands the id
out from a `POST` button (the weak-session-ID module of OWASP DVWA) issues it only to that `POST`,
so `session.id.weak` sees it only when the `POST` phase submits the form: turn on
`--submit-post-forms` (Active Mode) to cover that case.

**Session fixation** (`session.fixation`, CWE-384). The automated login already holds the cookies of
the login page (what an attacker's pre-login visit has) and of the account. A session-looking cookie
that is the **same** in both is a candidate: the server kept the id it gave an anonymous visitor and
made it the authenticated session. One request confirms it is what authenticates: the login's
reference page (`check_url`, else the page the login landed on) is fetched with the session minus
that cookie; if the page now looks logged out the finding is raised (high confidence), and if it
still answers as logged in the cookie was unrelated (a tracking id) and nothing is reported. With no
reference page, or a login that could not be confirmed, the finding is medium confidence and its
evidence says it was not verified. At most three candidates are confirmed.

**Logout that does not invalidate** (`session.logout.not-invalidated`, CWE-613). With `--test-logout`
the scan takes the logout from `[auth.login] logout_url` (or `--logout-url`), else the first logout
link, else the first `POST` logout form of the crawl; it does not guess `/logout`. Only a logout
the scan's credentials may reach counts: under `--scope subdomains` a link or form on a sibling host
is passed over, since it would end no session, and a `logout_url` there skips the test with a
warning. It first checks
that an **anonymous** visit to the reference page looks logged out (otherwise "the old session still
works" would prove nothing and the test is skipped with a warning), snapshots the session cookies,
requests the logout once with the live session, and replays the snapshot **without the session
jar**. A page that still answers as logged in is the finding. This is the last pass of the scan and
it ends the session WebVigil itself created, so no re-login follows it.

Skipped tests (no logout endpoint, a `logout_url` the credentials may not reach, a public reference
page, a failing logout request, no login) are
warnings, never findings. The summary prints one line, e.g. `Session checks: 10 ids sampled,
fixation checked, logout tested`.

### Session-safe crawling

An authenticated crawl can *actually* log you out or *actually* delete something, where an
anonymous scan would have been bounced to a login page. WebVigil mitigates this:

- **Logout links are never followed** — on any scan. A URL whose path matches `logout`,
  `log-out`, `logoff`, `signout`, `sign-out`, or `disconnect` is skipped.
- **Links that look state-changing are never followed** — on any scan, anonymous or not:
  an anonymous `GET /items/5/delete` can change state as well. The words are `delete`,
  `remove`, `destroy`, `drop`, `revoke`, `deactivate`, `disable`, `unsubscribe`, `cancel`,
  `purge`, `wipe` (word-boundary match on the path or query). The scan records a warning
  with the count. There is no switch to turn this off.
- **Every spelling is read as words.** The path and query are percent-decoded (twice, for a
  value encoded twice), and `_` and every `camelCase` / `PascalCase` boundary separate words:
  `delete_account`, `deleteAccount`, `%64elete` and `logOut` all match.
- **The same rule holds for every `GET` the scan sends to a URL it found on a page**: the
  request-envelope sample, the scripts and stylesheets dependency fingerprinting fetches, and
  the source maps the information-disclosure probe asks for. A resource named like a logout
  is identified from its URL only, never fetched.

The heuristic is keyword-based and imperfect. It **misses** a delete action whose verb is
only in the HTTP method (`DELETE /items/5`), a logout at `/session`, or a "password reset"
link. It **over-skips** a name that splits into a listed word, such as `dropDown` or
`?cancelUrl=`; `/deleted-items` and `/undeletable` do not match. `reset` is deliberately
excluded from links (`?reset=1` is a common benign filter). A skipped page can still be
scanned by giving it as the target itself.

### The form and operation filter

Every pass that submits a form — the `GET` form crawl below, the `POST` phase, the CSRF
confirmation, active injection and the file-upload pass — and every imported operation
(`--openapi`, `--har`) is checked against one filter. A form is left alone when its action's
path or query, a field name, a submit value or the label of a button names:

- a logout or a destructive verb (the two lists above);
- a login or a registration: `login`, `sign-in`, `sign-up`, `register`, `/auth`, `password`,
  `passwd`;
- a transaction: `checkout`, `pay`, `purchase`, `order`, `transfer`, `reset`.

An operation is left alone when its path or `operationId` names one (`deleteUser`,
`createOrder`). The text is read as words, as above, and a long verb also counts inside a longer
name, unlike on a link: `deleteall`, `/account/deleted`, `/purchases`, `unsubscribed` and
`cancelSubscription` all stop a form or an operation. `drop`, `reset`, `pay` and `order` still have
to be whole words, so `dropdown`, `payload` and `ordering` pass. A transaction word stops a form,
not a link: `?order=asc` sorts a listing. The filter **over-skips** a form with a plain `Cancel`
button, a sort field named `order` or a page such as `/deleted-items`, which is neither submitted
nor fuzzed.

## Form-driven crawling

The crawler submits safe **`GET`** forms (search boxes, filters) with their default field
values and follows the resulting URLs, just like a discovered link. This surfaces search
results and filtered listings for every check, passive and active.

- **`GET` only by default.** `POST` forms are recorded in the form inventory but not
  submitted unless you opt in to the `POST` phase below. (The Active injection pass submits
  the `POST` forms it targets with payloads — spec 006 — and does not feed the answers back.)
- **Default values only** — no payloads, no fuzzing.
- A form [the form filter](#the-form-and-operation-filter) refuses is skipped.
- Submitted-form URLs count against `max_pages` like any other page.

Turn it off with `[scan] submit_forms = false` (there is no CLI flag).

### `POST` forms — `--submit-post-forms` (opt-in)

Spec [`018-post-form-crawl`](../specs/018-post-form-crawl/). A `POST` form is not safe to
open the way a search box is: submitting it **writes to the target** — a record, a message, a
subscription. So the crawler's `POST` phase is **off by default** and runs only in Active Mode
(`--mode active --authorized-by` **and** `--submit-post-forms` / `[scan] submit_post_forms = true`).
Without both, no `POST` leaves the crawler. With the switch on in a Passive scan, the scan warns
that it needs `--mode active` and sends nothing.

```bash
webvigil scan https://staging.example.com --mode active --authorized-by me \
  --cookie "session=<paste from devtools>" --submit-post-forms
```

The phase starts after the `GET` crawl has drained, so a write cannot change a page the crawl is
still reading. It then submits, once each and in order:

- every distinct candidate **form** — `POST`, `application/x-www-form-urlencoded` or
  `multipart/form-data` **without a file input**, not a search form, and not one
  [the form filter](#the-form-and-operation-filter) refuses. A form that is only a button
  (`<form method="post"><input type="submit" value="Generate"></form>`) is a form too: it is
  submitted with an empty body, as a browser would send it, and the label of its button is what
  the form filter reads;
- every `POST` **operation** of an `--openapi` import, with the body the importer synthesised —
  JSON, form-urlencoded or none — and every `POST` operation of a `--har` recording
  ([`har-import.md`](har-import.md)), with the shape of the body it recorded. These are the only
  sources of a JSON body: an HTML form cannot send one and WebVigil runs no JavaScript. An
  operation that looks like authentication or a state-changing action is skipped.

Values are the form's own **defaults** — a hidden token travels as served — and a text field
with no default gets a benign `wvcrawl<token>` marker you can search for on the target. Never a
payload, never a file: the injection pass sends payloads and `--file-upload` owns uploads.

Each answer becomes a page: every check that reads the crawled pages sees it (an error page
after a bad submission, a script with no `integrity` on a "thank you" page), and the links and
forms on it are followed by the same BFS, within `max_pages`. After each submission the `GET`
queue is drained again, so a multi-step flow (form → confirmation page → next form) is followed.
A page that is only the answer to a `POST` is never re-requested with `GET` by another pass.

`max_post_submissions` (default 25) caps the writes; a submission also counts as one page against
`max_pages`. A scan with the phase on adds one warning with the tallies (`POST crawl: 6 submitted
— 4 forms, 2 API operations, 5 skipped, 0 not submitted (cap)`). `robots.txt` is honoured, a
`POST` is never retried, and configured cookies and headers are attached as for any request.

What it does **not** do: guess parameters (parameter mining), build JSON for a form-less
endpoint, run a form assembled by JavaScript, send `PUT` / `PATCH` / `DELETE`, log in (the
[automated login](#automated-login----login-url-opt-in) does that, before the crawl), or model the
hidden state of a wizard across steps. A form that depends on a token bound
to a session the scan does not hold answers an error page; that page is kept and read.

## CSRF detection — `csrf.form.no-token`

A passive check (`Category.CSRF`, `cwe = 352`, default `MEDIUM`). For every discovered
in-scope `<form method="post">` that is not a login / registration / search form, it looks
for an anti-CSRF token field (`csrf`, `xsrf`, `_token`, `authenticity_token`,
`__RequestVerificationToken`, `csrfmiddlewaretoken`, `nonce`, `anti-forgery`,
`requesttoken`). If none is present, it reports the form's action and method.

Confidence is weighted by the session cookie's `SameSite`, read from the crawled responses'
`Set-Cookie` headers:

| Session cookie | Confidence | Why |
|---|---|---|
| no `SameSite` attribute | HIGH | the browser sends it on cross-site requests — the form is genuinely reachable |
| `SameSite=Lax` / `Strict` | LOW | SameSite already mitigates cross-site submission; the finding says so |
| none observed | MEDIUM | the form may be authenticated by other means |

### Blind spots

WebVigil inspects the served HTML only. It reads these as "no token" and may be a false
positive — the finding text and confidence call this out:

- a token injected into the form by client-side JavaScript;
- a token carried in a request **header**, set from a `<meta>` tag by framework JS
  (Rails-UJS, Angular);
- the double-submit-cookie pattern with no hidden field.

## State change over `GET` — `csrf.form.state-change-over-get`

A passive check (`Category.CSRF`, `cwe = 352, 650`, default `MEDIUM`). `csrf.form.no-token` reads
`POST` forms only, but an action that changes state over `GET` needs no form at all: a link, an
image or a redirect on any page the victim opens submits it. The check flags a `GET` form that
carries no anti-CSRF token field and has one of two **structural** signals, never a guess about a
free-text field:

- **A password change**: two `password` inputs, or one named like the new, confirmed or old
  password (`password_new`, `password_conf`, `new_password`). A login or registration page, by its
  action path, is not one, and neither is a lone `password` input.
- **A destructive verb** in the action's path or query, a field name or a submit label
  (`delete`, `remove`, `revoke`, `unsubscribe`, and the rest of the vocabulary the crawler already
  uses to skip destructive links). `deleted-items` does not match.

Search forms, `POST` forms and logout forms are never flagged. The check sends nothing: it reads
the form inventory. The crawler never submits a form with a password field, and on every scan it
skips a `GET` form with a destructive verb as well.

Confidence is `MEDIUM` at most, because the form is recognised by its shape and WebVigil cannot
see that the server acts on the request. It follows the session cookie's `SameSite`, but not the
way the `POST` check does: `Lax` does **not** lower it, because the browser sends a `Lax` cookie
on a top-level cross-site navigation, which is what a link is.

| Session cookie | Confidence |
|---|---|
| no `SameSite` attribute, or `SameSite=Lax` | MEDIUM |
| `SameSite=Strict` | LOW |
| none observed | LOW |

The active confirmation (`--confirm-csrf`) stays out of it: replaying a `GET` that changes a
password would change it.

## Active CSRF confirmation — `--confirm-csrf` (opt-in)

Spec [`017-csrf-confirmation`](../specs/017-csrf-confirmation/). `csrf.form.no-token` reads
the HTML and guesses from a field *name*: it cannot tell a form with no token from one whose
token JavaScript adds, and it stays silent about a form that *has* a `csrf_token` field the
server never checks. `csrf.form.token-not-enforced` (`Category.CSRF`, CWE-352, default
`MEDIUM`) asks the server instead.

```bash
webvigil scan https://staging.example.com --mode active --authorized-by me \
  --cookie "session=<paste from devtools>" --confirm-csrf
```

It is **opt-in** (`--confirm-csrf` / `[injection] csrf_confirm = true`) on top of
`--mode active --authorized-by`, because it **writes to the target**: up to three
submissions per form (the control and one or two replays), with the form's own default
values and, for a field that has none, a benign `wvcsrf<token>` marker. WebVigil cannot
delete what it submits — the same discipline as `--stored-xss` and `--file-upload`. Point it
at a staging copy.

For each candidate form — a `POST`, urlencoded, with no file input, that is not a search form
nor one [the form filter](#the-form-and-operation-filter) refuses — the `CsrfScanner` pass runs one
experiment:

1. **Fetch** the form's page again, so the token is fresh.
2. **Control** — submit the form as a legitimate user would (default values, the fresh
   token, the target's own `Origin` and `Referer`).
3. **Replay** — submit it again the way a cross-site page would: a foreign `Origin` /
   `Referer` (`webvigil.invalid`), with the token **removed**, then with it **altered** (same
   length, different characters). A form with no token field gets one replay, as served.

| Verdict | When | Result |
|---|---|---|
| **confirmed** | the control was accepted and a replay got an equivalent response (same status class, same final path, a body at least 95 % similar) | a finding; the passive finding for that form is replaced |
| **refuted** | every replay was rejected (error status, redirect to a login page, a rejection phrase such as "CSRF token missing"), or answered differently | nothing; the passive finding, if any, stays |
| **inconclusive** | the form could not be fetched, the control itself was rejected, or the bodies differ with the same status and path | nothing |

The foreign `Origin` matters: a server that checks it rejects the replay, so a defence in
depth is credited rather than reported. The pass stops at the first confirming replay, so a
confirmed form is written to twice at most. Each scan with the pass on adds one warning with
the tallies (`CSRF confirmation: 7 forms tested — 2 confirmed, 3 refuted, 2 inconclusive, 4
skipped, 0 not tested (cap)`), so "no finding" can be told apart from "never ran". At most 20
forms are tested per scan, with at most 5 requests each.

Confidence follows the session cookie's `SameSite` exactly as for the passive check, and is
capped at `MEDIUM` unless a session cookie is configured (`--cookie`): a replay with no ambient
credential proves the form takes an anonymous post, not that a logged-in victim can be forced
to make one. A `--header` bearer token does not lift the cap — a cross-site form never sends it.

### What it cannot see

Every item below resolves toward *inconclusive* or *no finding*, never toward a false
confirmation:

- a token bound to a session the scan does not hold (WebVigil sends only the cookies you
  configured and discards what the target sets), so the control is rejected;
- one-time tokens or a form whose control changes the state the replay depends on (a
  "duplicate entry" error reads as a refutation);
- multi-step forms, `multipart` and JSON bodies, and anything that is not a `POST` form;
- a destructive verb only in an icon or an image button (the label of a `<button>` or of a
  `submit` / `button` input is read, named or not; an `<input type="image">` or a `<button>`
  with no text has none);
- a form that answers the same page whether or not it saved: that reads as confirmed;
- a server that validates `Origin` only when it is present, and everything a real browser adds
  (`SameSite` cookie rules, `Sec-Fetch-*`).

## What is not covered

- **JSON / token logins** (`POST /api/login` returning a bearer token), CAPTCHA, MFA and
  delegated (SSO) logins — the automated login handles form logins only.
- **Parameter mining**, JSON bodies that do not come from an OpenAPI document or a HAR
  recording, and forms built by JavaScript — outside the in-band scanner (the `POST` crawl is opt-in, spec 018).
