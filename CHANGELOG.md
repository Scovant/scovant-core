# Changelog

All notable changes to this project are documented here. The format follows
Keep a Changelog; versions follow semver. `ruleset_version` changes are called
out explicitly because scores are only comparable within one ruleset version.

## [0.28.0] - 2026-12-25

`ruleset_version`, `ruleset_digest` and both R2 model ids UNCHANGED. Report
schema unchanged. No check, score or machine-readable output changed.

We're inviting WooCommerce agency teams to discuss how they check product
variants after an update. Participation is optional. No store access is
needed: <https://scovant.com/contact?subject=Core-Release-WooCommerce>

Added: an optional interview line in the interactive CLI, until 1 March 2027.

- After a fully successful plain-text `scovant scan` (exit code 0, no fetch
  error) in an interactive terminal, the CLI prints one extra line with a
  fixed link to the same invitation. Both command names (`scovant`,
  `scovant-core`) behave the same.
- The line is NOT printed with `--quiet`, `--output`, `--contribute`,
  `--min-score`, `--fail-on`, `--require-canonical`, `--fail-on-security`, a
  non-text `--format`, when stdin or stdout is not a terminal, or when a CI
  environment variable is set. When the terminal cannot be determined,
  nothing is printed.
- It never appears in JSON, Markdown or HTML reports, the MCP server, the
  library API or the GitHub Action: it is decided at the command level and
  is not part of the report.
- No network call, no file and no counter. The URL is the same for every
  site scanned.
- `SCOVANT_NO_INTERVIEW=1` (any non-empty value) hides it. From 1 March 2027
  00:00 UTC, by the local clock, it is no longer printed by any version.
- README: the same invitation after the example output.

## [0.27.2] - 2026-12-21

`ruleset_version`, `ruleset_digest` and both R2 model ids UNCHANGED.

Fixed: a host name with several addresses was unreachable when the first one
did not accept connections.

- `security.pinned_transport.PinnedTransport` resolves a name once, checks
  every address and connects to an address it checked. It kept only the first
  one. An ordinary client moves on to the next address when a connection
  cannot be opened; the pinned transport reported a connect error instead. A
  repeated comparison of 400 sites found one that an ordinary client read
  (after a ten-second wait on the dead address) and the pinned transport did
  not.
- The transport now keeps the whole checked list and, on a connect error or
  a connect timeout only, tries the next address from that list. Nothing has
  been sent at that point, so this is safe for any method. A failure after
  the connection was opened (read timeout, protocol error) is never retried.
- The name is still looked up exactly once: the fallback never resolves
  again, and one non-public address among the answers still refuses the whole
  name before any connection.
- A TLS failure is not a reason to move on. A certificate that does not
  verify is reported by the HTTP library as the same connect error as a
  refused connection; the transport tells them apart
  (`pinned_transport.connection_not_opened`) and stops, as an ordinary client
  does, so a bad certificate on one address is never hidden behind another.
- At most two addresses are tried for a request
  (`pinned_transport.MAX_ADDRESSES_TRIED`). When both fail, later requests to
  that name through the same client try one address until one answers, so a
  site that is down costs one extra connect timeout per client, not one per
  request. The address that answered is tried first afterwards. The address family is chosen as before: IPv4 when the name has
  any, otherwise IPv6; an IPv6 address is not a fallback for an IPv4 one.
- Effect on results: a scan of such a site reported its documents as
  unreadable (ERROR, lower coverage) on the runs where the dead address came
  first. No check, rule or score formula changed.

## [0.27.1] - 2026-12-11

`ruleset_version`, `ruleset_digest` and both R2 model ids UNCHANGED.

Fixed: every GET was sent with `Transfer-Encoding: chunked`, and two host
names on one address shared a connection.

- `security.pinned_transport.PinnedTransport` rebuilds each request for the
  address it checked. It rebuilt the body from `content=<stream>`, and the
  HTTP library then marks a body it cannot measure as chunked, so a GET with
  no body went out with `Transfer-Encoding: chunked`. Most servers ignore
  that. Some answer with a body that stops part-way, which the client reports
  as a protocol error: on a sample of 400 sites, 22 that answered an ordinary
  client failed this way (among them large CDN-fronted sites). The request
  body is now handed over as the stream it already is; a pinned request
  carries exactly the headers an unpinned one would.
- A redirect to an internationalised host name raised `UnicodeEncodeError`:
  the decoded form of the name was put in the `Host` header. The transport
  now uses the ASCII form for the lookup, the `Host` header and TLS.
- Two host names on one address shared a connection. The connection pool is
  keyed by the address the transport connects to, so a redirect from an apex
  to its `www` on the same CDN address reused the TLS session opened for the
  first name; the server then sees a `Host` that does not match the session
  and may answer 403 (7 of 400 sampled sites). Each host name now has its own
  connection pool. The `Host` header also keeps its usual spelling (it was
  sent as lower-case `host`).
- Effect on results: a scan of an affected site reported its pages as
  unreadable (ERROR, lower coverage). Such sites are now read. No check, rule
  or score formula changed; scores of sites that were read before are the
  same.

## [0.27.0] - 2026-12-03

`ruleset_version` and `ruleset_digest` UNCHANGED (`2026.10`, `d19138a8e38e`): no
check changed. The **Technical Readiness model changes**
(`R2.1@7b46d2ed7f8b` → `R2.1@a0b7f50df7bd`): `MCP_DISCOVERY_INVALID` moves to
rule version 2.0. `r2.technical.BUILDER_VERSION` moves to `"9"`, so a host
rebuilding stored outcomes rebuilds every document.

Changed: an MCP endpoint that asks for sign-in is not a dead endpoint.

- `MCP_DISCOVERY_INVALID` fired whenever the endpoint a discovery file
  declares failed an unauthenticated `initialize` handshake. A server that
  answers that call with HTTP 401, or with a `WWW-Authenticate` challenge, has
  answered it: it is protected, not dead. The rule no longer fires when the
  handshake evidence carries `auth_required: true`, and its outcome there is
  PASS (the endpoint was measured and is alive).
- It still fires on every other failed handshake: a 403, 404 or 5xx answer, a
  timeout, or a 200 that is not a JSON-RPC result.
- `MCP-AUTH-001` is unchanged and unscored: it still notes a protected
  endpoint that publishes no OAuth metadata.
- The Core CLI performs no handshake, so its own scans never fired this rule;
  the change shows in hosts that supply handshake evidence. Results under the
  two Technical model ids are not comparable for a site with a protected MCP
  endpoint.

Changed (CLI only): `--contribute` survives a short outage.

- It retries a contribution that failed on a connection error, a gateway error
  (502, 504, 520–524, 530), Scovant's maintenance answer (503 with
  `X-Scovant-Maintenance: 1`) or a 503 that says when to come back
  (`Retry-After`). It makes at most 3 attempts, waits `Retry-After` capped at
  10 s (5 s by default) and never runs past about 30 s in total, so a CI job is
  never held for long. A plain 503 is the server's contributions switch and is
  still not retried. Neither are 4xx answers or a 500.
- A retry of a request that did land is harmless: the server keeps one
  contribution per domain per day.
- A maintenance failure now prints
  `failed: Scovant is in maintenance; try again later`.

## [0.26.1] - 2026-12-01

`ruleset_version`, `ruleset_digest` and both R2 model ids UNCHANGED.

Fixed: a captcha script on a full page is no longer read as a wall.

- `parsers.bot_protection.detect_bot_protection` treated any reCAPTCHA,
  hCaptcha or Turnstile marker in the body as a block, at any status and page
  size. Ordinary pages embed the same widget for a login or contact form. The
  widget markers now decide only on a page that shows at most
  `_WIDGET_WALL_MAX_SHOWN_CHARS` = 2,000 characters of text; above that size
  only a blocking status (403, 503) blocks.
- The size is the text the page shows (`_shown_text_len`): script, style,
  noscript, template, svg and comment content is not counted, because a real
  challenge page carries kilobytes of inline script around a few words. The
  older body heuristics keep their previous size measure.
- Why 2,000 and not the interstitial size of 400: on stored HTML of 1,972
  pages the old rule had blocked, 458 show more than 2,000 characters and are
  blocked by the widget alone — the 60 of them reviewed are all ordinary
  content pages. Of 28 pages showing 401 to 2,000 characters, at least six
  are vendor captcha or block pages, so that range stays blocked, as do app
  shells that show little text and embed a widget: static HTML cannot tell
  those from a wall. No page becomes blocked that was not.
- Effect on results: a page's `bot_protection.blocked` evidence changes for
  such pages, so the checks that read it (blocked crawlability and the
  page-level checks that skip a challenge page) now evaluate the real page.

## [0.26.0] - 2026-11-12

`ruleset_version` UNCHANGED (`2026.10`); **`ruleset_digest` changes**
(`dbbf2269443f` → `d19138a8e38e`): CORE-INTERFACE-001 moves to check version 1.1.
The **Technical Readiness model changes** (`R2.1@b0fe0dbf407b` →
`R2.1@7b46d2ed7f8b`): `MCP_ENDPOINT_ABSENT` moves to rule version 2.0, and
`UCP_CHECKOUT_MISSING` and `AGENT_PAYMENTS_ABSENT` move to rule version 2.1.
`r2.technical.BUILDER_VERSION` moves to `"8"`, so a host rebuilding stored
outcomes rebuilds every document.

MCP discovery now reads real evidence and the AI Catalog. In a corpus of 8,523
sites, 0 published a valid /.well-known/mcp.json, 239 answered it with another
document, 33 published a valid AI Catalog and 19 had a resolvable server card.

- `parsers.mcp.is_server_card(data)`: the one test for an MCP server card — a
  JSON object with a non-empty `name` plus a `remotes` list, a `version` or a
  `$schema` string, or one with a `serverInfo` object (the pre-SEP draft).
  The server-card probe at the two well-known paths now records a card only
  when the body passes it, so a JSON error page at those paths is no card.
- `parsers.mcp.parse_ai_catalog(data)` reads `/.well-known/ai-catalog.json`
  and returns the server-card URLs and inline cards it lists;
  `parsers.mcp.CARD_MEDIA_TYPE` (`application/mcp-server-card+json`) is the
  media type an entry uses to mark a server card.
- `gatherers.mcp_metadata.probe_ai_catalog(client, origin)` fetches the AI
  Catalog and follows at most three listed card URLs (https only, public
  addresses only), recording `fetch_status`, `status`, `valid`, `cards_found`,
  `card_fetch_errors` and `truncated`. A catalog or card answered with no
  response, a 429 or a 5xx counts as unanswered (`fetch_status` "error" /
  `card_fetch_errors`); a 403 or 404 is an answer. Both the catalog and each
  card follow up to five redirects themselves (https and public hosts on every
  hop; relative card URLs resolve against the catalog's final URL). A redirect
  to a plain-http or private URL is an answer that is not the document; a
  chain that never ends is no answer. A card body cut at the probe cap that
  did not parse as a card increments `cards_truncated`. The MCP discovery
  gatherer always runs it, so a scan makes up to four more requests (the
  catalog and up to three cards), plus any redirect hops.
- Evidence: `mcp.json_object` (the `/.well-known/mcp.json` body was a JSON
  object), `mcp.ai_catalog` (the probe above) and the domain-level
  `capability_overrides` (a host's owner-declared capability flags).
- `rules.mcp.mcp_surface_found(mcp)`: a valid discovery file, a card at the
  well-known paths or a card listed in the AI Catalog.
  `rules.mcp.ai_catalog_unanswered(mcp)`: no surface was found and the catalog
  or one of its cards got no usable answer, or the catalog body or a listed
  card's body was cut at the probe cap before it parsed.
- `MCP_ENDPOINT_ABSENT` (rule version 2.0): passes when `mcp_surface_found`;
  a 200 at `/.well-known/mcp.json` that is not a discovery document (an HTML
  page or JSON without an `mcpServers` server) no longer counts as an endpoint,
  and the finding says what was served. When no surface was found and the
  catalog went unanswered, or the MCP probe itself failed, the rule is
  NOT_MEASURED rather than a finding. The remediation names the AI Catalog.
- CORE-INTERFACE-001 (check version 1.1): PASS (medium confidence) when no
  discovery file and no well-known card exist but the AI Catalog lists a card
  that was fetched and recognised; the catalog block joins its evidence. A
  `/.well-known/mcp.json` that answers with a page stays WARN even when a
  catalog card is found — the check judges the discovery file it names.
- `capabilities.apply_capability_overrides(caps, overrides)` applies
  owner-declared boolean capability flags over derived ones (source `owner`).
  The checkout gate of `UCP_CHECKOUT_MISSING` and `AGENT_PAYMENTS_ABSENT`
  (rule version 2.1) applies the domain's `capability_overrides` when the host
  passes no capabilities of its own, so `evaluate` and `measure` agree with a
  host that honours an owner's declaration.

## [0.25.0] - 2026-11-09

`ruleset_version` UNCHANGED (`2026.10`); **`ruleset_digest` changes**
(`064828c79279` → `dbbf2269443f`): CORE-INTERFACE-008 moves to check version 2.0.
The **Technical Readiness model changes** (`R2.1@7389c208c89e` →
`R2.1@b0fe0dbf407b`): the five UCP rules move to rule version 2.0, and the new
experimental rule `AI-BOT-POLICY-006` joins the manifest (it scores nothing).

Unscored intents:

- `parsers.robots.parse_ai_training_usage`: the IETF AIPREF draft's
  `__usage_ai-training` group, read with ordinary robots grammar, gives
  `{declared, allowed, draft: true}`. It is a separate declared intent and never
  changes a vendor token's own verdict (a vendor-specific group wins).
- `AI-BOT-POLICY-006` (experimental, info, domain, discoverability): fires only
  when that group contradicts an explicit `Google-Extended` group or the
  `Content-Signal` `ai-train` value; the finding names both sources. Informational
  — the vocabulary is a draft.
- `OAI-AdsBot` joins the AI-bot registry with intent and purpose
  `commercial_validation`, a fourth class outside the search / agent / training
  groups (no existing group-based check includes it).

UCP evidence gains a `v2026` block: the `/.well-known/ucp` profile read as a
UCP v2026-08-25 business profile against the vendored schemas (version state,
lowercase transports, standard vs custom capabilities, checkout/cart/permalink,
key state, media type, errors and warnings, schema release and digest).
`check_ucp_profile` takes an optional `content_type`; the UCP gatherer records it.
The legacy keys are kept unchanged in the evidence, but no verdict reads them
any more: `parsers.ucp.ucp_profile_state` is the one UCP verdict (absent / html /
unread / future / usable / unusable), read by the rules, the capability flag and
CORE-INTERFACE-008.

- The `transactional_checkout` capability flag takes UCP evidence only from a
  usable v2026-08-25 profile declaring `dev.ucp.shopping.checkout` (it used to
  read the legacy `has_checkout`, which looked for `dev.ucp.commerce.checkout`,
  so a real current profile never set it).
- CORE-INTERFACE-008 (check version 2.0, experimental): PASS on a usable profile,
  WARN on any other served profile (with the v2026 errors; evidence gains
  `version_state`), ERROR (not judged) on a profile declaring a later release.

UCP rules read the official v2026-08-25 profile (rule version 2.0). A profile is
usable when it is schema-valid and declares `2026-08-25` or an earlier announced
release:

- `UCP_PROFILE_ABSENT` also fires when `/.well-known/ucp` answers with an HTML
  page (a catch-all route); its metadata gains `served_html`.
- `UCP_PROFILE_INVALID` fires on any served profile that is not usable (invalid
  JSON, a non-object root, a schema violation, a malformed or unannounced
  version) and reports the v2026 errors and `version_state`. A profile that
  declares a later release than the vendored one is NOT_MEASURED for the four
  content rules, never a failure.
- `UCP_CHECKOUT_MISSING` looks for `dev.ucp.shopping.checkout` (the older
  `dev.ucp.commerce.checkout` name is not the protocol's checkout capability).
- `UCP_SIGNING_KEYS_INVALID`: `keys` is optional, so it fires only on published
  keys that are not public JWKs (missing `kid`/`kty` or curve members, or a
  private member); a profile without keys, or with only the older
  `signing_keys` field, passes. Its metadata is now `key_errors`.
- `AGENT_PAYMENTS_ABSENT` keeps its meaning and needs a usable profile.
- `UCP_CHECKOUT_MISSING` and `AGENT_PAYMENTS_ABSENT` gate `evaluate` on the same
  predicate as `measure` — the `transactional_checkout` capability flag — so a
  rule is never measured but silent (e.g. a SaaS site whose usable profile
  declares checkout and offers no other rail is now judged, not a silent PASS).
- `UCP_PROFILE_INVALID` on a schema-valid profile whose version is not a
  released one names the cause ("declares version …, which is not a released
  UCP version") instead of "none reported".
- A profile body over our read bound (`UCP_MAX_BODY_BYTES`, a deployment guard —
  FACTS (f)) is never judged: NOT_MEASURED for the content rules, ERROR for
  CORE-INTERFACE-008.
- Evidence written before the `v2026` block existed (a profile was served, but
  its content was never read this way) is NOT_MEASURED for the four content
  rules instead of judged by the older model.
- Examples and remediation show the current profile shape (version
  `"2026-08-25"`, lowercase transports, `payment_handlers`, optional `keys`).
- The legacy UCP reading catches a body nested too deeply for `json.loads`
  (`RecursionError`) itself and reports it with the same `invalid JSON` message,
  so no caller of it can see the exception.

Goldens: only UCP rows changed. The three site fixtures that publish a UCP
profile (`commerce-good`, `security-good`, `security-bad`) now carry a
v2026-08-25 business profile, so their ratings and CORE-INTERFACE-008 PASS are
unchanged; the expected reports change in the UCP evidence (`services`,
`capabilities`, `version_state`), CORE-INTERFACE-008's `check_version` and
`commerce-bad`'s WARN text/errors, the `ruleset_digest`, bytes fetched, the
version and the Technical model id, and `commerce-bad`'s `AGENT_PAYMENTS_ABSENT`
N/A reason (`capability_absent` → `predicate`: its malformed profile is no
longer a usable one).

## [0.24.1] - 2026-11-02

`ruleset_version` UNCHANGED (`2026.10`); checks, scores and the report
`schema_version` are unchanged.

Listing metadata for the official MCP Registry: a `server.json` at the package
root (`io.github.Scovant/scovant-core`, run with `uvx scovant-core mcp`) and the
`mcp-name` marker in the README that the registry checks on PyPI. A second
console script, `scovant-core`, is the same command as `scovant`, so
`uvx scovant-core scan <url>` works without `--from`.

## [0.24.0] - 2026-10-29

`ruleset_version` UNCHANGED (`2026.10`); scored checks, model ids and the report
`schema_version` are unchanged.

MCP evidence gains the dual-era probe of the 2026-07-28 protocol: an optional
`mcp.discover` block (`server/discover`: era, supported versions, capability keys,
declared extensions) and `interface.probe_era` / `interface.protocol_version`.
MCP-OBS-001 is not applicable to a server probed in the modern era, which carries the
protocol version on every request; its result on every earlier input is unchanged.

## [0.23.0] - 2026-10-29

`ruleset_version` UNCHANGED (`2026.10`); the ruleset digest changed with the new
experimental check.

Added: `scovant_core.representations` — a pure comparator (`html_facts`, `markdown_facts`,
`compare`, `classify`) and a fetch-agnostic gatherer (`fetch_representations`,
`variant_verdict`) for representation parity: does the `Accept: text/markdown` answer,
the `.md` mirror or the `Prefer: return=consolidated` answer carry the HTML page's
prices, in-content links and entities? Experimental check CORE-MACHINE-013 (runs only
with `--experimental`; `--page URL` adds pages). The experimental part of the ruleset
changed (new check); scored checks, model ids and the report `schema_version` are unchanged.
Links compare by page, so a Markdown answer's link to another page's Markdown twin
(`/x.md`, `/x/index.md`) covers the HTML link to `/x`. Bodies are read up to 2 MiB
(`REPR_BODY_CAP`); the CLI reads representations with the `html` size limit.
Link coverage leaves out the page itself, the site root, account pages (login,
register, sign-up) and ask-an-AI buttons (a prompt link to an AI assistant); they
still count for attribution.
A variant that redirects to another host of the same registrable domain
(`example.com` → `app.example.com`) is compared, not set aside as a cross-site
redirect. Dollar signs inside code (Markdown code spans and fenced blocks, HTML
`code`/`pre`) are not read as prices.

Development only: the `dev` extra now admits pytest 9 (`<10`), pytest-cov 7 (`<8`) and
twine 7 (`<8`), and pins ruff 0.17.0 and mypy 2.4.0. Runtime and optional (`mcp`,
`tokens`) dependency ranges unchanged.

## [0.22.0] - 2026-10-24

`ruleset_version` UNCHANGED (`2026.10`). Model ids unchanged. Report
`schema_version` unchanged. Dependency ranges unchanged.

Added: `scovant_core.envelope` — the evidence envelope (`EvidenceEnvelope`,
`envelope_version` 1.0) for experimental evidence, its vocabulary tuples, the
mapping from existing verification-mode names (`map_verification_mode`), and
the generated `docs/evidence-envelope.schema.json` (`python -m
scovant_core.envelope`). No check, rule or score change.

## [0.21.1] - 2026-10-24

`ruleset_version` UNCHANGED (`2026.10`). Model ids unchanged. Report
`schema_version` unchanged (`2.1`). Dependency ranges unchanged.

Changed: `docs/crosswalk.md` says the Core rules are "implemented in Core" (a
plain scan does not gather evidence for all of them), and names the evidence
it does not gather from `scovant_core.r2.readiness.NOT_GATHERED_SOURCES`
instead of a hand-typed list. No check, rule or score change.

## [0.21.0] - 2026-10-23

`ruleset_version` UNCHANGED (`2026.10`). Model ids unchanged. Report
`schema_version` unchanged (`2.1`). No check, rule or score change.

Added: `scovant rules [--json]` and `scovant checks [--json]` print the
catalog of every readiness rule and diagnostic check offline
(`scovant_core.catalog.build_catalog()`: rule and check id lists, counts,
how the CLI gathers each rule's evidence — `passive`, `handshake_required`,
`tokenizer_optional`, `not_gathered` or `cloud_execution_only` — and whether
the rule is scored in Technical Readiness). `crosswalk.counts()` gains
`core_rules_gathered`, `core_rules_handshake`, the experimental check and rule counts and the rule
category count; `docs/crosswalk.md` states both numbers: Core implements
56 of the 65 rules, and its CLI gathers evidence for 47 today (9 of them, the
MCP-handshake rules, only when the site publishes no MCP file — the CLI performs
no handshake); `counts()` gains `core_rules_handshake` for that number.

Fixed: the README said "16 more checks (`CORE-SECURITY-001..016`, 8 of them
experimental)"; the registry has 18 security checks, 10 experimental. The
README count paragraph is now generated (`python -m scovant_core.docs
--readme`) and pinned by a test.

## [0.20.2] - 2026-10-23

`ruleset_version` UNCHANGED (`2026.10`). Model ids unchanged. Report
`schema_version` unchanged (`2.1`). No check, rule or score change.

Changed: the Core-vs-Cloud capability matrix (`docs/core-vs-cloud.md`, the
HTML report footer and `/api/public/core/facts`) names the exact results
instead of "Cloud's full compatibility score" and "full production
ruleset": Technical Readiness (open R2 formula, ✅ in both — Cloud computes
it on its own crawl), the estimated and the verified agent rating (Cloud
only), and the proprietary calibrated execution overlay (Cloud only). A
"Public readiness rule taxonomy" row (✅ both) leads the table.

## [0.20.1] - 2026-10-15

`ruleset_version` UNCHANGED (`2026.10`). Technical model id changes once:
`R2.1@7389c208c89e`. Report `schema_version` unchanged (`2.1`).

Fixed: on a `saas` site an add-to-cart or "buy now" control is no longer
evidence of a product catalog. Such a control sells a licence or a
subscription (`SoftwareApplication`, not `Product`), so only Product/Offer
data establishes a catalog there; every other site type keeps the control
as evidence. Before this, a SaaS homepage with a "Buy now" button failed
`MISSING_PRODUCT_SCHEMA`. `BUILDER_VERSION` is `7`, and the policy id is
`applicability-2026.11.2`.

## [0.20.0] - 2026-10-14

`ruleset_version` UNCHANGED (`2026.10`). Technical model id changes once:
`R2.1@939b502f6bc2`. Report `schema_version` is `2.1` (additive).

Added: capability flags. `readiness.technical.capabilities` reports three
tri-state flags (`product_catalog`, `physical_goods`,
`transactional_checkout`), each `{value, source, evidence}`. Evidence on the
sampled pages or the domain sets a flag to `true`; absence never sets
`false`; otherwise the site type's published default applies (see
`docs/r2.md`).

Changed: applicability of 10 rules (the product-schema, offer, price,
availability, variant, price-mismatch, shipping, returns, UCP-checkout and
agent-payments rules) now follows the capability flags instead of a single
commerce-profile test; a gated rule is N/A with reason
`capability_absent:<flag>` or `capability_not_established:<flag>`. The
Technical model id changes, `BUILDER_VERSION` is `6`, and the policy id is
`applicability-2026.11.1`.

## [0.19.0] - 2026-10-12

`ruleset_version` UNCHANGED (`2026.10`); `ruleset_digest` changes once,
`7f440d6205c3` → `e7426fb13abe` (it no longer folds in the five-domain
scoring constants; the checks and their versions are unchanged). Technical
model ids unchanged. Report `schema_version` is `2.0`.

**BREAKING: the five-domain Static Signal Score is removed.** Technical
Readiness (`readiness.technical`) is Core's only rating. Removed: the
report's `score` and `categories`, `scovant_core.scoring`, the CLI flag
`--legacy-score`, the Action input `legacy-score` and output
`legacy_score`, the MCP `legacy_score`, the contribute payload's `score`
and `score_status`, and the per-check `weight` (report findings,
`docs/checks.md`). Checks are diagnostics: each keeps its verdict, severity,
confidence and evidence, and none carries a weight.

### Removed
- Report `score` and `categories` (schema 2.0) and the per-finding `weight`.
- `scovant scan --legacy-score` (now an argparse error, exit 2) and the gate hint that pointed to it.
- Action input `legacy-score` and output `legacy_score`; MCP `legacy_score` in the `summary` format and in `get_core_score`.
- `--contribute` payload fields `score` and `score_status`.
- The `PARTIAL` scan scope (it was a property of the five-domain coverage).

### Changed
- `provenance.scan_scope` comes from the check selection alone: `CUSTOM` with `--include`/`--exclude`/`--experimental`, else `CANONICAL`. An errored full scan now reads `CANONICAL`; how far its evidence can be trusted is Technical Readiness's own `status` (`OK`/`DEGRADED`/`INSUFFICIENT_EVIDENCE`).
- Reports label a `CUSTOM` scan "Scope: CUSTOM (subset of checks)".
- `--contribute` sends only a `CANONICAL` scan whose Technical Readiness status is `OK`; otherwise the CLI prints `contributed: skipped (…)` with the reason.
- `--experimental` now means "run the experimental checks too" (scope `CUSTOM`); it no longer folds them into any score.
- "Top issue" (Action summary, reports) and the top findings rank by severity (critical first), then FAIL before WARN, then check id — no weight.
- MCP `scan_site` (`findings` format) carries `technical` and `scan_scope` at the top level (0.18.0 nested them under `score`).

### Migration
- **CLI:** drop `--legacy-score`. `--min-score` and `--require-canonical` already gate on Technical Readiness (since 0.18.0). A script that read `score.value`/`score.grade`/`score.status` from the JSON report reads `readiness.technical.rating`/`grade`/`status`; one that read `score.scope` reads `provenance.scan_scope`. Do not treat `CANONICAL` as "the evidence was complete" — check `readiness.technical.status` (or pass `--require-canonical`).
- **GitHub Action:** remove the `legacy-score` input (an unknown input now only produces a warning, and `min-core-score` compares the Technical Readiness rating) and any read of the `legacy_score` output. `score`, `grade`, `coverage`, `score_status` and `model_id` are Technical Readiness, as in 0.18.0; `scan_scope` is `CANONICAL` or `CUSTOM`. Use `score_status` or `require-canonical: 'true'` to require complete evidence.
- **MCP clients:** read `technical`/`scan_scope` at the top level of `scan_site`'s `findings` format; `legacy_score` is gone from `summary` and `get_core_score`.
- **Tools comparing digests:** `ruleset_digest` changed once with `ruleset_version` unchanged; the checks themselves did not change.
- **`--contribute`:** a scan whose Technical Readiness status is `DEGRADED` or `INSUFFICIENT_EVIDENCE` is no longer sent (the CLI prints why); re-run with full evidence to contribute.

## [0.18.0] - 2026-10-12

`ruleset_version` UNCHANGED (`2026.10`). Technical model ids unchanged.

**The headline and the gates switched to Technical Readiness.** `--min-score`
and `--require-canonical` now gate on `readiness.technical` (a Technical
Readiness with no number fails `--min-score`, exit 1; `--require-canonical`
requires status `OK`), and the text, Markdown and HTML reports lead with it.
The five-domain Static Signal Score is deprecated: pass `--legacy-score` to
print and gate on it until 0.19.0, which removes it. The GitHub Action's
`score`, `grade`, `coverage` and `score_status` outputs changed meaning —
they now carry Technical Readiness — and the five-domain value moved to the
new `legacy_score` output (with the new `model_id` output and the new
`legacy-score` input). `legacy-score: 'true'` restores the five-domain gate
and summary only: the `score`, `grade`, `coverage` and `score_status`
outputs stay Technical Readiness, and the five-domain value is always the
`legacy_score` output. `--require-canonical` now checks the Technical
Readiness status (no longer the five-domain scan scope), and Technical
Readiness ignores `--include`, `--exclude` and `--experimental`, so a
narrowed scan no longer fails `--require-canonical` by itself. A failed
Technical gate prints how to restore the deprecated five-domain gate
(`--legacy-score` / Action `legacy-score: 'true'`, until 0.19.0). "Top issue"
still ranks findings by the legacy five-domain weight until 0.19.0.

### Added
- Crosswalk between the checks and the readiness rules (`docs/crosswalk.md`, regenerated by `python -m scovant_core.docs --crosswalk`).
- `scovant scan --legacy-score` (gate and print the deprecated five-domain score) and the Action input `legacy-score` (the five-domain gate and summary; the outputs stay Technical Readiness); both removed in 0.19.0.
- Action outputs `legacy_score` (the five-domain value) and `model_id` (the Technical Readiness model id).
- `score.deprecated` (`true`) and `score.replaced_by` (`"readiness.technical"`) in the report; `schema_version` is `1.2` (1.2 marks the deprecation; 2.0 removes the five-domain score).
- `--contribute` payloads carry a `technical` block (`rating`, `grade`, `coverage`, `status`, `model_id`; `null` when Technical Readiness was not computed). `--contribute` still sends only CANONICAL five-domain scans, and payloads without the block are still accepted.

### Changed
- Text, Markdown and HTML reports lead with `Technical Readiness  NN / 100  G · coverage · model …`, list the rules Core could not measure ("Not measured by Core:") and summarise the readiness checks as "Diagnostics (N readiness checks)"; the five-domain block is printed only with `--legacy-score`.
- `min-core-score` in the Action compares the Technical Readiness rating.
- MCP: `get_core_score` and the `summary` format lead with `technical` (the `findings` format carries it as `score.technical`); the five-domain values are marked `deprecated` (`legacy_score` in the summary). `list_checks` and `explain_check` no longer return `weight`.

Clarification (unchanged behaviour): the MCP status counts cover every finding, security included.

## [0.17.1] - 2026-10-11

`ruleset_version` UNCHANGED (`2026.10`). Technical model ids unchanged.

### Added
- Four Technical-only gatherers: markdown-for-agents negotiation, homepage `Link` headers, agent payments (x402/L402/ACP/MPP probes) and the machine-representation probe.
- Evidence pages carry `content_blocks` and `landmark_tags` (SEMANTIC_HTML_ABSENT and CITABILITY_* become measurable); pages without HTML leave them unset.
- `scovant_core.analysis.crawl_graph.build_crawl_graph` (moved from Cloud); in Core the graph is rooted at the scan's final URL. CRAWL-GRAPH-001/002/005 (experimental) are measured.

### Changed
- A Technical scan makes more requests (commerce fixture: 44 -> 55); `technical=False` is unchanged (33) and makes none of the new requests.
- `check_link_headers` (homepage answer) and `check_agent_payments` (any probed answer, when nothing was detected) report `fetch_status: "error"` on 429/5xx answers, so those probes are not measured instead of read as absent. Agent discovery is unchanged.
- `SecureClient` request headers are limited to `Accept` and `Prefer`.
- On the eight golden sites every counted Technical rule is measured or N/A except `MCP_DISCOVERY_INVALID` where an MCP endpoint is declared (Core never performs the handshake).

## [0.17.0] - 2026-10-11

`ruleset_version` UNCHANGED (`2026.10`).

### Added
- `readiness.technical` in the scan report: Technical Readiness by the open R2 formula (model `R2.1@67df90af85b0`), with `not_measured` and a `technical_outcomes` list. Additive; `schema_version` stays `1.1`.
- `scovant_core.r2.technical` (Technical manifest and outcome rules), `scovant_core.r2.evaluate`, `scovant_core.r2.adapter`.
- `scovant scan --site-type`.
- `ScanOptions.technical` (default `True`) lets a host skip Technical Readiness; the CLI, the Action and the MCP tools keep it on.
- `metrics.technical_readiness_error` (null unless the Technical pass failed; the scan then completes without `readiness`).
- A robots.txt answering 5xx or 429, or truncated at the fetch cap, makes the robots rules not measured for Technical Readiness (a 404/410 stays a real allow-all).
- `ScanOptions.site_type` is validated: an unknown value raises `ValueError` before any network I/O.
- Optional `scovant-core[tokens]` extra with a bundled `o200k_base` vocabulary (never downloaded at runtime; see THIRD_PARTY_NOTICES). `PAGE_TOKEN_BLOAT` is measured with it and not measured (`tokenizer_unavailable`) without it; `[dev]` includes tiktoken.
- `metrics.technical_gather_errors`; a failed page gather reads `probe_failed:pages`.
- Pages whose scored content was a bot-protection wall carry `content_blocked`; Technical Readiness treats them as not measured (`bot_protection_blocked` when all pages are walled). The skip applies to Technical Readiness only.
- `TechnicalOutcome.state` and `scope` are enums in the report schema.

### Changed
- A robots.txt, llms.txt, mcp.json or ucp answer with status 429 or 5xx is not measured (never read as allow-all or absent); 404 stays measured.
- `page_outcome(..., skip_content_blocked=...)` and a `content_blocked` page key: a page whose scored content was a bot-protection wall is not measured. `BUILDER_VERSION` is 5 for hosts using the outcome builder.
- Any scan whose selected checks do not already fetch a document Technical Readiness needs now fetches it, so `metrics.requests` and `bytes_fetched` are higher than before (a default scan of the commerce fixture went from 33 to 44 requests).

### Unchanged
- The Static Signal Score, its categories, exit codes, the Action, the MCP tools (`scan_site` with `format=json` now also carries `readiness`, additive) and `--contribute`.

## [0.16.0] - 2026-10-09

`ruleset_version` UNCHANGED (`2026.10`).

### Added
- `rules.products.UNKNOWN_SITE_TYPE` (`"unknown"`) and `PROFILE_POLICY_ID` (`"applicability-2026.10.1"`):
  a site whose profile could not be established measures the eight commerce-gated rules as N/A
  (`commerce_gated()` third outcome). No rule version changes — no existing verdict is affected,
  since no scan has carried `unknown` before.

## [0.15.1] - 2026-10-07

`ruleset_version` UNCHANGED (`2026.10`). The Core Score is unchanged; two experimental security checks name a
problem more precisely.

### Fixed
- `CORE-SECURITY-017` / `-018`: a `resource` or `issuer` published with the wrong JSON type (a number, an object)
  is reported as `resource_not_a_string` / `issuer_not_a_string` instead of "does not declare". Severity is
  unchanged (WARN medium for `resource`, FAIL for `issuer`).
- `CORE-SECURITY-018`: `authorization_response_iss_parameter_supported` published as a non-boolean (for example the
  string `"true"`) is reported as `iss_parameter_not_boolean`, with the published value in
  `evidence.iss_parameter_published`, instead of "not advertised".
- The `oauth_metadata` gatherer records `resource_wrong_type`, `issuer_wrong_type` and `iss_parameter_raw`.

## [0.15.0] - 2026-10-07

`ruleset_version` UNCHANGED (`2026.10`). The Core Score and every check verdict are unchanged.

### Removed
- Rule `LLMS-SUPPLY-001` ("referenced package does not exist", experimental, never scored). It
  judged packages merely NAMED in prose, but `analysis.instruction_integrity.extract_references`
  records packages only inside install commands — those are `LLMS-SUPPLY-008`'s — so the rule could
  never fire. Its OWASP mapping is removed with it. `LLMS-SUPPLY-002`, `-006` and `-008` are
  unchanged; the exploitable case (an install command naming a claimable package) stays covered.
- The extractor's no-op prose-package loop and its `_PROSE_PACKAGE` pattern.

### Documentation
- The 0.14.0 entry below predates a fix that shipped in the same release: `CORE-SECURITY-017` and
  `-018` judge the documents against the origin that served them after redirects, a default port is
  the same origin, and another host on the same registrable domain is a medium WARN
  (`resource_sibling_host` / `issuer_sibling_host`) rather than a FAIL.

## [0.14.0] - 2026-10-07

`ruleset_version` UNCHANGED (`2026.10`), `ruleset_digest` CHANGED (two new checks), report schema `1.1`
(additive keys only). The Core Score and every existing check verdict are unchanged.

### Added
- `CORE-SECURITY-017` (`MCP-AUTH-011`) — OAuth protected-resource metadata consistency: FAIL when the
  declared `resource` names another origin; WARN when `resource` or a valid `authorization_servers`
  list is missing, or when an authorization server or `jwks_uri` is not https.
- `CORE-SECURITY-018` (`MCP-AUTH-012`) — OAuth authorization-server metadata consistency: FAIL when
  `issuer` is missing or not exactly the URL the metadata is served under (RFC 8414); WARN when an
  endpoint is missing or not https, when PKCE `S256` or the RFC 9207 `iss` parameter is not
  advertised, or when the protected resource does not list this issuer.
- Both are experimental, never scored, passive (no new request), security domain `auth`, fix owner
  `identity`, mapped to OWASP Agentic ASI03 (partial). Two golden fixtures, `oauth-good` and `oauth-bad`.
- The `oauth_metadata` gatherer records the fields these checks read; `None` = not published.
  `CORE-INTERFACE-006/007` verdicts are unchanged.

## [0.13.0] - 2026-10-07

`ruleset_version` UNCHANGED (`2026.10`), `ruleset_digest` UNCHANGED, report schema `1.1`
(one additive key). Every check verdict, rule verdict and the Core Score are unchanged.

### Added
- `scovant_core.owasp` — the OWASP Top 10 for Agentic Applications (2026) as a
  mapping layer: the ten ASI categories, the relation vocabulary, `parse_standards`
  (reads the mapping a security check already declares in its `standards` tuple and
  raises on an OWASP declaration it cannot read), `RULE_MAPPINGS` for the readiness
  rules that produce evidence about a category, and `for_rule`/`describe`.
- `owasp_agentic` on every check result: `[{framework, id, title, relation}]`, empty
  when the check maps to no category. Markdown and HTML reports print it on each
  security finding as "Mapped to OWASP Agentic Top 10 (not a compliance claim)".
  Every mapping is `PARTIAL`; nothing here is a compliance claim.
- `docs/security.md` lists the per-rule mappings beside the per-check table, pinned
  against the code in both directions.

## [0.12.3] - 2026-10-06

`ruleset_version` UNCHANGED (`2026.10`), `ruleset_digest` UNCHANGED, report schema `1.1`.
Every check verdict and the Core Score are unchanged.

### Fixed
- `CORE-SECURITY-001` (HTTPS baseline) returned its FAIL for a TLS or
  certificate error on the https origin without a `remediation` — the one
  FAIL or WARN among the security checks that did not say what to change. It
  now names the fix (a valid, unexpired certificate covering the host, the
  full intermediate chain, TLS 1.2 or later), and a test holds every security
  check's FAIL and WARN results to carrying one.

## [0.12.2] - 2026-10-06

`ruleset_version` UNCHANGED (`2026.10`), `ruleset_digest` UNCHANGED, report schema `1.1`.
`scovant scan`, the Core Score and every rule verdict are unchanged — metadata only.

### Added
- `CoreRule.since` — the Core release that first shipped a rule (`"0.9.0"`),
  set on all 57 published rules and required by `register_rule` (a release
  version string, never the empty default). A host's rule catalog can state
  "computed by Scovant Core ≥ since", and anyone can pin that version and get
  the same verdicts. Values follow this changelog: `0.7.0` the Content-Signal
  and sitemap rules; `0.8.0` the rest of discoverability and page
  crawlability; `0.9.0` structured and consistency; `0.10.0` MCP, WebMCP, UCP,
  payments, discovery and JS-only content; `0.11.0` trust and instruction
  supply; `0.12.0` citability.

## [0.12.1] - 2026-10-06

`ruleset_version` UNCHANGED (`2026.10`), `ruleset_digest` UNCHANGED, report schema `1.1`.
`scovant scan` and the Core Score are unchanged. A hardening release: no rule's
verdict on well-formed evidence changes.

### Fixed
- `parsers.html.extract_product_data` raised on a Product whose `offers` list
  began with a non-object entry (a string price, `null`) — JSON-LD a page can
  publish; it now reads the offer entries that are objects and skips the rest,
  and reads a `hasVariant` that is not a list, or an entity that is not an
  object, as absent. `extract_schema_org` ignores a `@graph` that is not a list.
- `rules.products.find_products`/`get_offers` raised on `schema_org: None` (a
  producer's "nothing extracted") and on non-object entities or offers; both
  now read them as no products / no offers.
- The `DUPLICATE_CONFLICTING_ENTITIES` rule raised when a Product's `@id`,
  `name` or `productID` was a list or an object; such values are compared by
  their JSON text.
- The UCP rules raised on a `None` block or non-string validation errors.

### Added
- `scovant_core.rules.conform` — `conform_page`/`conform_domain` read evidence
  as `scovant_core.rules.evidence` documents it: a value that contradicts the
  documented shape (a string where a block belongs, a tool entry that is not an
  object, a list in a text field, a non-number in a number field, a `None`
  entry in a list or mapping) is read as absent, at the finest grain the
  documentation allows; `None` in a text, flag, block or list field and every
  undocumented key pass through unchanged; a well-formed document is unchanged
  in content. `register_rule` wraps every rule's `evaluate` and `measure` with
  it, so a rule never sees evidence that contradicts `evidence.py`, whoever
  calls it. The conformed copy of the last few page/domain objects is
  remembered by identity (a host hands the same objects to every rule), so the
  cost is one pass per page, not one per rule.
- `tests/test_rules_conform.py`: the policy, and every registered rule run over
  every one-value mutation of a full synthetic evidence document — a rule that
  raises on a malformed shape fails there before it fails inside a scan.

## [0.12.0] - 2026-10-05

`ruleset_version` UNCHANGED (`2026.10`), `ruleset_digest` UNCHANGED, report schema `1.1`.
`scovant scan` and the Core Score are unchanged.

### Added
- The citability rule published from Scovant Cloud in `scovant_core.rules`
  (`citability`: `CITABILITY_WEAK`, page-scoped; a page under the lowest band
  is reported as `CITABILITY_POOR`, a second code the same rule declares), with
  its deterministic block scorer (`citability_scorer`: `score_block`,
  `page_citability`) and its English and Russian term packs
  (`citability_terms`: `get_pack`) as public defaults, the content site types
  (`CITABILITY_TYPES`) and the page bands (`PASS_MIN`/`MEDIUM_BELOW`/
  `POOR_BELOW`, `citability_band`).
- New modules `scovant_core.rules.citability`,
  `scovant_core.rules.citability_scorer` and
  `scovant_core.rules.citability_terms`.
- Evidence types for a page's content blocks and language and the host's
  content-page count (`scovant_core.rules.evidence`).
- Rule contract additions: `Finding.code` (optional, the last field) lets a
  rule report a finding under a second code it declares in the new
  `CoreRule.aliases`. A host maps each alias back to the rule's own code and
  refuses a finding that names a code the rule does not declare;
  `register_rule` raises when a rule's code or alias is already claimed by
  another registered rule, when `aliases` is not a tuple of non-empty codes,
  or when an alias repeats the rule's own code or another alias.

## [0.11.0] - 2026-10-05

`ruleset_version` UNCHANGED (`2026.10`), `ruleset_digest` UNCHANGED, report schema `1.1`.
`scovant scan` and the Core Score are unchanged.

### Added
- Seven more rules published from Scovant Cloud in `scovant_core.rules`: the
  trust rules over a page's policy links, structured shipping data and
  OpenGraph meta (`trust`: `MISSING_RETURNS_POLICY`,
  `SHIPPING_INFO_UNAVAILABLE`, `MISSING_OG_META_FOR_CITATION`) and the
  instruction-supply rules over the reference integrity of llms.txt and MCP
  tool descriptions (`supply_chain`: `LLMS-SUPPLY-001`, `LLMS-SUPPLY-002`,
  `LLMS-SUPPLY-006`, `LLMS-SUPPLY-008`).
- New modules `scovant_core.rules.trust` (with `has_structured_shipping`) and
  `scovant_core.rules.supply_chain`.
- Evidence types for the instruction-integrity block and the page's policy
  links and OpenGraph meta (`scovant_core.rules.evidence`).

### Changed
- `scovant_core.rules.products.COMMERCE_GATED_CODES` now also holds
  `MISSING_RETURNS_POLICY` and `SHIPPING_INFO_UNAVAILABLE`: on a site type
  that never transacts they measure nothing.

## [0.10.0] - 2026-10-04

`ruleset_version` UNCHANGED (`2026.10`), `ruleset_digest` UNCHANGED, report schema `1.1`.
`scovant scan` and the Core Score are unchanged.

### Added
- Twenty-two more rules published from Scovant Cloud in `scovant_core.rules`:
  the MCP discovery, handshake, tool-inventory and OAuth-discovery rules and
  the machine-interface discovery rule (`mcp`: `MCP_ENDPOINT_ABSENT`,
  `MCP_DISCOVERY_INVALID`, `AGENT_INTERFACE_DISCOVERY_ABSENT`,
  `SERVER-CARD-004`, `SERVER-CARD-005`, `AGENT-META-001`, `AGENT-META-004`,
  `AGENT-META-008`, `MCP-OBS-001`, `TOOL-RISK-001`, `MCP-AUTH-001`), the
  in-page WebMCP rules (`webmcp`: `WEBMCP-001` to `WEBMCP-005`), the Universal
  Commerce Protocol and agent-payment rules (`ucp`: `UCP_PROFILE_ABSENT`,
  `UCP_PROFILE_INVALID`, `UCP_CHECKOUT_MISSING`, `UCP_SIGNING_KEYS_INVALID`,
  `AGENT_PAYMENTS_ABSENT`) and `JS_ONLY_CRITICAL_CONTENT` (`js_content`,
  public thresholds 100 characters of visible text and a 0.3 labelled share).
- New modules `scovant_core.rules.mcp`, `scovant_core.rules.webmcp`,
  `scovant_core.rules.ucp` and `scovant_core.rules.js_content`.
- `scovant_core.rules.ucp.UCP_APPLICABLE_SITE_TYPES` / `UCP_CHECKOUT_SITE_TYPES`
  and `scovant_core.rules.mcp.MCP_SITE_TYPES`: the site types each rule
  applies to.
- Evidence types for the MCP, WebMCP, UCP, agent-payment and agent-discovery
  blocks, the host-written `site_type`, and the page's `product_data` and
  interactive-element counts (`scovant_core.rules.evidence`).

## [0.9.0] - 2026-10-04

`ruleset_version` UNCHANGED (`2026.10`), `ruleset_digest` UNCHANGED, report schema `1.1`.
`scovant scan` and the Core Score are unchanged.

### Added
- Eleven more rules published from Scovant Cloud in `scovant_core.rules`, all
  page-scoped: `MISSING_PRODUCT_SCHEMA`, `MISSING_OFFER_DATA`,
  `PRICE_MISSING_INVALID`, `MISSING_AVAILABILITY`, `VARIANT_INFO_MISSING`
  (`structured`), `HEADING_HIERARCHY_POOR`, `SEMANTIC_HTML_ABSENT`
  (`page_structure`), `PAGE_TOKEN_BLOAT` (`token_bloat`, public default
  thresholds 8000 / 20000 tokens) and `PRICE_MISMATCH`,
  `INCONSISTENT_STRUCTURED_DATA`, `DUPLICATE_CONFLICTING_ENTITIES`
  (`consistency`). The page and run-level evidence they read is documented in
  `scovant_core.rules.evidence`.
- `scovant_core.rules.products` (Product/Offer helpers and the commerce gate)
  and `scovant_core.rules.product_terms` (the add-to-cart wordings in 30
  languages that mark a product page).
- `Finding.severity` (a graded rule's per-finding severity) and
  `Finding.weight_multiplier` (a page finding's share of the rule's penalty).

## [0.8.0] - 2026-10-03

`ruleset_version` UNCHANGED (`2026.10`), `ruleset_digest` changed (CORE-ACCESS-005
and CORE-INTERFACE-009 are 1.1), report schema `1.1`.

### Changed
- CORE-ACCESS-005 (1.1) reports ERROR instead of FAIL/WARN when no sitemap was
  found and a candidate — e.g. a robots.txt-declared sitemap — could not be
  fetched at all. CORE-INTERFACE-009 (1.1) reports ERROR instead of N/A when no
  discovery surface was found and a candidate could not be fetched. Both read
  the gatherers' new `fetch_status`; the ERROR evidence carries `fetch_error`.


### Added
- Thirteen more rules published from Scovant Cloud in `scovant_core.rules`:
  `AI_CRAWLER_BLOCKED` and `AI-BOT-POLICY-001` (`robots_policy`),
  `LLMS_TXT_MISSING_OR_INVALID`, `MARKDOWN_FOR_AGENTS_ABSENT`,
  `LINK_HEADERS_ABSENT`, `CONTENT-NEG-002/-004` (`agent_formats`),
  `MACHINE-REP-004/-005` (`machine_rep`), `CRAWL-GRAPH-001/-002/-005`
  (`crawl_graph`) and the first page-scoped rule, `BLOCKED_CRAWLABILITY`
  (`crawlability`). The evidence they read is documented in
  `scovant_core.rules.evidence`. `scovant scan` and the Core Score are unchanged.
- `fetch_status` (`ok` | `error` | `not_attempted`) and `error` on the documents
  returned by `check_sitemap`, `check_link_headers`, `check_agent_discovery`
  and `check_agent_payments`. `error` means nothing positive was found and at
  least one request never got an HTTP answer — a transport failure is no
  longer indistinguishable from a site that lacks the document.
  `scovant_core.rules.probe_measured` reads it: a rule over such evidence is
  `NOT_MEASURED`.

## [0.7.0] - 2026-10-03

`ruleset_version` UNCHANGED (`2026.10`), report schema `1.1`; no check changed.

### Added
- `scovant_core.rules` — the contract for Scovant Cloud rules published in
  Core (`CoreRule`, `Finding`, `MeasureCtx`, `probe_measured`, public
  evidence TypedDicts). `scovant scan` and the Core Score are unchanged.
- First rules published from Scovant Cloud in `scovant_core.rules.discoverability`:
  `CONTENT_SIGNALS_ABSENT`, `CONTENT-SIGNAL-001` and `SITEMAP_MISSING_OR_INVALID`
  (the evidence they read is documented in `scovant_core.rules.evidence`).
- `MCP_PROBE_TRANSPORT`/`MCP_PROBE_MODE` constants stamped onto the MCP
  interface snapshot (`parsers/mcp.py`), recording that the probe itself
  used `streamable_http` in `stateless_probe` mode.
- `_empty_mcp_interface()` helper producing the inert-default interface
  shape for an unattempted/unreachable probe.
- `scovant_core.r2` — Readiness R2 preview library: outcome contract
  (`OutcomeState` incl. `NOT_MEASURED`, `BLOCKED_BY_POLICY`, `UNKNOWN`),
  `RuleSpec`/`Manifest` (one owner per signal), `PUBLIC_POLICY` and the pure
  `score_r2` (7-category ratio model, half-up rounding, badge-only public
  gates, `R2.1@<digest>` model ids). Not wired into `scovant scan`; report
  schema `1.1` and the Core Score are unchanged. See `docs/r2.md`.
- `ScoringPolicy.category_prior_weight` (default 0): a pseudo-pass weight added
  to every measured category. `PUBLIC_POLICY` sets 14 (one medium-severity
  rule), so one failure in a sparse category no longer collapses it to 0.
  The formula version is `R2.1` (was `R2.0` before the prior).
- Scovant Cloud now publishes its headline result — Agent Readiness, with
  Technical Readiness beside it — through this same `score_r2` formula.

## [0.6.0] - 2026-09-24

`ruleset_version` UNCHANGED (`2026.10`), report schema `1.1`; no check changed.
Minor bump because the optional `[mcp]` extra moves to a new SDK major.

### Changed
- `scovant mcp` now runs on the mcp Python SDK 2.x (`MCPServer`; the `[mcp]`
  extra requires `mcp>=2.2,<3`). Tool contract unchanged. Deliberate refusals
  (busy single-flight lock, unknown profile/format/check id/scan id) are
  raised as the SDK's `ToolError` so their message reaches the caller — the
  2.x SDK hides any other exception behind `Error executing tool <name>`.

## [0.5.2] - 2026-09-24

`ruleset_version` UNCHANGED (`2026.10`), report schema `1.1`; no check changed.

### Changed
- `CORE-SECURITY-007..010` ERROR summaries now name the shape of the unreadable
  entry — `entry URL answered HTTP 403, not 200` (evidence `{"http_status": 403}`)
  versus a transport failure (`{"error": kind}`) — instead of the same
  "could not be fetched" for both.
- The `machine_text` gatherer isolates each HTML extractor: one parser failing
  on a malformed page no longer blanks the record (and every prompt-surface
  check with it); the failure is recorded in a new `errors` list.

## [0.5.1] - 2026-09-24

`ruleset_version` UNCHANGED (`2026.10`), report schema `1.1`; no check changed.

### Fixed
- `scovant mcp` now advertises the package version in `initialize.serverInfo`
  (it reported the mcp SDK's version, e.g. `1.30.0`). No check or score change.

## [0.5.0] - 2026-09-21

Adds the Claude Code plugin (`claude-plugin/`, installable with
`/plugin marketplace add Scovant/scovant-core` → `/plugin install scovant@scovant`)
with skills `scan`, `explain`, `ci`, `cloud`. `ruleset_version` is
UNCHANGED — no check changed. Ruleset `2026.10`, report schema `1.1`.

### Added
- Claude Code plugin: two MCP servers (`scovant-core` local via `uvx`,
  `scovant-cloud` remote over the user's own API key), four skills, offline
  references generated by `python -m scovant_core.docs --plugin`.
- MCP `scan_site(format=findings|summary|json|markdown, allow_private_networks=False)`.
  `findings` is the new default: non-PASS findings with evidence, PASS ids
  only; `json` is byte-identical to the previous full report.
- `utm_medium=claude-code` for the plugin's CTA.

### Fixed
- The `scan_site` tool description said "45 checks"; it now derives the
  count from the registry.

## [0.4.0] - 2026-09-16

Adds a new, unconditionally unscored SECURITY category — the scored set,
weights, and everything `ruleset_digest` already covered for the 50
readiness checks are unchanged; `ruleset_digest` itself changes because the
digest is computed over every check's `id:check_version`, security checks
included. Report schema bumps `schema_version` 1.0 → 1.1 (additive-only:
one new top-level `security` object; every existing field is unchanged).

### Added
- 16 `CORE-SECURITY-001..016` checks (category "Agentic Security & Trust"):
  `SEC-WEB-*` (HTTPS baseline, HSTS, CSP/framing, cookie attributes,
  referrer/MIME hygiene), `SEC-TXT-001` (security.txt validity, RFC 9116),
  `MACHINE-DATA-001..004` (credential-like values, internal network
  references, privileged endpoints, sensitive schema fields exposed in
  machine-facing surfaces — the last two ship `experimental`), and
  `PROMPT-SURFACE-001..006` (hidden imperative instructions,
  sensitive-information requests, external-transmission instructions,
  policy/role override language, human↔machine divergence, tool/server
  description trust risk — all six ship `experimental`). 8 of the 16 are
  experimental; none of the 16 ever carries a `Category` weight or moves
  the Static Signal Score — see `docs/security.md` and
  `tests/test_security_is_score_neutral.py`.
- `Report.security` block: severity counts, per-`security_domain` PASS/
  WARN/FAIL tallies, a fixed "not tested" list (observed authorization,
  verified agent identity, prompt-injection resilience, tool invocation
  safety), and `redaction_applied`. Rendered in all four output formats
  (`text`, `markdown`, `html`, `json`) with the `PASSIVE SIGNALS ONLY`
  banner.
- `--fail-on-security {never,critical,high,medium}` CLI flag and its
  GitHub Action equivalent (`fail-on-security` input) — exit code `6` on a
  FAILed security finding at or above the chosen severity; a WARN never
  gates. Independent of the existing `--fail-on`/`fail-on` (readiness)
  gate.
- `CORE-SECURITY-006` reuses the existing security.txt gatherer
  (`gatherers/security_txt.py`, RFC 9116, `.well-known/security.txt` then
  the legacy `/security.txt` path — shipped since 0.1.x, not new here), now
  gathered on every profile because `CORE-SECURITY-006` has no profile
  gate. It is the same cached gatherer `CORE-TRUST-006` already required for
  `saas`/`api`/`commerce` profiles, so it adds no request there; because
  `CORE-SECURITY-006` carries no profile restriction (unlike
  `CORE-TRUST-006`), a profile `CORE-TRUST-006` doesn't cover (`content`,
  `blog`, `other`, ...) now pays 1-2 requests for it that it previously
  skipped.
- Existing gatherers (`gatherers/http.py`) extended in place: security
  response headers, `Set-Cookie` attributes (name + flags only, never the
  value — see `docs/security.md` § Redaction policy), and a new
  http→https downgrade probe backing `CORE-SECURITY-001` (HTTPS baseline)
  — one `http://<origin>/` fetch per `https`-target scan, zero extra
  requests when the target is already `http`. This probe, not
  `security_txt`, is the real cost driver measured across the four
  canonical fixtures' regenerated goldens: `metrics.requests` moved
  31→33 (commerce-good), 26→32 (commerce-bad), 31→33 (api-good), 39→41
  (saas-mixed) — +2 requests for three of the four (the probe's own
  request plus the one hop needed to reach https), and +6 for
  commerce-bad, whose fixture deliberately exercises a 4-hop internal
  redirect chain (for the pre-existing redirect-complexity check) that
  the probe re-walks in full once it lands on https. Disabling only the
  downgrade probe reproduces the OLD (pre-0.4.0) counts exactly
  (31/26/31/39) — confirmed by measurement, not estimated.
- `docs/security.md` § "Agentic Security & Trust (passive checks)" — the
  Core/Cloud boundary (MAY/MUST NOT), verification-mode semantics, the
  four NOT-TESTED lines, the deferred-domain WATCH list (including
  `MACHINE-DATA-005`/`-006`), redaction policy, required wording, and a
  standards mapping (RFC 9116, RFC 9728, RFC 8707, RFC 9421, OWASP Agentic
  Top 10 2026 — mapping only, no compliance claim).
- `docs/methodology.md` § "Security signals are reported, not scored".
- `tests/test_security_is_score_neutral.py` — parametrized over every
  golden fixture, proves `--exclude security` changes nothing about the
  score, any category score, or any readiness finding's own
  status/severity/evidence.
- Fixtures `security-good`/`security-bad` (+ goldens) alongside the four
  existing canonical fixtures.

### Fixed
- `report/text.py`: the "NOT TESTED" line renderer glued a label straight
  onto "NOT TESTED" with no separating space whenever the label was at or
  past the fixed column width ("Prompt-injection resilience" is 28 chars
  against a 26-char column) — now guarantees at least one space regardless
  of label length.

## [0.3.1] - 2026-09-15

The scored set, weights and `RULESET_VERSION` (2026.10) are unchanged. Two
detector fixes below can change individual verdicts (CORE-OPERABILITY-008
application-shell WARN; CORE-OPERABILITY-010 on 200-served access-denied
pages), so `ruleset_digest` changes and a re-scan of an affected site may
differ.

### Fixed
- Public CI: five mypy errors; coverage was measured on a non-editable install; cli-smoke no longer asserts a literal score (it checks status/scope/grade and a score floor via `tests/_smoke_assert.py`); Action smoke was missing `trusted-target`, and — once that was fixed — its last assertion still asserted the step summary from a DIFFERENT step's `$GITHUB_STEP_SUMMARY` (GitHub gives every step its own, separate summary file, so that read was always an empty file); it now re-renders the summary via `scovant_core.action summary` against the action's own raw JSON report (`$RUNNER_TEMP/core.json`) into a file this step owns.
- CORE-OPERABILITY-008 distinguishes an application shell (WARN) from a real soft-404 (FAIL).

### Added
- `scripts/ci_parity.sh` + contract tests (CI parity, action ⇄ smoke workflow).
- `fixtures/http-semantics/` — 12 named positive/negative cases for OPERABILITY-008/-009/-010, including an Akamai sensor-only case (a bot-sensor script alone is never treated as a challenge; the denial verdict is decided from response text, the sensor only corroborates it).
- `promotion_criteria` on every experimental check, rendered in `docs/checks.md`.
- Methodology: experimental process, "How Scovant Core validates new checks", community-contribution trust statement.
- Ruleset-freeze rule and a scored-set pin test.

### Changed
- `constraints/constraints-0.3.1.txt` bumps `uvicorn` 0.52.4 → 0.53.0.
- Bot-protection detection gains an Akamai denial detector: a denial page's own text is now enough to classify it, even without a recognizable Akamai sensor marker. This changes verdicts for some Akamai-fronted denial pages from unclassified to correctly detected — expect new true positives, not regressions.

## [0.3.0] - 2026-09-14

`ruleset_version` 2026.09 → **2026.10**: three required checks were added, so
scores are NOT comparable with 0.2.x. `ruleset_digest` changed.

### Added
- Required HTTP-semantics checks (category Operability): CORE-OPERABILITY-008
  "Unknown paths return 404" (one probe of a path that cannot exist — a 200
  HTML answer is a soft-404), -009 "Rate limiting is signalled" (any observed
  429 must carry Retry-After; N/A when no 429 was seen — Core never provokes
  one), -010 "Challenge pages are not served as 200".
- Experimental (unscored) checks: CORE-ACCESS-011 "llms.txt utility" and
  CORE-OPERABILITY-011 "Discovery linkage".
- AgentReady mapping: AR-READ-02 is now EXACT (measured by -004, -008, -009).
- CITATION.cff, SUPPORT.md, CODEOWNERS, issue and pull-request templates.

### Changed
- Methodology: "HTTP 200 is not success" paragraph; seven experimental checks.

## [0.2.1] - 2026-09-14

`ruleset_version` unchanged (`2026.09`); `ruleset_digest` unchanged — scores fully
comparable with 0.2.0 and 0.1.x. Descriptive additions only.

### Added
- AgentReady v1.0 mapping (https://agentready.org/, MIT): every check declares the
  requirements it measures (`standards`), every report carries
  `metrics.standards.agentready_v1` (per-tier measured/pass/warn/fail — descriptive,
  never scored) and a one-line summary; `docs/standards/agentready.md` is generated
  from the mapping. AgentReady defines requirements, not weights; no third-party
  score is reproduced.

### Changed
- Positioning: "Scovant Core measures passive, machine-facing signals. Scovant Cloud
  verifies how real agents actually behave, across providers, browser runtimes,
  security layers and time."

## [0.2.0] - 2026-09-14

`ruleset_version` unchanged (`2026.09`); `ruleset_digest` unchanged — scores
fully comparable with 0.1.x. This release adds description and hardening,
not verdicts.

### Breaking
- GitHub Action: `allow-private-networks: true` now refuses to run unless
  `trusted-target: true` is also set, and never runs for pull requests from
  forks or with an unknown head repository (exit 2). Add
  `trusted-target: 'true'` to existing private-network workflows that take
  the URL from a trusted source.

### Added
- `metrics.protocol_adoption` — descriptive adoption of MCP, WebMCP, UCP,
  llms.txt, OpenAPI, OAuth metadata, Content-Signal and security.txt
  (`present | absent | invalid | not_checked`); rendered as "Capabilities
  detected" in every report. Never scored: absence of an optional protocol
  is not a defect, presence is not a bonus.
- Profile identity: `provenance.profile_detector_version`; a low-confidence
  auto-detected profile (< 0.70) is stated on the report; `--contribute`
  sends `profile_confidence` and `profile_detector_version`.
- Reproducibility: `constraints/constraints-0.2.0.txt` (exact pins, shipped
  as a release asset); `provenance.dependencies` and
  `provenance.environment_digest` record what actually ran.
- IP-pinned HTTP transport: hostnames are resolved once, every address is
  validated, and the connection goes to the validated address with `Host`
  and TLS verification against the original hostname — closes the DNS
  rebinding window between guard and connect. `provenance.network_mode`
  is `pinned` for live scans.
- GitHub Action: `trusted-target` input; `allow-private-networks: true`
  now refuses to run without it and never runs for pull requests from
  forks (exit 2).

### Changed
- Documentation: methodology states the optional-protocol rule explicitly;
  security.md describes the pinned transport.

## [0.1.1] - 2026-09-13

`ruleset_version` unchanged (`2026.09`); `ruleset_digest` changed — scores stay
comparable with 0.1.0, grades are stricter.

### Changed
- Scan scope and score status: a scan with `--include`/`--exclude`/`--experimental`
  is `CUSTOM` and reports a **Subset Diagnostic Score** (no grade, "Canonical Core
  Score: NOT CALCULATED"); a full scan under 85 % coverage or with any errored
  check is `PARTIAL`/`DEGRADED` (score, no grade); a canonical scan is `OK`.
  Provenance records `scan_scope`, `included_checks`, `excluded_checks`,
  `error_count` and both coverage floors. New `--require-canonical` flag; the
  GitHub Action gains `require-canonical` and outputs `coverage`, `score_status`,
  `scan_scope`, `error_count`.
- Crawler registry is purpose-aware (`search` / `user_fetch` / `training` /
  `content_use_control`, `identity_type`, `official_source`, `last_reviewed`,
  `REGISTRY_VERSION`); `CORE-ACCESS-003`/`-004` (1.1) derive their identity lists
  from it, and `-003` reports user-triggered fetch agents separately;
  `metrics.ai_crawler_policy` publishes the four dimensions.
- `--contribute` sends only canonical scans (`scan_scope`, `score_status`,
  `error_count` added to the payload); Scovant marks every client contribution
  `unverified_client`.
- URLs with credentials are rejected (exit 2); query values are shown as
  `[REDACTED]` in every report, summary and output.
- The npm launcher refuses an engine whose version differs from the launcher's
  (exit 9) unless `SCOVANT_ALLOW_VERSION_MISMATCH=1`.

## [0.1.0] - 2026-09-12

### Added
- Package skeleton, security layer (SSRF guard), parsers for robots.txt,
  Content-Signal, llms.txt, MCP discovery, UCP profile, HTML
  metadata/structured data, and the AI crawler registry.
- 45 deterministic checks (`ruleset_version` `2026.09`) across 5 categories
  — 5 of the 45 are `experimental` (marked below): evaluated and reported
  on every scan, but excluded from the Static Signal Score until
  calibrated against real-world traffic and promoted:
  - Access & Discovery (10) — `CORE-ACCESS-001` HTTPS reachability,
    `CORE-ACCESS-002` robots.txt availability and syntax,
    `CORE-ACCESS-003` AI search crawler policy,
    `CORE-ACCESS-004` training vs. search crawler separation,
    `CORE-ACCESS-005` sitemap availability,
    `CORE-ACCESS-006` sitemap freshness,
    `CORE-ACCESS-007` canonical URL integrity,
    `CORE-ACCESS-008` indexability,
    `CORE-ACCESS-009` llms.txt presence and integrity,
    `CORE-ACCESS-010` Content-Signal declaration
  - Machine Understanding (12) — `CORE-MACHINE-001` JSON-LD parseability,
    `CORE-MACHINE-002` Organization entity,
    `CORE-MACHINE-003` WebSite/WebPage entity,
    `CORE-MACHINE-004` Product structured data,
    `CORE-MACHINE-005` Offer price/currency/availability,
    `CORE-MACHINE-006` product identifier count,
    `CORE-MACHINE-007` breadcrumbs,
    `CORE-MACHINE-008` metadata quality,
    `CORE-MACHINE-009` heading structure,
    `CORE-MACHINE-010` language declaration,
    `CORE-MACHINE-011` image alt coverage,
    `CORE-MACHINE-012` visible vs. structured price (experimental)
  - Agent Interfaces (9) — `CORE-INTERFACE-001` MCP discovery presence,
    `CORE-INTERFACE-002` MCP server declaration quality,
    `CORE-INTERFACE-003` WebMCP static presence,
    `CORE-INTERFACE-004` WebMCP tool declaration quality (experimental),
    `CORE-INTERFACE-005` OpenAPI discovery,
    `CORE-INTERFACE-006` OAuth authorization-server metadata,
    `CORE-INTERFACE-007` OAuth protected-resource metadata,
    `CORE-INTERFACE-008` UCP profile validity (experimental),
    `CORE-INTERFACE-009` agent discovery surface presence — A2A cards,
    AI-plugin manifests, agents.json, Agent Skills (experimental)
  - Trust & Commerce (7) — `CORE-TRUST-001` contact/support
    discoverability, `CORE-TRUST-002` shipping policy discoverability,
    `CORE-TRUST-003` returns/refund policy discoverability,
    `CORE-TRUST-004` privacy policy discoverability,
    `CORE-TRUST-005` terms/conditions discoverability,
    `CORE-TRUST-006` security.txt discoverability,
    `CORE-TRUST-007` pricing discoverability
  - Operability & Efficiency (7) — `CORE-OPERABILITY-001`
    server-rendered core content, `CORE-OPERABILITY-002` redirect chain
    complexity, `CORE-OPERABILITY-003` cache validators,
    `CORE-OPERABILITY-004` broken machine-consumable endpoints,
    `CORE-OPERABILITY-005` agent parse cost, `CORE-OPERABILITY-006`
    form/control labels, `CORE-OPERABILITY-007` machine reference
    integrity (experimental; its gatherer runs only under `--experimental`
    — the only gatherer whose requests leave the target's own origin)
- `scovant scan` CLI (`scovant`/`scovant check`) with `--profile`,
  `--format text|json`, `--min-score`, `--fail-on`, `--timeout`,
  `--max-pages`, `--user-agent`, `--include`/`--exclude`, `--experimental`,
  `--token-chars-ratio` (characters-per-token estimate for
  `CORE-OPERABILITY-005`'s page-cost evidence, default 4), `--quiet`,
  `--no-color`, `--verbose`, and a stable exit-code contract (0 ok, 1
  threshold, 2 invalid input, 3 network, 4 security block, 5 internal
  error).
- Human-readable text report and a versioned JSON report
  (`schema_version` `1.0`), both driven off one `Report` model.
- Network safety model: scheme allow-list, DNS/literal-IP SSRF guard
  re-checked on every redirect hop, a driven (not automatic) redirect loop
  capped at 5 hops, per-kind response size caps, connect/request/total-budget
  timeouts — see `docs/security.md`.
- Deterministic profile resolution (`content`/`commerce`/`saas`/`api`) —
  see `docs/profiles.md`.
- Golden-report regression tests for four canonical fixture sites —
  `commerce-good` (100, A), `commerce-bad` (35, F), `api-good` (89, B),
  `saas-mixed` (80, B) — plus unit tests for every parser, gatherer, and
  check.
- Evidence-honesty rules applied uniformly across the checks:
  - A reference the scanner could not fetch (`status: null`) is reported as
    `unresolved`, never as a broken link — whatever declared it. When
    nothing could be read at all, the check is `ERROR`, not `PASS`.
  - A declared MCP endpoint is recorded but never judged: it speaks
    JSON-RPC over POST and Core never performs the handshake, so whatever it
    answers to a GET is `inconclusive`.
  - A 200 response carrying an HTML page where a machine document was
    requested (a catch-all router / soft-404 template) is treated as the
    document being ABSENT — for `robots.txt`, sitemaps, `llms.txt` and
    OpenAPI specs alike — and recorded as `served_as_html`. OpenAPI
    discovery keeps probing the remaining candidates instead of locking
    onto such a response.
  - An unresolvable hostname is a network failure (CLI exit 3), not a
    security block (exit 4): nothing was blocked, the name does not exist.
  - A report whose entry URL never answered carries `final_url: null`.
- Sitemap and MCP server-card probes follow redirects through the guarded
  client, so a document declared behind a 301 is found rather than reported
  as absent.
- The text report prints `(evaluated/applicable)` check counts beside each
  category score, and an `Experimental (not scored)` block listing any
  experimental check that evaluated to something other than `N/A` (or a
  one-line notice when none did); `docs/methodology.md` documents the
  per-category check/weight distribution.
- Documented, capped request budget per scan beyond the entry-page fetch
  and always-on discovery documents: policy pages ≤5, `security.txt` ≤2,
  OAuth metadata 2, UCP profile 1, agent discovery surfaces ≤10 (≤11 when
  the OpenAPI document was found at a path other than `/openapi.json` —
  three of the thirteen conventional paths, the OpenAPI root document and
  the two OAuth discovery documents, are shared documents another gatherer
  already fetched this scan, so a DEFINITIVE earlier answer (a real 200 +
  real JSON, a genuine 404/410, or a soft-200 HTML catch-all) is recorded
  from that read instead of being probed a second time; an inconclusive
  earlier read is never guessed into an answer and is probed directly),
  machine reference integrity ≤20 (`--experimental` only — the only
  gatherer gated on the flag, zero requests without it) — see
  `docs/security.md`.
- The machine reference integrity probe (`analysis/integrity_probe.py`) is
  routed through the same guarded `SecureClient` every other gatherer
  uses for its package-registry lookups (SSRF guard, size cap, and a
  refusal of any redirect that would leave the requested registry host —
  no cross-host hop is followed even when the hop itself is a safe public
  address); DNS lookups for domain references remain their own, separate,
  HTTP-free resolution. It only ever runs under `--experimental` and is
  bounded by the ≤20-lookup budget above.
- `--format markdown` — the same `Report` rendered as GitHub-flavored
  Markdown (score table, per-category breakdown, findings grouped by
  status with collapsible evidence) for pasting into a PR or issue.
- `--format html` — the same `Report` rendered as one self-contained HTML
  document (inline CSS, no external resources, no JavaScript) suitable to
  open directly in a browser or attach as a CI artifact. Both new
  renderers are plain Python over the existing `Report` model
  (`html.escape` for HTML) — no template-engine dependency added.
- `--allow-private-networks` — an explicit, off-by-default opt-in that
  lifts the SSRF address block for the scan's target host only (every
  other protection — scheme allow-list, redirect re-check, size caps,
  request budget — stays in force); the CLI and the GitHub Action's
  `allow-private-networks` input both map to the same
  `SecurityPolicy.allow_private_networks` flag, and every report format
  prints a one-line notice when it was used. See `docs/security.md` §
  Private-network targets (opt-in) — the match is on the exact hostname
  string you typed (`localhost` does not cover `127.0.0.1`).
- Composite GitHub Action (`action.yml` at the package root, so
  `uses: Scovant/scovant-core@v1` runs it): installs itself from the
  checked-out ref (`pip install "$GITHUB_ACTION_PATH"`, no PyPI
  round-trip, no version skew between the pinned tag and the code that
  runs), scans one URL, writes a Markdown Step Summary, uploads the full
  report as a workflow artifact, and fails the step per its
  `min-core-score`/`fail-on` gate. Inputs: `url`, `profile`,
  `min-core-score`, `fail-on`, `experimental`, `timeout`, `report-format`,
  `allow-private-networks`. Outputs: `score`, `grade`, `pass_count`,
  `warn_count`, `fail_count`, `report_path`. One URL, one run, no state,
  no comparison across runs — see the README's "Free boundary" note for
  where Scovant Monitor picks up.
- `scovant mcp` — a stdio MCP server behind the optional `[mcp]` extra
  (`mcp>=1.28,<2`), exposing five read-only tools (`scan_site`,
  `get_core_score`, `list_checks`, `explain_check`, `get_finding`) so an
  agent host can run a passive scan as a tool call instead of a shell
  command. Single-flight (one scan at a time) and keeps only the last 8
  reports in memory for `get_finding` to read back; never opens a browser,
  never performs an MCP `initialize`/`tools/call` against the *scanned*
  site, never authenticates.
- One shared `document_status()` rule backs every one of the nine checks
  that classify a single well-known document fetch (robots.txt, sitemaps,
  llms.txt, MCP/OpenAPI/OAuth/UCP/`security.txt` discovery) — see
  `docs/methodology.md` § The status model for the exact ERROR/N/A/PASS
  boundary it enforces.
- Discovery-surface probe budget: ≤13 candidate requests per scan, ≤10
  when all three shared documents (OpenAPI at `/openapi.json`, both OAuth
  well-knowns) gave a definitive earlier answer — an inconclusive earlier
  read (5xx/401/403/error/a different path) is re-probed directly instead
  of being guessed. See the request-budget bullet above.
- Documentation: `docs/methodology.md`, `docs/checks.md` (generated),
  `docs/core-vs-cloud.md`, `docs/security.md`, `docs/profiles.md`,
  `docs/releasing.md`.
- Published, generated JSON schema for the report (`docs/report.schema.json`,
  JSON Schema draft 2020-12) — `scovant_core.schema.report_schema()` derives
  it from the `Report` pydantic model, `python -m scovant_core.schema`
  writes it, and a test pins the committed file to the generator and
  validates every golden fixture and every MCP tool's `inputSchema` against
  it. Adding a report field never bumps `schema_version`; removing or
  retyping one does — see `docs/methodology.md` § Report schema.
- `--contribute` — opt-in, off by default: after a scan completes, sends
  one HTTPS POST to a single fixed URL with an aggregate-only measurement
  (`domain`, `timestamp`, `core_version`, `ruleset_version`,
  `ruleset_digest`, `profile`, `experimental`, `check_statuses`, `score`)
  for the community index at scovant.com/research. No page content, no
  evidence, no IP address is ever sent. Never blocks or changes the exit
  code; refused (exit 2) together with `--allow-private-networks`. See the
  README's "Community contributions" section and `docs/security.md` §
  Outbound requests.
- `@scovant/core` — a thin npm launcher (`npm/`) that runs the Python
  engine rather than reimplementing any of it: it resolves a runner in
  order (`uvx`, then `pipx`, then `python3 -m scovant_core`), each pinned
  to the exact npm package version, and exits 9 when none is usable. The
  package's own `src/scovant_core/__main__.py` was added so the third
  fallback (`python3 -m scovant_core`) actually works. Published to npm
  from a tag-triggered `publish_npm` job that runs only after the PyPI
  `release` job succeeds, behind its own reviewer-gated environment; it
  does not use `--provenance` — npm cannot attest provenance from a
  private source repository — and that limitation is documented in the
  runbook and the npm README. The `python3 -m scovant_core` fallback is the
  one path that cannot pin the version, so the launcher compares the
  version that interpreter reports with its own and warns on stderr,
  naming both, before running it — it never substitutes an engine version
  silently. A probe killed by its own timeout is reported as a timeout
  (with `SCOVANT_NPM_PROBE_TIMEOUT_MS` to raise the budget), never as a
  missing tool, and the published tarball carries the Apache-2.0 licence
  text.
- `docs/example-report.md` — a full example report rendered from the
  `commerce-good` golden fixture via `python -m scovant_core.docs
  --example`, generated rather than hand-written, and pinned by a test
  so it can never drift from the renderer or the fixture.

### Changed
- A verdict drawn from a document the fetch layer cut off at its per-kind
  byte cap now declares that partial read wherever it happens, not only on
  the four robots.txt-derived checks (`CORE-ACCESS-002`, `-003`, `-004`,
  `-010`) that used to be the whole contract. The truncation flag travels
  from the fetch layer through every body-reading gatherer to the checks:
  such a finding records `"truncated": true` in its evidence, caps its
  confidence at `medium`, and says so in its summary — on every branch,
  including a `FAIL`, since a partial read can invert a verdict in either
  direction. 41 of the 45 checks participate; the remaining four
  (`CORE-ACCESS-001`, `CORE-OPERABILITY-002`, `-003`, `-004`) are audited
  exemptions whose verdict is drawn from status codes, response headers, or
  the redirect chain — data a byte cap cannot affect. Truncation does not
  change a verdict: the same site scans to the same statuses and the same
  score whether a document was read in full or cut off, which a parity test
  asserts directly, and the set of checks carrying the flag is pinned so the
  coverage cannot shrink unnoticed. (The one status change on this release
  is separate and deliberate — see the JSON-probe entry below.) Three
  further tests make the contract structural rather than a convention — one
  enumerates the gatherers, one enumerates the checks, and one walks every
  individual verdict branch of every participating check, so a check that
  declares on one branch and stays silent on another fails rather than
  passing on the strength of its other branches.
  `docs/methodology.md` and `docs/security.md` describe the wider
  contract; reports produced before it are identified by
  `provenance.core_version` / `core_version`.
- The shared JSON probe used to answer "truncated" and "not valid JSON"
  identically, so an oversized document was reported as ABSENT. It now
  distinguishes the two, and `CORE-INTERFACE-001` (MCP discovery presence)
  reports `ERROR` for an MCP server card it could not read in full instead
  of claiming the card is not there. **This is the one status change in this
  release, and it can move a report's outcome.** An `ERROR` counts toward a
  category's applicable weight, so a site whose only unreadable document is
  an oversized server card can now fall below the evidence-coverage floor
  and be reported as `INSUFFICIENT_EVIDENCE` rather than scored. That is the
  intended trade: a document we could not read is not a document that is
  absent, and reporting "no MCP discovery file is published" about a file we
  never finished reading is the over-claim this release exists to remove.
  It cannot fire on a genuinely absent document — a real 404 still yields a
  confirmed absence, which a test pins alongside the `ERROR` case.
- `CORE-OPERABILITY-005` states a token estimate taken from a truncated
  page as a floor ("at least N tokens"), so a partial read can no longer
  read as a measurement that came in under the threshold. The cost band
  follows the sentence: on a partial read the finding's evidence reports
  `level: null` with `level_at_least` naming the band, instead of asserting
  a below-threshold classification the floor cannot support.

### Fixed
- Every report format (Markdown, HTML, and text) now accounts for every
  check it counts: the header/summary line counts all 45 checks, but
  experimental `N/A` findings appeared in no section of the body, so the
  arithmetic did not reconcile (37 PASS + 8 N/A with only 5 N/A listed).
  They are now listed as bare ids — in the "Experimental (not scored)"
  section for Markdown and HTML, and on the same compact "N/A: ..." line
  for text. Statuses, scoring and applicability are unchanged — this is a
  rendering fix.
- `cli.py`'s `_PROFILES` is now imported from `scovant_core.profiles`
  instead of a second, hand-duplicated tuple.
