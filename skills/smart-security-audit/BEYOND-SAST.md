# Beyond Pattern Matching: Semantic Hunting
Signals: urlsplit, urlparse, parse_?url, new URL\(, robot, can_?fetch, disallow, idna, punycode, parseaddr, casefold, json\.loads?\b, json\.parse, yaml, state_?machine, transition, refund, quota, seats?\b, idempoten, select_for_update, compare_?and_?swap, mutex, nonce, hkdf, hmac, cipher, encrypt, decrypt, aes[-_]?(gcm|cbc|ctr)
Path signals: robots?, crawl, urls?\., parser, crypto, cipher, state_?machine, refund, billing, order, ledger, quota, idempoten

#### When to use this file

Reach for this file for the vulnerability classes that pattern-based static analysis (SAST) misses because no single line is wrong: two components that read the same input differently, code or a library that departs from the protocol specification it claims, business invariants and state machines, third-party library behavior, and cryptographic misuse that only shows across several calls. Every class below is **where applicable**: in a six-phase audit, run its applicability check during Phase 1 and record a failed check in the unit's `excluded_blocks` with the source fact that excludes it. Never seed a unit for a class whose check fails. In a unit review or a diff review, the scripts choose the sections by their `Signals:` lines.

These classes deepen, not replace, the ordinary blocks in `ATTACK-CLASSES.md`. Select them as companion blocks on the same ledger unit as the matching ordinary block, so one hunter owns the surface and the procedure; do not seed a second unit for the same surface and boundary. Pairings: parser differentials with Injection, Resource and file handling, Absent and uneven controls, or Chained vulnerabilities and trust boundaries; spec-compliance gaps with Access control or the `WEB-PROTOCOL-AND-AUTH.md` and `PROTOCOLS-RPC-AND-MESSAGING.md` classes; both business-logic classes with Business logic; cryptographic misuse with Cryptography and secrets. Third-party library review may be a unit's own attack class when the library is itself the control (a sanitizer, verifier, parser, or policy engine).

Related checks that other files hold, and that this file does not repeat: error paths that fail open (`ATTACK-CLASSES.md`, `Failure paths` in `Absent and uneven controls`), HTTP framing, multipart bodies, and path normalization (`WEB-PROTOCOL-AND-AUTH.md`), webhook signatures (`PROTOCOLS-RPC-AND-MESSAGING.md`), and known advisories of locked versions ([UNIT-REVIEW.md](UNIT-REVIEW.md#dependency-check)).

#### Limits

SAST plus this skill reduces the risk of an undetected vulnerability; it never eliminates it. A clean run means the audit found no defect under source review and, where it ran them, bounded local tests, nothing more. Manual or dynamic testing by the owner remains required for:

- behavior of deployed proxies, CDNs, load balancers, WAFs, and identity providers that sit in front of the code (the other half of most differentials);
- race windows that open only under production concurrency, replication lag, or multi-region clocks;
- timing side channels measured over a real network, and cryptanalysis of custom constructions;
- business rules that exist only in contracts, support processes, or people's heads, not in source;
- third-party services and closed-source components whose behavior cannot be read;
- current advisory data, when the dependency check did not run or the user did not approve its network step.

State this limit in the report whenever a class from this file was selected or excluded.

## Core discipline (include in every agent prompt for this domain)

```
- Compare behavior against a named reference, never against intuition: the other component that reads the same input, the RFC or standard section the code claims, the documented invariant, or the library version actually pinned.
- Read the pinned version's source or documentation. Library and runtime behavior changes between versions; a quirk true for one version can be fixed in the next.
- A disagreement, spec deviation, or unusual pattern is not a finding alone. Name the principal who controls the input, the component that enforces, the component that acts, and the security decision that differs.
- Every security decision has error paths. For each one, establish what is decided when the check throws, times out, gets malformed or empty input, misses a cache, or loses a dependency.
- Prove differentials and races with bounded local fixtures: the same bytes fed to both components, or a deterministic interleaving. Never probe a live deployment to see which side wins.
- Use `needs_validation` when the second component (a proxy, provider, browser, or deployed library build) is outside source and the local environment.
```

## Parser-differential attack classes (subagent_type: `general`)
Signals: urlsplit, urlparse, parse_url, hostname, idna, punycode, parseaddr, casefold, unicodedata, json, yaml, charset

**Parser differentials**
Two components parse the same untrusted input and one enforces a decision that the other acts on differently. Applicability check: the target parses untrusted input in more than one component, library, language, or version, and one of them makes a security decision (allow, route, sanitize, authorize, sign) while another consumes the result. Skip when one parser both decides and acts on a single parsed representation passed forward unchanged.

Look for every place where component A validates and component B acts, then diff their grammars:
- URLs: scheme, userinfo, host, backslash, percent-encoding, and IDNA handling between an allowlist check and the fetching client. A verified example: for `https://a.test\@b.test/`, Python 3.14.6 `urllib.parse.urlsplit` gives hostname `b.test` while the WHATWG URL parser in Node v26.0.0 gives `a.test`. RFC 3986 is the generic syntax; browsers and many runtimes implement the WHATWG URL Standard instead.
- JSON: duplicate keys. RFC 8259 says names "SHOULD be unique" and receiver behavior is "unpredictable"; RFC 7493 (I-JSON) forbids duplicates. Python `json.loads` and JavaScript `JSON.parse` both keep the last value (verified on the builds above); a validator, signer, or Go/Java/Rust parser in the same path may differ. Also check number precision, big integers, and comments or trailing commas accepted by lenient parsers.
- Charset: missing or conflicting `charset`, and a validator that decodes differently from the renderer.
- Unicode: case mapping versus case folding (`"STRASSE".lower() != "straße".lower()` but their `casefold()` values are equal in Python 3.14.6), NFC versus NFKC normalization (Unicode Standard Annex #15), and confusables (Unicode Technical Standard #39) at identity, uniqueness, and allowlist checks.
- IDNA: IDNA2008 (RFC 5890, RFC 5891) versus Unicode Technical Standard #46 processing between the code that validates a domain and the resolver or certificate check.
- Email addresses: RFC 5322 syntax versus what a regex, an identity provider, and the mail transport each accept. Python `email.utils.parseaddr` was affected by CVE-2023-27043 and now takes a `strict` parameter (signature `(addr, *, strict=True)` in 3.14.6); check the pinned version.
- YAML: YAML 1.1 resolves `yes`, `no`, `on`, and `off` as booleans while the YAML 1.2 core schema does not, so two loaders can disagree on the same file.

Prove: build a differential test case table: one row per input, one column per component, each cell the parsed value or decision. Run the same bytes through both components' real parsing code in the sandbox. A finding needs a row where the enforcing component allows and the acting component does something the enforcement meant to stop.

Grade: severity follows the control that is bypassed, not the parser. An allowlist bypass that reaches internal fetches grades as the SSRF it enables. A differential with no security decision on either side is a hardening note. When the second component is a deployed proxy or library build not present locally, use `needs_validation`.

## Specification-compliance attack classes (subagent_type: `general`)
Signals: oauth, oidc, jwt, jws, jwk, robots, robotparser, crawl, cookie, cors, tls

**Protocol spec-compliance gaps**
The code, or a library it relies on, implements a security protocol differently from the specification, and the difference weakens a guarantee the product depends on. Applicability check: the target implements or configures one of these protocols at a trust boundary. Skip protocols that appear only in tests, documentation, or unused dependencies.

Compare against the normative text, section by section, for the version the code claims:
- OAuth 2.0 (RFC 6749) and its security BCP (RFC 9700): exact string matching of redirect URIs, PKCE (RFC 7636) for public clients and downgrade resistance, mix-up defenses including issuer identification (RFC 9207), and refresh-token sender-constraining or rotation for public clients. OpenID Connect is an OpenID Foundation specification, not an RFC; cite OpenID Connect Core 1.0.
- JWT (RFC 7519) and JWT BCP (RFC 8725): algorithm verification (section 3.1), issuer and subject (3.8), audience (3.9), explicit typing (3.11), mutually exclusive validation rules across token kinds (3.12), and cross-JWT confusion (2.8). JWS (RFC 7515) and JWK (RFC 7517) for key selection.
- Cookies (RFC 6265 section 8.5): no isolation by port or scheme. Flag designs that assume otherwise.
- CORS: defined by the WHATWG Fetch Standard, not an RFC. Check an accepted `null` origin.
- TLS: hostname verification against RFC 9525 (which obsoletes RFC 6125), TLS 1.3 (RFC 8446), and the recommendations in RFC 9325.
- robots.txt (RFC 9309): group combination (section 2.2.1), longest match (2.2.2), the `*` and `$` wildcards (2.2.3), the 500 KiB minimum parsing limit (2.5), and fetch results: "unreachable" (5xx or network error) requires complete disallow (2.3.1.4) while "unavailable" (4xx) permits access (2.3.1.3). Verified on local builds: `urllib.robotparser` in Python 3.13.13 keeps only the first `User-agent: *` group, uses the first matching rule, and has no wildcards; Python 3.14.6 follows the RFC on all three (CPython gh-138907). Both drop a first group whose `User-agent` line has a UTF-8 byte order mark. `RobotFileParser.read()` lets a network error propagate: a caller that catches it and proceeds as allowed fails open.

Prove: quote the normative sentence (MUST, SHOULD, section number), cite the code or library line that deviates, and run a local fixture that shows the accepted invalid message or the missing rejection.

Grade: by the identity, token, or response that a lower-trust principal obtains. A deviation from a SHOULD with no reachable consequence, or a stricter-than-spec behavior, is a hardening note. A gap in a crawler or client that harms a third party (for example ignoring a robots.txt disallow) is a finding only when the product claims or is required to comply; grade it by the third party's exposure, usually low or medium.

## Business-invariant attack classes (subagent_type: `general`)
Signals: state_machine, transition, refund, credit, quota, seat, entitlement, inventory, vote, balance, status

**Business-logic invariants and state machines**
The code enforces each step but not the invariant across steps. Applicability check: the target has a multi-step flow, a lifecycle with states, or a quantity that must be conserved (money, credits, quotas, seats, entitlements, inventory, votes). Skip stateless request-response utilities and pure libraries without such state.

Write the invariants first, in one line each, from source and documentation: "a refund never exceeds the captured amount", "a seat count never exceeds the plan limit", "an order reaches `shipped` only from `paid`". Then draw the state machine from the code: every state, every transition, the guard on each transition, and every route (UI, API, batch, webhook, admin, retry, import) that triggers it. Look for transitions without a guard, guards that check the wrong state, and routes that skip a step.

Prove: a local test that drives the real transition code from a valid state to a state that breaks a written invariant, using dummy principals and amounts.

Grade: by the concrete gain. Unpaid access to a paid entitlement, cross-account credit transfer, or bypass of a spending limit is usually medium or high depending on blast radius; a broken invariant that only affects the actor's own data is not a cross-boundary finding.

## Concurrency attack classes (subagent_type: `general`)
Signals: idempoten, lock, mutex, atomic, transaction, select_for_update, compare_and_swap, semaphore, retry, concurren

**Concurrency, TOCTOU, and idempotency**
A check and the action it protects are not atomic, or a retried request applies twice. Applicability check: the target runs concurrent requests, workers, or processes against shared state, or accepts retries. Skip single-threaded tools without shared persistent state.

Look for read-check-write sequences without a transaction, lock, compare-and-set, or unique constraint; file checks followed by opens by path; balance or quota checks before the decrement; and idempotency keys that are optional, scoped too broadly or narrowly, stored after the side effect, or not bound to the request body.

Prove: a deterministic interleaving in a local test (barriers, controlled scheduling, or two transactions held open) that produces a double spend, double redemption, or over-limit state. Do not rely on load or timing luck, and never race a shared or deployed service.

Grade: by the concrete gain, as for a broken business invariant. When the window depends on production concurrency or replication that cannot be reproduced locally, use `needs_validation` with the exact interleaving and the owner-observed check.

## Third-party library attack classes (subagent_type: `general`)
Signals: dependencies, requires, devdependencies, lockfile, vendor, integrity, require_hashes

**Third-party library security review**
A dependency added or pinned in scope enforces or bypasses a security decision on the product's behalf. Applicability check: the change or scope adds or pins a dependency that touches untrusted input, the network, the filesystem, process execution, cryptography, or authentication. Skip development-only tooling that never ships and never runs with secrets.

Read the library's source at the pinned version, not its README: entry points the product calls, network calls (including telemetry and update checks), file reads and writes, process execution, dynamic code loading, deserialization, environment variables read, and global state changed at import. Check maintenance from the project's own repository and registry page when the user gives or approves that data: release cadence, recent commits, maintainer or owning organization, open security issues, and a security policy. OpenSSF Scorecard (`Maintained`, `Vulnerabilities` checks) and deps.dev summarize some of this.

Known advisories come from the dependency check of the unit review, with the user's approval. When it did not run, cite committed scanner output if present, otherwise put the exact command of the ecosystem's advisory tool in the validation plan or hardening notes for the owner to run: `pip-audit`, `npm audit`, `osv-scanner`, `govulncheck`, or `cargo audit`. Treat every scanner as networked unless its documentation gives an offline mode.

Recommend an exact version in a lockfile, hashes (`pip-compile --generate-hashes` with `pip install --require-hashes`, or the `integrity` field in `package-lock.json`), and a scheduled advisory scan in CI. Recommend vendoring only when the code must be patched locally, the upstream is unmaintained, or the build must be fully offline, and say what it costs: vendoring transfers all future security patching to the project and removes the vendored copy from advisory scanners that read manifests.

Prove: for a finding, show that untrusted input reaches the library behavior (a known-vulnerable function, an unsafe default, a network or exec side effect) through the product's own call path. A known CVE in an unreachable function, an unpinned version, or a quiet maintainer is a hardening note.

Grade: as the reachable effect. Maintenance and pinning observations carry no severity.

## Cryptographic-composition attack classes (subagent_type: `general`)
Signals: nonce, iv, aes, gcm, cbc, ctr, hmac, hkdf, mac, encrypt, decrypt, cipher, digest

**Cryptographic misuse beyond patterns**
Each call looks correct but the composition is not. Applicability check: the target encrypts, signs, MACs, hashes secrets, derives keys, or generates security tokens itself. Skip when it only calls a high-level, well-reviewed API (for example a TLS library or an identity provider SDK) with default settings, and review that configuration under spec compliance instead.

Look for:
- nonce or IV reuse: counters reset on restart, nonces derived from timestamps or record IDs, random 96-bit nonces under one key past safe message counts, and the same key shared across services; AES-GCM-SIV (RFC 8452) is the nonce-misuse-resistant option;
- composition: MAC-then-encrypt or encrypt-and-MAC instead of an AEAD (RFC 5116) or encrypt-then-MAC (RFC 7366 describes it for TLS);
- comparison: secrets, MACs, and tokens compared with ordinary equality instead of a constant-time function (Python `hmac.compare_digest`, Node `crypto.timingSafeEqual`, Go `crypto/subtle.ConstantTimeCompare`, which returns at once on a length mismatch);
- key derivation: one key used for several purposes, and keys derived by plain hashing instead of HKDF (RFC 5869).

Prove: a local test that shows the concrete consequence: two ciphertexts under one key and nonce, or a forged MAC accepted. A timing difference measured locally is weak evidence; use `needs_validation` for timing claims that need a real network.

Grade: by what an attacker gains: forged tokens or decrypted data grade high or critical; a misuse with no reachable attacker input is a hardening note.

## Universal moves (apply across the above)

- Build the pair table first: every place one component parses or decides and another acts, with the input owner, both components, and their versions.
- For each pair or protocol, find the reference (the other parser, the RFC section, the written invariant) before reading for bugs.
- Walk every error, retry, timeout, and fallback path of each security decision and write down what it returns.
- Pin versions before judging behavior: record the runtime and library versions in the check, because the same call can be safe in one release and unsafe in another.

## Validation rules (apply before reporting ANY finding here)

1. Name the reference used (component, RFC section, invariant, or pinned version) and quote it.
2. Name the lower-trust principal, the enforcing component, the acting component or step, and the security decision that differs.
3. Reproduce locally with the real parsing, protocol, state-transition, or crypto code and dummy data. A differential needs the same input through both sides; a race needs a deterministic interleaving.
4. Grade by the control bypassed and the demonstrated effect, never by the novelty of the technique. An error path that an attacker can trigger raises likelihood; one that only an operator can cause lowers it.
5. Use `needs_validation` when the decisive component or behavior (a deployed proxy, a provider, a library build, production concurrency) is not locally observable. Name it and the owner-observed check.
6. Deviations without a reachable consequence, unpinned or quiet dependencies, and unreachable CVEs are hardening notes, not findings.
