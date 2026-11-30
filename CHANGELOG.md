# Changelog

## Unreleased

### Added

- Add optional named signing authorities for generated SAML metadata. Any
  number of SAML frontends and backends can reference the same publisher key,
  or deployments can use separate keys for each trust domain. Metadata remains
  unsigned when no signer is selected, preserving existing configurations.
  Protocol signing and encryption keys remain per entity. Signer references,
  files, and key/certificate matches are validated at startup; consumers must
  receive and pin the publisher certificate out of band. See the
  [configuration guide](docs/src/configuration.md#saml-metadata-signing-authorities).

## 0.6.0 [2026-11-27]

### Added

- Require an explicit `op_entity_id` for every Sweden Connect backend.
  Operators can select the Sandbox Reference OP or SverigeID using the same RP
  registration.

- Add an opt-in Sweden Connect profile to the federation RP and OP. OIDC and
  SAML services receive the original authentication time. Tunnelbana releases
  certified SverigeID LoA4 as Swedish LoA3. A request that requires LoA4 fails.
  Lower assurance levels keep their verified value. The profile supports Swedish identity claims,
  signature approval, signed and encrypted responses, and shared Redis state
  across replicas. See the [configuration and local release gate](docs/src/sverigeid.md).

- **Optional saved-login reuse:** add `MicroService::try_authenticate`, the
  Python `try_authenticate(context, data)` hook, read-only request cookies and
  append-only response cookies. No session plugin is enabled or supplied by
  default. Plugins own session verification, storage, expiry and logout.
  Accepted records re-enter the complete response pipeline under the current
  requester. Cookie output is validated and sent on error responses too.

- **Session policy:** add fail-closed `Backend::restore_authn_context` acceptance.
  The SAML backend binds reuse to the selected issuer and restores trusted
  provider metadata; linked-account step-up and nonempty target authentication
  context requirements decline reuse. OIDC/federation backends retain the
  default refusal. Discovery issuer allowlists are also enforced on the
  response path. Forced authentication skips
  session hooks, and stale constraints from abandoned SAML flows do not decide
  reuse for a new request.

- **Shared OIDC replay storage for embedders:** add
  `OidcFrontend::build_with_token_use_store` for injecting an atomic shared
  `TokenUseStore` for authorization codes, rotated refresh tokens and
  `private_key_jwt` assertions. The standard binary and existing `build` API
  retain process-local storage. This does not change federation, DPoP or SAML
  replay stores and adds no TOML storage setting.

- Add Matrix contact information and documentation for upgrading, session reuse,
  shared replay storage and the Pythonize compatibility patch. See
  [Upgrading from 0.5.1](docs/src/upgrading.md) before deploying these changes.

### Fixed

- **SAML frontend: refuse non-POST ACS bindings.** Responses (and error
  responses) are always delivered by HTTP-POST to the ACS URL, but gamlastan
  0.11 resolves the ACS binding the way pysaml2 does, so it can be
  HTTP-Artifact or HTTP-Redirect (with no `ProtocolBinding` it is the first
  registration of the URL in metadata order). Such requests are now refused
  with a bad-request error instead of POSTing an assertion to an endpoint that
  expects an artifact or redirect. A location that is also registered under
  HTTP-POST is still accepted when the request names neither a
  `ProtocolBinding` nor an `AssertionConsumerServiceIndex`; an explicitly
  requested non-POST binding, or an index selecting a non-POST endpoint, is
  always refused. Under `allow_unknown_sps` the ACS URL is unauthenticated, so
  only the requester's own `ProtocolBinding` is checked there. The default-ACS
  and `AssertionConsumerServiceIndex` paths already returned the registered
  binding under gamlastan 0.8, so the hole exists in released versions up to
  0.5.1, not only after the 0.11 bump.

- **SAML frontend: signature placement.** The frontend inserted `ds:Signature`
  as the first child of the Response and of the Assertion, before
  `saml:Issuer`. SAML Core orders it after the Issuer. Responses are now signed
  through gamlastan's `sign_response_xml_with`, which anchors the signature
  after the Issuer by namespace and ID, and takes the signature method from the
  signer instead of a hard-coded `rsa-sha256` template. SPs that
  schema-validate responses could reject the old order. Asking to sign the
  assertion when the response carries none is now an error rather than
  silently skipped.

- **Authentication freshness:** preserve upstream SAML `AuthnInstant` and
  validated OIDC `auth_time` through the internal model and downstream issuance.
  Reject invalid upstream OIDC timestamps. Both OIDC frontends validate
  `max_age` and conservatively force fresh authentication whenever it is present;
  combining it with `prompt=none` returns `login_required`. SAML responses now
  identify the upstream authenticating authority.

- **Python boundary:** preserve JSON numbers with Pythonize's arbitrary-precision
  support. Upgrade PyO3, its FFI and build configuration to 0.30.1; vendor the
  released Pythonize 0.29 source with only its PyO3 dependency requirements
  adjusted. Retain its conversion source, tests and MIT license.

### Changed

- Use the crates.io releases of Grindvakt 0.13.0 and jose-rs 0.13.0 for OIDC
  and federation. Cargo, Docker, and CI build from the same lockfile.

- **Default attribute map:** sync the bundled map with SWAMID's Shibboleth
  attribute names, adding subject/pairwise identifiers, assurance certification,
  eduPerson, norEdu, SCHAC and directory attributes. Use `subject-id` instead of
  `eduPersonPrincipalName` for `user_id_from_attrs` and the OpenID `sub` mapping.
  Replacing an existing map can change composed identifiers and attribute release. Review account-linking
  and release policy before adopting it; custom maps are not rewritten.

- **Dependencies and build:** update Grindvakt/jose-rs to 0.11.0, Gamlastan/MDQ
  to 0.11.0, Bergshamra to 0.12.0, Uppsala to 0.12.1, Kryptering to 0.7.1,
  Actix Web to 4.19.0, rustls to 0.23.46 and TOML to 1.2.1. Move workspace
  hashes/KDFs to SHA-2/MD5 0.11 and HKDF 0.13, retaining existing hexadecimal
  identifier output. Outbound HTTP adapters now retain response headers for
  the updated protocol library. Rust 1.89 is the minimum supported version;
  Tera 1 templates and CPython 3.13 embedding remain supported.

### Removed

- Removed `eduPersonTargetedID` from the bundled attribute map.

- **Dependency security:** remove the affected RSA and crypto-bigint releases
  (RUSTSEC-2023-0071 and RUSTSEC-2026-0387). The h2 0.3 advisory
  RUSTSEC-2026-0258 remains blocked by Actix's constraint; no advisory exception
  or HTTP/2 removal is added. Record compatibility decisions and verification
  in the [dependency ecosystem notes](docs/ecosystem.md).

## 0.5.1 [2026-09-29]

### Fixed

- JOSE now rejects RSA-PSS-specific
  PKCS#8/SPKI key imports that would lose algorithm restrictions during JWK
  conversion; ordinary RSA keys remain supported.

### Changed

- **Dependencies:** update Grindvakt to 0.8.2, Gamlastan and Gamlastan MDQ
  to 0.9.1, jose-rs to 0.7.1, and Kryptering to 0.6.0. The resolved XML
  security stack uses Bergshamra 0.9.2.

- Update compatible workspace dependencies and migrate to Reqwest 0.13.5,
  TOML 1.1.6, Base64 0.23.1, rcgen 0.14.10, and nix 0.31.3. Adapt TLS test
  fixtures to rcgen's renamed signing-key field. Reqwest now uses platform
  certificate verification and the system trust store for outbound HTTPS;
  container deployments need their CA certificates installed there.

- Keep Rust 1.88 support, the existing Tera 1 template language, and the
  RustCrypto generations required by the signing libraries. See the
  [dependency security notes](docs/dependency-security.md) for the two
  remaining upstream advisories.

## 0.5.0 [2026-09-24]

### Added

- **OIDC PQC signatures:** enable jose-rs 0.7.0's ML-DSA and composite ML-DSA
  support in standard builds. Both OP frontends can issue PQC-signed ID tokens
  in code flow; both RP backends can pin and verify these algorithms. AKP JWK
  signing keys require an explicit `signing_algorithm`. Existing keys and the
  default upstream `RS256` policy remain unchanged. Document configuration and
  Grindvakt's restriction on response types requiring PQC `c_hash`/`at_hash`.

- **Optional inbound TLS (ADR 0057):** configure `[tls]` with PEM `cert_path`
  and `key_path` to serve HTTPS on `TUNNELBANA_BIND`. Unix SIGHUP atomically
  reloads the pair for new full handshakes, retaining the previous certificate
  on failure and preserving established connections. Omitting TLS keeps HTTP;
  invalid startup material fails closed. The container health URL is selectable
  through `TUNNELBANA_HEALTHCHECK_URL` for direct-TLS deployments.

- **eduID MFA step-up (ADR 0056):** add the native `stepup` micro-service,
  consuming the optional Python SCIM adapter's linked-account decoration. It
  sends a signed, subject-bound exact-LoA SAML request; reuses the hardened
  SAML backend for metadata, signature, audience, time, correlation and replay
  validation; verifies the linked issuer and identifier; merges assurance
  values from the same authenticated assertion; and resumes the original
  response chain. The core now supports
  response-path interruption/resumption. Trusted requester/provider entity
  categories and assurance certifications support eduID's LoA policy mappings.
  `behavior = "eduid"` reproduces the pinned eduID policy/output semantics;
  the default `hardened` mode retains fail-closed Tunnelbana behavior. Initial
  provider policy now overrides the ordinary backend's ACCR after trusted
  metadata resolution, synthesized fallback policy cannot elevate a weaker
  sibling ACCR, malformed linked accounts fail closed, discovery policy state
  is bounded at startup, and resumed flows restore their original backend.
  Configure services in `ScimAttributes`, `stepup`, `accr` order.

- **eduID SCIM response attributes (ADR 0055):** add the bundled
  `ScimAttributes` Python adapter, an opt-in detached attribute-map constructor
  argument, and trusted SAML IdP scope publication for SCIM data-owner
  selection. The adapter enriches profiles and group entitlements and publishes
  linked MFA accounts as JSON for the separately configured native step-up
  service; the adapter itself adds no routing or endpoints. Provider scopes are read-only to Python and
  become available only after successful SAML response validation. An
  explicitly configured adapter imports its eduID database classes during
  startup and fails fast when the optional dependency is unavailable.

### Fixed

- Updated `cryptoki` to 0.12.1 to address RUSTSEC-2026-0286 in the optional
  PKCS#11 backend.

### Changed

- **Grindvakt 0.8.1 (ADR 0058):** migrate OIDC and federation frontends/backends
  to the new protocol APIs, explicitly retain per-frontend in-memory token replay
  stores, and preserve ordered query/form parameters so duplicate protocol
  fields are rejected before parsing or federation resolution. Authorization
  errors honor the validated query/fragment response mode. Upstream ID-token
  verification now pins `id_token_signed_response_alg` (default `RS256`) and
  accepts only the RP's own audience; deployments using another signing
  algorithm must configure it explicitly. Reject unsupported crypto algorithms
  such as `ES256K` at startup, alongside HMAC policies. Federation RP metadata publishes
  that algorithm, and JWKS/UserInfo requests carry the issuer context required
  by Grindvakt's endpoint validation. Both OP frontends use caller-managed
  subject resolvers, preserving existing public/pairwise subjects and the
  federation registration default of `pairwise`. Login state binds the validated
  client registration to issuance; changes require a fresh authorization.
  All pre-upgrade OIDC logins without a binding must restart once. Deployment
  and rollback require a coordinated cutover without mixed old/new workers
  sharing login cookies. Error redirects revalidate the current registration;
  removed clients and revoked redirects receive local errors. Standard claims follow the granted
  scopes, and UserInfo requires an end-user `openid` grant. Custom HTTP adapters must populate
  `HttpRequestData.query_pairs` / `form_pairs` for OIDC endpoints.

- **Dependencies:** align the workspace `kryptering` requirement with 0.5.0
  and update `gamlastan` and `gamlastan-mdq` to 0.9.0, bringing the transitive
  Bergshamra XML security crates to 0.9.1.

- **Security dependencies:** require rustls 0.23.45 (RUSTSEC-2026-0285),
  update `actix-web` to 4.15.0, `actix-http` to 3.13.6, and the yanked
  `chacha20` 0.10.1 to 0.10.2.
  The `h2` 0.3 advisory remains blocked by Actix's dependency constraint;
  the RSA timing advisory still has no patched release. See
  [dependency security notes](docs/dependency-security.md) for the constraints.

### Removed

- Replaced the unmaintained `rustls-pemfile` wrapper with the maintained
  `rustls-pki-types` PEM API re-exported by rustls. Preserve full-chain parsing,
  exactly-one-key validation, sanitized errors, and TLS reload behavior.

## 0.4.0 [2026-09-01]

### Added

- **OIDC authenticating authority:** the `oidc` and `oidc_federation` frontends
  can release the validated upstream IdP/OP issuer as an array-valued
  `authenticating_authority` claim.
  The reserved attribute-map entry controls whether it is released and under
  which OpenID claim name; ordinary attributes cannot spoof its value. The
  configured name is advertised in discovery and survives code and refresh
  exchanges unchanged. Mappings to provider-owned ID-token claims are rejected
  at startup rather than accepted and silently omitted during issuance.

- **`disco_to_target_issuer` micro-service (ADR 0053):** port of SATOSA's
  `DiscoToTargetIssuer`. The service snapshots the in-flight request into the
  encrypted state cookie, owns the discovery-return endpoint (exact paths that
  deliberately shadow the default SAML2 backend's `disco_srv` return route),
  and on `?entityID=…` restores the flow, decorates `KEY_TARGET_ENTITYID`, and
  resumes the request pipeline so `custom_routing` issuer rules can re-pick
  the backend - one discovery page routing between differently configured
  backends (the iam-proxy-italia SPID-vs-CIE shape). The snapshot is
  consume-once: replayed or forged discovery returns fail cleanly, and
  unmatched issuers fail closed - the config requires either an
  `allowed_issuers` allowlist (**requester-scoped**: a map from requester to
  its issuer set with the usual exact/`""`/`"default"` levels, checked
  against the resumed flow's requester before the resume, so a requester
  without an issuer rule cannot reach a globally listed issuer through
  fallback routing) or an explicit `allow_any_issuer = true`. A 2 KB
  snapshot cap fails oversized flows with a protocol error before the
  discovery redirect (review findings on #26).

### Fixed

- **Micro-service state namespaces are kind-prefixed** (review finding on
  #26): `disco_to_target_issuer` and `accr` store their per-flow state under
  `disco_to_target_issuer:{name}` / `accr:{name}` instead of the bare
  instance name. Config only deduplicates names within the micro-service
  list and the router deliberately supports reusing a name across plugin
  kinds, so a micro-service named like a frontend (e.g. `OIDC`) previously
  shared that frontend's state namespace - and the consume-once
  `clear_namespace` on the discovery return (or the ACCR response leg)
  deleted the frontend's own flow data, breaking final response rendering.
  Only transient in-flight state is affected by the rename; flows crossing
  the deploy restart their discovery/ACCR hop.

- **Seal failures now fail the request:** a response whose state cookie
  cannot be sealed (e.g. over the 4 KB limit) is replaced by an explicit
  error with a state-clearing cookie, instead of being sent without a
  `Set-Cookie` header and stranding the multi-step flow it belongs to
  (review finding on #26).

### Changed

- **Dependencies:** update `grindvakt` to 0.7.2 for typed OP-asserted claims.

- **State cookie compression (ADR 0054) - BREAKING:** the sealed state
  envelope is deflate-compressed before JWE encryption (typically 40-60%
  smaller), roughly doubling the effective headroom under the 4 KB browser
  cookie cap. Compression is inside the seal, not the JWE `zip` header
  (which grindvakt rejects); AEAD authentication runs before inflation, a
  64 KB inflation cap adds defense in depth, and an envelope past that cap
  now fails at seal time with an explicit error instead of producing a
  cookie the next unseal would silently drop. **Upgrade impact:** state
  cookies sealed by pre-0.4.0 releases do not survive this change - after
  deploying 0.4.0, every user with an in-flight session sealed by an older
  release gets an empty (unauthenticated) state due to the deflate format
  change and has to log in again. Plan the rollout accordingly (the state
  cookie only spans an in-flight login/discovery flow, so the practical
  blast radius is flows crossing the deploy).

- **Flow-resuming micro-service endpoints (API break):**
  `MicroService::handle_endpoint` now returns `MicroServiceAction`
  (`Respond(Response)` or `ResumeRequest { request }`) instead of a bare
  `Response`. On resume the proxy runs the request-path micro-services after
  the resuming one and dispatches to a backend under the normal precedence.
  No in-tree service overrode the old signature; out-of-tree implementations
  must wrap their response in `MicroServiceAction::Respond`.

## 0.3.1 [2026-08-24]

### Fixed

- **OIDC prompt handling:** update to grindvakt 0.7.1 and propagate
  `prompt=login` / `prompt=none` from the OIDC and federation OP frontends
  through the backend pipeline as forced/passive authentication. A passive
  request that cannot be completed without user interaction returns
  `login_required` to the validated redirect URI with the original state
  instead of entering interactive IdP discovery, fixing #23.

## 0.3.0 [2026-08-20]

### Added

- **Embedded Python micro-services:** add trusted, synchronous CPython 3.13
  micro-services through the isolated `tunnelbana-python` crate (ADR 0052).
  Configured class instances are reused, receive a strict complete
  `InternalData` dictionary and restricted context snapshot, and may atomically
  update only returned data, `target_backend`, and decorations. Calls run on
  Tokio's blocking pool behind a global semaphore and total deadline; timed-out
  calls retain their permits until they actually exit. Coroutine methods,
  awaitable results, automatic discovery, Python endpoints, and runtime pip
  installation are unsupported. Build and runtime images now include the
  matching dynamically linked CPython packages.

- **Embedded Python virtual environments:** new optional `python.venv` key
  pointing at a venv directory (absolute or relative to `proxy.toml`). The
  embedded interpreter adopts it exactly like a venv-launched Python via
  `PyConfig.executable`: `pyvenv.cfg` is honored, `sys.prefix` moves into the
  venv, and its site-packages (including `.pth` files) is processed, while
  interpreter environment variables stay ignored. Create the venv with
  `uv venv --python 3.13` (or `python3.13 -m venv`) at image build time; a
  missing directory, `pyvenv.cfg`, or `bin/python` fails startup.

- **Compatibility escape hatch:** `custom_logging` accepts
  `allow_insecure_log_target = true` to restore SATOSA-style behavior
  (follow symlinks, allow FIFO/stdout-linked targets) for container logging
  setups; the hardened regular-file + `O_NOFOLLOW` behavior stays the
  default (ADR 0036).

- **Architecture record:** ADR 0033 is the authoritative record for the 0.3.0
  fail-closed security boundaries. Earlier ADR files remain unchanged as
  historical records, and the ADR index marks their conflicting portions as
  superseded.

### Fixed

- **Embedded Python hardening (differential review F1-F3):** the interpreter
  starts with CPython's isolated configuration (`PYTHONPATH`/`PYTHONHOME`
  ignored, user site excluded, bytecode caches disabled, signal handlers left
  to the host); reserved first-writer-wins decorations (`target_entity_id`,
  `target_authn_context_class_ref`, `target_accr_comparison`) can no longer be
  changed or removed by Python once set by an earlier pipeline component; and
  the proxy now follows an `error_redirect` decoration only when it is an
  absolute http(s) URL without control characters, falling back to the normal
  protocol error otherwise (note: a relative `on_error` URL in
  `primary_identifier` config is now ignored at error time - use an absolute
  URL). Runtime initialization is also serialized so concurrent initializers
  cannot race the single-module-path guard.

- **Embedded Python review fixes (PR #21):** the configured `class` must be a
  Python class (`inspect.isclass`), so factory functions and other callables
  fail startup as documented; and a `target_backend` returned by Python is
  validated against the configured backend names before commit on both the
  request and response paths instead of failing later or being silently
  retained.

- **Security:** a follow-up audit pass hardened configuration loading, error
  handling, and the outbound HTTP client (ADR 0037). `${ENV}` interpolation
  now fails configuration loading with an error naming the unset variable
  instead of silently substituting the empty string; TOML parse errors keep
  line/column but no longer echo the post-interpolation source snippet, which
  could contain plaintext secrets; `cookie_same_site` is validated against
  `None`/`Lax`/`Strict` (case-insensitive) at startup; a state-cookie seal
  failure is logged instead of silently dropped; unhandled request errors
  return a generic `request failed` body while details stay in the server
  log; TTL-cache expiry arithmetic saturates instead of overflowing; a state
  cookie with an `iat` more than 60 seconds in the future is rejected rather
  than clamped to age zero; and the outbound reqwest client never follows
  redirects, so a 307/308 cannot re-send token-endpoint form bodies
  (`client_secret`, authorization code) cross-origin. The same pass also made
  `hasher` reject an empty per-requester salt (ADR 0034) and `custom_logging`
  open audit logs with `O_NOFOLLOW` (ADR 0036). The `pairwiseid`
  micro-service gained an opt-in injective HMAC framing
  (`framing = "v1"`, ADR 0035); the default `legacy` framing is unchanged,
  so existing pairwise identifiers are unaffected unless `v1` is explicitly
  enabled — enabling it changes all derived values and requires migrating
  stored account links first.

- **Security (protocol plugins):** OIDC and federation frontends now derive
  per-instance token-sealing keys (ADR 0038) — **upgrade note:** all
  authorization codes, access/refresh tokens, and DPoP nonces minted before
  the upgrade are invalidated (in-flight logins restart), and
  `previous_state_encryption_keys` does not bridge pre-upgrade tokens;
  renaming a frontend instance also invalidates its outstanding tokens.
  State cookies are unaffected. DPoP `proof_max_age_secs` must be positive
  and overlong `jti`s are rejected (ADR 0039); inline `clients` entries
  reject unknown fields like `clients_file` already did (ADR 0040); the OIDC
  backend fails closed on a missing stored nonce, requires an explicit
  `issuer` with static endpoints, and requires https upstream URLs except
  loopback (ADR 0041); the federation frontend negative-caches failed RP
  resolutions and the federation backend requires https on resolved OP
  endpoints (ADR 0042). Both OIDC frontends accept
  `client_assertion_max_age` to widen grindvakt's 300-second bound on
  `private_key_jwt` assertion age for clients that cannot mint fresh
  assertions per token request.

- **Security (SAML):** `passthrough_unmapped_attributes` can no longer merge
  into or fabricate mapped internal attributes (case-insensitive known
  check, ADR 0047); the SAML backend rejects unknown `security` values
  (ADR 0050), and adds a secure interoperable `production` preset for step-up
  (ADR 0056); attacker-controlled entity IDs are escaped in
  logs and no longer reflected in 403 bodies (ADR 0051); `ForceAuthn` /
  `IsPassive` are propagated upstream (`prompt=login`/`prompt=none` for the
  OIDC backend) or rejected when the backend cannot honor them (ADR 0049).
  MDQ-mode issuer scoping of composed/transient subject identifiers is
  available as an opt-in (`scope_subject_id_by_issuer = true`, ADR 0048);
  the default keeps SATOSA-compatible unscoped composed identifiers, so
  existing account links are unaffected unless the option is enabled.

- **Security (follow-up to the audit pass):** two denial-of-service defects
  found while reviewing the changes above were fixed. `custom_logging` now
  opens audit logs with `O_NONBLOCK` alongside `O_NOFOLLOW` and clears the
  flag once the target is confirmed to be a regular file: without it, opening
  a planted FIFO blocked until a reader appeared, so the regular-file check
  ADR 0036 relies on never ran and the open hung the proxy at boot, or parked
  one tokio worker per authentication response until the proxy stopped
  serving. The federation frontend's negative-resolution cache is now bounded
  - insertion uses `put_if_absent` (which carries the amortized sweep of
  expired entries) and a `client_id` over 512 bytes is not stored - because
  its keys come from an unauthenticated endpoint. Relatedly, `TtlCache::put`
  and `put_with_ttl` now perform the same amortized sweep as `put_if_absent`;
  previously only `put_if_absent` pruned, so any cache filled via `put` from
  request-derived keys retained one entry per key ever seen (TTL expiry only
  hides a value from `get`, it never reclaims the entry). See ADR 0036 and
  ADR 0042, whose security-boundaries tables were corrected accordingly.

- **Protocol trust binding:** POST AuthnRequest signatures must cover the exact
  parsed request and SAML IdP configurations must sign the response, assertion,
  or both. Federation request objects require matching issuer, audience,
  client id, issued-at and expiry claims and cannot conflict with outer
  parameters. Federation metadata caches cannot outlive the trust anchor's
  signed expiry, and OIDC UserInfo subjects must match the ID Token subject.

- **ACCR assurance validation:** when an SP requests an AuthnContextClassRef,
  missing or unrequested IdP responses now fail closed instead of being
  replaced with the strongest value requested by the SP. Controlled
  eduID-compatible deployments can opt into `allow_stronger_accr_fallback`; it
  only normalizes a stronger assertion down and never promotes a weaker one.

### Changed

- **Dependencies:** grindvakt 0.7.0 and jose-rs 0.7.0, which carry the
  protocol-layer fixes from the same audit (private_key_jwt assertions
  require `exp` and single-use `jti`; id_token verification requires
  `exp`/`iat`; authorization-request scope is checked against the client's
  registered scope; token-endpoint auth is pinned to the registered method;
  discovery requires https and an issuer match; JWTs pinning an unknown
  `kid` and JWEs carrying `zip`/empty `crit` are rejected). See their
  changelogs and ADRs for behavior-breaking details.

- **Repository-wide security hardening:** state cookies now retain their
  original issue time across resealing; every rotation key must satisfy the
  32-byte strength floor; outbound HTTP has configurable connect/read/total
  deadlines and an 8 MiB default streamed-body cap; deployment keys are
  runtime-only mounts; and the Pages workflow verifies mdBook's SHA-256 while
  keeping publish credentials out of the build job.

- **Release-policy hardening:** attribute filtering is fail-closed unless
  `passthrough_unmatched` is explicitly enabled; primary identifiers use
  versioned, component-counted, length-prefixed framing; issuer routing is
  scoped to authorized requesters and rejects duplicate policy pairs; hash
  processors require a non-empty salt; audit logs are created
  owner-only on Unix; and public OAuth/SAML errors no longer disclose internal details.
  These configuration and identifier-format changes require an operator review
  when upgrading from 0.2.x.

- **Dependency-audit status:** `cargo audit --deny warnings` still reports
  RUSTSEC-2023-0071 for transitive `rsa` 0.9.10, for which RustSec has no fixed
  release. RSA-1.5 XML key transport remains rejected, but that does not resolve
  the crate-wide timing advisory: SAML RSA-OAEP private-key decryption is
  network-reachable when encrypted assertions are enabled. Deployments that
  cannot accept this residual risk must not enable SAML assertion decryption;
  remove this exception when the ecosystem publishes a compatible fix.

- **SAML / JOSE dependency refresh:** upgraded `gamlastan` and
  `gamlastan-mdq` to 0.8.0 and `jose-rs` to 0.6.0. The SAML frontend now passes
  cryptographic AuthnRequest-signature proof into gamlastan's hardened IdP
  validator, while the backend keeps an assertion replay cache for its full
  process lifetime as required by gamlastan 0.8. The development-only
  `allow_unknown_sps` mode retains its explicitly insecure, request-carried
  ACS behavior, but it can no longer be combined with
  `want_authn_requests_signed`: without registered SP metadata keys that policy
  now fails configuration instead of being silently bypassed.

### Removed

- **Protocol-library releases:** upgraded to released `grindvakt` 0.6.2 and
  `jose-rs` 0.6.0 from crates.io, removing the temporary sibling-worktree
  patch used during integration.

## 0.2.0 [2026-07-07]

### Added

- **Legacy identifier compatibility:** added guarded PySAML2 MD5 compatibility
  for migrations from SATOSA / PySAML2 deployments. The new `legacy_eptid`
  response micro-service can emit PySAML2-compatible MD5
  `eduPersonTargetedID` values and, when explicitly requested, set the SAML
  subject id for SPs that historically stored that value as their persistent
  NameID. MD5 remains opt-in only: `allow_legacy_md5 = true` is required, and
  `requesters` can scope the legacy value to known SP entity IDs. The
  `hasher` and `attribute_processor` services also require the same guard
  before accepting `md5`.

- **Pairwise identifiers:** documented the preferred non-legacy path for new
  SPs: `pairwiseid` derives a per-SP `pairwise-id` with
  `HMAC-SHA256(pairwise_salt, "{requester}-{subject-id}")@scope`, and `nameid`
  consumes the hash part for persistent SAML NameIDs. This avoids cross-SP
  correlation while keeping legacy MD5 support isolated to migration flows.

- **Docs:** added the "Legacy identifier compatibility" chapter and expanded
  the built-in plugin and micro-service reference with PySAML2 compatibility,
  `legacy_eptid`, guarded MD5 usage, `eduPersonTargetedID` wire shape,
  pairwise identifier behavior, NameID selection, and scoping semantics.
  Added ADR 0032 for the legacy identifier compatibility decision.

### Fixed

- **Uppsala 0.9.0 hardening:** the XML parser now fuses after direct pull-parser
  errors, validates computed XSLT element/attribute names as QNames, rejects
  trailing XPath tokens and depth-bypassing flat operator chains, indexes XSD
  identity constraints to avoid quadratic duplicate/keyref scans, rejects
  duplicate top-level `xs:group` / `xs:attributeGroup` definitions, exposes
  opt-in XSLT result-tree/output byte caps, normalizes retained XML declaration
  encodings from `parse_bytes()` to UTF-8, and includes the 0.8 reserved
  `xml`/`xmlns` namespace-binding rejection.

- **Bergshamra 0.7.0 hardening:** XML Encryption PBKDF2 iteration counts are
  capped before key derivation, malformed RSA `KeyValue` CryptoBinary values
  return errors instead of panicking, XML-DSig verification requires local
  Reference digest coverage by default, unsafe local Reference URI fallback
  values are rejected, detached reference debug output is redacted, raw inline
  `KeyValue` / `DEREncodedKeyValue` keys are rejected when trust anchors are
  configured, and duplicate XML ID values fail closed instead of overwriting
  earlier entries.

- **Gamlastan 0.7.0 SAML hardening:** ACS, MDQ, Sweden Connect, SPID and
  example flows now bind verified XML-DSig reference IDs to the exact SAML
  Response or Assertion being consumed. Solicited response processors require
  present and matching `InResponseTo` values and reject dangling `InResponseTo`
  on otherwise unsolicited flows. Trusted-SP metadata boundaries are enforced
  before issuing assertions or accepting dynamic entities. Metadata key
  extraction fails closed for malformed trust-anchor fragments and X.509
  lookalikes. Attribute release matches trusted SAML `Name` values, not
  SP-supplied `FriendlyName`, unless PySAML2 compatibility is explicitly
  enabled. Direct assertion-signature policies now require the consumed
  Assertion's own verified signature; a verified Response signature no longer
  satisfies `WantAssertionsSigned` / `require_signed_assertions`.

- **SAML backend signature validation:** the ACS path now collects all verified
  XML signature references with `verify_all_enveloped`, adds detached
  Redirect-binding proof for the Response ID, and verifies decrypted assertion
  signatures after decryption. This preserves valid double-signed responses
  while preventing signature markup or a signature over a different object from
  satisfying gamlastan's 0.7 validation checks.

- **OpenID / federation hardening:** bumped `grindvakt` to 0.6.0. Public
  authorization-code clients must use PKCE S256, authorization-code and refresh
  token use is protected by a `TokenUseStore`, token-use store errors are
  hidden from OAuth clients, and OpenID Federation resolve-response trust
  chains are validated end to end, including statement claims, timestamps,
  issuer/subject linkage, trust-anchor self-signature, and superior-key
  signatures.

- **Lockfile security update:** bumped `crossbeam-epoch` 0.9.18 to 0.9.20,
  clearing RUSTSEC-2026-0204 from the `tera` / `globwalk` / `ignore`
  dependency chain.

### Changed

- **Security / SAML dependency stack:** bumped `gamlastan` and `gamlastan-mdq`
  from 0.5.x to 0.7.x, which brings in `bergshamra` 0.7.0 and `uppsala`
  0.9.0. This is the main security update in this release.

- **Audit note:** `cargo audit --deny warnings` still reports RUSTSEC-2023-0071
  for `rsa` 0.9.10. RustSec lists no fixed upgrade at release time; the crate is
  pulled in through the XML/OIDC crypto stack (`bergshamra`, `grindvakt`,
  `jose-rs`, and `kryptering`).

- **SAML frontend compatibility:** `eduPersonTargetedID` is emitted as a
  NameID-valued SAML attribute when the attribute map identifies it by
  `eduPersonTargetedID` or OID `urn:oid:1.3.6.1.4.1.5923.1.1.1.10`. The value
  uses persistent NameID format with `NameQualifier` set to the proxy IdP
  entity ID and `SPNameQualifier` set to the requester SP entity ID. Transient
  NameIDs remain fresh opaque values per response, matching SATOSA-style
  pass-through deployments that rely on attributes rather than durable
  transient subjects.

## 0.1.0 [2026-06-25]

### Added

- **Landing page:** the binary now serves a static page at `/` (logo, tagline,
  and project link) plus the logo at `/assets/tunnelbana.png`. A new top-level
  config key `index_html` lets an operator point at their own HTML file to
  replace the page; absent it, the built-in default is served. The file is read
  once at boot (resolved relative to the config file, or absolute) and served
  verbatim as `text/html`; a configured-but-unreadable path aborts startup
  (fail-fast). See [ADR 0031](docs/adr/0031-custom-index-page.md) and the
  "[The index page](docs/src/configuration.md)" section.

- **Micro-services:** ported eduID's four SATOSA `scimapi` services
  ([ADR 0030](docs/adr/0030-eduid-scimapi-microservices.md)):
  `pairwiseid` (per-SP `pairwise-id` via `HMAC-SHA256(salt, "{requester}-{subject-id}")@scope`),
  `static_attributes_for_virtual_idp` (replace/append static attributes by
  `(requester, virtual_idp)`), `nameid` (SAML subject value from
  `pairwise-id`/`mail` per requested NameID format), and `accr`
  (AuthnContextClassRef / LoA negotiation). `accr` adds request/response
  plumbing: the SAML frontend now publishes the SP's requested ACCR (and the
  resolved NameID format) for micro-services, and the SAML backend forwards a
  chosen `RequestedAuthnContext` into the outgoing AuthnRequest via new
  decorations (`KEY_REQUESTED_ACCR`, `KEY_TARGET_AUTHN_CONTEXT_CLASS_REF`, …).
  The attribute map gains literal `subject-id` / `pairwise-id` internal names.

- **Docs:** the book gained two end-to-end tutorial chapters - *SAML and OIDC
  over a SWAMID SP backend* (SAML2 IdP + OIDC OP frontends over a SWAMID
  MDQ/SeamlessAccess SP backend, including the `email_verified` / Vaultwarden
  case) and *SAML IdP over an OpenID Federation RP backend* (discovery via
  upptackt) - plus a new *Attributes and transforms* chapter documenting the
  internal-name pivot, the attribute map, subject-id composition, the
  response-path transform pipeline, and the `email_verified` OIDC-vs-SAML gap
  with a security note. The *Built-in plugin reference* was reorganized into a
  plugin catalogue grouped under Frontends / Backends / Micro-services, and
  *Micro-services* gained a "Scoping a service to specific SPs and IdPs"
  section. Wide reference tables now render full-width and readable. No code
  changes.

- The `oidc` and `oidc_federation` frontends accept an optional **`clients_file`**
  pointing at a JSON file (a bare array of client objects) whose clients are
  **merged** with the inline `clients`. It externalizes a large or
  machine-generated client roster while keys/TTLs stay inline. A duplicate
  `client_id` anywhere in the merged set is now a fail-fast boot error
  (previously the in-memory store silently last-won, shadowing a client's
  secret/redirect URIs - this guard applies to inline-only configs too). An
  unknown field in a file entry (e.g. a misspelled `redirect_uri`) is rejected
  rather than silently dropped, so a typo cannot produce a half-configured
  client. The path is read as-given (working-directory relative, like
  `signing_key_path`), `${ENV}` applies, and the file is read once at startup. The SAML2 frontend is
  unaffected: its SPs are already file-based via `metadata.local` + MDQ. See
  ADR 0028 and [Client roster from a file](docs/src/built-in-plugins.md).

- All three frontends (`oidc`, `oidc_federation`, `saml2`) accept an optional
  **`backend = "<name>"`** config key that pins every flow from that frontend to
  a named backend, for deployments running more than one `[[backend]]`. The pin
  reuses the existing selection precedence - **frontend pin → `custom_routing` /
  `idp_hinting` → default backend (the first one listed)** - so a pinned frontend
  deterministically overrides backend selections from routing micro-services;
  leave it unset to let those services choose. An unknown name fails the flow at runtime
  (`UnknownModule`), the same surface as a stray `custom_routing` rule. See
  ADR 0027 and [Backend selection](docs/src/configuration.md).

- The `oidc` and `oidc_federation` frontends now support the **`refresh_token`
  grant** (grindvakt 0.4.0, RFC 6749 §6). A client registered with
  `refresh_token` in its `grant_types` receives a refresh token from the
  authorization-code exchange, and the token endpoint accepts
  `grant_type=refresh_token` to mint a fresh access token and id_token (scope
  may be narrowed, never widened). Refresh tokens are stateless and **rotated**
  on each use; a new `refresh_token_ttl` knob (default 30 days) sets the
  sliding lifetime. `refresh_token` is advertised in `grant_types_supported`.
  As before, statelessness means tokens cannot be revoked before expiry.
  Hardening that came with the grindvakt bump: every sealed token (code,
  access, refresh) now carries a verified type tag, so one kind can no longer
  be replayed as another.

- The `oidc_federation` backend now sends an RFC 9101 **signed request
  object** (grindvakt 0.3.1 `rp::signed_request_object`, signed with the
  `private_key_jwt` client key) on every authorization request, closing the
  ADR 0024 follow-up: OPs doing OpenID Federation automatic registration
  (e.g. the Shibboleth OIDC OP plugin) authenticate the RP at the
  authorization endpoint with it and resolve the RP's trust chain on the
  fly. Plain query parameters are kept alongside for OPs that ignore the
  `request` parameter; the proxy's own federation frontend verifies it
  against the auto-registered client keys as before.

### Fixed

- Bumped `gamlastan`/`gamlastan-mdq` to 0.5.0. The SAML assertion validator's
  signature check (check 6) no longer trusts the mere presence of a
  `<ds:Signature>` element: `ValidationParams` now carries a required
  `verified_signed_ids` listing the IDs whose XML-DSig references were
  actually cryptographically verified, and a signed assertion is accepted only
  when its ID (or its enclosing Response ID) is in that list. The `saml2`
  backend feeds in the IDs it already proved in `process_acs`: the Response ID
  when the envelope verified (Response-level XML signature or Redirect-binding
  detached signature over the whole message, both of which cover every
  contained assertion), otherwise each individually verified assertion ID
  (cleartext and decrypted alike).

- Fixed response-path ordering in the proxy so response micro-services receive
  the restored requester and originating frontend context before policy runs.
  This makes requester-scoped `attribute_authorization` rules work in the real
  auth flow.

- Fixed `attribute_processor` `regex_sub` validation to reject missing or empty
  `match_pattern` and `replace_pattern` values at startup, matching the SATOSA
  contract instead of silently rewriting with an empty replacement.

### Changed

- **Dependencies:** bumped `grindvakt` 0.4 → 0.5 and `jose-rs` 0.3.1 → 0.5.0
  (shared type universe). grindvakt 0.5 encapsulates `SigningKey` (private key
  material is no longer a public field; signing goes through the `signer()` /
  `alg()` / `public_jwk()` accessors). tunnelbana does **not** enable
  grindvakt's optional `pkcs11` feature, so no HSM/`cryptoki` code is compiled.

- **Performance:** the URL router now resolves literal endpoint paths through an
  exact-match hash map instead of a linear regex scan, making `resolve` O(1) in
  the number of mounted modules. Each frontend mounts five routes, so a proxy
  fronting `N` frontends previously did up to `5N` regex matches per request
  (and a non-matching path - the scan's worst case - walked the whole list);
  this matters at federation scale (10-15k entities). `Route` gains
  `Route::exact` (literal, no regex compiled) alongside the unchanged
  `Route::new` (true regex, kept as a fallback); the `pattern` field is replaced
  by `Route::matches`. First-match precedence is preserved (including a frontend
  and backend that share a name and so both register e.g. `Saml2/metadata`).
  Verified on the `toomanyfronts/` scale rig at 10000 frontends: first/last/miss
  resolve within ~0.1 ms of each other (vs a 2.4 ms first-vs-last spread at 1000
  before), boot drops the ~5N regex compilations, and RSS fell from ~95 MB
  (1000) to ~71 MB (10000). See [ADR 0029](docs/adr/0029-router-exact-match-dispatch.md).

- The `oidc_federation` backend's discovery mode now delegates OP selection to
  an external OpenID Federation discovery service (`discovery.service`, e.g.
  an upptackt deployment): `start_auth` redirects to the service and the new
  `<name>/initiate` endpoint accepts the OpenID Connect Core §4 third-party
  initiated login return, gated on an in-flight-flow marker in the state
  cookie and the trust-anchor resolution of `iss`. In discovery mode the RP
  entity configuration now publishes `initiate_login_uri`. (ADR 0025)

### Removed

- The in-proxy OP-selection page (collection endpoint + HTML chooser) is retired but kept
  commented out in `federation_backend.rs` for reference; its
  `collection_endpoint`/`page_title`/`cache_ttl` config keys are replaced by
  `service`. (ADR 0025)
