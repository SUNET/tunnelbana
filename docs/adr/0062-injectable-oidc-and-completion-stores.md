# ADR 0062: Injectable OIDC and local completion stores

**Status:** Accepted
**Date:** 2026-11-30
**Supersedes in part:** [0060](0060-reusable-runtime-local-authentication.md),
for the requirement that local completion replay protection be process-local

## Context

The ordinary OIDC frontend created its own client and DPoP stores. It already
supported injecting a token-use store, but an embedding application could not
supply all persistence dependencies through one construction API. Separate
in-memory stores on separate replicas cannot agree on replay decisions, and a
startup client roster does not support live database-backed administration.

Local authentication has the same replay requirement: deleting a flow cookie
cannot prevent its reuse on another replica. Its completion marker must be
consumed once across the deployment before a deferred session commit can run.

## Decision

Expose `OidcFrontend::build_with_stores` with three explicit dependencies:

| Store | Authority |
|-------|-----------|
| `Arc<dyn ClientStore>` | Current registered client metadata |
| `Arc<dyn TokenUseStore>` | Atomic consumption of codes, rotated refresh tokens and other provider token-use records |
| `Arc<dyn ReplayStore>` | Atomic DPoP proof replay decisions |

Use the existing Grindvakt traits and protocol implementation. Keep `build` and
`build_with_token_use_store` compatible, with their existing in-memory defaults.
The all-store constructor uses the injected client store directly and does not
import `clients` or `clients_file`. DPoP still requires configuration to enable
it. [Capturing constructors](0061-capturing-plugin-constructors.md) connect
these dependencies to configuration-driven registry construction.

Client lookup remains live at protocol validation and issuance. The existing
registration fingerprint binds an authorization flow to its validated
registration; a changed registration causes issuance to fail rather than
silently applying new policy to an old login. This is snapshot validation, not
a database lock spanning the login or token response.

Expose `with_local_completion_store(Arc<dyn ReplayStore>)` on `ProxyBuilder`,
`Proxy` and `ServerBuilder`. The core retains service ownership and requester
checks, then delegates atomic consumption using a local-completion key prefix.
The supplied retention period covers the state cookie's accepted lifetime,
including skew. Non-expiring cookies require indefinite shared retention.
Failure or duplicate consumption rejects completion before any deferred session
commit. The default bounded local cache remains available for single-process
use and never evicts live markers to admit another completion.

## Storage and trust boundary

The application supplies the database implementation, schema and migrations.
For PostgreSQL, consumption requires a unique constraint with atomic insertion
or a conditional upsert that replaces only expired records. A separate read
followed by an insert is insufficient. Exactly one concurrent caller may receive
success. Live records must survive until their supplied retention period ends;
capacity pressure and storage errors must fail closed.

All replicas of an OP must share the relevant stores, namespaces and protocol
keys. Separate deployments and replay purposes need separate namespaces.
Default stores are single-process only and lose their contents on restart.
There is no TOML database driver selector or built-in SeaORM adapter.

Token-use and DPoP errors are mapped to protocol-safe failures without database
diagnostics. `ClientStore::get` returns `Option<Client>`, so adapters must return
`None` on lookup failure rather than permissive cached data. Its `put` method
has no error return; dynamic administration must use an application-owned,
fallible transaction API. The ordinary OP only reads registrations.

## Alternatives considered

Sticky routing does not preserve replay history across restart or failover.
Keeping database clients in global variables prevents independent proxy
instances and obscures ownership. Moving protocol validation into downstream
applications duplicates security-sensitive behavior. Store injection retains
protocol ownership while making the atomic decision shared and explicit.

## Consequences and validation

A multi-replica rollout must configure every replica to use the same persistent
stores before relying on global replay protection. Mixing local and shared
stores does not provide that guarantee. Existing consumed records in local
caches are not migrated automatically; deployments must account for outstanding
artifacts and flow cookies during the transition.

[Injected-store tests](../../crates/tunnelbana-plugins/tests/injected_oidc_stores.rs)
exercise live client changes, competing code and refresh exchanges, and safe
failure output across separately constructed frontends.
[DPoP tests](../../crates/tunnelbana-plugins/tests/proxy_oidc_dpop.rs) cover shared
proof replay and storage failures. [Core tests](../../crates/tunnelbana-core/src/proxy.rs)
cover competing local completions and rejection before session publication.
These use shared test stores; production PostgreSQL transaction semantics remain
an acceptance responsibility of the downstream adapter.
