# ADR 0060: Reusable runtime and backendless local authentication

**Status:** Accepted

## Context

Tunnelbana's generic proxy assembly lived in the Actix binary, which prevented
another Rust application from adding native plugins or routes without copying
the server. Every authentication flow also required an upstream backend, even
when an embedding application could establish an identity locally.

## Decision

`tunnelbana-core` owns `ProxyBuilder` and the protocol-neutral local
authentication contract. Request transforms run first. With a selected backend,
the existing backend and saved-login flow is unchanged. Without one, local
hooks run in configured order and may decline, authenticate, or return an
interactive response. Immediate and completed identities enter the full
response pipeline at index zero and are rebound to the original requester.

Interactive continuation state records a random marker, service name, and
requester in the encrypted flow cookie. Only the recorded service can complete
it. A bounded process-local TTL replay cache atomically consumes marker IDs, so
resending an old encrypted cookie fails. Replay retention is derived from the
supplied state sealer for both builder-created and directly-created proxies. A
finite cookie lifetime gives records that TTL plus the accepted clock-skew
window; a non-expiring cookie gives records process-lifetime retention. The
cache holds at most 4096 live markers and rejects new completions when full
instead of evicting a still-replayable marker. Passive flows reject interactive
responses and use the frontend's normal interaction-required error. No handler
means failure, never anonymous success.

A new frontend authentication transaction invalidates any older local
continuation before request-path policy runs. Local authenticators that create
reusable application sessions return a deferred completion commit. The proxy
executes it only after continuation validation, response processing, and
successful state sealing; the commit publishes the session and returns its
cookies. A rejected completion cannot therefore establish a reusable session
or combine an older challenge with a newly stored frontend request.

The `tunnelbana` crate becomes a library-plus-binary. `ServerBuilder` owns
Actix, TLS, reqwest, Python initialization, built-in registration, route hooks,
and bind/tracing choices. Registration order is built-ins, Python, downstream;
route order is reserved routes, downstream routes, proxy fallback. The binary
only selects the config path, enables tracing, and runs the builder.

## Consequences

- Downstream applications share one core type universe and can override plugin
  constructors intentionally through last-registration-wins semantics.
- Local authentication stays independent of OIDC or SAML, while each frontend
  retains ownership of passive error rendering.
- Stateful authenticators must make their deferred commit atomic: every error
  path must leave no usable application session behind.
- Replay state for interactive completion is process-local. Multi-process local
  authenticators would need a shared atomic continuation store before being
  appropriate for production. A restart also loses consumed markers; a
  captured cookie that remains valid can then be replayed against the new
  process.
- Non-expiring state cookies can keep replay markers for the process lifetime.
  The hard capacity bound prevents memory growth, but a full cache rejects new
  interactive completions until records expire. With non-expiring cookies,
  only a restart clears capacity, and it also clears the replay history.
- The example chooser remains explicitly unsafe: it demonstrates composition,
  not an authentication method.

## Alternatives considered

Keeping server code in the binary would force forks and duplicate TLS/Python
behavior. Adding a special OIDC backend would couple the core mechanism to one
protocol. Trusting only cookie deletion would not stop a captured old cookie
from replaying a completion. All three alternatives were rejected.

