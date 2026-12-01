# ADR 0063: Typed OIDC authorization context for policy and consent

**Status:** Accepted
**Date:** 2026-11-30
**Related:** [0062](0062-injectable-oidc-and-completion-stores.md)

## Context

Policy, consent and local authentication services need validated client and
request information. Reading a frontend's private `authz_request` state key
couples those services to serialization details and makes it easy to confuse
attacker-supplied request values with trusted registration metadata.
Interactive consent also needs the same policy input after a callback, while
passive requests must receive a protocol error instead of a consent page.

## Decision

Publish `OidcAuthorizationContext` from both ordinary and federation OIDC
frontends after authorization validation and prompt constraints succeed. Expose
it through `Context::oidc_authorization()` as an owned snapshot: modifying the
returned value does not modify the flow. The frontend publication API remains
a trusted native-plugin interface, not an HTTP input parser.

The context contains:

- Issuer, registered client ID and display name.
- Requested scopes and the optional registered scope set.
- Response type and effective response mode.
- Prompt values, parsed `max_age`, and the fresh-authentication requirement.
- Registered subject type and the registration fingerprint.

Allowlist these fields instead of copying request extras, raw claims, secrets,
or tokens. Requested scopes and prompts describe validated requests, not a
consent grant or proof of authentication. An absent registered scope set keeps
the provider's unrestricted-registration semantics. Display names still require
normal output escaping.

Persist the snapshot in authenticated flow state under the core namespace so
request services, response services and consent callbacks see the same input.
A new authentication transaction replaces the previous snapshot, including when
the new frontend is not OIDC. Metadata and token responses preserve an existing
pending flow's context. Final issuance still revalidates the live registration
and its binding; possession of the snapshot does not authorize token issuance.

Consent services call `require_consent_interaction()` before displaying UI. The
core also checks response-pipeline suspension and rejects it for OIDC
`prompt=none`. Frontends render `consent_required`, preserving state and the
validated response mode, only after revalidating the redirect against the
current registration. Grindvakt's error enum does not yet include this code,
so a narrow shared adapter renders it behind the same redirect boundary.

## Application responsibilities

A group policy service can compare requested scopes to the authenticated
account's allowed scopes without reading private frontend state. Consent grants
can be keyed by issuer, client ID, registration fingerprint and authenticated
account, with approved scopes stored explicitly. A service stores its pending
authenticated response in its own state namespace and resumes with
`ResumeResponse` after validating its callback and consent decision.

The application owns account authorization, grant persistence and callback
protection. Native plugins already have access to mutable flow state; this API
provides a supported view, not isolation from malicious native code. Older flow
cookies may lack the context and should be restarted when a policy requires it.

## Alternatives considered

Documenting the private request key would preserve serialization coupling and
expose more request material than policy needs. Non-persistent decorations
would lose the context at the consent callback. Reconstructing the context
from callback parameters would replace validated input with browser input.

## Consequences and validation

The authenticated cookie gains a bounded set of policy fields; services need no
new server-side context cache. A registration change can invalidate both an
in-flight login and grants keyed to its previous fingerprint.

[Injected-store tests](../../crates/tunnelbana-plugins/tests/injected_oidc_stores.rs)
distinguish supplied client-name and subject-type parameters from registration
data and preserve the snapshot across a sealed-cookie round trip.
[Proxy OIDC tests](../../crates/tunnelbana-plugins/tests/proxy_oidc_op.rs) exercise
request policy, consent suspension and callback, and passive rejection without
rendering the consent page.
