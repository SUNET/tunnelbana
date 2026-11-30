# Unsafe backendless OIDC example

This application performs no real authentication. It is development-only and
must never be deployed as an identity provider. See
`docs/src/custom-applications.md` for the run command, fixed-PKCE walkthrough,
session behavior, and integration guidance.

The example stages its process-local session until Tunnelbana accepts the
one-time completion and finalizes the response. Failed completions do not emit
the example session cookie or leave a reusable session in the store.

