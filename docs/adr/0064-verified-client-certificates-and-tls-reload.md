# ADR 0064: Verified client certificates and atomic TLS configuration reload

**Status:** Accepted
**Date:** 2026-11-30
**Supersedes in part:** [0057](0057-inbound-tls-reload.md), for the identity-only
resolver, unchanged resumption state, and exclusion of mutual TLS

## Context

Downstream authenticators need to bind a certificate public key to an account.
The reusable runtime previously authenticated only the server. An HTTP header
containing a certificate cannot establish that the peer proved possession of
its private key.

Reloading a server identity independently from a mutable client verifier could
also make an in-progress handshake observe different trust generations. Adding
client authentication therefore requires selecting one complete configuration
for each handshake.

## Decision

Add optional strict `tls.client_auth` configuration with `ca_paths`, `required`
and `crl_paths`. Trusted CA files are PEM bundles. With `required = true`, a
missing certificate fails TLS authentication. With `required = false`, clients
may omit a certificate, but supplied certificates must validate. Omitting the
block preserves server-only TLS; omitting TLS altogether preserves HTTP.

Use rustls's `WebPkiClientVerifier` with the explicit ring provider. Load optional
PEM CRLs into the verifier and enforce their expiration; unknown revocation
status fails closed when CRLs are configured. Without CRLs, revocation checking
is not performed. Operators supply and refresh the files; automatic CRL
retrieval and OCSP are outside this decision.

Replace the shared certificate resolver with a shared
`RwLock<Arc<ServerConfig>>`. Build and validate server identity, client CAs and
CRLs as one candidate on the blocking pool. On successful reload, publish one
complete configuration; on any error, retain the previous configuration. Keep
startup-relative paths stable without canonicalizing symlink targets.

Use an Actix service acceptor backed by `tokio-rustls` to clone that configuration
once before each handshake. Retain HTTP/1.1 and HTTP/2 ALPN, Actix shutdown
handling, a three-second handshake timeout, and a bound of 256 concurrent TLS
handshakes per worker. Excess handshakes fail without entering HTTP handlers.
Set the request URI scheme from the TLS connection before application handlers
use Actix's connection information.

After a successful handshake, copy the peer's leaf-first DER certificate chain
into `VerifiedPeerCertificate` connection data. Actix handlers read it through
`HttpRequest::conn_data`; the proxy adapter passes it through
`run_with_peer_certificate` into `Context::verified_peer_certificate` for
plugins. The identity belongs to the current connection and is never persisted
in flow cookies. HTTP headers never populate this extension. Certificate
forwarding from reverse proxies is not supported.

## Authority and reload boundary

Rustls authenticates the certificate chain and possession of the leaf's private
key. The application separately decides whether the verified identity maps to
an authorized account; it may hash the leaf's SubjectPublicKeyInfo for that
mapping. A verified certificate alone is not an account authorization grant.
Native transport adapters calling the proxy's certificate-aware API are trusted
to supply verified material.

Each handshake retains its selected snapshot even if SIGHUP publishes another
configuration. Fresh configurations do not share resumption state with the old
trust policy. Existing connections remain authenticated under their original
policy and are not disconnected by reload. Immediate revocation of established
connections requires restarting the listener.

SIGHUP reloads material at configured paths, not TOML, path choices or the
required/optional mode. Those settings require restart. Operators should publish
related files together, for example through a directory symlink replacement,
before signalling. Invalid startup material remains fatal; invalid renewals
leave the running configuration intact. Non-Unix renewal requires restart.

## Alternatives considered

A mutable verifier alongside the old identity resolver cannot give a handshake
one consistent trust generation. Restarting for every trust or certificate
renewal would interrupt established connections. Accepting certificate headers
would require a separate authenticated proxy transport and explicit proxy trust
policy; direct TLS authentication keeps this boundary within the runtime.

## Consequences and validation

Rust `TlsConfig` literals now need `client_auth: None` to retain server-only
behavior. Application route hooks and proxy fallback continue to use the same
runtime. CRL maintenance and the lifetime of already-established connections
remain operator responsibilities.

[TLS unit tests](../../crates/tunnelbana/src/tls.rs) cover required and optional
certificates, untrusted clients, complete configuration replacement, failure
rollback, and rejection under replaced client trust.
[Runtime tests](../../crates/tunnelbana/src/lib.rs) verify certificate connection
data and HTTPS scheme in real Actix handlers, including forged certificate
headers without a client certificate.
[Process tests](../../crates/tunnelbana/tests/tls_reload.rs) retain coverage of
SIGHUP renewal, existing connections, invalid replacements, HTTP mode and
SIGTERM shutdown.
