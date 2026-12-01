# Configuration

tunnelbana is configured by a single TOML file, conventionally `proxy.toml`,
passed as the binary's only argument:

```bash
TUNNELBANA_BIND=0.0.0.0:8080 tunnelbana config/proxy.toml
```

`TUNNELBANA_BIND` (env) sets the listen address; it defaults to
`127.0.0.1:8080`. Everything else lives in the config file.

The container image also accepts `TUNNELBANA_HEALTHCHECK_URL` for its curl probe;
this does not configure the server listener.

| Environment variable | Required | Default | Meaning |
| --- | --- | --- | --- |
| `TUNNELBANA_BIND` | No | Binary: `127.0.0.1:8080`; container: `0.0.0.0:8080` | Listener address used by the server for HTTP or HTTPS. |
| `TUNNELBANA_HEALTHCHECK_URL` | No | `http://127.0.0.1:8080/health` | URL used only by the container image's curl health check. |

## Top-level keys

```toml
base_url             = "https://proxy.example.com"  # required, no trailing slash
state_encryption_key = "${TUNNELBANA_STATE_KEY}"     # required, >= 32 bytes
cookie_name          = "TUNNELBANA_STATE"           # default
cookie_secure        = true                          # default; set false for local http
cookie_same_site     = "None"                        # default; None|Lax|Strict
state_cookie_max_age = 1800                           # default, seconds (0 disables)
http_connect_timeout_seconds = 10                    # outbound HTTP defaults
http_read_timeout_seconds    = 15
http_request_timeout_seconds = 30
http_max_response_bytes      = 8388608               # 8 MiB
attributes           = "config/attributes.toml"      # path, relative to this file
cache_dir            = "/var/lib/tunnelbana/cache"    # optional, disk cache snapshots
index_html           = "index.html"                  # optional, custom landing page at /
```

| Key | Required | Default | Meaning |
| --- | --- | --- | --- |
| `base_url` | ✅ | - | Public base URL. Each module is mounted under `<base_url>/<name>`. |
| `state_encryption_key` | ✅ | - | Secret used to derive the state-cookie AEAD key and the OIDC token-codec key. Must be ≥ 32 bytes; see [Security](security-state-cookie.md). |
| `previous_state_encryption_keys` | | `[]` | Old secrets kept for **decryption only**, to allow zero-downtime [key rotation](security-state-cookie.md#algorithm-pinning-and-key-rotation). Every old key has the same 32-byte minimum as the primary key. |
| `cookie_name` | | `TUNNELBANA_STATE` | Name of the encrypted state cookie. Carries a `__Host-` prefix when `cookie_secure` is on. |
| `cookie_secure` | | `true` | Sets the cookie `Secure` flag. Set `false` only for local plain-HTTP testing. |
| `cookie_same_site` | | `None` | The cookie `SameSite` attribute (`None`, `Lax`, or `Strict`). `None` is needed for cross-site SSO POST-back. |
| `state_cookie_max_age` | | `1800` | Max lifetime of sealed state, in seconds; emitted as `Max-Age` and enforced on unseal. `0` disables the freshness check. |
| `http_connect_timeout_seconds` | | `10` | Connection-establishment deadline for outbound metadata, discovery, JWKS, token and UserInfo requests. |
| `http_read_timeout_seconds` | | `15` | Maximum idle time between chunks of an outbound response body. |
| `http_request_timeout_seconds` | | `30` | Total deadline for one outbound request, including its response body. |
| `http_max_response_bytes` | | `8388608` | Maximum outbound response body buffered by the shared client. Both `Content-Length` and streamed bytes are checked. |
| `attributes` | | - | Path to the [attribute map](#the-attribute-map). Without it, no attribute translation happens. |
| `cache_dir` | | - | Directory for cache persistence snapshots (e.g. federation metadata). |
| `index_html` | | - | Path to a custom HTML file served verbatim at `/`. Without it, a [built-in landing page](#the-index-page) is served. |
| `logging` | | built-in defaults | [Logging settings](#logging). |
| `tls` | | - | [Inbound TLS settings](#inbound-tls-and-certificate-renewal). Omit the table to serve plain HTTP. |
| `python` | Conditional | - | [Embedded Python settings](#embedded-python). Required when any Python micro-service is configured. |
| `saml_metadata_signer` | | `[]` | Named [SAML metadata signing authorities](#saml-metadata-signing-authorities) that frontends and backends may share. |
| `frontend` | | `[]` | Array of [frontend modules](#frontend-options). |
| `backend` | | `[]` | Array of [backend modules](#backend-options). |
| `microservice` | | `[]` | Array of micro-service modules, run in file order; see the [micro-service reference](built-in-plugins.md#micro-services). |

Starting with 0.5.1, the shared outbound HTTP client uses Reqwest 0.13 and
platform certificate verification. Install trusted CA certificates in the system
trust store (including inside the container for private CAs). Redirects remain
disabled, and the configured timeouts and response-size limits still apply.

### SAML metadata signing authorities

Generated SAML IdP and SP metadata is unsigned by default, preserving the
behavior of configurations from before this option existed. To sign it, define
one or more named publisher identities at the top level and select one with
`metadata_signer` in each `saml2` frontend or backend:

```toml
[[saml_metadata_signer]]
name = "common"
key_path = "keys/metadata.key"
cert_path = "keys/metadata.crt"

[[frontend]]
type = "saml2"
name = "SamlIdP"
  [frontend.config]
  metadata_signer = "common"
  # idp_key_path, idp_cert_path, metadata sources, ...

[[backend]]
type = "saml2"
name = "SamlSP"
  [backend.config]
  metadata_signer = "common"
  # sp_key_path, upstream IdP configuration, ...
```

The same named signer may be referenced by any number of frontends and
backends. This is appropriate when one publishing authority vouches for all of
their metadata. Deployments that separate those authorities can instead define
`frontend-metadata` and `backend-metadata` entries and reference the applicable
one from each module. Sharing is based on the reference, not the SAML role.

| Key | Required | Default | Meaning |
| --- | --- | --- | --- |
| `saml_metadata_signer[].name` | Yes | - | Unique name selected by a SAML module's `metadata_signer`. |
| `saml_metadata_signer[].key_path` | Yes | - | PEM private key used only to sign generated metadata XML. |
| `saml_metadata_signer[].cert_path` | Yes | - | Matching PEM certificate included in the XML signature's `ds:KeyInfo`. |

These publisher credentials are separate from `idp_key_path` and `sp_key_path`.
The latter remain entity protocol keys and their certificates remain in the
role's `md:KeyDescriptor`. Selecting a metadata signer adds a stable `ID` to
the root `md:EntityDescriptor` and an enveloped XML signature covering that
exact element. Duplicate signer names, unknown references, malformed files,
and mismatched key/certificate pairs fail startup.

The certificate inside `ds:KeyInfo` identifies a candidate verification key;
it does not establish trust by itself. Distribute and pin each publisher
certificate out of band. For rotation, distribute the new certificate to every
consumer first, configure consumers to trust both old and new certificates,
then switch `key_path` and `cert_path`. Remove the old trust only after cached
metadata signed with it has expired. A shared signer creates a shared compromise
domain, so mount its private key only in deployments authorized to publish all
metadata covered by that name.

### Inbound TLS and certificate renewal

Without a `[tls]` table the listener serves plain HTTP. This is also the mode
to use behind Caddy or another TLS-terminating reverse proxy. To terminate TLS
in tunnelbana, add:

```toml
[tls]
cert_path = "../keys/fullchain.pem"
key_path = "../keys/privkey.pem"
```

| Key | Required | Default | Meaning |
| --- | --- | --- | --- |
| `tls.cert_path` | Yes | - | PEM certificate chain in leaf-first order. Relative paths are resolved against the main config file. |
| `tls.key_path` | Yes | - | One unencrypted PKCS#1, PKCS#8, or SEC1 private key matching the leaf certificate. |

Place this top-level table after scalar settings such as `base_url` and
`state_encryption_key`, and outside any plugin's configuration. For a main file
at `config/proxy.toml`, these paths refer to `keys/fullchain.pem` and
`keys/privkey.pem` in the repository root. These are the HTTPS identity files;
the OIDC/SAML signing keys configured under plugins are separate.

Both paths are required and must be non-empty; unknown keys in this table are
rejected. Relative paths are resolved against the main config file's directory,
and absolute paths and environment interpolation are supported. The certificate
file contains PEM certificates in leaf-first order followed by intermediates.
The key file contains exactly one unencrypted PKCS#1, PKCS#8, or SEC1 private
key supported by rustls's ring provider. Certificate parsing and the leaf/key
match are checked before listening; invalid material fails startup rather than
falling back to HTTP. Clients still validate the hostname, validity dates and
trust chain: the loader does not establish that the certificate is trusted.

TLS uses the same `TUNNELBANA_BIND` address and port as HTTP, with TLS 1.2/1.3
and HTTP/1.1 or HTTP/2. There is one selected transport, no additional HTTP
listener or automatic redirect. Set `base_url` to the externally visible URL;
it does not select the listener transport. Cookie settings remain explicit:
keep `cookie_secure = true` for HTTPS, including HTTPS terminated at a reverse
proxy. Local plain-HTTP testing requires appropriate cookie settings separately.

On Unix, run the built binary directly so the saved PID identifies tunnelbana:

```bash
# Run from the repository root after configuring proxy.toml and its TLS files.
cargo build --locked -p tunnelbana
TUNNELBANA_BIND=127.0.0.1:8443 ./target/debug/tunnelbana config/proxy.toml &
tunnelbana_pid=$!

# After the renewal tool has installed BOTH files at the configured paths:
kill -HUP "$tunnelbana_pid"
```

Set `base_url` to the public HTTPS URL, including the port when it is not 443.
Send HUP to the server process, not a `cargo run` wrapper. Sending the signal
does not wait for loading to finish; look for `TLS certificate reloaded` in the
server log and verify the served certificate on a fresh connection. For a
container use `docker kill --signal=HUP <container>`; for Compose use
`docker compose kill --signal=HUP <service>`. Substitute the actual name without
angle brackets. The image's exec-form entrypoint delivers HUP to tunnelbana.

Each delivered SIGHUP reads the configured TLS files again. Successful loading
atomically replaces server identity and client trust across all workers. New
handshakes receive the new configuration; existing connections retain their
authenticated identity. Resumption state is reset on reload. A failed reload
logs an error and retains the last successfully loaded configuration. Fix the files and send another HUP to
retry. Rapid signals can be coalesced by the OS, so a renewal hook should signal
once after publishing the pair. Log messages report successful reloads and
failures without certificate or key contents.

Symlinks are followed afresh on reload. Publishing a new directory containing
the pair and atomically replacing a `live` symlink works. With separate file
replacement, install both files before signaling. Mount certificate directories
and any symlink targets in containers, rather than individual files whose
bind mounts may keep pointing at an old inode. Give the running user read
access on renewal too; the packaged image runs as UID/GID 10001. Keep private
keys out of images and restrict their filesystem permissions.

HUP does **not** reload `proxy.toml`, TLS paths, protocol signing keys, plugins,
cookie secrets or the landing page. Those changes require a restart. In HTTP
mode HUP is logged and ignored. SIGTERM retains Actix's graceful shutdown
behavior. Non-Unix systems support HTTPS but require a restart for renewal.
This feature does not provision certificates or select multiple
identities through SNI.

#### Runnable local HTTPS and HUP example

The following Unix walkthrough uses Bash, OpenSSL 3, curl with
`--retry-all-errors` support, and the project's Rust/CPython build prerequisites.
Run all blocks in the **same shell from the repository root**. Port 8443 must be
free. The bundled `config/tls-example.toml` serves `/` and `/health` without
frontends or backends, so this checks transport and renewal without an upstream
identity provider. It uses environment interpolation for the certificate paths;
`TUNNELBANA_TLS_CERT` and `TUNNELBANA_TLS_KEY` are example variables, not built-in
server options.

Create isolated test files and a short-lived self-signed localhost certificate:

```bash
cargo build --locked -p tunnelbana
tls_demo_dir="$(mktemp -d)"
export TUNNELBANA_STATE_KEY="$(openssl rand -base64 48)"
export TUNNELBANA_TLS_CERT="$tls_demo_dir/fullchain.pem"
export TUNNELBANA_TLS_KEY="$tls_demo_dir/privkey.pem"

(umask 077; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -noenc -days 2 -set_serial 1 -subj /CN=localhost \
  -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
  -keyout "$TUNNELBANA_TLS_KEY" -out "$TUNNELBANA_TLS_CERT")

TUNNELBANA_BIND=127.0.0.1:8443 \
  ./target/debug/tunnelbana config/tls-example.toml \
  > "$tls_demo_dir/server.log" 2>&1 &
tls_demo_pid=$!

curl --noproxy '*' --resolve localhost:8443:127.0.0.1 \
  --retry 10 --retry-connrefused --retry-delay 1 --retry-max-time 15 --max-time 3 \
  --fail --show-error --cacert "$TUNNELBANA_TLS_CERT" \
  https://localhost:8443/health
```

Expect `{"status":"ok"}`. Curl trusts only the explicitly supplied test
certificate for this example and verifies the localhost hostname; no `--insecure`
option is needed. For production use your supplied certificate chain and key
in your real proxy configuration.

Generate a replacement with a new key and serial, install both files, then HUP:

```bash
(umask 077; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -noenc -days 2 -set_serial 2 -subj /CN=localhost \
  -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
  -keyout "$tls_demo_dir/next-key.pem" -out "$tls_demo_dir/next-cert.pem")

mv "$tls_demo_dir/next-key.pem" "$TUNNELBANA_TLS_KEY"
mv "$tls_demo_dir/next-cert.pem" "$TUNNELBANA_TLS_CERT"
kill -HUP "$tls_demo_pid"

# A fresh curl process verifies the server against the replacement certificate.
# Brief retries allow the asynchronous HUP reload to finish.
curl --noproxy '*' --resolve localhost:8443:127.0.0.1 \
  --retry 10 --retry-all-errors --retry-delay 1 --retry-max-time 15 --max-time 3 \
  --fail --show-error --cacert "$TUNNELBANA_TLS_CERT" \
  https://localhost:8443/health

grep 'TLS certificate reloaded' "$tls_demo_dir/server.log"
kill -0 "$tls_demo_pid"
```

Expect another `{"status":"ok"}`, a `TLS certificate reloaded` log entry,
and a successful `kill -0` confirming that the same process is still running.
The new self-signed certificate has a different key, so the fresh curl request
also checks that the replacement is actually being served. Before reload
finishes, curl may report a certificate verification failure and then retry.

Stop the demo when finished:

```bash
kill -TERM "$tls_demo_pid"
wait "$tls_demo_pid"
```

The generated files and logs remain in `$tls_demo_dir` for inspection. For plain
HTTP, omit the entire `[tls]` table in your configuration and use an `http://`
health URL; HUP is then a logged no-op.

#### Verified client certificates

Configure trusted client CAs to enable mutual TLS:

```toml
[tls.client_auth]
ca_paths = ["../keys/client-ca.pem"]
required = true
crl_paths = ["../keys/client-ca.crl.pem"]
```

Each CA file is a PEM bundle. Set `required = false` for optional client
certificates: ordinary browsers remain usable, while any supplied certificate
must validate. Omit `client_auth` for server-only TLS. Missing a required
certificate, an untrusted issuer, expired certificate or invalid signature
fails at the TLS handshake before any handler runs.

`crl_paths` is optional. When configured, rustls checks the chain against the
loaded PEM CRLs, rejects unknown revocation status and enforces CRL expiration.
Without CRLs, no revocation check is performed. Operators supply and refresh
CRLs and send SIGHUP; OCSP and online CRL fetching are not implemented.

Actix handlers access
`request.conn_data::<tunnelbana_core::context::VerifiedPeerCertificate>()`.
Plugins access `ctx.verified_peer_certificate`. Both contain the verified,
leaf-first DER chain; parse the leaf's SubjectPublicKeyInfo and hash it to bind
a certificate key to an application account. Certificate authentication alone
does not authorize an account. Certificate data is never read from HTTP headers
or flow cookies, and no trusted-proxy certificate forwarding is supported.
On an HTTP listener, these values are absent regardless of supplied headers.

SIGHUP loads server certificates, private key, client CAs and CRLs as one
candidate, publishing it only after every check succeeds. Each handshake holds
one complete snapshot. Failed reloads retain the old configuration; successful
reloads do not share TLS resumption state with the old trust policy. Existing
connections remain open under their original policy. To immediately revoke
existing connections, restart the listener. File paths and required/optional
mode are fixed at startup; changing those settings requires restart. Rust
`TlsConfig` struct literals now need `client_auth: None` to preserve old behavior.

#### Container health checks with direct TLS

The image defaults to `TUNNELBANA_HEALTHCHECK_URL=http://127.0.0.1:8080/health`.
When enabling TLS, use an HTTPS URL whose hostname matches the certificate and
resolves to the local listener. Supply a trusted CA bundle for private PKI
(for example through curl's `CURL_CA_BUNDLE` environment variable). Certificate
verification remains enabled. Alternatively, override the Compose health check
to explicitly resolve the certificate hostname to loopback:

```yaml
healthcheck:
  test: ["CMD", "curl", "-fsS", "--resolve", "proxy.example.com:8080:127.0.0.1", "https://proxy.example.com:8080/health"]
  interval: 30s
  timeout: 3s
  retries: 3
```

With `[tls.client_auth] required = true`, `/health` also requires a trusted
client certificate. The image's default health check and the override above
do not supply client credentials. Override the health check and mount a client
certificate chain and its private key, as well as the CA bundle used to verify
the server:

```yaml
services:
  tunnelbana:
    volumes:
      - ./healthcheck/server-ca.pem:/run/healthcheck/server-ca.pem:ro
      - ./healthcheck/client-chain.pem:/run/healthcheck/client-chain.pem:ro
      - ./healthcheck/client-key.pem:/run/healthcheck/client-key.pem:ro
    healthcheck:
      test:
        - CMD
        - curl
        - -fsS
        - --resolve
        - proxy.example.com:8080:127.0.0.1
        - --cacert
        - /run/healthcheck/server-ca.pem
        - --cert
        - /run/healthcheck/client-chain.pem
        - --key
        - /run/healthcheck/client-key.pem
        - https://proxy.example.com:8080/health
      interval: 30s
      timeout: 3s
      retries: 3
```

Merge these mounts and the health check into the existing service definition,
adjusting the hostname and port to match the listener. The client certificate
must be valid for client authentication and chain to a CA in
`tls.client_auth.ca_paths`; when CRLs are configured, it must also pass those
revocation checks. Mount an unencrypted private key readable by the container's
runtime user, restrict its host permissions, and renew the health-check
credentials before they expire.

Use the configured listening port in both the URL and `--resolve`. Deployments
that terminate TLS in Caddy continue to use the default HTTP health check.

### The index page

The proxy serves a landing page at `/` (and, for the built-in page, its logo at
`/assets/tunnelbana.png`). By default this is a small static page with the
tunnelbana logo, tagline, and a link to the project.

Point `index_html` at your own HTML file to replace it. A relative path is
resolved against the **config file's directory** (the same rule as a plugin
`include`), so a file sitting next to `proxy.toml` is named directly:

```toml
index_html = "index.html"   # next to proxy.toml; or an absolute path
```

The file is read **once at boot** and served verbatim with
`Content-Type: text/html; charset=utf-8`; it is never re-read per request, so
edits require a restart. A configured-but-unreadable path is a fatal startup
error (fail-fast) rather than a silent fall-back to the default. A custom page
is responsible for its own assets — the built-in `/assets/tunnelbana.png` route
remains available, but nothing else is served for you. See
[ADR 0031](https://github.com/SUNET/tunnelbana/blob/main/docs/adr/0031-custom-index-page.md).

> **Security:** `state_encryption_key`, the cookie attributes, and the TTL all
> harden the [stateless state cookie](security-state-cookie.md) that carries
> per-flow secrets (PKCE verifier, OIDC `state`/`nonce`). Read that page before
> tuning these in production.

### Logging

```toml
[logging]
level  = "info,tunnelbana=debug"   # a tracing EnvFilter directive
format = "json"                     # "pretty" (default) or "json"
```

| Key | Required | Default | Meaning |
| --- | --- | --- | --- |
| `logging.level` | No | `info` | Tracing `EnvFilter` directive. |
| `logging.format` | No | `pretty` | Log output format: `pretty` or `json`. |

### Embedded Python

The `[python]` table controls the shared embedded CPython runtime. It is needed
only when a `python` micro-service is configured. See [Writing embedded Python
micro-services](python-microservices.md) for the class contract and deployment
requirements.

| Key | Required | Default | Meaning |
| --- | --- | --- | --- |
| `python.module_path` | Yes | - | Sole application import directory added to Python's search path; absolute or relative to `proxy.toml`. |
| `python.venv` | No | - | Virtual-environment directory adopted by the embedded interpreter. |
| `python.max_concurrent_calls` | No | `16` | Maximum Python calls admitted across all Python micro-services. Must be positive. |
| `python.call_timeout_seconds` | No | `30` | Total deadline for permit acquisition and synchronous execution. Must be positive. |

## Modules: frontends, backends, micro-services

Each module is an array-of-tables entry. The `type` selects a registered
plugin; the `name` is a unique instance name that becomes its URL prefix and its
state namespace.

```toml
[[frontend]]
type = "oidc_federation"
name = "OIDFed"
  [frontend.config]
  # … plugin-specific keys …

[[backend]]
type = "saml2"
name = "Saml2"
  [backend.config]
  # … plugin-specific keys …

[[microservice]]
type = "filter_attributes"
name = "filter"
  [microservice.config]
  allowed = ["mail", "givenname", "surname", "edupersonprincipalname"]
```

Every `[[frontend]]`, `[[backend]]`, and `[[microservice]]` entry uses the same
module envelope:

| Key | Required | Default | Meaning |
| --- | --- | --- | --- |
| `type` | Yes | - | Registered plugin type. |
| `name` | Yes | - | Unique instance name used as the URL prefix and state namespace. |
| `config` | No | `{}` | Inline plugin-specific TOML table. |
| `include` | No | - | File, relative to the main config file, that replaces the whole inline `config` table. |

You may list multiple frontends, backends and micro-services. Micro-services run
in the order listed. The complete frontend and backend key tables are below;
examples, security notes, runtime behavior, and micro-service settings remain in
the [built-in plugin reference](built-in-plugins.md).

### Shared option shapes

The protocol tables below are the complete key reference. The longer examples,
security notes, and runtime behavior remain in the [built-in plugin
reference](built-in-plugins.md).

Where a row says "one key source", configure exactly one of the three source
keys below. The algorithm and key ID modify whichever source is selected.

| Key suffix | Required | Default | Meaning |
| --- | --- | --- | --- |
| `signing_key_path` | One key source | - | PEM/DER private-key file. |
| `signing_jwk` | One key source | - | Inline private JWK table. |
| `signing_jwk_path` | One key source | - | File containing one private JWK. |
| `signing_algorithm` | No | inferred | JOSE signing algorithm. Inference supports RSA, P-256, P-384, and Ed25519 keys; configure it explicitly for PQC keys. |
| `signing_key_id` | No | key's `kid` | JWK `kid` published or placed in protected headers. |

Inline `[[frontend.config.clients]]` entries and entries in `clients_file` use
the same schema:

| Key | Required | Default | Meaning |
| --- | --- | --- | --- |
| `client_id` | Yes | - | Unique client identifier. |
| `client_secret` | Conditional | - | Secret for `client_secret_basic` or `client_secret_post`. |
| `redirect_uris` | No | `[]` | Registered redirect URIs. Authorization-code clients need at least one usable URI. |
| `response_types` | No | `["code"]` | Allowed OAuth response types. |
| `grant_types` | No | `["authorization_code"]` | Allowed grants; add `refresh_token` or `client_credentials` when needed. |
| `token_endpoint_auth_method` | No | `client_secret_basic` | `client_secret_basic`, `client_secret_post`, `none`, or `private_key_jwt`. |
| `jwks` | Conditional | - | Client public JWKS for assertions, request objects, and response encryption. |
| `scope` | No | - | Client-specific allowed scope string. |
| `subject_type` | No | `public` | `public` or caller-managed `pairwise`. Automatically registered federation clients retain their federation metadata value. |
| `client_name` | No | - | Human-readable client name. |
| `response_policy.sector_identifier_uri` | No | - | Registered sector document used to establish a pairwise-subject sector. |
| `response_policy.request_object_signing_alg` | No | - | Required JWS algorithm for signed authorization request objects. |
| `response_policy.token_endpoint_auth_signing_alg` | No | - | Required `private_key_jwt` JWS algorithm; also requires a `kid`. |
| `response_policy.id_token_encrypted_response_alg` | No | - | ID-token JWE key-management algorithm. |
| `response_policy.id_token_encrypted_response_enc` | No | `A128CBC-HS256` when `alg` is set | ID-token JWE content-encryption algorithm. |
| `response_policy.userinfo_encrypted_response_alg` | No | - | Signed UserInfo JWE key-management algorithm. |
| `response_policy.userinfo_encrypted_response_enc` | No | `A128CBC-HS256` when `alg` is set | Signed UserInfo JWE content-encryption algorithm. |

### Frontend options

#### `oidc` frontend

| Key | Required | Default | Meaning |
| --- | --- | --- | --- |
| `signing_key_path` / `signing_jwk` / `signing_jwk_path` | Yes, one | - | ID-token signing key; see [shared option shapes](#shared-option-shapes). |
| `signing_algorithm` | No | inferred | ID-token signing algorithm. |
| `signing_key_id` | No | key's `kid` | Published signing-key ID. |
| `clients` | No | `[]` | Inline static [client registrations](#shared-option-shapes). |
| `clients_file` | No | - | JSON file containing additional client registrations; merged after `clients`. |
| `code_ttl` | No | `600` | Authorization-code lifetime in seconds. |
| `access_token_ttl` | No | `3600` | Access-token lifetime in seconds. |
| `id_token_ttl` | No | `3600` | ID-token lifetime in seconds. |
| `refresh_token_ttl` | No | `2592000` | Refresh-token lifetime in seconds; rotation creates a new lifetime window. |
| `client_assertion_max_age` | No | `300` | Maximum age in seconds, measured from `iat`, for `private_key_jwt` assertions. |
| `extra_metadata` | No | `{}` | Additional fields merged into the discovery document. |
| `backend` | No | - | Backend instance pinned to every flow from this frontend. |
| `dpop.enabled` | No | `false` | Enable DPoP at the token and UserInfo endpoints. |
| `dpop.proof_max_age_secs` | No | `300` | Positive proof age and replay-window limit. |
| `dpop.require_nonce` | No | `false` | Require a valid server-issued DPoP nonce. |
| `dpop.nonce_lifetime_secs` | No | `300` | Positive nonce lifetime in seconds. |

#### `oidc_federation` frontend

| Key | Required | Default | Meaning |
| --- | --- | --- | --- |
| `entity_id` | No | `<base_url>/<name>` | Federation entity ID and OIDC issuer. |
| `signing_key_path` / `signing_jwk` / `signing_jwk_path` | Yes, one | - | ID-token signing key. |
| `signing_algorithm` | No | inferred | ID-token signing algorithm. |
| `signing_key_id` | No | key's `kid` | ID-token signing-key ID. |
| `clients` | No | `[]` | Inline static [client registrations](#shared-option-shapes), alongside automatically registered RPs. |
| `clients_file` | No | - | JSON file containing additional static clients. |
| `code_ttl` | No | `600` | Authorization-code lifetime in seconds. |
| `access_token_ttl` | No | `3600` | Access-token lifetime in seconds. |
| `id_token_ttl` | No | `3600`; `300` with Sweden Connect | ID-token lifetime in seconds. Sweden Connect rejects values above 300. |
| `refresh_token_ttl` | No | `2592000` | Refresh-token lifetime in seconds. |
| `client_assertion_max_age` | No | `300` | Maximum accepted age of `private_key_jwt` client assertions. |
| `backend` | No; required by Sweden Connect | - | Backend instance pinned to every flow. |
| `profile` | No | - | Set to `sweden_connect` to enable the [SverigeID profile](sverigeid.md). |
| `redis_url` | No | in-memory | Shared client and replay-store Redis URL. |
| `approval_clients` | No | `[]` | Sweden Connect client IDs allowed to request the approval scope. |
| `release_claims` | No | profile claim set | Claims the Sweden Connect OP may release and advertise. |
| `acr_values_supported` | No; required by Sweden Connect | `[]` | Advertised and accepted ACR values. LoA4 is removed by the Sweden Connect profile. |
| `presentation` | No | `{}` | Sweden Connect presentation metadata. Accepted base names are `contacts`, `logo_uri`, `client_uri`, `client_name`, `display_name`, `organization_name`, `organization_identifier`, `policy_uri`, `tos_uri`, `op_policy_uri`, and `op_tos_uri`; localized `#...` variants are accepted except for `organization_identifier`. |
| `subject_secret` | No; required by Sweden Connect | - | Stable secret of at least 32 bytes used for Sweden Connect subject derivation. |
| `rotation.signing_public_jwks` | No | `[]` | Additional public signing JWKs published during rollover. |
| `rotation.decryption_jwk_paths` | No | `[]` | Active private request-object decryption JWK files. |
| `rotation.retired_decryption_jwk_paths` | No | `[]` | Retired private decryption JWK files accepted but no longer published. |
| `federation` | Yes | - | Federation entity-signing and trust configuration, detailed below. |

| Federation key | Required | Default | Meaning |
| --- | --- | --- | --- |
| `federation.signing_key_path` / `signing_jwk` / `signing_jwk_path` | Yes, one | - | Key that signs the entity configuration. |
| `federation.signing_algorithm` | No | inferred | Entity-configuration signing algorithm. |
| `federation.signing_key_id` | No | key's `kid` | Entity-configuration signing-key ID. |
| `federation.authority_hints` | No | `[]` | Superior entities advertised in the entity configuration. |
| `federation.trust_anchor` | No | `[]` | Pinned trust-anchor entries used to resolve RPs. |
| `federation.entity_configuration_lifetime` | No | `86400` | Entity-configuration lifetime in seconds. |
| `federation.rp_cache_ttl` | No | `3600` | Maximum cache lifetime for automatically registered RP metadata. |
| `federation.request_object_max_age` | No | `300` | Maximum signed request-object age in seconds; `iat` and `exp` are required. |
| `federation.organization_name` | No | - | Organization name published in OP metadata. |
| `federation.organization_uri` | No | - | Organization URI published in OP metadata. |
| `federation.trust_marks` | No | `[]` | Trust-mark objects published in the entity configuration. |
| `federation.trust_anchor[].entity_id` | Yes | - | Trust-anchor entity ID. |
| `federation.trust_anchor[].keys` | Yes | - | Pinned public JWK objects for that anchor. |

#### `saml2` frontend

| Key | Required | Default | Meaning |
| --- | --- | --- | --- |
| `idp_entity_id` | No | `<base_url>/<name>` | SAML IdP entity ID. |
| `idp_key_path` | Yes | - | PEM private key used to sign assertions and responses. |
| `idp_cert_path` | Yes | - | PEM certificate published in IdP metadata. |
| `metadata_signer` | No | unsigned | Name of a top-level `saml_metadata_signer` used to sign the generated IdP metadata document. |
| `assertion_lifetime_seconds` | No | `300` | Assertion validity lifetime in seconds. |
| `sign_assertions` | No | `true` | Sign SAML assertions. At least one signing flag must be true. |
| `sign_responses` | No | `false` | Also sign the Response envelope. At least one signing flag must be true. |
| `name_id_format` | No | persistent NameID URI | Single supported NameID format; mutually exclusive with `name_id_formats`. |
| `name_id_formats` | No | persistent NameID URI only | Supported NameID formats in preference order; mutually exclusive with `name_id_format`. |
| `authn_context_class_ref` | No | - | Default AuthnContextClassRef when the processed response supplies none. |
| `attribute_name_format` | No | `basic` | `basic` for plain names or `uri` for OID names and FriendlyName values from the attribute map. |
| `metadata` | Conditional | - | Registered SP metadata sources. Required unless insecure `allow_unknown_sps` is true. |
| `metadata.local` | No | `[]` | Local `EntityDescriptor` or `EntitiesDescriptor` files. |
| `metadata.mdq` | No | - | MDQ source for SP lookup; see [MDQ options](#mdq-options). The role is forced to `sp`. |
| `want_authn_requests_signed` | No | `false` | Require every AuthnRequest to verify against registered SP keys. |
| `allow_unknown_sps` | No | `false` | Insecure testing mode that accepts unregistered SPs and request-supplied ACS URLs. |
| `policy.<sp-or-default>.attribute_restrictions` | No | release all | Internal attributes released to a specific SP or the `default` entry. A specific entry replaces the default. |
| `organization` | No | - | Organization published in IdP metadata; see [SAML metadata options](#saml-metadata-options). |
| `contact_person` | No | `[]` | Contact entries published in IdP metadata. |
| `backend` | No | - | Backend instance pinned to every flow from this frontend. |

### Backend options

#### `oidc` backend

| Key | Required | Default | Meaning |
| --- | --- | --- | --- |
| `issuer` | Conditional | - | Expected upstream issuer and discovery base. Required for discovery and whenever explicit endpoints are configured. |
| `authorization_endpoint` | Conditional | discovered | Explicit authorization endpoint. Set it together with `token_endpoint`, or omit both for issuer discovery. |
| `token_endpoint` | Conditional | discovered | Explicit token endpoint. Set it together with `authorization_endpoint`, or omit both for issuer discovery. |
| `userinfo_endpoint` | No | discovered | Explicit UserInfo endpoint; omit it when the provider has none. |
| `jwks_uri` | No | discovered | Explicit upstream JWKS URI. |
| `client_id` | Yes | - | Registered upstream OIDC client ID. |
| `client_secret` | Conditional | - | Secret for a `client_secret_*` authentication method. |
| `token_endpoint_auth_method` | No | `client_secret_basic` when a secret exists, otherwise `none` | `client_secret_basic`, `client_secret_post`, `private_key_jwt`, or `none`. |
| `scope` | No | `openid profile email` | Space-separated upstream scopes. |
| `id_token_signed_response_alg` | No | `RS256` | Exact JWS algorithm accepted for upstream ID tokens. |
| `signing_key_path` / `signing_jwk` / `signing_jwk_path` | Conditional, one | - | Client-assertion key required by `private_key_jwt`. |
| `signing_algorithm` | No | inferred | Client-assertion signing algorithm. |
| `signing_key_id` | No | key's `kid` | Client-assertion signing-key ID. |

#### `oidc_federation` backend

| Key | Required | Default | Meaning |
| --- | --- | --- | --- |
| `entity_id` | No | `<base_url>/<name>` | RP federation entity ID and upstream OAuth client ID. |
| `op_entity_id` | Conditional | - | Fixed upstream OP entity ID. Set exactly one of this and enabled `discovery`. Sweden Connect always requires this key. |
| `discovery.enable` | Conditional | `false` | Delegate OP selection to an external discovery service instead of fixing `op_entity_id`. |
| `discovery.service` | Conditional | - | External discovery-service URL; required when discovery is enabled. |
| `scope` | No | `openid profile email`; `openid` with Sweden Connect | Space-separated upstream scopes. |
| `id_token_signed_response_alg` | No | `RS256` | Exact algorithm accepted for upstream ID tokens and published in RP metadata. |
| `signing_key_path` / `signing_jwk` / `signing_jwk_path` | No, one if set | federation signing key | Dedicated `private_key_jwt` and request-object signing key. |
| `signing_algorithm` | No | inferred | Client-authentication signing algorithm. |
| `signing_key_id` | No | key's `kid` | Client-authentication signing-key ID. |
| `federation` | Yes | - | Federation entity-signing and trust configuration, detailed below. |
| `profile` | No | - | Set to `sweden_connect` to enable the [SverigeID profile](sverigeid.md). |
| `redis_url` | No | in-memory | Shared Sweden Connect transaction-store Redis URL. |
| `environment` | Conditional | - | Sweden Connect environment: `local`, `sandbox`, `qa`, or `production`. |
| `required_trust_marks` | No | `[]` | Additional trust-mark types the resolved upstream OP must carry. |
| `presentation` | No | `{}` | Sweden Connect RP presentation metadata; accepted names are listed in the federation frontend table. |
| `subject_type` | No; Sweden Connect only | `public` with Sweden Connect, otherwise `pairwise` | Registered upstream subject type: `public` or `pairwise`. |
| `id_token_signing_alg_values_supported` | No; Sweden Connect only | `[id_token_signed_response_alg]` | Algorithms published and accepted for upstream ID tokens; must contain `id_token_signed_response_alg`. |
| `id_token_encryption.alg` | No; Sweden Connect only | - | Registered ID-token JWE key-management algorithm; requires a matching active decryption key. |
| `id_token_encryption.enc` | Required with its `alg` | - | Registered ID-token JWE content-encryption algorithm. |
| `userinfo_encryption.alg` | No; Sweden Connect only | - | Registered UserInfo JWE key-management algorithm; requires a matching active decryption key. |
| `userinfo_encryption.enc` | Required with its `alg` | - | Registered UserInfo JWE content-encryption algorithm. |
| `rotation.signing_public_jwks` | No | `[]` | Additional public signing JWKs published during rollover. |
| `rotation.decryption_jwk_paths` | No | `[]` | Active private response-decryption JWK files. |
| `rotation.retired_decryption_jwk_paths` | No | `[]` | Retired private response-decryption JWK files accepted but no longer published. |

| Federation key | Required | Default | Meaning |
| --- | --- | --- | --- |
| `federation.signing_key_path` / `signing_jwk` / `signing_jwk_path` | Yes, one | - | Key that signs the RP entity configuration. |
| `federation.signing_algorithm` | No | inferred | Entity-configuration signing algorithm. |
| `federation.signing_key_id` | No | key's `kid` | Entity-configuration signing-key ID. |
| `federation.authority_hints` | No | `[]` | Superior entities advertised in the entity configuration. |
| `federation.trust_anchor` | Yes, at least one | - | Pinned anchors used to resolve the upstream OP. |
| `federation.entity_configuration_lifetime` | No | `86400` | Entity-configuration lifetime in seconds. |
| `federation.op_cache_ttl` | No | `3600` | Maximum cache lifetime for resolved OP metadata. |
| `federation.organization_name` | No | - | Organization name published in RP metadata. |
| `federation.organization_uri` | No | - | Organization URI published in RP metadata. |
| `federation.trust_marks` | No | `[]` | Trust-mark objects published at the entity-configuration root. |
| `federation.trust_anchor[].entity_id` | Yes | - | Trust-anchor entity ID. |
| `federation.trust_anchor[].keys` | Yes | - | Pinned public JWK objects for that anchor. |

#### `saml2` backend

| Key | Required | Default | Meaning |
| --- | --- | --- | --- |
| `sp_entity_id` | No | `<base_url>/<name>` | SAML SP entity ID. |
| `sp_key_path` | Yes | - | PEM private key used to sign AuthnRequests. |
| `sp_cert_path` | No | - | PEM certificate published in SP metadata. |
| `metadata_signer` | No | unsigned | Name of a top-level `saml_metadata_signer` used to sign the generated SP metadata document. |
| `idp_entity_id` | Conditional | - | Expected static IdP issuer, or the default/fallback IdP in MDQ mode. Static mode requires it; MDQ mode requires this or `disco_srv`. |
| `idp_sso_url` | Static mode | - | Static upstream IdP SSO endpoint. Omit in MDQ mode. |
| `idp_cert_path` | Static mode | - | Static upstream IdP signing certificate. Omit in MDQ mode. |
| `disco_srv` | No; MDQ only | - | SAML IdP discovery-service URL used when a flow has no selected IdP. |
| `idp_scopes` | No; static only | `[]` | Trusted Shibboleth scopes published to response micro-services. |
| `idp_assurance_certifications` | No; static only | `[]` | Trusted assurance certifications for the static IdP. |
| `idp_entity_categories` | No; static only | `[]` | Trusted entity categories for the static IdP. |
| `mdq` | No | - | Enable dynamic IdP metadata; see [MDQ options](#mdq-options). |
| `sign_authn_requests` | No | `false` | Sign outgoing AuthnRequests. |
| `name_id_format` | No | - | Requested upstream NameID format. |
| `security` | No | `permissive` | Validation preset: `permissive`, `production`, or `strict`. New production deployments should set this explicitly. |
| `accepted_time_diff_secs` | No | preset (`600` permissive; `180` production/strict) | Clock-skew tolerance overriding the security preset. |
| `passthrough_unmapped_attributes` | No | `false` | Keep unknown inbound attributes under a normalized internal name. Frontends still release only mapped names. |
| `scope_subject_id_by_issuer` | No; MDQ only | `false` | Scope every composed or raw upstream subject by its verified issuer. This changes downstream identifiers. |
| `allow_unsolicited` | No | `false` | Accept IdP-initiated Responses without `InResponseTo` only within an existing proxy flow. |
| `encryption_keypairs` | No | `[]` | Private-key entries used to decrypt encrypted assertions and NameIDs. |
| `encryption_keypairs[].key_path` | Yes per entry | - | PEM private decryption key. |
| `encryption_keypairs[].cert_path` | No | - | Matching certificate published for encryption; omit for a retired decrypt-only key. |
| `organization` | No | - | Organization published in SP metadata; see [SAML metadata options](#saml-metadata-options). |
| `contact_person` | No | `[]` | Contact entries published in SP metadata. |

#### MDQ options

These keys are used by the SAML backend's `mdq` table and by the SAML
frontend's `metadata.mdq` table. The frontend forces the required role to `sp`.

| Key | Required | Default | Meaning |
| --- | --- | --- | --- |
| `url` | Yes | - | MDQ server base URL. |
| `signing_cert_path` | Conditional | - | PEM certificate used to verify signed entity metadata. Required unless insecure `allow_unverified` is true. |
| `transform` | No | `url_encoded` | Entity-ID path transform: `url_encoded` or `sha1`. |
| `require_role` | No | `idp` | Required metadata role: `idp`, `sp`, or `any`. |
| `fallback_ttl_secs` | No | metadata-driven | Cache TTL when metadata omits both `validUntil` and `cacheDuration`. |
| `allow_unverified` | No | `false` | Accept unverified metadata. Testing only; prohibited by the step-up service. |

#### SAML metadata options

The SAML frontend and backend share these optional publication tables.

| Key | Required | Default | Meaning |
| --- | --- | --- | --- |
| `organization.name` | Yes when table exists | - | Organization name. |
| `organization.display_name` | Yes when table exists | - | Human-readable organization display name. |
| `organization.url` | Yes when table exists | - | Organization URL. |
| `organization.lang` | No | `en` | `xml:lang` for organization strings. |
| `contact_person[].contact_type` | Yes per entry | - | `technical`, `support`, `administrative`, `billing`, or `other`. |
| `contact_person[].email_address` | No | - | Contact email address. |
| `contact_person[].given_name` | No | - | Contact given name. |
| `contact_person[].sur_name` | No | - | Contact surname. |
| `contact_person[].company` | No | - | Contact company. |

### Backend selection

With more than one `[[backend]]`, every authentication flow is steered to exactly
one of them. The choice is resolved with this precedence (first match wins):

1. **Frontend pin** - a frontend with `backend = "<name>"` in its `config` always
   routes its flows to that backend.
2. **Micro-service routing** - a request-path service such as
   [`custom_routing`](micro-services.md#routing-the-flow-custom_routing-and-idp_hinting)
   (often fed by
   [`idp_hinting`](micro-services.md#routing-the-flow-custom_routing-and-idp_hinting))
   sets the target backend per
   request.
3. **Default backend** - the **first** `[[backend]]` in the file, used when
   nothing above selected one.

The frontend pin is the most direct way to say *"this entry point always talks to
that upstream."* For example, a SAML IdP frontend that should always authenticate
against an OIDC upstream, alongside an OIDC OP frontend pinned to a SAML SP
backend:

```toml
# Two backends. "FederationSP" is listed first, so it is the default.
[[backend]]
type = "oidc_federation"
name = "FederationSP"
  [backend.config]
  # … RP/federation keys …

[[backend]]
type = "saml2"
name = "SamlSP"
  [backend.config]
  # … SP keys …

# A SAML IdP frontend, pinned to the federation backend regardless of routing.
[[frontend]]
type = "saml2"
name = "SamlIdP"
  [frontend.config]
  backend = "FederationSP"
  # … IdP keys …

# An OIDC OP frontend, pinned to the SAML SP backend.
[[frontend]]
type = "oidc"
name = "OidcOP"
  [frontend.config]
  backend = "SamlSP"
  # … OP keys …
```

`backend` is optional and accepted by all three frontends (`oidc`,
`oidc_federation`, `saml2`). It must name a configured `[[backend]]`; an unknown
name fails the flow at runtime with an unknown-module error (the same surface as
a `custom_routing` rule pointing at a missing backend). Because the pin sits
above micro-service routing, a pinned frontend ignores `custom_routing` /
`idp_hinting` for backend selection. The request-path services still execute, so
other effects (for example, a target-entity decoration consumed by the selected
backend) still apply. Leave `backend` unset when you want those services to
choose the backend (ADR 0027).

### Mount points

A module named `Saml2` is mounted at `<base_url>/Saml2`, and its endpoints hang
off that prefix - e.g. the SAML backend serves `…/Saml2/acs` and
`…/Saml2/metadata`; the federation OP serves `…/OIDFed/authorization`,
`…/OIDFed/token`, `…/OIDFed/jwks` and `…/OIDFed/.well-known/openid-federation`.

> **Reverse-proxy note.** Some identifiers must live at a fixed well-known path
> on the bare host. For example an OpenID-Federation entity whose `entity_id` is
> the bare host serves its entity configuration under `/<name>/.well-known/…`,
> so the fronting reverse proxy should rewrite
> `/.well-known/openid-federation` → `/<name>/.well-known/openid-federation`.

### Splitting config out with `include`

Any module's `config` table can be pulled into its own file with `include`
(path relative to the main config file). The included file *replaces* the inline
`config`:

```toml
[[frontend]]
type = "oidc_federation"
name = "OIDFed"
include = "plugins/oidfed.toml"
```

`include` replaces the **whole** plugin `config` (TOML, path relative to this
file). To externalize **only** the OIDC client roster while keeping keys and
other settings inline, use the `oidc`/`oidc_federation` frontends'
[`clients_file`](built-in-plugins.md#client-roster-from-a-file) key instead - a
JSON array of clients, merged with any inline `clients`, with its path read
relative to the working directory (like the key paths beside it).

## SAML MDQ and discovery

The `saml2` backend has two upstream-metadata modes:

1. **Static single-IdP mode.** Pin one IdP with `idp_entity_id`,
  `idp_sso_url`, and `idp_cert_path`.
2. **MDQ federation mode.** Keep `idp_entity_id` as the default/fallback IdP,
  and add `[backend.config.mdq]` so the backend resolves the selected IdP's
  metadata on demand from an MDQ server.

In MDQ mode, the chosen IdP can arrive on the auth request as an `entityID`
parameter (a discovery-service return, a frontend-specific handoff, or a
reverse-proxy rewrite) - or the backend runs the discovery itself when
`disco_srv` is configured. The flow:

1. Read `entityID` from the inbound query or form parameters. If it is absent,
  fall back to the configured `idp_entity_id`. With neither, redirect the user
  to `disco_srv` (`?entityID=<sp_entity_id>&return=…/<name>/disco`, the
  SP-initiated Identity Provider Discovery Service Protocol); the discovery
  service sends them back to `…/<name>/disco` with the chosen `entityID`.
2. Resolve that entity from the MDQ server, require the configured role, and
  send the AuthnRequest to the entity's HTTP-Redirect `SingleSignOnService`.
3. Persist the chosen `entityID` in the encrypted state cookie (the discovery
  round-trip needs no other state; the in-flight frontend request already
  rides the cookie).
4. On the ACS, re-resolve metadata for that same persisted `entityID`, build a
  verifier from its signing certificates, and validate the SAML Response
  against that IdP rather than trusting the unverified `Issuer` alone.

This gives tunnelbana the same practical split SATOSA uses: discovery chooses
the target IdP before the backend sends the AuthnRequest, and the ACS verifies
the response against the IdP that was actually selected for the flow. With
`disco_srv` set, SP metadata also publishes the
`<idpdisc:DiscoveryResponse>` extension so the federation knows the return
endpoint. `disco_srv` requires MDQ mode; the state cookie must survive the
top-level cross-site discovery hop (`cookie_same_site = "None"`, or `"Lax"`
for GET returns). See ADR 0007.

The trust anchor for all of this is `mdq.signing_cert_path`: the federation's
metadata-signing certificate (PEM). Every entity statement fetched from the
MDQ server is signature-verified against it, so the MDQ server itself never
has to be trusted. Without it the backend refuses to start unless
`allow_unverified = true` is set explicitly (testing only). See
[MDQ options](built-in-plugins.md#mdq-options) for the full key reference.

The `saml2` **frontend** has its own metadata requirement in the other
direction: downstream SPs must be registered via
`[frontend.config.metadata]` (local files and/or MDQ with the role forced to
`"sp"`) before their AuthnRequests are accepted - see the
[plugin reference](built-in-plugins.md#saml2-frontend---identity-provider).

## `${ENV}` interpolation

Anywhere in the config (and in included files), `${VAR}` is replaced by the
environment variable `VAR` before parsing. Interpolation applies to the raw
file text, **including comments** — an unset variable fails configuration
loading with an error naming the variable (matching SATOSA's `!ENV`), so
avoid writing a literal `${...}` pattern in comments. Use this to keep
secrets out of the file:

```toml
state_encryption_key = "${TUNNELBANA_STATE_KEY}"
```

## The attribute map

The `attributes` file mirrors SATOSA's `internal_attributes.yaml`: it maps an
**internal** attribute name to the **external** names used by each protocol
profile (`openid`, `saml`). Frontends and backends only ever deal in internal
names; the map translates at the edges.

```toml
# config/attributes.toml
user_id_from_attrs = ["subject-id"]

[attributes.mail]
openid = ["email"]
saml   = { names = ["mail", "email", "emailAddress"], oid = "urn:oid:0.9.2342.19200300.100.1.3", friendly_name = "mail" }

[attributes.givenname]
openid = ["given_name"]
saml   = ["givenName"]              # plain-list form, still valid

[attributes.authenticating_authority]
openid = ["authenticating_authority"] # trusted upstream issuer claim

[attributes.edupersonprincipalname]
saml   = { names = ["eduPersonPrincipalName"], oid = "urn:oid:1.3.6.1.4.1.5923.1.1.1.6", friendly_name = "eduPersonPrincipalName" }

[attributes.subject-id]
openid = ["sub"]
saml   = { names = ["subject-id"], oid = "urn:oasis:names:tc:SAML:attribute:subject-id", friendly_name = "subject-id" }
```

| Key | Required | Default | Meaning |
| --- | --- | --- | --- |
| `user_id_from_attrs` | No | `[]` | Ordered internal attributes whose values are composed into a subject ID when a backend does not provide one. |
| `user_id_to_attr` | No | - | Internal attribute that also receives the selected subject ID. |
| `attributes.<internal>.<profile>` | No | - | Profile mapping in plain-list form or the detailed form below. Profiles normally include `openid` and `saml`. |
| `attributes.<internal>.<profile>.names` | No | `[]` | Priority-ordered external names; the first name is canonical for outbound mapping. |
| `attributes.<internal>.<profile>.oid` | No | - | Attribute OID URN used and matched by SAML URI-name mode. |
| `attributes.<internal>.<profile>.friendly_name` | No | - | SAML FriendlyName, also accepted during inbound mapping. |

- Each `[attributes.<internal>]` table lists the external names per profile. On
  the way **in** from a protocol, any matching external name is collected under
  `<internal>`; on the way **out**, the internal value is emitted under the
  first external name for the target profile.
- A profile entry is either a **plain list** of names (the legacy form) or a
  **detailed table** with `names`, an `oid` urn and a `friendly_name`. The OID
  and FriendlyName are also matched on the way in, and they feed the SAML
  frontend's `attribute_name_format = "uri"` mode (OID-named attributes, as
  SWAMID SPs expect).
- `user_id_from_attrs` lists the internal attributes used to compose the
  subject identifier when a backend does not supply one directly.
- `user_id_to_attr`, when set, also copies the selected subject identifier into
  that internal attribute.

`authenticating_authority` is a reserved release-control mapping for both the
`oidc` and `oidc_federation` frontends, not an ordinary attribute. Its OpenID
name is populated only from the validated upstream issuer, advertised in
discovery, and may be renamed by changing the first mapped name. Provider-owned
ID-token claim names such as `sub`, `iss`, `nonce`, and `acr` are rejected at
startup. Omit the mapping to suppress the claim. See
[Trusted upstream authentication authority](attributes.md#trusted-upstream-authentication-authority)
for the trust and collision rules.

For the SAML backend in MDQ mode, `user_id_from_attrs` is also the preferred
way to select a federation-stable primary identifier. If the configured
attributes compose a subject, tunnelbana uses that value downstream; otherwise
it falls back to the raw SAML `NameID`. When that fallback is a persistent
`NameID` from MDQ mode, tunnelbana scopes it by the upstream IdP issuer before
handing it to downstream frontends, so two IdPs that mint the same persistent
identifier do not collide.

In practice, prefer a federation-stable internal attribute such as
`edupersontargetedid`, `epuid`, or another deployment-specific stable user
identifier over the raw `NameID` when you run against multiple IdPs.

## Keys: PEM or JWK

Anywhere a plugin needs a signing key it accepts **one** of three forms (they
share the same `signing_*` field names):

```toml
# 1. a PEM/DER file on disk
signing_key_path  = "keys/op.key"

# 2. an inline JWK
signing_jwk       = { kty = "EC", crv = "P-256", d = "…", x = "…", y = "…" }

# 3. a JWK in its own file
signing_jwk_path  = "keys/op.jwk"

# common modifiers
signing_algorithm = "ES256"     # inferred from the key if omitted (RSA→RS256, P-256→ES256)
signing_key_id    = "op-key-1"  # the JWK `kid`
```

PEM loading auto-detects RSA, EC P-256/P-384 and Ed25519 private keys (SEC1 or
PKCS#8). Everything is normalised to a `jose_rs::Jwk` internally.

### PQC signing keys for OIDC

Standard builds enable the workspace's jose-rs `post-quantum` support for OIDC
and OpenID Federation signing and verification. Supported JOSE algorithm names are:

- `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`
- `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-87-ES384`
- `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed448`

Use an AKP JWK generated by jose-rs, supplied through `signing_jwk` or
`signing_jwk_path`, and set `signing_algorithm` explicitly to its `alg` value.
The PEM loader and automatic algorithm inference do not support these keys.
For example, in an `oidc` frontend:

```toml
signing_jwk_path  = "keys/op-mldsa65.jwk"
signing_algorithm = "ML-DSA-65"
signing_key_id    = "op-pqc-1"
```

For an `oidc` or `oidc_federation` backend verifying this OP's tokens, set:

```toml
id_token_signed_response_alg = "ML-DSA-65"
```

This verification policy is independent of `signing_algorithm`, which controls
outbound client assertions; the federation key has its own `signing_algorithm`
under `[backend.config.federation]` or `[frontend.config.federation]`. Federation
request objects and entity configurations can also use these keys. Each peer
must support the selected algorithm and jose-rs's AKP representation. Composite
ML-DSA uses the draft JOSE representation implemented by the workspace's jose-rs.

Use authorization code flow (`response_type=code`) for PQC ID tokens. Grindvakt
0.8.1 rejects hybrid and implicit combinations that require `c_hash` or
`at_hash` because it does not define PQC hash mappings for those claims. Token
signatures and public keys are larger, so increase HTTP size limits for the
chosen algorithm. Enabling these algorithms does not change existing signing
keys or the default upstream `RS256` verification policy; opt in through
configuration.

## Validation

On startup tunnelbana fails fast if `base_url` or `state_encryption_key` is
empty, if a module's `type` is not a registered plugin, or if a plugin rejects
its own config (e.g. a missing key file).
