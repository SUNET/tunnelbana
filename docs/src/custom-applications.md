# Reusable applications and the local OIDC example

The `tunnelbana` package is both a library and the unchanged `tunnelbana`
binary. Downstream Rust applications use `ServerBuilder` to add plugin
constructors and Actix routes while retaining built-in protocols, configured
Python support, TLS reload, and the proxy fallback.

```rust
use tunnelbana_runtime::{actix_web::web, ServerBuilder};

ServerBuilder::new()
    .extend_registry(|registry| registry.register_microservice("my_type", MyService::build))
    .configure_routes(|routes| {
        routes.route("/application/status", web::get().to(status));
    })
    .bind("127.0.0.1:8080")
    .initialize_tracing()
    .run("config/proxy.toml")
    .await?;
```

Built-ins register first, configured Python second, and application extensions
last. Frontend and backend constructors may capture shared state, just like
microservices (see [shared OIDC storage](writing-a-plugin.md#shared-oidc-storage-and-policy-context)).
Registering a type again replaces its constructor, preserving the registry's last-registration-wins rule. HTTP route order
is reserved `/`, `/assets/tunnelbana.png`, and `/health` routes; application
routes; then the proxy fallback. Omit `initialize_tracing()` if the application
already owns the global subscriber. Bind precedence is the explicit builder
value, `TUNNELBANA_BIND`, then `127.0.0.1:8080`.

## Dependency layouts

Inside this workspace, the example uses a renamed path dependency:

```toml
tunnelbana-runtime = { package = "tunnelbana", path = "../../crates/tunnelbana" }
```

A sibling repository uses the path from that repository to this checkout:

```toml
tunnelbana-runtime = { package = "tunnelbana", path = "../tunnelbana/crates/tunnelbana" }
```

The local package name matching a crates.io package is irrelevant: Cargo uses
the explicit `path`, and the dependency alias controls the Rust import name.
Do not mix path and Git copies of Tunnelbana in one dependency graph. Rust then
sees duplicate `tunnelbana-core` types, so a `Context` or plugin trait from one
copy is not compatible with the nominally identical type from the other.

## Unsafe backendless OIDC example

`examples/custom-application` is intentionally unsafe and development-only. It
does not authenticate anyone: it trusts one of three fictional profile buttons.
It uses `example.test` identities, a checked-in demo signing key, an HTTP cookie,
and process-local sessions. Never deploy it as an identity service.

Run it from the workspace root:

```console
cargo run -p tunnelbana-custom-app-example
```

The status route is `http://127.0.0.1:8080/example/status`; OIDC discovery is
at `http://127.0.0.1:8080/oidc/.well-known/openid-configuration`. The chooser
has Ada Admin, Sam Student, and Riley Reviewer. Sessions last one hour, are
limited to 128 live entries, rotate after selection, and disappear on restart.
Profile selection prepares a session, but the session and cookie are committed
only after the core accepts and finalizes the one-time local-authentication
continuation. A rejected or unsealable completion therefore creates no reusable
login session.
Logout at `http://127.0.0.1:8080/local-login/logout`.

### External RP walkthrough with fixed PKCE

This walkthrough uses the public client `example-public-client` and callback
`http://127.0.0.1:9000/callback`. Start a disposable listener in another shell:

```console
python3 -m http.server 9000 --bind 127.0.0.1
```

Use this fixed development-only PKCE pair:

```text
verifier:  tunnelbana-example-pkce-verifier-0123456789abcdef
challenge: lU7exj5GF_edSsFwtKQTBw2g1dHA3wUEcCMVGDWOTNE
```

Open the following URL in a browser, choose a profile, and copy `code` from the
callback URL printed by the listener:

```text
http://127.0.0.1:8080/oidc/authorization?response_type=code&client_id=example-public-client&redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcallback&scope=openid%20profile%20email&state=walkthrough&code_challenge=lU7exj5GF_edSsFwtKQTBw2g1dHA3wUEcCMVGDWOTNE&code_challenge_method=S256
```

Exchange the code, then copy `access_token` from the JSON response:

```console
curl -sS -X POST http://127.0.0.1:8080/oidc/token \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode grant_type=authorization_code \
  --data-urlencode client_id=example-public-client \
  --data-urlencode redirect_uri=http://127.0.0.1:9000/callback \
  --data-urlencode code=PASTE_CODE \
  --data-urlencode code_verifier=tunnelbana-example-pkce-verifier-0123456789abcdef

curl -sS http://127.0.0.1:8080/oidc/userinfo \
  -H 'authorization: Bearer PASTE_ACCESS_TOKEN'
```

UserInfo returns the selected subject plus name, email, affiliation, roles, and
groups. Repeating authorization in the same browser reuses the demo session;
add `prompt=login` (or any `max_age`) to show the chooser again. A new private
window with `prompt=none` returns `login_required` instead of HTML.

