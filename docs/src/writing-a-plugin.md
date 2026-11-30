# Writing a plugin

A plugin is a Rust type that implements one of three traits from
`tunnelbana_core::plugin` and is registered under a `type` string. This chapter
walks through the traits and the supporting types, then dissects the **OpenID
Federation frontend** (`tunnelbana-plugins/src/federation_frontend.rs`) as a
complete, real example, and finishes with how to register your own.

## The traits

```rust
#[async_trait]
pub trait Frontend: Send + Sync {
    fn name(&self) -> &str;

    /// The endpoints this frontend serves. `backend_names` lets you mount
    /// per-backend routes if needed.
    fn register_endpoints(&self, backend_names: &[String]) -> Vec<Route>;

    /// An inbound hit on one of those endpoints.
    async fn handle_endpoint(&self, ctx: &mut Context, route_id: &str)
        -> Result<FrontendAction>;

    /// Render a successful auth (from a backend) into this protocol.
    async fn handle_authn_response(&self, ctx: &mut Context, response: InternalData)
        -> Result<Response>;

    /// Render a backend error back to the downstream RP/SP.
    async fn handle_backend_error(&self, ctx: &mut Context, error: &Error)
        -> Result<Response>;
}

#[async_trait]
pub trait Backend: Send + Sync {
    fn name(&self) -> &str;
    fn register_endpoints(&self) -> Vec<Route>;
    /// Begin authentication upstream (e.g. return a redirect to the IdP/OP).
    async fn start_auth(&self, ctx: &mut Context, request: InternalData) -> Result<Response>;
    /// Optional saved-login acceptance; default declines.
    async fn restore_authn_context(&self, ctx: &mut Context, response: &InternalData)
        -> Result<bool> { Ok(false) }
    /// An inbound hit on a backend endpoint (e.g. the ACS / callback).
    async fn handle_endpoint(&self, ctx: &mut Context, route_id: &str) -> Result<BackendAction>;
}

#[async_trait]
pub trait MicroService: Send + Sync {
    fn name(&self) -> &str;
    async fn process_request(&self, ctx: &mut Context, data: InternalData) -> Result<InternalData>;
    /// Optional verified upstream identity; default: normal login.
    async fn try_authenticate(&self, ctx: &mut Context, request: &InternalData)
        -> Result<Option<InternalData>> { Ok(None) }
    async fn authenticate_locally(&self, ctx: &mut Context, request: &InternalData)
        -> Result<LocalAuthenticationAction> { Ok(LocalAuthenticationAction::Continue) }
    async fn process_response(&self, ctx: &mut Context, data: InternalData) -> Result<InternalData>;
    async fn process_response_action(&self, ctx: &mut Context, data: InternalData)
        -> Result<MicroServiceResponseAction>;
    fn register_endpoints(&self) -> Vec<Route> { Vec::new() }
    async fn handle_endpoint(&self, ctx: &mut Context, route_id: &str) -> Result<MicroServiceAction>;
}
```

This chapter dissects a **frontend**. For the `MicroService` trait specifically -
how `process_request`/`process_response` map onto the request and response
paths, the decoration signals services exchange, a worked "writing your own"
example, and how to scope a service to specific SPs/IdPs - see the
[Micro-services](micro-services.md) chapter.

The three return enums drive the proxy:

```rust
pub enum FrontendAction {
    Respond(Response),                                   // a finished HTTP response
    StartAuth { request: InternalData, target_backend: Option<String> },
}
pub enum BackendAction {
    Respond(Response),          // a finished HTTP response (e.g. SP metadata)
    AuthResponse(InternalData), // forward back to the originating frontend
}
pub enum MicroServiceAction {
    Respond(Response),                       // a finished HTTP response (e.g. a consent page)
    ResumeRequest { request: InternalData }, // resume the request-path pipeline
    ResumeResponse { response: InternalData }, // resume the response-path pipeline
    CompleteAuthentication { response: InternalData }, // finish this service's local flow
    CompleteAuthenticationWithCommit { // finish, then publish reusable application state
        response: InternalData,
        commit: Box<dyn LocalAuthenticationCommit>,
    },
}
pub enum LocalAuthenticationAction {
    Continue,
    Authenticated(InternalData),
    Respond(Response),
}
pub enum MicroServiceResponseAction {
    Continue(InternalData), // keep running response services
    Respond(Response),      // suspend with a browser challenge
}
```

A micro-service only needs `handle_endpoint` (and therefore
`MicroServiceAction`) when it registers its own routes - the default
implementation returns an error. Most endpoints wrap their result in
`MicroServiceAction::Respond`. `ResumeRequest` is for suspend/resume services
(e.g. `disco_to_target_issuer`, ADR 0053): the proxy re-enters the
request-path pipeline with the restored `InternalData`, running only the
micro-services listed *after* the resuming one, then dispatches to a backend
as usual. The resuming service must restore `ctx.target_frontend` (and set any
routing decorations such as `KEY_TARGET_ENTITYID`) before returning it.
`ResumeResponse` is the symmetric callback action for a service that suspended
`process_response_action`; the proxy resumes with only later response services
and then invokes the originating frontend.

`authenticate_locally` is called only when no backend is selected, after all
request transforms. `Authenticated` starts the full response pipeline at zero.
`Respond` starts an interactive flow unless the request is passive. Its callback
must be an endpoint of the same service and return `CompleteAuthentication`.
The proxy restores the original requester, consumes the encrypted one-time
continuation marker, and rejects unsolicited, wrong-service, or replayed
completion. Marker retention covers the configured state-cookie lifetime and
accepted clock skew, including process-lifetime retention for non-expiring
cookies. The process-local store rejects new completions after 4096 live markers
rather than evicting replay protection. Local authenticators should additionally
bind their own callback fields (for example with a constant-time compared nonce)
because their form inputs remain application-specific.

A local authenticator that creates reusable application state, such as a login
session, must prepare that state and return
`CompleteAuthenticationWithCommit`. The proxy calls its
`LocalAuthenticationCommit` only after it accepts the continuation, accepts the
response pipeline result, and successfully seals the resulting flow state. The
commit returns the session cookies to emit. It must validate capacity and other
fallible conditions before changing its store, and must leave no usable session
when it returns an error. `CompleteAuthentication` remains appropriate for
stateless completion. Starting any new frontend authentication transaction with
the same flow cookie invalidates an older pending local continuation before
request-path policy runs.

## Supporting types

### `BuildContext`

Every constructor receives a `&BuildContext`:

```rust
pub struct BuildContext {
    pub name: String,                       // this instance's name (from config)
    pub base_url: String,
    pub config: serde_json::Value,          // this plugin's config table
    pub attribute_mapper: Arc<AttributeMapper>,
    pub http_client: Arc<dyn HttpClient>,   // outbound HTTP (reqwest-backed)
    pub secret: String,                     // global state secret, for derived keys
    pub previous_secrets: Vec<String>,       // decryption-only rotation secrets
}

impl BuildContext {
    pub fn parse_config<T: DeserializeOwned>(&self) -> Result<T>;  // typed config
    pub fn module_base(&self) -> String;                          // <base_url>/<name>
}
```

Define a `#[derive(Deserialize)]` struct for your config and call
`bx.parse_config()` - the `config` TOML table is already converted to JSON, so
serde does the rest.

### `Route`

```rust
Route::exact("OIDFed/authorization", "authorization")
```

`Route::exact(path, id)` registers a **literal** path, matched by string
equality. This is the right choice for fixed endpoints and is what every
built-in plugin uses: the router keeps exact routes in a hash map and resolves
them in O(1), independent of how many modules are mounted (see
[ADR 0029](https://github.com/SUNET/tunnelbana/blob/main/docs/adr/0029-router-exact-match-dispatch.md)). The second argument is
an opaque `route_id` your `handle_endpoint` matches on. Build paths relative to
`module_base()` so a renamed instance keeps working. Routing matches the request
path with the leading `/` stripped, so a route's name prefix must be non-empty.

If you genuinely need a pattern, `Route::new(pattern, id)` takes a regex
(anchored to `^…$` unless it already starts with `^`). Regex routes fall back to
a linear scan and an exact route always wins over them, so prefer `Route::exact`
unless the path is truly dynamic.

### The `Context`

`handle_endpoint`, `start_auth`, etc. receive `&mut Context`, which carries the
parsed request and the encrypted flow state:

```rust
ctx.request.query.get("client_id");      // query params
ctx.request.form.get("SAMLResponse");    // POST form fields
ctx.request.authorization();             // the Authorization header
ctx.request.bearer_token();              // its bearer token, if any
ctx.request.cookies.get("__Host-LOGIN"); // an untrusted browser cookie

ctx.state.set_value(&self.name, "authz_request", json_value);
ctx.state.get_value(&self.name, "authz_request");
ctx.state.get_str(&self.name, "authn_id");
ctx.state.clear_namespace(&self.name);   // wipe this plugin's state
```

Always namespace state with your instance `name` so two instances of the same
plugin don't collide.

Plugins append response cookie header values to `ctx.set_cookies`. Native
plugins must emit valid HTTP headers; the Python adapter also rejects empty,
non-ASCII or control-containing cookie strings and enforces append-only output.
Queued cookies are attached even when the flow returns an error.

`try_authenticate` runs after request transforms and backend selection, unless
`force_authn` is true. Return an authenticated, unexpired upstream identity,
before frontend-specific transformations. The selected backend must accept it
through `restore_authn_context`; then the proxy restores the current requester
and runs all response services. Custom backends should retain the default
refusal until they can validate issuer, assurance and metadata requirements.
See the [saved-login contract](python-microservices.md#reusing-a-saved-login).

## Worked example: the OpenID Federation frontend

The federation OP is a good template because it exercises every part of the
`Frontend` trait. The full source is
`tunnelbana-plugins/src/federation_frontend.rs`; the essentials follow.

### 1. Config structs

Nested `#[derive(Deserialize)]` structs mirror the TOML. Note `entity_id` is
optional and defaults to the module base:

```rust
#[derive(Debug, Deserialize)]
struct FederationFrontendConfig {
    #[serde(default)] entity_id: Option<String>,
    #[serde(default)] signing_key_path: Option<String>,
    #[serde(default)] signing_jwk: Option<Value>,
    #[serde(default)] signing_jwk_path: Option<String>,
    #[serde(default)] signing_algorithm: Option<String>,
    #[serde(default)] signing_key_id: Option<String>,
    #[serde(default)] clients: Vec<Client>,
    federation: FederationConfig,
}

#[derive(Debug, Deserialize)]
struct TrustAnchorConfig { entity_id: String, keys: Vec<Value> }
```

### 2. `build` - the constructor

```rust
pub fn build(bx: &BuildContext) -> Result<Box<dyn Frontend>> {
    let cfg: FederationFrontendConfig = bx.parse_config()?;
    let module_base = bx.module_base();

    // entity_id defaults to the module base, but can be overridden so the OP
    // keeps a stable federation identity independent of where endpoints live.
    let issuer = cfg.entity_id.clone().unwrap_or_else(|| module_base.clone());

    // Load keys via the shared helper (PEM, inline JWK, or JWK file).
    let op_key  = load_signing_key(cfg.signing_jwk.as_ref(), cfg.signing_key_path.as_deref(), /*…*/)?;
    let fed_key = load_signing_key(/* federation key fields */)?;

    // Provider metadata: issuer = entity_id, endpoints = module_base.
    let mut metadata = ProviderMetadata::new(issuer.clone(), &module_base);
    metadata.extra.insert("client_registration_types_supported".into(),
                          serde_json::json!(["automatic"]));
    metadata.request_parameter_supported = true;

    // … build the Provider, trust-anchor JWKS map, etc. …

    Ok(Box::new(FederationFrontend { name: bx.name.clone(), issuer,
        endpoint_base: module_base, /* … */ http: bx.http_client.clone(), /* … */ }))
}
```

Two lessons here:

- **Derive, don't hardcode.** `issuer`/`entity_id` and the endpoint base are
  kept separate so the public identifier and the URL layout can differ.
- **Take what you need from `BuildContext`** - the HTTP client (for trust-chain
  resolution), the attribute mapper, and `secret` (for the token codec).

### 3. `register_endpoints` - the routes

```rust
fn register_endpoints(&self, _backend_names: &[String]) -> Vec<Route> {
    vec![
        Route::exact(self.route(".well-known/openid-federation"), "entity_configuration"),
        Route::exact(self.route(".well-known/openid-configuration"), "discovery"),
        Route::exact(self.route("jwks"),          "jwks"),
        Route::exact(self.route("authorization"), "authorization"),
        Route::exact(self.route("token"),         "token"),
        Route::exact(self.route("userinfo"),      "userinfo"),
    ]
}
// where:  fn route(&self, suffix: &str) -> String { format!("{}/{}", self.name, suffix) }
```

### 4. `handle_endpoint` - dispatch on `route_id`

```rust
async fn handle_endpoint(&self, ctx: &mut Context, route_id: &str) -> Result<FrontendAction> {
    match route_id {
        "entity_configuration" => Ok(FrontendAction::Respond(
            Response::new(200)
                .with_header("content-type", "application/entity-statement+jwt")
                .with_body(self.entity_configuration()?.into_bytes()))),
        "discovery" => Ok(FrontendAction::Respond(Response::json(&self.provider.discovery_document())?)),
        "jwks"      => Ok(FrontendAction::Respond(Response::json(&self.provider.jwks_document())?)),
        "authorization" => self.handle_authorization(ctx).await,
        "token"     => Ok(FrontendAction::Respond(self.handle_token(ctx).await)),
        "userinfo"  => Ok(FrontendAction::Respond(self.handle_userinfo(ctx).await)),
        other => Err(Error::NoBoundEndpoint(other.to_string())),
    }
}
```

The authorization endpoint is where this frontend hands off to a backend. It
auto-registers the RP from the federation, verifies the request object, stores
the request in state, then returns `StartAuth`:

```rust
async fn handle_authorization(&self, ctx: &mut Context) -> Result<FrontendAction> {
    let client_id = ctx.request.query.get("client_id").cloned()
        .ok_or_else(|| Error::BadRequest("missing client_id".into()))?;

    // Known client, or auto-register by resolving its trust chain.
    let client = match self.provider.clients.get(&client_id).await {
        Some(c) => c,
        None => self.auto_register(&client_id).await?,   // uses self.http + trust anchors
    };

    // … unpack the request object (RFC 9101), validate the request …
    self.store_authz_request(ctx, &req)?;                // stash in encrypted state

    let mut request = InternalData::request(req.client_id.clone());
    Ok(FrontendAction::StartAuth { request, target_backend: None })
}
```

### 5. `handle_authn_response` - render the result

When the backend returns an `AuthResponse`, the proxy hands the `InternalData`
back to the frontend, which turns it into a protocol response - here, an OIDC
redirect carrying an authorization code:

```rust
async fn handle_authn_response(&self, ctx: &mut Context, response: InternalData)
    -> Result<Response>
{
    let req = self.load_authz_request(ctx)
        .ok_or_else(|| Error::State("no in-flight authorization request".into()))?;
    let mut external = self.mapper.from_internal("openid", &response.attributes);
    let auth_time = crate::authentication_time::unix_seconds(
        response.auth_info.timestamp.as_deref(),
    )?;
    let extra = crate::oidc_common::authenticating_authority_claims(
        &self.mapper, &mut external, response.auth_info.issuer.as_deref(),
    );
    match self.provider
        .authorization_redirect_with_claims_subject_resolver_and_auth_time(
            &req,
            |client| {
                crate::oidc_common::resolve_authorization_subject(
                    ctx, &self.name, client, &response, &self.mapper,
                ).map_err(|error| error.with_state(req.state.clone()))
            },
            &external,
            response.auth_info.auth_class_ref.clone(),
            &extra,
            auth_time,
        ).await
    {
        Ok(r) => Ok(r),
        Err(error) => Ok(crate::oidc_common::authorization_error_response(
            &self.provider, &req, error,
        ).await),
    }
}
```

This excerpt uses private helpers from the built-in plugin crate. The bound
subject resolver checks the client registration saved before login, while
`auth_time` preserves the upstream authentication instant. A custom frontend
must implement equivalent registration binding and timestamp handling rather
than replacing authentication time with the current time.

### 6. `handle_backend_error` - render failures

If the backend fails, the frontend turns it into a protocol-appropriate error.
An authentication denial becomes OAuth `access_denied`; internal failures use
the generic `server_error` code and never expose diagnostics to the RP:

```rust
async fn handle_backend_error(&self, ctx: &mut Context, error: &Error) -> Result<Response> {
    // Keep diagnostic detail in trusted server logs; OAuth responses cross a
    // trust boundary and use stable, non-sensitive descriptions.
    tracing::warn!(frontend = %self.name, error = %error, "backend authentication failed");
    if let Some(req) = self.load_authz_request(ctx) {
        let (code, description) = match error {
            Error::Authn(_) => (OAuthErrorCode::AccessDenied, "authentication was denied"),
            _ => (OAuthErrorCode::ServerError, "authentication could not be completed"),
        };
        let oerr = OAuthError::new(code, description)
            .with_state(req.state.clone());
        return Ok(crate::oidc_common::authorization_error_response(
            &self.provider, &req, oerr,
        ).await);
    }
    Ok(Response::text(500, "authentication could not be completed"))
}
```

## Registering your plugin

Constructors are installed into a `Registry`, keyed by the `type` string. The
built-ins live in `register_all`:

```rust
// tunnelbana-plugins/src/lib.rs
pub fn register_all(registry: &mut Registry) {
    registry.register_frontend("oidc",            oidc_frontend::OidcFrontend::build);
    registry.register_frontend("oidc_federation", federation_frontend::FederationFrontend::build);
    registry.register_frontend("saml2",           saml2_frontend::Saml2Frontend::build);
    registry.register_backend("oidc",             oidc_backend::OidcBackend::build);
    registry.register_backend("saml2",            saml2_backend::Saml2Backend::build);
    registry.register_microservice("static_attributes", microservices::StaticAttributes::build);
    registry.register_microservice("filter_attributes", microservices::FilterAttributes::build);
    registry.register_microservice("custom_routing",    microservices::CustomRouting::build);
}
```

To add **`my_frontend`**:

1. Write the module with a `pub fn build(bx: &BuildContext) -> Result<Box<dyn Frontend>>`
   and a type implementing `Frontend`.
2. Add `registry.register_frontend("my_frontend", my_frontend::MyFrontend::build);`
   - either by editing `register_all`, or in your own binary:

   ```rust
   let mut registry = Registry::new();
   tunnelbana_plugins::register_all(&mut registry);   // the built-ins
   registry.register_frontend("my_frontend", my_crate::MyFrontend::build);
   ```
3. Select it from config:

   ```toml
   [[frontend]]
   type = "my_frontend"
   name = "Mine"
     [frontend.config]
     # → deserialized by your MyFrontendConfig
   ```

## Injecting an OIDC token-use store

Rust embedders can supply a shared `TokenUseStore` to the ordinary OIDC
frontend when assembling their proxy:

```rust
use std::sync::Arc;
use tunnelbana_core::error::Result;
use tunnelbana_core::plugin::{BuildContext, Frontend};
use tunnelbana_oidc::provider::TokenUseStore;
use tunnelbana_plugins::oidc_frontend::OidcFrontend;

fn build_for_replica(
    config: &BuildContext,
    shared_store: Arc<dyn TokenUseStore>,
) -> Result<Box<dyn Frontend>> {
    OidcFrontend::build_with_token_use_store(config, shared_store)
}
```

The standard binary's registry still registers `OidcFrontend::build`, which
creates an in-memory store. There is no TOML database selector. All three
registry registration methods accept `Send + Sync + 'static` capturing closures,
including closures that clone a SeaORM `DatabaseConnection`. Function items
remain compatible and the last registration of a type wins.

Implement the asynchronous atomic store operation:

```rust
async fn consume(&self, token_hash: &str, ttl_secs: u64)
    -> std::result::Result<bool, String>;
```

Return `Ok(true)` for first consumption, `Ok(false)` for an already-live record,
and `Err(...)` if consumption cannot be determined or persisted. The provider
rejects replay and fails closed on errors, returning a generic protocol error
rather than the storage diagnostic. A check followed by a separate insert is
insufficient: concurrent replicas must agree on exactly one winner. Retain
records for their supplied TTL; do not evict live records and permit reuse.

The provider uses this store for authorization codes, rotated refresh tokens
and `private_key_jwt` client assertions. Keys contain a token-kind prefix and
digest, rather than raw credentials. Assertion keys bind client ID and `jti`
but do not include the issuer: give independent issuers separate namespaces.
All replicas accepting the same tokens must use the same effective store and
namespace, with compatible client and key configuration.

This constructor affects the ordinary OIDC frontend only. Federation OP,
DPoP proof and SAML assertion replay stores remain separate. Sharing token-use
records does not provide browser session storage or make those other features
safe across replicas. See [replica deployment](upgrading.md#replica-deployment-and-replay-protection).

## Conventions to follow

- **Keep frontends and backends mutually oblivious.** They exchange only
  `InternalData`; never leak one protocol's concepts into the other side.
- **Namespace your state** with the instance `name`, and clear it when the flow
  completes (`ctx.state.clear_namespace(&self.name)`).
- **Stay stateless.** Use the encrypted cookie for flow state; don't add a
  server-side session store without a strong reason.
- **Map at the edges.** Use `attribute_mapper.to_internal(profile, …)` on the
  way in and `from_internal(profile, …)` on the way out so the rest of the
  pipeline only sees internal attribute names.
- **Inject outbound HTTP** via `bx.http_client`; don't reach for a global
  client. This keeps the protocol logic testable.


## Shared OIDC storage and policy context

`OidcFrontend::build_with_stores` accepts `Arc<dyn ClientStore>`,
`Arc<dyn TokenUseStore>`, and `Arc<dyn ReplayStore>` in that order. For example,
a registry extension can capture initialized application services:

```rust
registry.register_frontend("oidc", move |bx| {
    OidcFrontend::build_with_stores(
        bx, clients.clone(), token_uses.clone(), dpop_replays.clone(),
    )
});
```

This constructor uses the injected client store directly; it does not import
`clients` or `clients_file`. Authorization and issuance look up current
registrations, so updates become visible without restarting. Changes to a
registration during a login invalidate its saved registration binding. The
current `ClientStore::get` contract returns `Option<Client>`: a database adapter
must return `None` on lookup failure, never stale permissive data. Dynamic
administration should perform and report writes through its own fallible
transaction API (`ClientStore::put` has no error return). Tunnelbana's ordinary
OP does not write client registrations.

A PostgreSQL replay implementation must use a unique key and atomic insertion
(or conditional upsert for an expired record), returning exactly one successful
consumer across replicas. Use database time for expiry, retain records for the
entire supplied TTL, and never evict live records. Return an error on storage
failure. Namespace stores by deployment and purpose; all replicas of one OP
must share the namespace, signing keys and sealing secrets. DPoP must also be
enabled in frontend configuration. Default client, token-use and DPoP stores
are single-process only. These APIs do not include a PostgreSQL/SeaORM adapter;
the downstream application supplies its schema, transactions and migrations.

`ProxyBuilder`, `Proxy` and `ServerBuilder` also expose
`with_local_completion_store(Arc<dyn ReplayStore>)`. Its records arbitrate
backendless authentication completion across replicas. The supplied TTL covers
the entire flow-cookie lifetime; a non-expiring cookie requires indefinite
retention. Store failure rejects completion before a deferred session commit.

Microservices read `ctx.oidc_authorization()` for an owned, read-only snapshot
of validated policy inputs. It contains issuer, registered client ID/name,
requested and registered scopes, effective response mode/type, prompt, max_age,
fresh-authentication requirement, subject type and a registration fingerprint.
`registered_scopes = None` preserves the provider's unrestricted-registration
semantics. Requested scopes are requests, not granted consent. No secrets,
raw claims or arbitrary request extras are included. Display names still need
normal HTML escaping.

For group policy, compare `requested_scopes` against the authenticated account's
allowed scopes and reject disallowed requests. Key consent grants by issuer,
client ID, registration fingerprint and authenticated account, recording the
approved scopes. Call `ctx.require_consent_interaction()?` before showing a
consent page. A response-pipeline suspension is also automatically rejected
with `consent_required` for `prompt=none`, including responses carrying verified
upstream OIDC claims. Active responses carrying those verified claims remain
ineligible for suspension and return `access_denied` if a service attempts it.
For flows that permit suspension, store the pending authenticated response in
the service's own state namespace, then return `ResumeResponse` from the consent
callback. The typed snapshot survives encrypted-state
round trips and is available in both pipeline directions and the callback.
The frontend revalidates the current registration before issuance. Old flow
cookies created before this API have no snapshot; restart those flows.
