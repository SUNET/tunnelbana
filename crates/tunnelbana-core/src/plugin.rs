//! Plugin traits (Frontend, Backend, MicroService), the values they return into
//! the proxy flow, and a static constructor registry.

use crate::attributes::AttributeMapper;
use crate::context::Context;
use crate::error::Result;
use crate::http::{HttpClient, Response};
use crate::internal::InternalData;
use std::collections::HashMap;
use std::sync::Arc;

/// How a [`Route`] matches an inbound path.
///
/// Almost every route is a literal `{module}/{suffix}` path, so the common
/// `Exact` variant matches by string equality and the router can dispatch it
/// with an O(1) hash probe instead of a regex scan. `Regex` keeps the public
/// API able to register a true pattern when needed (none do today).
#[derive(Clone)]
pub(crate) enum Matcher {
    /// Literal exact path, compared by string equality. No regex is compiled.
    Exact(String),
    /// Anchored regex. Falls through to the router's regex fallback list.
    Regex(regex::Regex),
}

/// A registered endpoint: a path matcher plus an opaque handler id the plugin
/// understands.
#[derive(Clone)]
pub struct Route {
    pub(crate) matcher: Matcher,
    pub id: String,
}

impl Route {
    /// Build a literal exact-path route (the common case). The path is matched
    /// by string equality, which is inherently fully anchored; no regex is
    /// compiled. Prefer this over `new` for fixed endpoint paths.
    pub fn exact(path: impl Into<String>, id: impl Into<String>) -> Self {
        Route {
            matcher: Matcher::Exact(path.into()),
            id: id.into(),
        }
    }

    /// Build a route from an anchored or unanchored regex pattern.
    pub fn new(pattern: &str, id: impl Into<String>) -> Self {
        let anchored = if pattern.starts_with('^') {
            pattern.to_string()
        } else {
            format!("^{pattern}$")
        };
        Route {
            matcher: Matcher::Regex(regex::Regex::new(&anchored).expect("invalid route regex")),
            id: id.into(),
        }
    }

    /// Whether this route matches `path` (exact string equality, or anchored
    /// regex for `Route::new` patterns).
    pub fn matches(&self, path: &str) -> bool {
        match &self.matcher {
            Matcher::Exact(p) => p == path,
            Matcher::Regex(re) => re.is_match(path),
        }
    }
}

/// What a frontend endpoint produced.
pub enum FrontendAction {
    /// A complete HTTP response (e.g. discovery doc, jwks, token endpoint).
    Respond(Response),
    /// Begin authentication: forward this request to a backend. Optionally pin
    /// a target backend by name.
    StartAuth {
        request: InternalData,
        target_backend: Option<String>,
    },
}

/// Whether rendering an authenticated identity completed or rejected the
/// downstream protocol transaction.
///
/// Frontends that convert protocol issuance failures into an ordinary HTTP
/// response must report [`Self::Rejected`]. The proxy uses this distinction
/// before publishing deferred application-session state.
pub enum FrontendAuthnOutcome {
    /// The frontend successfully completed the authentication transaction.
    Completed(Response),
    /// The frontend rendered a protocol-safe rejection response.
    Rejected(Response),
}

impl FrontendAuthnOutcome {
    /// Return the rendered HTTP response regardless of the classified outcome.
    pub fn into_response(self) -> Response {
        match self {
            Self::Completed(response) | Self::Rejected(response) => response,
        }
    }
}

/// What a backend endpoint produced.
pub enum BackendAction {
    /// A complete HTTP response (e.g. SP metadata).
    Respond(Response),
    /// An authentication response to forward back to the originating frontend.
    AuthResponse(InternalData),
}

/// What a micro-service endpoint produced.
pub enum MicroServiceAction {
    /// A complete HTTP response (e.g. a consent page).
    Respond(Response),
    /// Resume the request-path pipeline with restored flow data: the proxy
    /// runs the request-path micro-services *after* the resuming service,
    /// then dispatches to a backend as usual. The service must restore
    /// `ctx.target_frontend` (and set any routing decorations such as
    /// [`crate::context::KEY_TARGET_ENTITYID`]) before returning this.
    ResumeRequest { request: InternalData },
    /// Resume the response-path pipeline with a restored authentication
    /// response. The proxy runs response micro-services *after* the resuming
    /// service and then renders through the originating frontend.
    ResumeResponse { response: InternalData },
    /// Complete a backendless interactive authentication previously started
    /// by this same micro-service. The proxy validates and consumes the
    /// encrypted continuation marker before accepting the response, restores
    /// the original requester, and starts the response pipeline at index zero.
    /// This variant is for stateless completion; use
    /// [`Self::CompleteAuthenticationWithCommit`] when completion creates a
    /// reusable application session.
    CompleteAuthentication { response: InternalData },
    /// Complete backendless authentication and atomically publish application
    /// session state only after the proxy has accepted and finalized it.
    ///
    /// Use this variant when completing authentication creates reusable state
    /// outside the encrypted flow cookie. The proxy invokes `commit` only
    /// after validating the continuation, rendering the frontend response,
    /// and successfully sealing the resulting flow state.
    CompleteAuthenticationWithCommit {
        /// The authenticated identity to send through the response pipeline.
        response: InternalData,
        /// The application-side state change to publish after finalization.
        commit: Box<dyn LocalAuthenticationCommit>,
    },
}

/// A deferred application-side commit for backendless authentication.
///
/// Implementations should perform all fallible validation before mutating
/// reusable state. On success, returned cookie values are appended as
/// `Set-Cookie` headers. The proxy drops the commit without calling it when
/// continuation validation, response processing, or state sealing fails.
#[async_trait::async_trait]
pub trait LocalAuthenticationCommit: Send + Sync {
    /// Publish the prepared authenticated session and return its cookies.
    ///
    /// # Errors
    ///
    /// Returning an error rejects the authentication response. Implementations
    /// must not leave a usable session behind when returning an error.
    async fn commit(self: Box<Self>) -> Result<Vec<String>>;
}

/// Result of a backendless authentication attempt by a micro-service.
pub enum LocalAuthenticationAction {
    /// This service did not handle the request; try the next service.
    Continue,
    /// Authentication completed without browser interaction.
    Authenticated(InternalData),
    /// Suspend the flow and return an interactive response. The proxy rejects
    /// this action when the request prohibits interaction.
    Respond(Response),
}

/// What a response-path micro-service produced.
pub enum MicroServiceResponseAction {
    /// Continue through the remaining response micro-services.
    Continue(InternalData),
    /// Suspend the response pipeline and return an HTTP response to the user
    /// agent (for example, a redirect to a step-up identity provider).
    Respond(Response),
}

/// A frontend speaks a protocol to downstream RPs/SPs.
#[async_trait::async_trait]
pub trait Frontend: Send + Sync {
    fn name(&self) -> &str;

    /// Register the endpoints this frontend serves. `backend_names` lets a
    /// frontend mount per-backend routes if it wishes.
    fn register_endpoints(&self, backend_names: &[String]) -> Vec<Route>;

    /// Handle an inbound hit on one of this frontend's endpoints.
    async fn handle_endpoint(&self, ctx: &mut Context, route_id: &str) -> Result<FrontendAction>;

    /// Render an internal authentication response back into the frontend's
    /// protocol (e.g. a signed SAML Response or an OIDC redirect/id_token).
    async fn handle_authn_response(
        &self,
        ctx: &mut Context,
        response: InternalData,
    ) -> Result<Response>;

    /// Render an authentication response while classifying its protocol
    /// outcome for a deferred application-session commit.
    ///
    /// The default preserves the established contract where `Ok` means that
    /// the frontend completed the transaction. Frontends that catch issuance
    /// errors and render them as protocol responses must override this method
    /// and return [`FrontendAuthnOutcome::Rejected`] for those responses.
    async fn handle_authn_response_outcome(
        &self,
        ctx: &mut Context,
        response: InternalData,
    ) -> Result<FrontendAuthnOutcome> {
        self.handle_authn_response(ctx, response)
            .await
            .map(FrontendAuthnOutcome::Completed)
    }

    /// Render an error back to the downstream RP/SP.
    async fn handle_backend_error(
        &self,
        ctx: &mut Context,
        error: &crate::error::Error,
    ) -> Result<Response>;
}

/// A backend speaks a protocol to upstream IdPs/OPs.
#[async_trait::async_trait]
pub trait Backend: Send + Sync {
    fn name(&self) -> &str;

    fn register_endpoints(&self) -> Vec<Route>;

    /// Whether this backend binds the original frontend request to its verified response.
    fn binds_frontend_request(&self) -> bool {
        false
    }

    /// Begin authentication with the upstream IdP/OP (returns e.g. a redirect).
    async fn start_auth(&self, ctx: &mut Context, request: InternalData) -> Result<Response>;

    /// `Ok(true)` permits saved-login reuse; `Ok(false)` declines it.
    async fn restore_authn_context(
        &self,
        _ctx: &mut Context,
        _response: &InternalData,
    ) -> Result<bool> {
        Ok(false)
    }

    /// Handle an inbound hit on one of this backend's endpoints (e.g. ACS).
    async fn handle_endpoint(&self, ctx: &mut Context, route_id: &str) -> Result<BackendAction>;
}

/// A micro-service intercepts the request and/or response path.
#[async_trait::async_trait]
pub trait MicroService: Send + Sync {
    fn name(&self) -> &str;

    /// Transform the request-path internal data (frontend → backend).
    async fn process_request(
        &self,
        _ctx: &mut Context,
        data: InternalData,
    ) -> Result<InternalData> {
        Ok(data)
    }

    async fn try_authenticate(
        &self,
        _ctx: &mut Context,
        _request: &InternalData,
    ) -> Result<Option<InternalData>> {
        Ok(None)
    }

    /// Authenticate a request when the proxy has no selected backend.
    ///
    /// Hooks run after every request transformation and in configured
    /// micro-service order. An authenticated identity enters the complete
    /// response pipeline. An interactive response may be completed only by an
    /// endpoint of this same service. The default declines to handle the
    /// request.
    async fn authenticate_locally(
        &self,
        _ctx: &mut Context,
        _request: &InternalData,
    ) -> Result<LocalAuthenticationAction> {
        Ok(LocalAuthenticationAction::Continue)
    }

    /// Transform the response-path internal data (backend → frontend).
    async fn process_response(
        &self,
        _ctx: &mut Context,
        data: InternalData,
    ) -> Result<InternalData> {
        Ok(data)
    }

    /// Transform or suspend the response path. Existing transform-only
    /// services implement [`MicroService::process_response`]; endpoint-owning
    /// services may override this method to return a browser challenge.
    async fn process_response_action(
        &self,
        ctx: &mut Context,
        data: InternalData,
    ) -> Result<MicroServiceResponseAction> {
        self.process_response(ctx, data)
            .await
            .map(MicroServiceResponseAction::Continue)
    }

    /// Optional endpoints (e.g. a consent callback).
    fn register_endpoints(&self) -> Vec<Route> {
        Vec::new()
    }

    /// Handle an inbound hit on one of this micro-service's endpoints.
    async fn handle_endpoint(
        &self,
        _ctx: &mut Context,
        _route_id: &str,
    ) -> Result<MicroServiceAction> {
        Err(crate::error::Error::NoBoundEndpoint(
            "micro-service endpoint not implemented".into(),
        ))
    }
}

/// Shared services handed to plugin constructors.
pub struct BuildContext {
    pub name: String,
    pub base_url: String,
    pub config: serde_json::Value,
    pub attribute_mapper: Arc<AttributeMapper>,
    pub http_client: Arc<dyn HttpClient>,
    /// The global state-encryption secret, for plugins to derive their own
    /// domain-separated keys (e.g. the OIDC token codec key).
    pub secret: String,
    /// Previous state-encryption secrets, for decryption only — lets plugins
    /// (e.g. the OIDC token codec) keep opening material sealed before a key
    /// rotation. Never used to seal new tokens.
    pub previous_secrets: Vec<String>,
}

impl BuildContext {
    /// Deserialize the plugin config into a typed struct.
    pub fn parse_config<T: serde::de::DeserializeOwned>(&self) -> Result<T> {
        serde_json::from_value(self.config.clone())
            .map_err(|e| crate::error::Error::Config(format!("plugin {}: {e}", self.name)))
    }

    /// This module's URL prefix, e.g. `https://proxy/<name>`.
    pub fn module_base(&self) -> String {
        format!("{}/{}", self.base_url.trim_end_matches('/'), self.name)
    }
}

type FrontendCtor = Arc<dyn Fn(&BuildContext) -> Result<Box<dyn Frontend>> + Send + Sync + 'static>;
type BackendCtor = Arc<dyn Fn(&BuildContext) -> Result<Box<dyn Backend>> + Send + Sync + 'static>;
type MicroServiceCtor =
    Arc<dyn Fn(&BuildContext) -> Result<Box<dyn MicroService>> + Send + Sync + 'static>;

/// Maps a `type` string from config to a plugin constructor.
#[derive(Default)]
pub struct Registry {
    frontends: HashMap<String, FrontendCtor>,
    backends: HashMap<String, BackendCtor>,
    microservices: HashMap<String, MicroServiceCtor>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a capturing constructor; the last registration wins.
    pub fn register_frontend<F>(&mut self, kind: &str, ctor: F)
    where
        F: Fn(&BuildContext) -> Result<Box<dyn Frontend>> + Send + Sync + 'static,
    {
        self.frontends.insert(kind.to_string(), Arc::new(ctor));
    }
    /// Register a capturing constructor; the last registration wins.
    pub fn register_backend<F>(&mut self, kind: &str, ctor: F)
    where
        F: Fn(&BuildContext) -> Result<Box<dyn Backend>> + Send + Sync + 'static,
    {
        self.backends.insert(kind.to_string(), Arc::new(ctor));
    }
    pub fn register_microservice<F>(&mut self, kind: &str, ctor: F)
    where
        F: Fn(&BuildContext) -> Result<Box<dyn MicroService>> + Send + Sync + 'static,
    {
        // Function items used by existing registrations coerce into this
        // closure just as before, while Arc-backed storage also permits the
        // Python constructor to capture its initialized runtime.
        self.microservices.insert(kind.to_string(), Arc::new(ctor));
    }

    pub fn build_frontend(&self, kind: &str, bx: &BuildContext) -> Result<Box<dyn Frontend>> {
        let ctor = self
            .frontends
            .get(kind)
            .ok_or_else(|| crate::error::Error::UnknownModule(format!("frontend type {kind}")))?;
        ctor(bx)
    }
    pub fn build_backend(&self, kind: &str, bx: &BuildContext) -> Result<Box<dyn Backend>> {
        let ctor = self
            .backends
            .get(kind)
            .ok_or_else(|| crate::error::Error::UnknownModule(format!("backend type {kind}")))?;
        ctor(bx)
    }
    pub fn build_microservice(
        &self,
        kind: &str,
        bx: &BuildContext,
    ) -> Result<Box<dyn MicroService>> {
        let ctor = self.microservices.get(kind).ok_or_else(|| {
            crate::error::Error::UnknownModule(format!("microservice type {kind}"))
        })?;
        ctor(bx)
    }
}

/// A no-op outbound client useful for tests.
pub struct NullHttpClient;

#[async_trait::async_trait]
impl HttpClient for NullHttpClient {
    async fn get(&self, _url: &str) -> Result<crate::http::HttpFetchResponse> {
        Err(crate::error::Error::Internal(
            "no http client configured".into(),
        ))
    }
    async fn post_form(
        &self,
        _url: &str,
        _form: &[(String, String)],
        _headers: &[(String, String)],
    ) -> Result<crate::http::HttpFetchResponse> {
        Err(crate::error::Error::Internal(
            "no http client configured".into(),
        ))
    }
}

#[cfg(test)]
mod registry_capture_tests {
    use super::*;

    #[test]
    fn frontend_and_backend_capture_clone_and_replace_state() {
        let bx = BuildContext {
            name: "test".into(),
            base_url: "https://example.test".into(),
            config: serde_json::json!({}),
            attribute_mapper: Arc::new(crate::attributes::AttributeMapper::default()),
            http_client: Arc::new(NullHttpClient),
            secret: "secret".into(),
            previous_secrets: vec![],
        };
        let mut registry = Registry::new();
        let state = Arc::new(std::sync::Mutex::new(Vec::new()));
        for generation in [1, 2] {
            let captured = state.clone();
            registry.register_frontend("captured", move |_| {
                let connection = captured.clone();
                connection.lock().unwrap().push(("frontend", generation));
                Err(crate::error::Error::Config("test constructor".into()))
            });
            let captured = state.clone();
            registry.register_backend("captured", move |_| {
                let connection = captured.clone();
                connection.lock().unwrap().push(("backend", generation));
                Err(crate::error::Error::Config("test constructor".into()))
            });
        }
        for _ in 0..2 {
            assert!(registry.build_frontend("captured", &bx).is_err());
            assert!(registry.build_backend("captured", &bx).is_err());
        }
        assert_eq!(
            *state.lock().unwrap(),
            vec![
                ("frontend", 2),
                ("backend", 2),
                ("frontend", 2),
                ("backend", 2)
            ]
        );
    }
}
