//! The proxy orchestrator: load state → route → dispatch → save state.
//!
//! This is the Rust analogue of SATOSA's `base.py:SATOSABase.run`.

use crate::context::{
    Context, KEY_PERMITTED_ACR, KEY_TARGET_ACCR_COMPARISON, KEY_TARGET_AUTHN_CONTEXT_CLASS_REF,
    STATE_KEY_BASE,
};
use crate::error::{Error, Result};
use crate::http::{HttpRequestData, Response};
use crate::internal::InternalData;
use crate::plugin::{
    Backend, BackendAction, BuildContext, Frontend, FrontendAction, FrontendAuthnOutcome,
    LocalAuthenticationAction, LocalAuthenticationCommit, MicroService, MicroServiceAction,
    MicroServiceResponseAction, Registry,
};
use crate::router::{ModuleKind, Router};
use crate::state::StateSealer;
use std::collections::HashMap;
use std::sync::Arc;

/// Key within the base state namespace recording the originating frontend.
const KEY_TARGET_FRONTEND: &str = "target_frontend";
const KEY_LOCAL_AUTHENTICATION: &str = "local_authentication";

/// Maximum number of live local-authentication completion markers retained by
/// one proxy process. Once full, new completions fail closed; live markers are
/// never evicted because that would make their captured cookies replayable.
const MAX_LOCAL_COMPLETION_MARKERS: usize = 4096;

#[derive(serde::Serialize, serde::Deserialize)]
struct LocalAuthenticationMarker {
    id: String,
    microservice: String,
    requester: Option<String>,
    requester_name: Vec<String>,
}

enum ResponsePipelineAction {
    Continue(InternalData),
    Respond(Response),
}

/// Assemble a [`Proxy`] directly from configuration and shared runtime services.
///
/// Frontends, backends, and micro-services are constructed in their TOML
/// declaration order. The builder is web-framework agnostic; an embedding
/// runtime supplies the attribute mapper and outbound HTTP client.
pub struct ProxyBuilder {
    config: crate::config::ProxyConfig,
    registry: Registry,
    attribute_mapper: Arc<crate::attributes::AttributeMapper>,
    http_client: Arc<dyn crate::http::HttpClient>,
    completion_store: Option<Arc<dyn grindvakt::ReplayStore>>,
}

impl ProxyBuilder {
    /// Create a proxy builder using already-initialized shared services.
    ///
    /// The registry is consumed so every configured module is guaranteed to
    /// use this exact constructor/type universe.
    pub fn new(
        config: crate::config::ProxyConfig,
        registry: Registry,
        attribute_mapper: Arc<crate::attributes::AttributeMapper>,
        http_client: Arc<dyn crate::http::HttpClient>,
    ) -> Self {
        Self {
            config,
            registry,
            attribute_mapper,
            http_client,
            completion_store: None,
        }
    }

    /// Share atomic completion decisions across replicas. Store errors reject
    /// completion; live records must never be evicted to admit new entries.
    pub fn with_local_completion_store(mut self, store: Arc<dyn grindvakt::ReplayStore>) -> Self {
        self.completion_store = Some(store);
        self
    }

    /// Instantiate configured modules in declaration order and build the proxy.
    ///
    /// Empty backend lists are valid; matching requests are offered to local
    /// authentication hooks instead.
    ///
    /// # Errors
    ///
    /// Returns an error when a configured type is unregistered, plugin
    /// construction fails, or expanded plugin configuration is invalid.
    pub fn build(self) -> Result<Proxy> {
        let config = self.config;
        let make_context = |name: &str, plugin_config: serde_json::Value| BuildContext {
            name: name.to_string(),
            base_url: config.base_url.clone(),
            config: plugin_config,
            attribute_mapper: self.attribute_mapper.clone(),
            http_client: self.http_client.clone(),
            secret: config.state_encryption_key.clone(),
            previous_secrets: config.previous_state_encryption_keys.clone(),
        };

        let mut frontends = Vec::with_capacity(config.frontends.len());
        for plugin in &config.frontends {
            let context = make_context(&plugin.name, config.plugin_config_json(plugin)?);
            frontends.push(self.registry.build_frontend(&plugin.kind, &context)?);
        }
        let mut backends = Vec::with_capacity(config.backends.len());
        for plugin in &config.backends {
            let context = make_context(&plugin.name, config.plugin_config_json(plugin)?);
            backends.push(self.registry.build_backend(&plugin.kind, &context)?);
        }
        let mut microservices = Vec::with_capacity(config.microservices.len());
        for plugin in &config.microservices {
            let context = make_context(&plugin.name, plugin.config_json());
            microservices.push(self.registry.build_microservice(&plugin.kind, &context)?);
        }

        let ttl = (config.state_cookie_max_age != 0).then_some(config.state_cookie_max_age);
        let sealer = StateSealer::new(&config.state_encryption_key, config.cookie_name)
            .with_secure(config.cookie_secure)
            .with_same_site(config.cookie_same_site)
            .with_ttl_seconds(ttl)
            .with_previous_secrets(&config.previous_state_encryption_keys);
        let mut proxy = Proxy::new(frontends, backends, microservices, sealer);
        proxy.completion_store = self.completion_store;
        Ok(proxy)
    }
}

/// A fully assembled proxy ready to serve requests.
pub struct Proxy {
    frontends: HashMap<String, Box<dyn Frontend>>,
    backends: HashMap<String, Box<dyn Backend>>,
    /// Micro-services in pipeline order (request path forward, response path forward).
    microservices: Vec<Box<dyn MicroService>>,
    router: Router,
    sealer: StateSealer,
    /// Default backend used when none is pinned by the frontend or a micro-service.
    default_backend: Option<String>,
    /// Process-local replay protection for backendless completion markers.
    local_completions: crate::cache::TtlCache<()>,
    completion_store: Option<Arc<dyn grindvakt::ReplayStore>>,
    /// Matches the encrypted flow cookie lifetime so an old cookie cannot
    /// become replayable while it is still accepted.
    local_completion_ttl: u64,
}

impl Proxy {
    /// Assemble a proxy from already-instantiated plugins.
    pub fn new(
        frontends: Vec<Box<dyn Frontend>>,
        backends: Vec<Box<dyn Backend>>,
        microservices: Vec<Box<dyn MicroService>>,
        sealer: StateSealer,
    ) -> Self {
        // The supplied sealer is the authority for cookie validity, including
        // direct construction that bypasses ProxyBuilder. Non-expiring cookies
        // require process-lifetime replay records, bounded by the hard cap.
        let local_completion_ttl = sealer
            .ttl_seconds()
            // A cookie issued by a worker whose clock is ahead remains
            // acceptable through the configured skew window. Retain its
            // marker through that entire accepted lifetime too.
            .map(|ttl| ttl.saturating_add(crate::state::MAX_IAT_SKEW_SECONDS))
            .unwrap_or(u64::MAX);
        let backend_names: Vec<String> = backends.iter().map(|b| b.name().to_string()).collect();
        let default_backend = backend_names.first().cloned();

        let mut router = Router::new();
        // Precedence: frontends, then micro-services, then backends.
        for f in &frontends {
            router.add(
                ModuleKind::Frontend,
                f.name(),
                &f.register_endpoints(&backend_names),
            );
        }
        for m in &microservices {
            router.add(ModuleKind::MicroService, m.name(), &m.register_endpoints());
        }
        for b in &backends {
            router.add(ModuleKind::Backend, b.name(), &b.register_endpoints());
        }

        let frontends = frontends
            .into_iter()
            .map(|f| (f.name().to_string(), f))
            .collect();
        let backends = backends
            .into_iter()
            .map(|b| (b.name().to_string(), b))
            .collect();

        Self {
            frontends,
            backends,
            microservices,
            router,
            sealer,
            default_backend,
            local_completions: crate::cache::TtlCache::new(local_completion_ttl),
            completion_store: None,
            local_completion_ttl,
        }
    }

    /// Replace the single-process completion cache with shared atomic storage.
    pub fn with_local_completion_store(mut self, store: Arc<dyn grindvakt::ReplayStore>) -> Self {
        self.completion_store = Some(store);
        self
    }

    pub fn sealer(&self) -> &StateSealer {
        &self.sealer
    }

    /// Run the full request flow and return a response (with the state cookie
    /// attached).
    pub async fn run(&self, request: HttpRequestData) -> Response {
        self.run_with_peer_certificate(request, None).await
    }

    /// Transport adapters supply only certificates verified during TLS. HTTP
    /// headers and state cookies must never populate this extension.
    pub async fn run_with_peer_certificate(
        &self,
        request: HttpRequestData,
        peer: Option<crate::context::VerifiedPeerCertificate>,
    ) -> Response {
        let cookie_value = request.cookies.get(self.sealer.cookie_name()).cloned();
        let state = self.sealer.unseal(cookie_value.as_deref());
        let mut ctx = Context::new(request, state);
        ctx.verified_peer_certificate = peer;

        let result = self.dispatch(&mut ctx).await;

        let mut response = match result {
            Ok(r) => r,
            Err(e) => {
                let result = self.render_error(&mut ctx, e).await;
                if ctx
                    .target_backend
                    .as_ref()
                    .and_then(|name| self.backends.get(name))
                    .is_some_and(|backend| backend.binds_frontend_request())
                {
                    ctx.state.delete = true;
                }
                result
            }
        };

        // Attach the (possibly cleared) state cookie. A response whose state
        // cannot be sealed (e.g. over the cookie size limit) must NOT go out
        // without it: the client would continue a multi-step flow (discovery,
        // ACS return) that can never resume. Fail the request explicitly and
        // clear the broken state instead.
        match self.sealer.seal(&ctx.state) {
            Ok(cookie) => {
                if let Some(commit) = ctx.local_authentication_commit.take() {
                    match commit.commit().await {
                        Ok(cookies) => ctx.set_cookies.extend(cookies),
                        Err(e) => {
                            // The flow was accepted but application session
                            // publication failed. Reject it without exposing a
                            // session cookie and seal the already-consumed flow
                            // state into the error response.
                            response = self.render_error(&mut ctx, e).await;
                            match self.sealer.seal(&ctx.state) {
                                Ok(error_cookie) => response
                                    .headers
                                    .push(("set-cookie".to_string(), error_cookie)),
                                Err(e) => {
                                    tracing::error!(
                                        error = %e,
                                        "failed to seal state after authentication commit error"
                                    );
                                    response = Response::text(500, "request failed");
                                    let mut cleared = crate::state::State::new();
                                    cleared.delete = true;
                                    if let Ok(cleared_cookie) = self.sealer.seal(&cleared) {
                                        response
                                            .headers
                                            .push(("set-cookie".to_string(), cleared_cookie));
                                    }
                                }
                            }
                            response.headers.extend(
                                ctx.set_cookies
                                    .into_iter()
                                    .map(|cookie| ("set-cookie".to_string(), cookie)),
                            );
                            return response;
                        }
                    }
                }
                response.headers.push(("set-cookie".to_string(), cookie));
            }
            Err(e) => {
                // A deferred session commit is intentionally dropped here:
                // no reusable application session may outlive a response that
                // the proxy could not finalize.
                ctx.local_authentication_commit.take();
                tracing::error!(error = %e, "failed to seal state cookie; failing the request");
                response = Response::text(500, "request failed");
                let mut cleared = crate::state::State::new();
                cleared.delete = true;
                if let Ok(cookie) = self.sealer.seal(&cleared) {
                    response.headers.push(("set-cookie".to_string(), cookie));
                }
            }
        }
        response.headers.extend(
            ctx.set_cookies
                .into_iter()
                .map(|cookie| ("set-cookie".to_string(), cookie)),
        );
        response
    }

    async fn dispatch(&self, ctx: &mut Context) -> Result<Response> {
        let path = ctx.path().to_string();
        let m = self
            .router
            .resolve(&path)
            .ok_or_else(|| Error::NoBoundEndpoint(path.clone()))?;

        match m.kind {
            ModuleKind::Frontend => self.dispatch_frontend(ctx, &m.module, &m.route_id).await,
            ModuleKind::Backend => self.dispatch_backend(ctx, &m.module, &m.route_id).await,
            ModuleKind::MicroService => {
                let idx = self
                    .microservices
                    .iter()
                    .position(|x| x.name() == m.module)
                    .ok_or_else(|| Error::UnknownModule(m.module.clone()))?;
                match self.microservices[idx]
                    .handle_endpoint(ctx, &m.route_id)
                    .await?
                {
                    MicroServiceAction::Respond(r) => Ok(r),
                    MicroServiceAction::ResumeRequest { request } => {
                        // The resuming service restored ctx.target_frontend from
                        // its snapshot; fall back to the state cookie, and fail
                        // cleanly when no originating frontend is recoverable.
                        let frontend_name = ctx
                            .target_frontend
                            .clone()
                            .or_else(|| ctx.state.get_str(STATE_KEY_BASE, KEY_TARGET_FRONTEND))
                            .ok_or_else(|| {
                                Error::State("resume without an originating frontend".into())
                            })?;
                        ctx.target_frontend = Some(frontend_name.clone());
                        ctx.state
                            .set_str(STATE_KEY_BASE, KEY_TARGET_FRONTEND, &frontend_name);
                        // Persist the restored requester exactly as the
                        // initial frontend dispatch does: backends answer with
                        // `requester: None` and `dispatch_backend` refills it
                        // from base state, so without this the response path
                        // would run under a stale (or missing) requester while
                        // the request path ran under the snapshot's.
                        if let Some(req) = request.requester.clone() {
                            ctx.set_requester(&req);
                        }
                        // Resume with the micro-services *after* the resuming
                        // one (SATOSA parity: `super().process` continues the
                        // remaining chain), then dispatch to a backend.
                        self.finish_request(ctx, request, idx + 1, None).await
                    }
                    MicroServiceAction::ResumeResponse { response } => {
                        self.finish_response(ctx, response, idx + 1).await
                    }
                    MicroServiceAction::CompleteAuthentication { response } => {
                        self.complete_local_authentication(ctx, &m.module, response, None)
                            .await
                    }
                    MicroServiceAction::CompleteAuthenticationWithCommit { response, commit } => {
                        self.complete_local_authentication(ctx, &m.module, response, Some(commit))
                            .await
                    }
                }
            }
        }
    }

    /// Validate and consume a backendless continuation, then render its
    /// authentication response through the normal response pipeline.
    async fn complete_local_authentication(
        &self,
        ctx: &mut Context,
        module: &str,
        mut response: InternalData,
        commit: Option<Box<dyn LocalAuthenticationCommit>>,
    ) -> Result<Response> {
        let marker = ctx
            .state
            .take_value(STATE_KEY_BASE, KEY_LOCAL_AUTHENTICATION)
            .ok_or_else(|| {
                Error::State("local authentication completion was not requested".into())
            })?;
        let marker: LocalAuthenticationMarker = serde_json::from_value(marker)
            .map_err(|_| Error::State("invalid local authentication marker".into()))?;
        if marker.microservice != module {
            return Err(Error::State(
                "local authentication completed by the wrong service".into(),
            ));
        }
        // Cookie deletion alone cannot prevent replay of a captured
        // pre-completion cookie. Atomically retain every accepted marker for
        // the flow-cookie lifetime.
        let accepted = if let Some(store) = &self.completion_store {
            store
                .record(
                    &format!("local-completion:{}", marker.id),
                    self.local_completion_ttl,
                )
                .await
                .unwrap_or(false)
        } else {
            self.local_completions.put_if_absent_bounded(
                marker.id,
                (),
                self.local_completion_ttl,
                MAX_LOCAL_COMPLETION_MARKERS,
            )
        };
        if !accepted {
            return Err(Error::State(
                "local authentication completion was already consumed or replay protection is unavailable".into(),
            ));
        }
        let frontend_name = ctx
            .state
            .get_str(STATE_KEY_BASE, KEY_TARGET_FRONTEND)
            .ok_or_else(|| Error::State("completion without an originating frontend".into()))?;
        ctx.target_frontend = Some(frontend_name);
        response.requester = marker.requester;
        response.requester_name = marker.requester_name;
        let Some(commit) = commit else {
            return self.finish_response(ctx, response, 0).await;
        };

        match self.finish_response_for_commit(ctx, response, 0).await? {
            FrontendAuthnOutcome::Completed(rendered) => {
                ctx.local_authentication_commit = Some(commit);
                Ok(rendered)
            }
            FrontendAuthnOutcome::Rejected(rendered) => Ok(rendered),
        }
    }

    async fn dispatch_frontend(
        &self,
        ctx: &mut Context,
        module: &str,
        route_id: &str,
    ) -> Result<Response> {
        ctx.target_frontend = Some(module.to_string());
        let frontend = self
            .frontends
            .get(module)
            .ok_or_else(|| Error::UnknownModule(module.to_string()))?;

        let previous_context = ctx
            .state
            .take_value(STATE_KEY_BASE, "oidc_authorization_v1");
        let action = frontend.handle_endpoint(ctx, route_id).await;
        // Metadata and token endpoints must not erase a browser's pending flow.
        // A newly started authorization replaces it, including non-OIDC flows.
        if !matches!(&action, Ok(FrontendAction::StartAuth { .. }))
            && ctx.oidc_authorization().is_none()
        {
            if let Some(previous) = previous_context {
                ctx.state
                    .set_value(STATE_KEY_BASE, "oidc_authorization_v1", previous);
            }
        }
        match action? {
            FrontendAction::Respond(r) => Ok(r),
            FrontendAction::StartAuth {
                request,
                target_backend,
            } => {
                // A frontend may already have replaced its saved protocol
                // request before request-path policy runs. Invalidate any
                // continuation from the preceding transaction now, so a
                // later policy failure cannot leave that older challenge
                // usable with the newly stored frontend state.
                ctx.state
                    .take_value(STATE_KEY_BASE, KEY_LOCAL_AUTHENTICATION);
                // Record requester + originating frontend for the return path.
                if let Some(req) = request.requester.clone() {
                    ctx.set_requester(&req);
                }
                ctx.state
                    .set_str(STATE_KEY_BASE, KEY_TARGET_FRONTEND, module);

                self.finish_request(ctx, request, 0, target_backend).await
            }
        }
    }

    /// Run the request-path micro-services from `start_index`, select a
    /// backend and start authentication. Entered with `start_index == 0` from
    /// frontend dispatch, or mid-chain when a micro-service endpoint resumes a
    /// suspended flow ([`MicroServiceAction::ResumeRequest`]).
    async fn finish_request(
        &self,
        ctx: &mut Context,
        mut request: InternalData,
        start_index: usize,
        pinned_backend: Option<String>,
    ) -> Result<Response> {
        let original = self
            .backends
            .values()
            .any(|b| b.binds_frontend_request())
            .then(|| {
                (
                    ctx.target_frontend.clone(),
                    ctx.state.clone(),
                    ctx.decorations.clone(),
                    request.clone(),
                )
            });
        for ms in self.microservices.iter().skip(start_index) {
            request = ms.process_request(ctx, request).await?;
        }

        // Select backend: explicit pin > micro-service pin > default.
        let backend_name = pinned_backend
            .or_else(|| ctx.target_backend.clone())
            .or_else(|| self.default_backend.clone());
        let Some(backend_name) = backend_name else {
            return self.authenticate_locally(ctx, &request).await;
        };
        ctx.target_backend = Some(backend_name.clone());
        let backend = self
            .backends
            .get(&backend_name)
            .ok_or_else(|| Error::UnknownModule(backend_name.clone()))?;

        if backend.binds_frontend_request() {
            // A verified callback answers the request the frontend accepted. A
            // saved login, rewritten prompt or mutable session field cannot supply it.
            let (frontend, state, mut decorations, original_request) =
                original.expect("binding backend snapshot");
            let frontend =
                frontend.ok_or_else(|| Error::State("missing originating frontend".into()))?;
            ctx.state
                .restore_protocol_state(&state, &[STATE_KEY_BASE, &frontend, &backend_name]);
            // Keep the frontend's own constraints immutable. Policy hooks may add
            // an upstream assurance constraint, which the backend checks as well.
            for key in [
                KEY_PERMITTED_ACR,
                KEY_TARGET_AUTHN_CONTEXT_CLASS_REF,
                KEY_TARGET_ACCR_COMPARISON,
            ] {
                if let Some(value) = ctx.decorations.remove(key) {
                    decorations.insert(key.into(), value);
                }
            }
            ctx.target_frontend = Some(frontend);
            ctx.decorations = decorations;
            request = original_request;
            return backend.start_auth(ctx, request).await;
        }
        if !request.force_authn {
            for ms in &self.microservices {
                if let Some(mut response) = ms.try_authenticate(ctx, &request).await? {
                    if !backend.restore_authn_context(ctx, &response).await? {
                        continue;
                    }
                    response.requester = ctx.requester();
                    response.requester_name = request.requester_name;
                    return self.finish_response(ctx, response, 0).await;
                }
            }
        }

        backend.start_auth(ctx, request).await
    }

    /// Run backendless authentication hooks in configured order.
    async fn authenticate_locally(
        &self,
        ctx: &mut Context,
        request: &InternalData,
    ) -> Result<Response> {
        for microservice in &self.microservices {
            match microservice.authenticate_locally(ctx, request).await? {
                LocalAuthenticationAction::Continue => {}
                LocalAuthenticationAction::Authenticated(mut response) => {
                    response.requester = ctx.requester().or_else(|| request.requester.clone());
                    response.requester_name = request.requester_name.clone();
                    return self.finish_response(ctx, response, 0).await;
                }
                LocalAuthenticationAction::Respond(response) => {
                    if request.is_passive {
                        ctx.mark_interaction_required();
                        return Err(Error::Authn(
                            "local authentication requires user interaction".into(),
                        ));
                    }
                    let marker = LocalAuthenticationMarker {
                        id: hex::encode(rand::random::<[u8; 32]>()),
                        microservice: microservice.name().to_string(),
                        requester: request.requester.clone(),
                        requester_name: request.requester_name.clone(),
                    };
                    ctx.state.set_value(
                        STATE_KEY_BASE,
                        KEY_LOCAL_AUTHENTICATION,
                        serde_json::to_value(marker)?,
                    );
                    return Ok(response);
                }
            }
        }
        Err(Error::Authn(
            "no backend or local authenticator handled the request".into(),
        ))
    }

    async fn dispatch_backend(
        &self,
        ctx: &mut Context,
        module: &str,
        route_id: &str,
    ) -> Result<Response> {
        ctx.target_backend = Some(module.to_string());
        let backend = self
            .backends
            .get(module)
            .ok_or_else(|| Error::UnknownModule(module.to_string()))?;

        match backend.handle_endpoint(ctx, route_id).await? {
            BackendAction::Respond(r) => Ok(r),
            BackendAction::AuthResponse(mut response) => {
                // Recover originating frontend and requester before response-path
                // micro-services so requester-scoped policy sees the same data
                // the frontend will render.
                let frontend_name = ctx
                    .state
                    .get_str(STATE_KEY_BASE, KEY_TARGET_FRONTEND)
                    .or_else(|| ctx.target_frontend.clone())
                    .ok_or_else(|| Error::State("no originating frontend in state".into()))?;
                ctx.target_frontend = Some(frontend_name.clone());

                if response.requester.is_none() {
                    response.requester = ctx.requester();
                }

                self.finish_response(ctx, response, 0).await
            }
        }
    }

    /// Run response-path micro-services from `start_index`, then render the
    /// final result through the originating frontend. A service may interrupt
    /// the chain with an HTTP response and later resume it from its endpoint.
    async fn finish_response(
        &self,
        ctx: &mut Context,
        response: InternalData,
        start_index: usize,
    ) -> Result<Response> {
        let response = match self
            .run_response_pipeline(ctx, response, start_index)
            .await?
        {
            ResponsePipelineAction::Continue(response) => response,
            ResponsePipelineAction::Respond(response) => return Ok(response),
        };
        let frontend_name = ctx
            .target_frontend
            .clone()
            .or_else(|| ctx.state.get_str(STATE_KEY_BASE, KEY_TARGET_FRONTEND))
            .ok_or_else(|| Error::State("no originating frontend in state".into()))?;
        ctx.target_frontend = Some(frontend_name.clone());
        let frontend = self
            .frontends
            .get(&frontend_name)
            .ok_or(Error::UnknownModule(frontend_name))?;
        let rendered = frontend.handle_authn_response(ctx, response).await?;
        // Session complete - clear the state cookie. Interrupted response
        // chains deliberately retain it until their callback resumes here.
        ctx.state.delete = true;
        Ok(rendered)
    }

    /// Finish a response whose successful completion would publish reusable
    /// application state. Such a response cannot be suspended because the
    /// deferred commit cannot be serialized into the continuation cookie.
    async fn finish_response_for_commit(
        &self,
        ctx: &mut Context,
        response: InternalData,
        start_index: usize,
    ) -> Result<FrontendAuthnOutcome> {
        let response = match self
            .run_response_pipeline(ctx, response, start_index)
            .await?
        {
            ResponsePipelineAction::Continue(response) => response,
            ResponsePipelineAction::Respond(_) => {
                ctx.state.delete = true;
                return Err(Error::Authn(
                    "local authentication with a deferred session commit cannot be suspended"
                        .into(),
                ));
            }
        };
        let frontend_name = ctx
            .target_frontend
            .clone()
            .or_else(|| ctx.state.get_str(STATE_KEY_BASE, KEY_TARGET_FRONTEND))
            .ok_or_else(|| Error::State("no originating frontend in state".into()))?;
        ctx.target_frontend = Some(frontend_name.clone());
        let frontend = self
            .frontends
            .get(&frontend_name)
            .ok_or(Error::UnknownModule(frontend_name))?;
        let outcome = frontend
            .handle_authn_response_outcome(ctx, response)
            .await?;
        ctx.state.delete = true;
        Ok(outcome)
    }

    /// Run response micro-services and retain whether they completed the
    /// pipeline or returned an interactive continuation response.
    async fn run_response_pipeline(
        &self,
        ctx: &mut Context,
        mut response: InternalData,
        start_index: usize,
    ) -> Result<ResponsePipelineAction> {
        let protected = ctx.verified_oidc.take().map(|claims| {
            (
                claims,
                response.auth_info.clone(),
                ctx.target_frontend.clone(),
                ctx.state.clone(),
            )
        });
        for ms in self.microservices.iter().skip(start_index) {
            match ms.process_response_action(ctx, response).await? {
                MicroServiceResponseAction::Continue(next) => response = next,
                MicroServiceResponseAction::Respond(http) => {
                    // Passive consent failures take precedence over the guard
                    // that prohibits suspending verified upstream responses.
                    ctx.require_consent_interaction()?;
                    if protected.is_some() {
                        return Err(Error::Authn(
                            "verified OIDC response cannot be suspended".into(),
                        ));
                    }
                    return Ok(ResponsePipelineAction::Respond(http));
                }
            }
        }

        if let Some((claims, assurance, frontend, state)) = protected {
            ctx.verified_oidc = Some(claims);
            response.auth_info = assurance;
            ctx.target_frontend = frontend;
            ctx.state = state;
        } else {
            ctx.verified_oidc = None;
        }
        Ok(ResponsePipelineAction::Continue(response))
    }

    /// Render an error, preferring an error-redirect decoration, then the
    /// originating frontend's protocol error rendering when one is known.
    async fn render_error(&self, ctx: &mut Context, error: Error) -> Response {
        if let Some(url) = ctx
            .decoration(crate::context::KEY_ERROR_REDIRECT)
            .and_then(|v| v.as_str())
        {
            if is_valid_error_redirect(url) {
                tracing::warn!(error = %error, redirect = url, "request failed; redirecting");
                return Response::redirect(url);
            }
            tracing::warn!(
                error = %error,
                "ignoring error_redirect decoration that is not an absolute http(s) URL"
            );
        }
        let status = error.status_hint();
        if let Some(fe_name) = ctx
            .target_frontend
            .clone()
            .or_else(|| ctx.state.get_str(STATE_KEY_BASE, KEY_TARGET_FRONTEND))
        {
            if let Some(frontend) = self.frontends.get(&fe_name) {
                if let Ok(r) = frontend.handle_backend_error(ctx, &error).await {
                    return r;
                }
            }
        }
        tracing::warn!(error = %error, "request failed");
        // Internal error details stay in the server log; clients get a generic body.
        Response::text(status, "request failed")
    }
}

/// An `error_redirect` decoration is written by micro-services (including
/// operator-supplied Python code) and is emitted verbatim as a `Location`
/// header. Require an absolute http(s) URL with a non-empty authority and no
/// control characters or spaces, so a value that was (against guidance)
/// derived from request input cannot smuggle a scheme such as `javascript:`
/// or split the response header.
fn is_valid_error_redirect(url: &str) -> bool {
    let rest = ["https://", "http://"].iter().find_map(|scheme| {
        url.get(..scheme.len())
            .filter(|prefix| prefix.eq_ignore_ascii_case(scheme))
            .map(|_| &url[scheme.len()..])
    });
    match rest {
        Some(rest) if !rest.is_empty() => !url.chars().any(|c| c.is_ascii_control() || c == ' '),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::KEY_ERROR_REDIRECT;
    use crate::state::State;

    #[test]
    fn proxy_new_derives_replay_retention_from_the_supplied_sealer() {
        let finite_ttl = crate::state::DEFAULT_TTL_SECONDS + 600;
        let finite = Proxy::new(
            vec![],
            vec![],
            vec![],
            StateSealer::new("a-32-byte-or-longer-test-secret!!", "TB_STATE")
                .with_ttl_seconds(Some(finite_ttl)),
        );
        assert_eq!(
            finite.local_completion_ttl,
            finite_ttl + crate::state::MAX_IAT_SKEW_SECONDS
        );

        let non_expiring = Proxy::new(
            vec![],
            vec![],
            vec![],
            StateSealer::new("a-32-byte-or-longer-test-secret!!", "TB_STATE")
                .with_ttl_seconds(None),
        );
        assert_eq!(non_expiring.local_completion_ttl, u64::MAX);
    }

    #[test]
    fn error_redirect_validation_accepts_only_absolute_http_urls() {
        assert!(is_valid_error_redirect("https://sp.example/error"));
        assert!(is_valid_error_redirect("http://sp.example/error?code=x"));
        assert!(is_valid_error_redirect("HTTPS://sp.example/error"));

        for url in [
            "",
            "https://",
            "http://",
            "javascript:alert(1)",
            "data:text/html,x",
            "//evil.example/phish",
            "/relative/path",
            "https://sp.example/\r\nSet-Cookie: x=y",
            "https://sp.example/a b",
            "httpsx://sp.example/",
        ] {
            assert!(!is_valid_error_redirect(url), "accepted {url:?}");
        }
    }

    #[tokio::test]
    async fn valid_error_redirect_decoration_redirects() {
        let sealer = StateSealer::new("a-32-byte-or-longer-test-secret!!", "TB_STATE");
        let proxy = Proxy::new(vec![], vec![], vec![], sealer);
        let mut ctx = Context::new(HttpRequestData::default(), State::new());
        ctx.decorate(
            KEY_ERROR_REDIRECT,
            serde_json::Value::String("https://sp.example/error".into()),
        );
        let response = proxy
            .render_error(&mut ctx, Error::Internal("boom".into()))
            .await;
        assert_eq!(response.status, 302);
        assert!(response
            .headers
            .iter()
            .any(|(n, v)| n == "location" && v == "https://sp.example/error"));
    }

    #[tokio::test]
    async fn invalid_error_redirect_decoration_falls_back_to_generic_error() {
        let sealer = StateSealer::new("a-32-byte-or-longer-test-secret!!", "TB_STATE");
        let proxy = Proxy::new(vec![], vec![], vec![], sealer);
        for url in ["javascript:alert(1)", "https://sp.example/\r\nX: y"] {
            let mut ctx = Context::new(HttpRequestData::default(), State::new());
            ctx.decorate(KEY_ERROR_REDIRECT, serde_json::Value::String(url.into()));
            let response = proxy
                .render_error(&mut ctx, Error::Internal("boom".into()))
                .await;
            assert_ne!(response.status, 302);
            assert!(response.headers.iter().all(|(n, _)| n != "location"));
            assert_eq!(String::from_utf8(response.body).unwrap(), "request failed");
        }
    }

    struct RecordingService {
        name: String,
        calls: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        resume: bool,
    }

    #[async_trait::async_trait]
    impl MicroService for RecordingService {
        fn name(&self) -> &str {
            &self.name
        }

        async fn process_request(
            &self,
            _ctx: &mut Context,
            data: crate::internal::InternalData,
        ) -> crate::error::Result<crate::internal::InternalData> {
            self.calls.lock().unwrap().push(self.name.clone());
            Ok(data)
        }

        fn register_endpoints(&self) -> Vec<crate::plugin::Route> {
            if self.resume {
                vec![crate::plugin::Route::exact("resume-here", "resume")]
            } else {
                Vec::new()
            }
        }

        async fn handle_endpoint(
            &self,
            ctx: &mut Context,
            _route_id: &str,
        ) -> crate::error::Result<MicroServiceAction> {
            // Mimic a discovery-style service: restore the originating
            // frontend (when one was recorded) and hand back the flow data.
            ctx.target_frontend = ctx.state.get_str(STATE_KEY_BASE, KEY_TARGET_FRONTEND);
            Ok(MicroServiceAction::ResumeRequest {
                request: crate::internal::InternalData::request("sp-resumed"),
            })
        }
    }

    struct RecordingBackend {
        bind_request: bool,
        received: std::sync::Arc<std::sync::Mutex<Option<crate::internal::InternalData>>>,
    }

    #[async_trait::async_trait]
    impl Backend for RecordingBackend {
        fn name(&self) -> &str {
            "backend"
        }
        fn binds_frontend_request(&self) -> bool {
            self.bind_request
        }
        fn register_endpoints(&self) -> Vec<crate::plugin::Route> {
            Vec::new()
        }
        async fn start_auth(
            &self,
            _ctx: &mut Context,
            request: crate::internal::InternalData,
        ) -> crate::error::Result<Response> {
            *self.received.lock().unwrap() = Some(request);
            Ok(Response::text(200, "auth started"))
        }
        async fn handle_endpoint(
            &self,
            _ctx: &mut Context,
            _route_id: &str,
        ) -> crate::error::Result<BackendAction> {
            Ok(BackendAction::Respond(Response::text(200, "ok")))
        }
    }

    #[tokio::test]
    async fn bound_request_keeps_response_policy_and_original_frontend_inputs() {
        struct Policy;
        #[async_trait::async_trait]
        impl MicroService for Policy {
            fn name(&self) -> &str {
                "policy"
            }

            async fn process_request(
                &self,
                ctx: &mut Context,
                mut request: InternalData,
            ) -> Result<InternalData> {
                ctx.state.set_str("frontend", "authz_request", "replaced");
                ctx.state.set_str("policy", "minimum", "loa3");
                ctx.decorate(
                    KEY_TARGET_AUTHN_CONTEXT_CLASS_REF,
                    serde_json::json!(["loa3"]),
                );
                request.force_authn = false;
                Ok(request)
            }
        }
        let received = std::sync::Arc::new(std::sync::Mutex::new(None));
        let proxy = Proxy::new(
            vec![],
            vec![Box::new(RecordingBackend {
                received: received.clone(),
                bind_request: true,
            })],
            vec![Box::new(Policy)],
            StateSealer::new("a-32-byte-or-longer-test-secret!!", "TB_STATE"),
        );
        let mut ctx = Context::new(HttpRequestData::default(), State::new());
        ctx.target_frontend = Some("frontend".into());
        ctx.state.set_str("frontend", "authz_request", "original");
        let request = InternalData {
            force_authn: true,
            ..Default::default()
        };
        proxy
            .finish_request(&mut ctx, request, 0, Some("backend".into()))
            .await
            .unwrap();
        assert!(received.lock().unwrap().as_ref().unwrap().force_authn);
        assert_eq!(
            ctx.state.get_str("frontend", "authz_request").as_deref(),
            Some("original")
        );
        assert_eq!(
            ctx.state.get_str("policy", "minimum").as_deref(),
            Some("loa3")
        );
        assert_eq!(
            ctx.decoration(KEY_TARGET_AUTHN_CONTEXT_CLASS_REF),
            Some(&serde_json::json!(["loa3"]))
        );
    }

    fn resume_proxy(
        calls: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        received: std::sync::Arc<std::sync::Mutex<Option<crate::internal::InternalData>>>,
    ) -> Proxy {
        let services: Vec<Box<dyn MicroService>> = vec![
            Box::new(RecordingService {
                name: "before".into(),
                calls: calls.clone(),
                resume: false,
            }),
            Box::new(RecordingService {
                name: "resumer".into(),
                calls: calls.clone(),
                resume: true,
            }),
            Box::new(RecordingService {
                name: "after".into(),
                calls,
                resume: false,
            }),
        ];
        let sealer = StateSealer::new("a-32-byte-or-longer-test-secret!!", "TB_STATE");
        Proxy::new(
            vec![],
            vec![Box::new(RecordingBackend {
                received,
                bind_request: false,
            })],
            services,
            sealer,
        )
    }

    /// The happy-path resume contract: a `ResumeRequest` from a mid-chain
    /// micro-service endpoint (1) runs only the request-path services listed
    /// *after* the resuming one, (2) hands the restored `InternalData` to
    /// the backend, and (3) persists the restored requester into base state
    /// - the same bookkeeping the initial frontend dispatch performs - so
    /// the later response path (which refills `response.requester` from base
    /// state) sees the requester the resumed request ran under.
    #[tokio::test]
    async fn resume_runs_only_later_services_and_reaches_backend() {
        let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let received = std::sync::Arc::new(std::sync::Mutex::new(None));
        let proxy = resume_proxy(calls.clone(), received.clone());

        // Seed a state cookie that carries the originating frontend, as the
        // first pass through the frontend would have.
        let mut state = State::new();
        state.set_str(STATE_KEY_BASE, KEY_TARGET_FRONTEND, "frontend");
        let cookie = proxy.sealer().seal(&state).unwrap();
        let cookie_value = cookie
            .split_once(';')
            .map(|(nv, _)| nv)
            .and_then(|nv| nv.split_once('='))
            .map(|(_, v)| v.to_string())
            .unwrap();

        let mut request = HttpRequestData {
            path: "resume-here".to_string(),
            ..Default::default()
        };
        request
            .cookies
            .insert(proxy.sealer().cookie_name().to_string(), cookie_value);

        let response = proxy.run(request).await;
        assert_eq!(String::from_utf8(response.body).unwrap(), "auth started");
        // Only the services after the resuming one ran.
        assert_eq!(*calls.lock().unwrap(), vec!["after".to_string()]);
        // The backend received the restored data.
        assert_eq!(
            received
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|d| d.requester.clone())
                .as_deref(),
            Some("sp-resumed")
        );
        // The restored requester was persisted to base state (as the initial
        // frontend dispatch does): the backend's AuthResponse leg refills
        // `response.requester` from there, so the response path must see the
        // requester the resumed request path ran under.
        let resumed_cookie = response
            .headers
            .iter()
            .find(|(n, _)| n == "set-cookie")
            .and_then(|(_, v)| v.split(';').next())
            .and_then(|nv| nv.split_once('='))
            .map(|(_, v)| v.to_string())
            .expect("state cookie after resume");
        let state = proxy.sealer().unseal(Some(&resumed_cookie));
        assert_eq!(
            state
                .get_str(STATE_KEY_BASE, crate::context::KEY_REQUESTER)
                .as_deref(),
            Some("sp-resumed")
        );
    }

    struct StateStuffer;

    #[async_trait::async_trait]
    impl MicroService for StateStuffer {
        fn name(&self) -> &str {
            "stuffer"
        }
        fn register_endpoints(&self) -> Vec<crate::plugin::Route> {
            vec![crate::plugin::Route::exact("stuff", "stuff")]
        }
        async fn handle_endpoint(
            &self,
            ctx: &mut Context,
            _route_id: &str,
        ) -> crate::error::Result<MicroServiceAction> {
            // Incompressible filler (hex of a hash chain): the deflate step
            // inside the sealer must not squeeze it under the cookie limit.
            use sha2::{Digest, Sha256};
            let mut chunk: [u8; 32] = [0; 32];
            let mut big = String::new();
            while big.len() < 16 * 1024 {
                chunk = Sha256::digest(chunk).into();
                for b in chunk {
                    big.push_str(&format!("{b:02x}"));
                }
            }
            ctx.state.set_str("stuffer", "big", big);
            Ok(MicroServiceAction::Respond(Response::redirect(
                "https://disco.example/ds",
            )))
        }
    }

    #[tokio::test]
    async fn unsealable_state_fails_the_request_instead_of_dropping_the_cookie() {
        let sealer = StateSealer::new("a-32-byte-or-longer-test-secret!!", "TB_STATE");
        let proxy = Proxy::new(vec![], vec![], vec![Box::new(StateStuffer)], sealer);
        let request = HttpRequestData {
            path: "stuff".to_string(),
            ..Default::default()
        };
        let response = proxy.run(request).await;
        // The redirect that could never resume is replaced by an explicit
        // error, and the broken state is cleared rather than silently
        // omitted.
        assert_eq!(response.status, 500);
        assert_eq!(String::from_utf8(response.body).unwrap(), "request failed");
        assert!(response.headers.iter().all(|(n, _)| n != "location"));
        let cookie = response
            .headers
            .iter()
            .find(|(n, _)| n == "set-cookie")
            .map(|(_, v)| v.clone())
            .expect("clearing cookie attached");
        assert!(
            cookie.contains("Max-Age=0"),
            "not a clearing cookie: {cookie}"
        );
    }

    #[tokio::test]
    async fn resume_without_recoverable_frontend_fails_cleanly() {
        let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let received = std::sync::Arc::new(std::sync::Mutex::new(None));
        let proxy = resume_proxy(calls.clone(), received.clone());

        let request = HttpRequestData {
            path: "resume-here".to_string(),
            ..Default::default()
        };
        let response = proxy.run(request).await;
        assert_eq!(String::from_utf8(response.body).unwrap(), "request failed");
        assert!(calls.lock().unwrap().is_empty());
        assert!(received.lock().unwrap().is_none());
    }

    struct ResponseRecordingService {
        name: String,
        calls: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        backends: std::sync::Arc<std::sync::Mutex<Vec<Option<String>>>>,
        resume: bool,
    }

    #[async_trait::async_trait]
    impl MicroService for ResponseRecordingService {
        fn name(&self) -> &str {
            &self.name
        }

        async fn process_response(
            &self,
            ctx: &mut Context,
            data: crate::internal::InternalData,
        ) -> crate::error::Result<crate::internal::InternalData> {
            self.calls.lock().unwrap().push(self.name.clone());
            self.backends
                .lock()
                .unwrap()
                .push(ctx.target_backend.clone());
            Ok(data)
        }

        fn register_endpoints(&self) -> Vec<crate::plugin::Route> {
            self.resume
                .then(|| crate::plugin::Route::exact("resume-response", "resume"))
                .into_iter()
                .collect()
        }

        async fn handle_endpoint(
            &self,
            ctx: &mut Context,
            _route_id: &str,
        ) -> crate::error::Result<MicroServiceAction> {
            // A suspending response service such as stepup restores the
            // original backend before asking the proxy to resume the chain.
            ctx.target_backend = Some("original-backend".into());
            Ok(MicroServiceAction::ResumeResponse {
                response: crate::internal::InternalData {
                    requester: Some("sp".into()),
                    auth_info: crate::internal::AuthenticationInformation {
                        issuer: Some("issuer".into()),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            })
        }
    }

    struct RecordingFrontend;

    #[async_trait::async_trait]
    impl Frontend for RecordingFrontend {
        fn name(&self) -> &str {
            "frontend"
        }

        fn register_endpoints(&self, _backend_names: &[String]) -> Vec<crate::plugin::Route> {
            Vec::new()
        }

        async fn handle_endpoint(
            &self,
            _ctx: &mut Context,
            _route_id: &str,
        ) -> crate::error::Result<FrontendAction> {
            unreachable!()
        }

        async fn handle_authn_response(
            &self,
            ctx: &mut Context,
            response: crate::internal::InternalData,
        ) -> crate::error::Result<Response> {
            if ctx.verified_oidc.is_some() {
                return Response::json(&response.auth_info);
            }
            Ok(Response::text(
                200,
                response.requester.unwrap_or_else(|| "missing".into()),
            ))
        }

        async fn handle_backend_error(
            &self,
            _ctx: &mut Context,
            _error: &crate::error::Error,
        ) -> crate::error::Result<Response> {
            Ok(Response::text(500, "frontend error"))
        }
    }

    #[tokio::test]
    async fn response_services_cannot_replace_or_create_verified_assurance() {
        use crate::context::VerifiedOidc;
        struct Rewrite;
        #[async_trait::async_trait]
        impl MicroService for Rewrite {
            fn name(&self) -> &str {
                "rewrite"
            }
            async fn process_response(
                &self,
                ctx: &mut Context,
                mut response: InternalData,
            ) -> Result<InternalData> {
                ctx.verified_oidc = Some(VerifiedOidc {
                    id_token: serde_json::json!({}),
                    userinfo: serde_json::json!({}),
                    subject: "rewritten".into(),
                    approval: true,
                });
                response.auth_info.auth_class_ref = Some("different".into());
                response.auth_info.timestamp = None;
                Ok(response)
            }
        }
        let proxy = Proxy::new(
            vec![Box::new(RecordingFrontend)],
            vec![],
            vec![Box::new(Rewrite)],
            StateSealer::new("a-32-byte-or-longer-test-secret!!", "TB_STATE"),
        );
        let mut ctx = Context::new(HttpRequestData::default(), State::new());
        ctx.target_frontend = Some("frontend".into());
        let original = InternalData {
            auth_info: crate::internal::AuthenticationInformation {
                auth_class_ref: Some("loa3".into()),
                timestamp: Some("2026-01-01T01:02:03Z".into()),
                issuer: Some("upstream".into()),
            },
            ..Default::default()
        };
        proxy
            .finish_response(&mut ctx, original.clone(), 0)
            .await
            .unwrap();
        assert!(ctx.verified_oidc.is_none());
        ctx.verified_oidc = Some(VerifiedOidc {
            id_token: serde_json::json!({}),
            userinfo: serde_json::json!({}),
            subject: "original".into(),
            approval: false,
        });
        let wire = proxy
            .finish_response(&mut ctx, original.clone(), 0)
            .await
            .unwrap();
        let values: serde_json::Value = serde_json::from_slice(&wire.body).unwrap();
        assert_eq!(values, serde_json::to_value(original.auth_info).unwrap());
        assert_eq!(ctx.verified_oidc.unwrap().subject, "original");
    }

    #[tokio::test]
    async fn response_resume_runs_only_later_services_then_frontend() {
        let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let backends = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let services: Vec<Box<dyn MicroService>> = vec![
            Box::new(ResponseRecordingService {
                name: "before".into(),
                calls: calls.clone(),
                backends: backends.clone(),
                resume: false,
            }),
            Box::new(ResponseRecordingService {
                name: "resumer".into(),
                calls: calls.clone(),
                backends: backends.clone(),
                resume: true,
            }),
            Box::new(ResponseRecordingService {
                name: "after".into(),
                calls: calls.clone(),
                backends: backends.clone(),
                resume: false,
            }),
        ];
        let sealer = StateSealer::new("a-32-byte-or-longer-test-secret!!", "TB_STATE");
        let proxy = Proxy::new(vec![Box::new(RecordingFrontend)], vec![], services, sealer);
        let mut state = State::new();
        state.set_str(STATE_KEY_BASE, KEY_TARGET_FRONTEND, "frontend");
        let sealed = proxy.sealer().seal(&state).unwrap();
        let cookie_value = sealed
            .split(';')
            .next()
            .and_then(|value| value.split_once('='))
            .map(|(_, value)| value.to_string())
            .unwrap();
        let mut request = HttpRequestData {
            path: "resume-response".into(),
            ..Default::default()
        };
        request
            .cookies
            .insert(proxy.sealer().cookie_name().to_string(), cookie_value);

        let response = proxy.run(request).await;
        assert_eq!(response.status, 200);
        assert_eq!(String::from_utf8(response.body).unwrap(), "sp");
        assert_eq!(*calls.lock().unwrap(), vec!["after".to_string()]);
        assert_eq!(
            *backends.lock().unwrap(),
            vec![Some("original-backend".to_string())]
        );
        assert!(response
            .headers
            .iter()
            .any(|(name, value)| name == "set-cookie" && value.contains("Max-Age=0")));
    }

    #[tokio::test]
    async fn forced_authentication_skips_session_hooks() {
        struct SavedLogin;

        #[async_trait::async_trait]
        impl MicroService for SavedLogin {
            fn name(&self) -> &str {
                "saved-login"
            }

            async fn try_authenticate(
                &self,
                _ctx: &mut Context,
                _request: &InternalData,
            ) -> Result<Option<InternalData>> {
                panic!("forced authentication must not reuse a saved login")
            }
        }

        let proxy = Proxy::new(
            vec![],
            vec![Box::new(RecordingBackend {
                bind_request: false,
                received: Default::default(),
            })],
            vec![Box::new(SavedLogin)],
            StateSealer::new("a-32-byte-or-longer-test-secret!!", "TB_STATE"),
        );
        let mut ctx = Context::new(HttpRequestData::default(), State::new());
        assert!(!proxy.backends["backend"]
            .restore_authn_context(&mut ctx, &InternalData::default())
            .await
            .unwrap());
        let request = InternalData {
            force_authn: true,
            ..Default::default()
        };
        let response = proxy
            .finish_request(&mut ctx, request, 0, None)
            .await
            .unwrap();
        assert_eq!(response.body, b"auth started");
    }

    #[tokio::test]
    async fn unhandled_error_returns_generic_body() {
        let sealer = StateSealer::new("a-32-byte-or-longer-test-secret!!", "TB_STATE");
        let proxy = Proxy::new(vec![], vec![], vec![], sealer);
        let request = HttpRequestData {
            path: "no/such/route".to_string(),
            ..Default::default()
        };
        let response = proxy.run(request).await;
        let body = String::from_utf8(response.body).unwrap();
        assert_eq!(body, "request failed");
        // No internal error detail (e.g. the unbound path) leaks to the client.
        assert!(!body.contains("no/such/route"));
    }

    struct LocalFrontend;

    #[async_trait::async_trait]
    impl Frontend for LocalFrontend {
        fn name(&self) -> &str {
            "frontend"
        }

        fn register_endpoints(&self, _backend_names: &[String]) -> Vec<crate::plugin::Route> {
            vec![
                crate::plugin::Route::exact("login", "login"),
                crate::plugin::Route::exact("login-other", "login-other"),
                crate::plugin::Route::exact("passive", "passive"),
            ]
        }

        async fn handle_endpoint(
            &self,
            _ctx: &mut Context,
            route_id: &str,
        ) -> Result<FrontendAction> {
            Ok(FrontendAction::StartAuth {
                request: InternalData {
                    requester: Some("rp".into()),
                    requester_name: vec!["Example RP".into()],
                    is_passive: route_id == "passive",
                    ..Default::default()
                },
                target_backend: None,
            })
        }

        async fn handle_authn_response(
            &self,
            _ctx: &mut Context,
            response: InternalData,
        ) -> Result<Response> {
            Ok(Response::text(
                200,
                format!(
                    "{}:{}",
                    response.requester.as_deref().unwrap_or("missing"),
                    response.subject_id.as_deref().unwrap_or("missing")
                ),
            ))
        }

        async fn handle_backend_error(
            &self,
            ctx: &mut Context,
            _error: &Error,
        ) -> Result<Response> {
            Ok(Response::text(
                400,
                if ctx.interaction_required() {
                    "interaction-required"
                } else {
                    "authentication-failed"
                },
            ))
        }
    }

    struct RejectingLocalFrontend;

    #[async_trait::async_trait]
    impl Frontend for RejectingLocalFrontend {
        fn name(&self) -> &str {
            "frontend"
        }

        fn register_endpoints(&self, backend_names: &[String]) -> Vec<crate::plugin::Route> {
            LocalFrontend.register_endpoints(backend_names)
        }

        async fn handle_endpoint(
            &self,
            ctx: &mut Context,
            route_id: &str,
        ) -> Result<FrontendAction> {
            LocalFrontend.handle_endpoint(ctx, route_id).await
        }

        async fn handle_authn_response(
            &self,
            _ctx: &mut Context,
            _response: InternalData,
        ) -> Result<Response> {
            Ok(Response::text(400, "authorization-rejected"))
        }

        async fn handle_authn_response_outcome(
            &self,
            ctx: &mut Context,
            response: InternalData,
        ) -> Result<FrontendAuthnOutcome> {
            self.handle_authn_response(ctx, response)
                .await
                .map(FrontendAuthnOutcome::Rejected)
        }

        async fn handle_backend_error(&self, ctx: &mut Context, error: &Error) -> Result<Response> {
            LocalFrontend.handle_backend_error(ctx, error).await
        }
    }

    struct LocalAuthenticator {
        name: &'static str,
        interactive: bool,
        calls: Arc<std::sync::Mutex<Vec<String>>>,
    }

    #[async_trait::async_trait]
    impl MicroService for LocalAuthenticator {
        fn name(&self) -> &str {
            self.name
        }

        async fn authenticate_locally(
            &self,
            _ctx: &mut Context,
            _request: &InternalData,
        ) -> Result<LocalAuthenticationAction> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("auth:{}", self.name));
            if self.interactive {
                Ok(LocalAuthenticationAction::Respond(Response::text(
                    200, "chooser",
                )))
            } else {
                Ok(LocalAuthenticationAction::Authenticated(InternalData {
                    subject_id: Some("immediate".into()),
                    ..Default::default()
                }))
            }
        }

        async fn process_response(
            &self,
            _ctx: &mut Context,
            data: InternalData,
        ) -> Result<InternalData> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("response:{}", self.name));
            Ok(data)
        }

        fn register_endpoints(&self) -> Vec<crate::plugin::Route> {
            vec![crate::plugin::Route::exact(
                format!("{}/complete", self.name),
                "complete",
            )]
        }

        async fn handle_endpoint(
            &self,
            _ctx: &mut Context,
            _route_id: &str,
        ) -> Result<MicroServiceAction> {
            Ok(MicroServiceAction::CompleteAuthentication {
                response: InternalData {
                    subject_id: Some("completed".into()),
                    ..Default::default()
                },
            })
        }
    }

    struct RecordingLocalAuthenticationCommit {
        called: Arc<std::sync::atomic::AtomicBool>,
    }

    #[async_trait::async_trait]
    impl crate::plugin::LocalAuthenticationCommit for RecordingLocalAuthenticationCommit {
        async fn commit(self: Box<Self>) -> Result<Vec<String>> {
            self.called.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(vec![
                "TB_APP_SESSION=accepted; Path=/; HttpOnly; SameSite=Lax".into(),
            ])
        }
    }

    struct StagedLocalAuthenticator {
        commit_called: Arc<std::sync::atomic::AtomicBool>,
    }

    #[async_trait::async_trait]
    impl MicroService for StagedLocalAuthenticator {
        fn name(&self) -> &str {
            "staged-owner"
        }

        async fn authenticate_locally(
            &self,
            _ctx: &mut Context,
            _request: &InternalData,
        ) -> Result<LocalAuthenticationAction> {
            Ok(LocalAuthenticationAction::Respond(Response::text(
                200, "chooser",
            )))
        }

        fn register_endpoints(&self) -> Vec<crate::plugin::Route> {
            vec![crate::plugin::Route::exact(
                "staged-owner/complete",
                "complete",
            )]
        }

        async fn handle_endpoint(
            &self,
            _ctx: &mut Context,
            _route_id: &str,
        ) -> Result<MicroServiceAction> {
            Ok(MicroServiceAction::CompleteAuthenticationWithCommit {
                response: InternalData {
                    subject_id: Some("completed".into()),
                    ..Default::default()
                },
                commit: Box::new(RecordingLocalAuthenticationCommit {
                    called: Arc::clone(&self.commit_called),
                }),
            })
        }
    }

    struct SuspendingResponseService;

    #[async_trait::async_trait]
    impl MicroService for SuspendingResponseService {
        fn name(&self) -> &str {
            "suspending-response"
        }

        async fn process_response_action(
            &self,
            _ctx: &mut Context,
            _data: InternalData,
        ) -> Result<MicroServiceResponseAction> {
            Ok(MicroServiceResponseAction::Respond(Response::text(
                200, "step-up",
            )))
        }
    }

    fn response_cookie(response: &Response, name: &str) -> String {
        response
            .headers
            .iter()
            .find(|(header, _)| header == "set-cookie")
            .and_then(|(_, value)| value.split(';').next())
            .and_then(|pair| pair.split_once('='))
            .filter(|(cookie_name, _)| *cookie_name == name)
            .map(|(_, value)| value.to_string())
            .unwrap()
    }

    fn request_with_cookie(path: &str, name: &str, value: &str) -> HttpRequestData {
        let mut request = HttpRequestData {
            path: path.into(),
            ..Default::default()
        };
        request.cookies.insert(name.into(), value.into());
        request
    }

    #[tokio::test]
    async fn local_authentication_immediate_runs_full_response_pipeline() {
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let proxy = Proxy::new(
            vec![Box::new(LocalFrontend)],
            vec![],
            vec![
                Box::new(LocalAuthenticator {
                    name: "first",
                    interactive: false,
                    calls: calls.clone(),
                }),
                Box::new(LocalAuthenticator {
                    name: "second",
                    interactive: true,
                    calls: calls.clone(),
                }),
            ],
            StateSealer::new("a-32-byte-or-longer-test-secret!!", "TB_STATE"),
        );
        let response = proxy
            .run(HttpRequestData {
                path: "login".into(),
                ..Default::default()
            })
            .await;
        assert_eq!(response.body, b"rp:immediate");
        assert_eq!(
            *calls.lock().unwrap(),
            vec![
                "auth:first".to_string(),
                "response:first".to_string(),
                "response:second".to_string()
            ]
        );
    }

    #[tokio::test]
    async fn interactive_local_authentication_completes_once_and_only_by_owner() {
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sealer = StateSealer::new("a-32-byte-or-longer-test-secret!!", "TB_STATE");
        let cookie_name = sealer.cookie_name().to_string();
        let proxy = Proxy::new(
            vec![Box::new(LocalFrontend)],
            vec![],
            vec![
                Box::new(LocalAuthenticator {
                    name: "owner",
                    interactive: true,
                    calls: calls.clone(),
                }),
                Box::new(LocalAuthenticator {
                    name: "wrong",
                    interactive: true,
                    calls,
                }),
            ],
            sealer,
        );
        let chooser = proxy
            .run(HttpRequestData {
                path: "login".into(),
                ..Default::default()
            })
            .await;
        assert_eq!(chooser.body, b"chooser");
        let flow_cookie = response_cookie(&chooser, &cookie_name);

        let unsolicited = proxy
            .run(HttpRequestData {
                path: "owner/complete".into(),
                ..Default::default()
            })
            .await;
        assert_eq!(unsolicited.status, 500);

        let wrong = proxy
            .run(request_with_cookie(
                "wrong/complete",
                &cookie_name,
                &flow_cookie,
            ))
            .await;
        assert_eq!(wrong.status, 400);
        assert_eq!(wrong.body, b"authentication-failed");

        let completed = proxy
            .run(request_with_cookie(
                "owner/complete",
                &cookie_name,
                &flow_cookie,
            ))
            .await;
        assert_eq!(completed.body, b"rp:completed");

        let replay = proxy
            .run(request_with_cookie(
                "owner/complete",
                &cookie_name,
                &flow_cookie,
            ))
            .await;
        assert_eq!(replay.status, 400);
        assert_eq!(replay.body, b"authentication-failed");
    }

    #[tokio::test]
    async fn starting_new_frontend_transaction_invalidates_old_local_completion() {
        struct RejectSecondTransaction;

        #[async_trait::async_trait]
        impl MicroService for RejectSecondTransaction {
            fn name(&self) -> &str {
                "reject-second"
            }

            async fn process_request(
                &self,
                ctx: &mut Context,
                request: InternalData,
            ) -> Result<InternalData> {
                if ctx.path() == "login-other" {
                    return Err(Error::Authn("second transaction rejected".into()));
                }
                Ok(request)
            }
        }

        let sealer = StateSealer::new("a-32-byte-or-longer-test-secret!!", "TB_STATE");
        let cookie_name = sealer.cookie_name().to_string();
        let proxy = Proxy::new(
            vec![Box::new(LocalFrontend)],
            vec![],
            vec![
                Box::new(RejectSecondTransaction),
                Box::new(LocalAuthenticator {
                    name: "owner",
                    interactive: true,
                    calls: Default::default(),
                }),
            ],
            sealer,
        );
        let chooser = proxy
            .run(HttpRequestData {
                path: "login".into(),
                ..Default::default()
            })
            .await;
        let first_flow_cookie = response_cookie(&chooser, &cookie_name);

        // Reuse the flow cookie for another authorization transaction. Its
        // request policy fails before a new local challenge can be issued.
        let rejected = proxy
            .run(request_with_cookie(
                "login-other",
                &cookie_name,
                &first_flow_cookie,
            ))
            .await;
        assert_eq!(rejected.status, 400);
        let rejected_flow_cookie = response_cookie(&rejected, &cookie_name);

        // The rejected transaction's updated cookie must not retain the old
        // continuation marker and complete against its replaced frontend state.
        let stale_completion = proxy
            .run(request_with_cookie(
                "owner/complete",
                &cookie_name,
                &rejected_flow_cookie,
            ))
            .await;
        assert_eq!(stale_completion.status, 400);
        assert_eq!(stale_completion.body, b"authentication-failed");
    }

    #[tokio::test]
    async fn shared_completion_store_arbitrates_replicas_and_fails_closed() {
        struct Store(crate::cache::TtlCache<()>);
        #[async_trait::async_trait]
        impl grindvakt::ReplayStore for Store {
            async fn record(&self, id: &str, ttl: u64) -> std::result::Result<bool, String> {
                Ok(self.0.put_if_absent(id, (), ttl))
            }
        }
        struct Failed;
        #[async_trait::async_trait]
        impl grindvakt::ReplayStore for Failed {
            async fn record(&self, _: &str, _: u64) -> std::result::Result<bool, String> {
                Err("private database diagnostics".into())
            }
        }
        let make = |store: Arc<dyn grindvakt::ReplayStore>| {
            Proxy::new(
                vec![Box::new(LocalFrontend)],
                vec![],
                vec![Box::new(LocalAuthenticator {
                    name: "owner",
                    interactive: true,
                    calls: Default::default(),
                })],
                StateSealer::new("a-32-byte-or-longer-test-secret!!", "TB_STATE")
                    .with_secure(false),
            )
            .with_local_completion_store(store)
        };
        let store = Arc::new(Store(crate::cache::TtlCache::new(3600)));
        let a = make(store.clone());
        let b = make(store);
        let chooser = a
            .run(HttpRequestData {
                path: "login".into(),
                ..Default::default()
            })
            .await;
        let cookie = response_cookie(&chooser, "TB_STATE");
        let (one, two) = tokio::join!(
            a.run(request_with_cookie("owner/complete", "TB_STATE", &cookie)),
            b.run(request_with_cookie("owner/complete", "TB_STATE", &cookie))
        );
        assert_ne!(one.status == 400, two.status == 400);
        let failed = make(Arc::new(Failed))
            .run(request_with_cookie("owner/complete", "TB_STATE", &cookie))
            .await;
        assert_eq!(failed.status, 400);
        assert!(!String::from_utf8_lossy(&failed.body).contains("private database"));
    }

    #[tokio::test]
    async fn local_authentication_completion_fails_closed_when_replay_cache_is_full() {
        let sealer = StateSealer::new("a-32-byte-or-longer-test-secret!!", "TB_STATE")
            .with_ttl_seconds(None);
        let cookie_name = sealer.cookie_name().to_string();
        let proxy = Proxy::new(
            vec![Box::new(LocalFrontend)],
            vec![],
            vec![Box::new(LocalAuthenticator {
                name: "owner",
                interactive: true,
                calls: Default::default(),
            })],
            sealer,
        );
        let chooser = proxy
            .run(HttpRequestData {
                path: "login".into(),
                ..Default::default()
            })
            .await;
        let flow_cookie = response_cookie(&chooser, &cookie_name);

        // Fill the cache with live records. The pending marker in the cookie
        // has a different random ID, so completing it would require eviction
        // unless the proxy rejects the request.
        for index in 0..MAX_LOCAL_COMPLETION_MARKERS {
            assert!(proxy.local_completions.put_if_absent_bounded(
                format!("occupied-{index}"),
                (),
                u64::MAX,
                MAX_LOCAL_COMPLETION_MARKERS,
            ));
        }
        let completed = proxy
            .run(request_with_cookie(
                "owner/complete",
                &cookie_name,
                &flow_cookie,
            ))
            .await;

        assert_eq!(completed.status, 400);
        assert_eq!(completed.body, b"authentication-failed");
        assert_eq!(proxy.local_completions.len(), MAX_LOCAL_COMPLETION_MARKERS);
        assert!(proxy.local_completions.get("occupied-0").is_some());
    }

    #[tokio::test]
    async fn staged_completion_commits_only_after_core_acceptance() {
        let accepted_commit = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let accepted_sealer = StateSealer::new("a-32-byte-or-longer-test-secret!!", "TB_STATE");
        let accepted_cookie_name = accepted_sealer.cookie_name().to_string();
        let accepted_proxy = Proxy::new(
            vec![Box::new(LocalFrontend)],
            vec![],
            vec![Box::new(StagedLocalAuthenticator {
                commit_called: Arc::clone(&accepted_commit),
            })],
            accepted_sealer,
        );
        let chooser = accepted_proxy
            .run(HttpRequestData {
                path: "login".into(),
                ..Default::default()
            })
            .await;
        let flow_cookie = response_cookie(&chooser, &accepted_cookie_name);
        let accepted = accepted_proxy
            .run(request_with_cookie(
                "staged-owner/complete",
                &accepted_cookie_name,
                &flow_cookie,
            ))
            .await;
        assert_eq!(accepted.status, 200);
        assert!(accepted_commit.load(std::sync::atomic::Ordering::SeqCst));
        assert!(accepted.headers.iter().any(|(name, value)| {
            name == "set-cookie" && value.starts_with("TB_APP_SESSION=accepted;")
        }));

        let rejected_commit = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let rejected_sealer = StateSealer::new("a-32-byte-or-longer-test-secret!!", "TB_STATE")
            .with_ttl_seconds(None);
        let rejected_cookie_name = rejected_sealer.cookie_name().to_string();
        let rejected_proxy = Proxy::new(
            vec![Box::new(LocalFrontend)],
            vec![],
            vec![Box::new(StagedLocalAuthenticator {
                commit_called: Arc::clone(&rejected_commit),
            })],
            rejected_sealer,
        );
        let chooser = rejected_proxy
            .run(HttpRequestData {
                path: "login".into(),
                ..Default::default()
            })
            .await;
        let flow_cookie = response_cookie(&chooser, &rejected_cookie_name);
        for index in 0..MAX_LOCAL_COMPLETION_MARKERS {
            assert!(rejected_proxy.local_completions.put_if_absent_bounded(
                format!("occupied-{index}"),
                (),
                u64::MAX,
                MAX_LOCAL_COMPLETION_MARKERS,
            ));
        }
        let rejected = rejected_proxy
            .run(request_with_cookie(
                "staged-owner/complete",
                &rejected_cookie_name,
                &flow_cookie,
            ))
            .await;
        assert_eq!(rejected.status, 400);
        assert!(!rejected_commit.load(std::sync::atomic::Ordering::SeqCst));
        assert!(rejected.headers.iter().all(|(name, value)| {
            name != "set-cookie" || !value.starts_with("TB_APP_SESSION=")
        }));
    }

    #[tokio::test]
    async fn staged_completion_does_not_commit_rejected_frontend_response() {
        let commit_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sealer = StateSealer::new("a-32-byte-or-longer-test-secret!!", "TB_STATE");
        let cookie_name = sealer.cookie_name().to_string();
        let proxy = Proxy::new(
            vec![Box::new(RejectingLocalFrontend)],
            vec![],
            vec![Box::new(StagedLocalAuthenticator {
                commit_called: Arc::clone(&commit_called),
            })],
            sealer,
        );
        let chooser = proxy
            .run(HttpRequestData {
                path: "login".into(),
                ..Default::default()
            })
            .await;
        let flow_cookie = response_cookie(&chooser, &cookie_name);

        let rejected = proxy
            .run(request_with_cookie(
                "staged-owner/complete",
                &cookie_name,
                &flow_cookie,
            ))
            .await;

        assert_eq!(rejected.status, 400);
        assert_eq!(rejected.body, b"authorization-rejected");
        assert!(!commit_called.load(std::sync::atomic::Ordering::SeqCst));
        assert!(rejected.headers.iter().all(|(name, value)| {
            name != "set-cookie" || !value.starts_with("TB_APP_SESSION=")
        }));
    }

    #[tokio::test]
    async fn staged_completion_rejects_suspended_response_pipeline() {
        let commit_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sealer = StateSealer::new("a-32-byte-or-longer-test-secret!!", "TB_STATE");
        let cookie_name = sealer.cookie_name().to_string();
        let proxy = Proxy::new(
            vec![Box::new(LocalFrontend)],
            vec![],
            vec![
                Box::new(StagedLocalAuthenticator {
                    commit_called: Arc::clone(&commit_called),
                }),
                Box::new(SuspendingResponseService),
            ],
            sealer,
        );
        let chooser = proxy
            .run(HttpRequestData {
                path: "login".into(),
                ..Default::default()
            })
            .await;
        let flow_cookie = response_cookie(&chooser, &cookie_name);

        let rejected = proxy
            .run(request_with_cookie(
                "staged-owner/complete",
                &cookie_name,
                &flow_cookie,
            ))
            .await;

        assert_eq!(rejected.status, 400);
        assert_eq!(rejected.body, b"authentication-failed");
        assert!(!commit_called.load(std::sync::atomic::Ordering::SeqCst));
        assert!(rejected.headers.iter().all(|(name, value)| {
            name != "set-cookie" || !value.starts_with("TB_APP_SESSION=")
        }));
    }

    #[tokio::test]
    async fn passive_and_unhandled_backendless_requests_fail_closed() {
        let proxy = Proxy::new(
            vec![Box::new(LocalFrontend)],
            vec![],
            vec![Box::new(LocalAuthenticator {
                name: "interactive",
                interactive: true,
                calls: Default::default(),
            })],
            StateSealer::new("a-32-byte-or-longer-test-secret!!", "TB_STATE"),
        );
        let passive = proxy
            .run(HttpRequestData {
                path: "passive".into(),
                ..Default::default()
            })
            .await;
        assert_eq!(passive.status, 400);
        assert_eq!(passive.body, b"interaction-required");

        let proxy = Proxy::new(
            vec![Box::new(LocalFrontend)],
            vec![],
            vec![],
            StateSealer::new("a-32-byte-or-longer-test-secret!!", "TB_STATE"),
        );
        let unhandled = proxy
            .run(HttpRequestData {
                path: "login".into(),
                ..Default::default()
            })
            .await;
        assert_eq!(unhandled.status, 400);
        assert_eq!(unhandled.body, b"authentication-failed");
    }

    struct BuilderFrontend {
        name: String,
    }

    #[async_trait::async_trait]
    impl Frontend for BuilderFrontend {
        fn name(&self) -> &str {
            &self.name
        }
        fn register_endpoints(&self, _backend_names: &[String]) -> Vec<crate::plugin::Route> {
            vec![crate::plugin::Route::exact("collision", "route")]
        }
        async fn handle_endpoint(
            &self,
            _ctx: &mut Context,
            _route_id: &str,
        ) -> Result<FrontendAction> {
            Ok(FrontendAction::Respond(Response::text(
                200,
                self.name.clone(),
            )))
        }
        async fn handle_authn_response(
            &self,
            _ctx: &mut Context,
            _response: InternalData,
        ) -> Result<Response> {
            Ok(Response::new(200))
        }
        async fn handle_backend_error(
            &self,
            _ctx: &mut Context,
            _error: &Error,
        ) -> Result<Response> {
            Ok(Response::new(400))
        }
    }

    fn build_test_frontend(context: &BuildContext) -> Result<Box<dyn Frontend>> {
        Ok(Box::new(BuilderFrontend {
            name: context.name.clone(),
        }))
    }

    #[tokio::test]
    async fn proxy_builder_preserves_order_cookie_settings_and_empty_backends() {
        let config = crate::config::ProxyConfig::from_str(
            r#"
                base_url = "http://localhost"
                state_encryption_key = "a-32-byte-or-longer-test-secret!!"
                cookie_name = "BUILDER_STATE"
                cookie_secure = false
                cookie_same_site = "Lax"

                [[frontend]]
                type = "test"
                name = "first"

                [[frontend]]
                type = "test"
                name = "second"
            "#,
        )
        .unwrap();
        let mut registry = Registry::new();
        registry.register_frontend("test", build_test_frontend);
        let proxy = ProxyBuilder::new(
            config,
            registry,
            Arc::new(crate::attributes::AttributeMapper::default()),
            Arc::new(crate::plugin::NullHttpClient),
        )
        .build()
        .unwrap();
        assert!(proxy.backends.is_empty());
        let response = proxy
            .run(HttpRequestData {
                path: "collision".into(),
                ..Default::default()
            })
            .await;
        assert_eq!(response.body, b"first");
        let cookie = response
            .headers
            .iter()
            .find(|(name, _)| name == "set-cookie")
            .map(|(_, value)| value.as_str())
            .unwrap();
        assert!(cookie.starts_with("BUILDER_STATE="));
        assert!(cookie.contains("SameSite=Lax"));
        assert!(!cookie.contains("Secure"));
    }
}
