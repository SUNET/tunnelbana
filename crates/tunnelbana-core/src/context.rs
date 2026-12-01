//! The per-request context carried through the proxy flow.

use crate::http::HttpRequestData;
use crate::state::State;
use serde_json::Value;
use std::collections::BTreeMap;

/// State namespace used by the proxy core itself.
pub const STATE_KEY_BASE: &str = "TUNNELBANA_BASE";
/// Key within [`STATE_KEY_BASE`] holding the requester (SP/RP id).
pub const KEY_REQUESTER: &str = "requester";
/// Key within [`STATE_KEY_BASE`] holding the routing frontend name.
pub const KEY_TARGET_FRONTEND: &str = "target_frontend";
/// Key within [`STATE_KEY_BASE`] holding the resolved SAML NameID format URI,
/// published by the SAML frontend so a response-path micro-service (e.g.
/// `nameid`) can shape the subject without knowing the frontend's name.
pub const KEY_NAME_ID_FORMAT: &str = "name_id_format";
/// Decoration key carrying the target entity id (upstream IdP/OP) chosen by a
/// discovery service or hint micro-service (SATOSA: `KEY_TARGET_ENTITYID`).
pub const KEY_TARGET_ENTITYID: &str = "target_entity_id";
/// Decoration key holding an absolute URL the proxy redirects to instead of
/// rendering a protocol error, set by micro-services (e.g.
/// `primary_identifier`'s `on_error`).
pub const KEY_ERROR_REDIRECT: &str = "error_redirect";
/// Decoration key marking a failure that specifically requires user
/// interaction and therefore cannot complete a passive authentication flow.
const KEY_INTERACTION_REQUIRED: &str = "interaction_required";
/// Decoration key carrying the SP's requested AuthnContextClassRef URIs
/// (a JSON array of strings), published by the SAML frontend on the request
/// path for the `accr` micro-service (SATOSA: `KEY_AUTHN_CONTEXT_CLASS_REF`).
pub const KEY_REQUESTED_ACCR: &str = "requested_accr";
/// Decoration key carrying the SP's RequestedAuthnContext `Comparison`
/// attribute (string: `exact`/`minimum`/`maximum`/`better`).
pub const KEY_REQUESTED_ACCR_COMPARISON: &str = "requested_accr_comparison";
/// Decoration key carrying the AuthnContextClassRef URIs (a JSON array of
/// strings) a request-path micro-service wants forwarded into the outgoing
/// AuthnRequest. First writer wins, mirroring [`KEY_TARGET_ENTITYID`].
pub const KEY_TARGET_AUTHN_CONTEXT_CLASS_REF: &str = "target_authn_context_class_ref";
/// Decoration key carrying the `Comparison` attribute to forward alongside
/// [`KEY_TARGET_AUTHN_CONTEXT_CLASS_REF`].
pub const KEY_TARGET_ACCR_COMPARISON: &str = "target_accr_comparison";
/// Upstream assurance levels permitted by all configured per-frontend minima.
/// A bound OIDC request must satisfy these even when a different service has
/// already selected the target authentication context.
pub const KEY_PERMITTED_ACR: &str = "permitted_acr";
/// Decoration key carrying trusted SAML IdP scope values. In MDQ mode these
/// come from the selected entity's validated metadata; a static backend may
/// supply the same values explicitly. Response-path services such as eduID's
/// SCIM enrichment use them to select a data owner.
pub const KEY_PROVIDER_SCOPES: &str = "provider_scopes";
/// Trusted assurance-certification values from the authenticating IdP's
/// metadata, published after SAML response validation.
pub const KEY_PROVIDER_ASSURANCE_CERTIFICATIONS: &str = "provider_assurance_certifications";
/// Trusted entity-category values from the authenticating IdP's active
/// metadata role, published only after SAML response validation.
pub const KEY_PROVIDER_ENTITY_CATEGORIES: &str = "provider_entity_categories";
/// Decoration key containing SCIM-derived linked accounts eligible for a
/// later MFA step-up. The SCIM adapter publishes a JSON array consumed by the
/// optional `stepup` micro-service; the core itself does not interpret it.
pub const KEY_MFA_STEPUP_ACCOUNTS: &str = "mfa_stepup_accounts";
/// Trusted entity-category values from the requesting SP's metadata. The SAML
/// frontend publishes these only after resolving the requester and validating
/// its AuthnRequest; step-up policy can use them on the request leg.
pub const KEY_REQUESTER_ENTITY_CATEGORIES: &str = "requester_entity_categories";
/// Trusted assurance-certification values from the requesting SP's active
/// metadata role. This is the requester-side counterpart to
/// [`KEY_PROVIDER_ASSURANCE_CERTIFICATIONS`].
pub const KEY_REQUESTER_ASSURANCE_CERTIFICATIONS: &str = "requester_assurance_certifications";
/// Request-local eduID step-up policy handoff consumed by the selected SAML
/// backend after it resolves the initial provider's trusted metadata.
pub const KEY_STEPUP_INITIAL_POLICY: &str = "stepup_initial_policy";

/// Carries the inbound request, routing decisions, mutable session state and
/// ad-hoc decorations between the frontend, micro-services and backend.
/// Mirrors SATOSA's `satosa.context.Context`.
pub struct Context {
    /// Verified protocol data kept outside the mutable microservice attribute
    /// and decoration maps. Only the upstream callback establishes this value.
    pub verified_oidc: Option<VerifiedOidc>,

    /// The parsed inbound HTTP request.
    pub request: HttpRequestData,
    /// Verified transport identity for this connection only; never persisted.
    pub verified_peer_certificate: Option<VerifiedPeerCertificate>,
    /// The name of the backend selected to handle this flow.
    pub target_backend: Option<String>,
    /// The name of the frontend that originated this flow.
    pub target_frontend: Option<String>,
    /// Encrypted session state (round-tripped via the state cookie).
    pub state: State,
    /// Ad-hoc per-request data not persisted to the cookie.
    pub decorations: BTreeMap<String, Value>,
    // Positions in the forwarded target that came directly from the SP request.
    // Kept outside decorations so a plugin returning decorations cannot mark
    // an operator restriction as eligible for downstream-to-upstream translation.
    request_derived_acrs: Vec<Option<String>>,
    /// Application-side authentication state awaiting successful proxy
    /// response finalization. Only the proxy may install or execute it.
    pub(crate) local_authentication_commit:
        Option<Box<dyn crate::plugin::LocalAuthenticationCommit>>,
    pub set_cookies: Vec<String>,
}

impl Context {
    pub fn new(request: HttpRequestData, state: State) -> Self {
        Self {
            verified_oidc: None,
            verified_peer_certificate: None,
            request,
            target_backend: None,
            target_frontend: None,
            state,
            decorations: BTreeMap::new(),
            request_derived_acrs: Vec::new(),
            local_authentication_commit: None,
            set_cookies: Vec::new(),
        }
    }

    /// The request path, leading slash already stripped.
    pub fn path(&self) -> &str {
        &self.request.path
    }

    /// Store a non-persistent decoration.
    pub fn decorate(&mut self, key: impl Into<String>, value: Value) {
        let key = key.into();
        if key == KEY_TARGET_AUTHN_CONTEXT_CLASS_REF {
            self.request_derived_acrs.clear();
        }
        self.decorations.insert(key, value);
    }

    /// Forward the filtered SP request, retaining the origin of each target.
    /// Configured rewrites are already expressed in upstream terms.
    pub fn forward_requested_acrs(
        &mut self,
        requested: &[String],
        rewrites: &BTreeMap<String, String>,
    ) {
        let mut levels = Vec::with_capacity(requested.len());
        let mut origins = Vec::with_capacity(requested.len());
        for level in requested {
            let rewritten = rewrites.get(level);
            levels.push(rewritten.unwrap_or(level).clone());
            origins.push(rewritten.is_none().then(|| level.clone()));
        }
        self.decorate(KEY_TARGET_AUTHN_CONTEXT_CLASS_REF, Value::from(levels));
        self.request_derived_acrs = origins;
    }

    pub fn target_acr_is_request_derived(&self, index: usize, level: &str) -> bool {
        self.request_derived_acrs
            .get(index)
            .and_then(Option::as_deref)
            == Some(level)
    }

    /// Fetch a decoration.
    pub fn decoration(&self, key: &str) -> Option<&Value> {
        self.decorations.get(key)
    }

    /// Mark the current authentication failure as requiring user interaction.
    pub fn mark_interaction_required(&mut self) {
        self.decorate(KEY_INTERACTION_REQUIRED, Value::Bool(true));
    }

    /// Consent services call this before showing UI. Passive authorization
    /// fails with a protocol consent error; active requests may suspend.
    pub fn require_consent_interaction(&mut self) -> crate::error::Result<()> {
        if self
            .oidc_authorization()
            .is_some_and(|c| c.prompt.iter().any(|p| p == "none"))
        {
            self.decorate("consent_required", Value::Bool(true));
            self.state.delete = true;
            return Err(crate::error::Error::Authn(
                "consent requires interaction".into(),
            ));
        }
        Ok(())
    }

    /// Whether the current authentication failure specifically requires UI.
    pub fn interaction_required(&self) -> bool {
        self.decoration(KEY_INTERACTION_REQUIRED)
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }

    /// Record the requester in the base state namespace.
    pub fn set_requester(&mut self, requester: &str) {
        self.state.set_str(STATE_KEY_BASE, KEY_REQUESTER, requester);
    }

    /// Read the requester from the base state namespace.
    pub fn requester(&self) -> Option<String> {
        self.state.get_str(STATE_KEY_BASE, KEY_REQUESTER)
    }
}

/// Upstream results retained until downstream issuance in the same callback.
#[derive(Clone)]
pub struct VerifiedOidc {
    pub id_token: Value,
    pub userinfo: Value,
    pub subject: String,
    pub approval: bool,
}

/// Validated OIDC policy input. Registration fields come from the client store;
/// request fields express requested behavior, never a consent grant. Key grants
/// by issuer, client_id, registration_id and the authenticated account.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct OidcAuthorizationContext {
    pub issuer: String,
    pub client_id: String,
    pub client_name: Option<String>,
    pub requested_scopes: Vec<String>,
    pub registered_scopes: Option<Vec<String>>,
    pub response_type: String,
    pub response_mode: String,
    pub prompt: Vec<String>,
    pub max_age: Option<u64>,
    pub fresh_authentication_required: bool,
    pub subject_type: String,
    pub registration_id: String,
}

impl Context {
    /// Read the validated snapshot, retained in authenticated flow state across
    /// request, response and interactive callbacks. Mutating this owned view
    /// does not change the authorization flow.
    pub fn oidc_authorization(&self) -> Option<OidcAuthorizationContext> {
        serde_json::from_value(
            self.state
                .get_value(STATE_KEY_BASE, "oidc_authorization_v1")?
                .clone(),
        )
        .ok()
    }

    /// Publish only after protocol and registration validation. This is a
    /// trusted frontend API, not an interface for HTTP request parameters.
    pub fn set_oidc_authorization(
        &mut self,
        context: &OidcAuthorizationContext,
    ) -> crate::error::Result<()> {
        self.state.set_value(
            STATE_KEY_BASE,
            "oidc_authorization_v1",
            serde_json::to_value(context)?,
        );
        Ok(())
    }
}

/// Leaf-first DER chain authenticated by the configured TLS client verifier.
/// The application may parse the leaf's SPKI and hash it to bind an account.
#[derive(Debug, Clone)]
pub struct VerifiedPeerCertificate {
    pub chain: Vec<Vec<u8>>,
}
