//! OpenID Federation frontend — an OP that auto-registers federation RPs via
//! trust chains, serves its entity configuration, unpacks request objects
//! (RFC 9101) and accepts `private_key_jwt` (RFC 7523).
//!
//! Reproduces the behavior of the `satosa-federation` OpenIDFederationFrontend.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use jose_rs::jwk::JwkSet;
use serde::Deserialize;
use serde_json::Value;
use tunnelbana_core::attributes::AttributeMapper;
use tunnelbana_core::cache::TtlCache;
use tunnelbana_core::context::Context;
use tunnelbana_core::error::{Error, Result};
use tunnelbana_core::http::{HttpClient, Response};
use tunnelbana_core::internal::InternalData;
use tunnelbana_core::plugin::{
    BuildContext, Frontend, FrontendAction, FrontendAuthnOutcome, Route,
};
use tunnelbana_oidc::client::{Client, ClientStore, InMemoryClientStore, AUTH_PRIVATE_KEY_JWT};
use tunnelbana_oidc::federation::{self, TrustAnchors};
use tunnelbana_oidc::metadata::ProviderMetadata;
use tunnelbana_oidc::oauth_error::{OAuthError, OAuthErrorCode};
use tunnelbana_oidc::provider::{InMemoryTokenUseStore, Provider, TokenLifetimes};
use tunnelbana_oidc::request::AuthorizationRequest;
use tunnelbana_oidc::tokens::TokenCodec;

use crate::keyload::{load_signing_key, scoped_secret};

const AUTHZ_KEY: &str = "authz_request";

/// How long a failed RP resolution is negatively cached before the trust
/// anchors are consulted again; bounds the resolve fan-out a spray of unknown
/// `client_id`s can cause.
const RESOLUTION_FAILURE_TTL: u64 = 60;

/// Upper bound on a `client_id` retained in the negative-resolution cache.
/// A federation entity identifier is a URL; anything longer is not going to
/// resolve, and refusing to store it keeps attacker-controlled input from
/// growing the cache's keys without bound (cf. `MAX_JTI_LEN` in `dpop`).
const MAX_CACHED_CLIENT_ID_LEN: usize = 512;

#[derive(Debug, Deserialize)]
struct TrustAnchorConfig {
    entity_id: String,
    /// Pre-distributed verification keys (JWK objects).
    keys: Vec<Value>,
}

#[derive(Debug, Deserialize)]
struct FederationConfig {
    #[serde(default)]
    signing_key_path: Option<String>,
    #[serde(default)]
    signing_jwk: Option<Value>,
    #[serde(default)]
    signing_jwk_path: Option<String>,
    #[serde(default)]
    signing_algorithm: Option<String>,
    #[serde(default)]
    signing_key_id: Option<String>,
    #[serde(default)]
    authority_hints: Vec<String>,
    #[serde(default)]
    trust_anchor: Vec<TrustAnchorConfig>,
    #[serde(default = "default_ec_lifetime")]
    entity_configuration_lifetime: u64,
    #[serde(default = "default_rp_cache_ttl")]
    rp_cache_ttl: u64,
    /// Maximum accepted request-object age. Request objects must carry both
    /// `iat` and `exp`; the default matches grindvakt's five-minute lifetime.
    #[serde(default = "default_request_object_max_age")]
    request_object_max_age: u64,
    #[serde(default)]
    organization_name: Option<String>,
    #[serde(default)]
    organization_uri: Option<String>,
    #[serde(default)]
    trust_marks: Vec<Value>,
}

fn default_ec_lifetime() -> u64 {
    86400
}
fn default_rp_cache_ttl() -> u64 {
    3600
}
fn default_request_object_max_age() -> u64 {
    300
}

#[derive(Debug, Deserialize)]
struct FederationFrontendConfig {
    #[serde(default)]
    rotation: crate::sweden_connect::RotationConfig,
    profile: Option<crate::sweden_connect::Profile>,
    redis_url: Option<String>,
    #[serde(default)]
    approval_clients: Vec<String>,
    #[serde(default)]
    release_claims: Option<Vec<String>>,
    #[serde(default)]
    acr_values_supported: Vec<String>,
    #[serde(default)]
    presentation: serde_json::Map<String, Value>,
    subject_secret: Option<String>,

    /// Federation entity identifier (the `iss`/`sub` of the entity
    /// configuration and the OP `issuer`). Defaults to the module base
    /// (`<base_url>/<name>`). Set this to publish the OP at a stable identifier
    /// — e.g. the bare host `https://op.example.com` — while the protocol
    /// endpoints stay mounted under `<base_url>/<name>`. The entity
    /// configuration must then be reachable at `<entity_id>/.well-known/
    /// openid-federation` (typically via a reverse-proxy rewrite to
    /// `<base_url>/<name>/.well-known/openid-federation`).
    #[serde(default)]
    entity_id: Option<String>,
    // OP id_token signing key (reuses the OIDC frontend fields).
    #[serde(default)]
    signing_key_path: Option<String>,
    #[serde(default)]
    signing_jwk: Option<Value>,
    #[serde(default)]
    signing_jwk_path: Option<String>,
    #[serde(default)]
    signing_algorithm: Option<String>,
    #[serde(default)]
    signing_key_id: Option<String>,
    #[serde(default)]
    clients: Vec<Value>,
    /// Path to a JSON file holding a bare array of additional statically
    /// pre-registered clients, merged with `clients` (these coexist with RPs
    /// auto-registered at runtime). A duplicate `client_id` is a boot error.
    #[serde(default)]
    clients_file: Option<String>,
    #[serde(default)]
    code_ttl: Option<u64>,
    #[serde(default)]
    access_token_ttl: Option<u64>,
    #[serde(default)]
    id_token_ttl: Option<u64>,
    #[serde(default)]
    refresh_token_ttl: Option<u64>,
    /// Maximum accepted age (seconds, measured from `iat`) of `private_key_jwt`
    /// client assertions at the token endpoint. Defaults to grindvakt's 300;
    /// widen only for clients that cannot mint fresh assertions per request.
    /// `exp` and a single-use `jti` are always required.
    #[serde(default)]
    client_assertion_max_age: Option<u64>,
    /// Pin every flow from this frontend to a named backend. Overrides
    /// `custom_routing` and the default backend.
    #[serde(default)]
    backend: Option<String>,
    federation: FederationConfig,
}

pub struct FederationFrontend {
    protocol_keys: crate::sweden_connect::ProtocolKeys,
    name: String,
    issuer: String,
    /// Base URL the protocol endpoints are mounted under (`<base_url>/<name>`).
    /// Distinct from `issuer` when a custom `entity_id` is configured.
    endpoint_base: String,
    provider: Provider,
    clients: Arc<dyn ClientStore>,
    profile: bool,
    acr_values_supported: Vec<String>,
    approval_clients: Vec<String>,
    release_claims: Vec<String>,
    subject_secret: String,

    mapper: Arc<AttributeMapper>,
    http: Arc<dyn HttpClient>,
    // Federation state.
    fed_key: tunnelbana_core::keys::SigningKey,
    authority_hints: Vec<String>,
    trust_anchors: TrustAnchors,
    ec_lifetime: u64,
    rp_cache_ttl: u64,
    request_object_max_age: u64,
    organization_name: Option<String>,
    organization_uri: Option<String>,
    trust_marks: Vec<Value>,
    /// Backend name every flow is pinned to, if configured.
    backend: Option<String>,
    /// Short-TTL negative cache of client_ids whose federation resolution
    /// recently failed, so each unknown id does not fan out to trust-anchor
    /// fetches on every request.
    resolution_failures: TtlCache<()>,
}

impl FederationFrontend {
    pub fn build(bx: &BuildContext) -> Result<Box<dyn Frontend>> {
        let mut cfg: FederationFrontendConfig = bx.parse_config()?;
        crate::oidc_common::validate_authenticating_authority_mapping(
            &bx.attribute_mapper,
            &bx.name,
        )?;
        let module_base = bx.module_base();
        // The entity identifier (iss/sub of the entity configuration, and the OP
        // issuer) defaults to the module base but may be overridden — e.g. to the
        // bare host — so the OP keeps a stable federation identity independent of
        // where its endpoints are mounted.
        let issuer = cfg.entity_id.clone().unwrap_or_else(|| module_base.clone());

        let op_key = load_signing_key(
            cfg.signing_jwk.as_ref(),
            cfg.signing_key_path.as_deref(),
            cfg.signing_jwk_path.as_deref(),
            cfg.signing_algorithm.as_deref(),
            cfg.signing_key_id.as_deref(),
        )?;
        let fed = &cfg.federation;
        let fed_key = load_signing_key(
            fed.signing_jwk.as_ref(),
            fed.signing_key_path.as_deref(),
            fed.signing_jwk_path.as_deref(),
            fed.signing_algorithm.as_deref(),
            fed.signing_key_id.as_deref(),
        )?;

        let protocol_keys =
            crate::sweden_connect::ProtocolKeys::load(cfg.rotation, &op_key, &fed_key)?;
        let profile = cfg.profile.is_some();
        if profile {
            cfg.acr_values_supported
                .retain(|acr| acr != crate::sweden_connect::LOA4);
            crate::sweden_connect::check_keys(&fed_key, &op_key)?;
            if fed.trust_anchor.is_empty()
                || cfg.id_token_ttl.is_some_and(|ttl| ttl > 300)
                || cfg.acr_values_supported.is_empty()
                || cfg.backend.is_none()
                || cfg.subject_secret.as_ref().is_none_or(|s| s.len() < 32)
            {
                return Err(Error::Config("Sweden Connect OP requires a trust anchor, backend, acr_values_supported, stable subject_secret (32 bytes) and ID token TTL <= 300".into()));
            }
        }
        let mut metadata = ProviderMetadata::new(issuer.clone(), &module_base);
        metadata.id_token_signing_alg_values_supported = vec![op_key.alg().as_str().to_string()];
        crate::oidc_common::advertise_mapped_claims(&mut metadata, &bx.attribute_mapper);
        // Federation OP advertises automatic registration + request objects.
        metadata.extra.insert(
            "client_registration_types_supported".into(),
            serde_json::json!(["automatic"]),
        );

        let release_claims = cfg.release_claims.unwrap_or_else(|| {
            crate::sweden_connect::NAMES
                .into_iter()
                .chain([crate::sweden_connect::PIN, crate::sweden_connect::COORD])
                .map(String::from)
                .collect()
        });
        if profile {
            use crate::sweden_connect::{APPROVAL, INFO, NUMBER};
            metadata
                .claims_supported
                .extend(release_claims.iter().cloned());
            metadata
                .claims_supported
                .extend(["acr".into(), "auth_time".into()]);
            metadata.scopes_supported = ["openid", INFO, NUMBER].map(String::from).to_vec();
            if !cfg.approval_clients.is_empty() {
                metadata.scopes_supported.push(APPROVAL.into());
            }
            metadata.grant_types_supported = vec!["authorization_code".into()];
            metadata.subject_types_supported = vec!["public".into(), "pairwise".into()];
            metadata.token_endpoint_auth_methods_supported = vec!["private_key_jwt".into()];
            metadata.claims_parameter_supported = true;
            metadata
                .extra
                .extend(crate::sweden_connect::presentation(cfg.presentation)?);
            metadata.extra.extend(serde_json::json!({
                "ui_locales_supported":["sv","en"], "acr_values_supported":cfg.acr_values_supported,
                "request_uri_parameter_supported":false,
                "token_endpoint_auth_signing_alg_values_supported":["RS256","RS384","RS512","ES256","ES384","ES512"],
                "userinfo_signing_alg_values_supported":[op_key.alg()],
                "id_token_encryption_alg_values_supported":["RSA-OAEP","RSA-OAEP-256","ECDH-ES"],
                "userinfo_encryption_alg_values_supported":["RSA-OAEP","RSA-OAEP-256","ECDH-ES"],
                "id_token_encryption_enc_values_supported":["A128GCM","A256GCM","A128CBC-HS256","A256CBC-HS512"],
                "userinfo_encryption_enc_values_supported":["A128GCM","A256GCM","A128CBC-HS256","A256CBC-HS512"]
            }).as_object().unwrap().clone());
        }
        if profile {
            let algs: std::collections::BTreeSet<_> = protocol_keys
                .published
                .keys
                .iter()
                .filter(|key| key.use_.as_deref() == Some("enc"))
                .filter_map(|k| k.alg.as_ref())
                .collect();
            metadata.extra.insert(
                "request_object_encryption_alg_values_supported".into(),
                serde_json::json!(algs),
            );
            if !algs.is_empty() {
                metadata.extra.insert(
                    "request_object_encryption_enc_values_supported".into(),
                    serde_json::json!(["A128GCM", "A256GCM", "A128CBC-HS256", "A256CBC-HS512"]),
                );
            }
        }
        let client_list =
            crate::client_loader::load_clients(cfg.clients, cfg.clients_file.as_deref())?;
        let store: Arc<dyn ClientStore> = if let Some(url) = &cfg.redis_url {
            Arc::new(
                tunnelbana_oidc::client::RedisClientStore::new(
                    url,
                    format!("tunnelbana:{issuer}:client:"),
                    client_list,
                )
                .map_err(|_| Error::Config("invalid client-store Redis configuration".into()))?,
            )
        } else {
            Arc::new(InMemoryClientStore::with_clients(client_list))
        };
        let replay: Arc<dyn tunnelbana_oidc::provider::TokenUseStore> = if let Some(url) =
            &cfg.redis_url
        {
            Arc::new(
                tunnelbana_oidc::provider::RedisStore::new(url)
                    .map_err(|_| Error::Config("invalid replay-store Redis configuration".into()))?
                    .with_key_prefix(format!("tunnelbana:{issuer}:use:")),
            )
        } else {
            Arc::new(InMemoryTokenUseStore::new())
        };
        // Mix the frontend instance name into the sealing key material, so a
        // token sealed by one frontend cannot be opened by another frontend
        // sharing the same master secret.
        let codec = TokenCodec::new(&scoped_secret(&bx.secret, &bx.name)).with_previous_secrets(
            &bx.previous_secrets
                .iter()
                .map(|s| scoped_secret(s, &bx.name))
                .collect::<Vec<_>>(),
        );
        let lifetimes = TokenLifetimes {
            code_ttl: cfg.code_ttl.unwrap_or(600),
            access_token_ttl: cfg.access_token_ttl.unwrap_or(3600),
            id_token_ttl: cfg.id_token_ttl.unwrap_or(if profile { 300 } else { 3600 }),
            refresh_token_ttl: cfg.refresh_token_ttl.unwrap_or(2_592_000),
        };
        let mut provider =
            Provider::new(metadata, op_key, store.clone(), codec, lifetimes, replay)?
                // Tunnelbana's configured response pipeline supplies the final subject.
                // Keep existing identifiers and enable Grindvakt's bound resolver API.
                .with_caller_managed_pairwise_subjects();
        // This frontend validates signed request objects before calling the provider.
        provider.metadata.request_parameter_supported = true;
        if let Some(max_age) = cfg.client_assertion_max_age {
            provider = provider.with_client_assertion_max_age(max_age);
        }

        // Build trust anchors map.
        let mut trust_anchors: TrustAnchors = HashMap::new();
        for ta in &fed.trust_anchor {
            let jwks = JwkSet {
                keys: ta
                    .keys
                    .iter()
                    .map(|k| serde_json::from_value(k.clone()))
                    .collect::<std::result::Result<_, _>>()
                    .map_err(|e| Error::Config(format!("trust anchor {}: {e}", ta.entity_id)))?,
            };
            trust_anchors.insert(ta.entity_id.clone(), jwks);
        }

        Ok(Box::new(FederationFrontend {
            name: bx.name.clone(),
            issuer,
            endpoint_base: module_base,
            provider,
            protocol_keys,
            clients: store,
            profile,
            acr_values_supported: cfg.acr_values_supported,
            approval_clients: cfg.approval_clients,
            release_claims,
            subject_secret: cfg.subject_secret.unwrap_or_default(),
            mapper: bx.attribute_mapper.clone(),
            http: bx.http_client.clone(),
            fed_key,
            authority_hints: fed.authority_hints.clone(),
            trust_anchors,
            ec_lifetime: fed.entity_configuration_lifetime,
            rp_cache_ttl: fed.rp_cache_ttl,
            request_object_max_age: fed.request_object_max_age,
            organization_name: fed.organization_name.clone(),
            organization_uri: fed.organization_uri.clone(),
            trust_marks: fed.trust_marks.clone(),
            backend: cfg.backend,
            resolution_failures: TtlCache::new(RESOLUTION_FAILURE_TTL),
        }))
    }

    fn route(&self, suffix: &str) -> String {
        format!("{}/{}", self.name, suffix)
    }

    /// Negatively cache a `client_id` whose federation resolution just failed.
    ///
    /// The key is attacker-controlled on an unauthenticated endpoint, so this
    /// must not let the cache grow without bound: over-long ids are not
    /// stored at all, and every `TtlCache` insert sweeps expired entries.
    /// `put_if_absent` is used rather than `put` because it leaves an
    /// existing live entry untouched, so a repeat sprayer cannot keep
    /// extending its own failure's TTL.
    fn note_resolution_failure(&self, client_id: &str) {
        if client_id.len() > MAX_CACHED_CLIENT_ID_LEN {
            tracing::debug!(
                len = client_id.len(),
                "not caching over-long client_id resolution failure"
            );
            return;
        }
        self.resolution_failures
            .put_if_absent(client_id, (), RESOLUTION_FAILURE_TTL);
    }

    /// Build and sign the federation entity configuration.
    fn entity_configuration(&self) -> Result<String> {
        let mut openid_provider = self.provider.discovery_document();
        if let Some(obj) = openid_provider.as_object_mut() {
            obj.insert(
                "client_registration_types_supported".into(),
                serde_json::json!(["automatic"]),
            );
        }

        let metadata = crate::oidc_common::federation_leaf_metadata(
            "openid_provider",
            openid_provider,
            self.profile,
            self.organization_name.as_deref(),
            self.organization_uri.as_deref(),
        );

        federation::build_entity_configuration(
            &self.fed_key,
            &self.issuer,
            &self.fed_key.to_public_jwks(),
            &self.authority_hints,
            metadata,
            &self.trust_marks,
            self.ec_lifetime,
        )
    }

    /// Resolve and register an unknown RP via the trust anchors.
    async fn auto_register(&self, client_id: &str) -> Result<Client> {
        let resolved =
            federation::resolve_via_trust_anchors(&self.http, client_id, &self.trust_anchors)
                .await?;
        let rp_meta = resolved
            .metadata
            .get("openid_relying_party")
            .ok_or_else(|| Error::Authn("resolved metadata has no openid_relying_party".into()))?;

        let redirect_uris = rp_meta
            .get("redirect_uris")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let jwks: Option<JwkSet> = rp_meta
            .get("jwks")
            .and_then(|v| serde_json::from_value(v.clone()).ok());
        let client_name = rp_meta
            .get("client_name")
            .and_then(|v| v.as_str())
            .map(String::from);

        let jwks =
            if self.profile {
                if rp_meta["token_endpoint_auth_method"] != "private_key_jwt" {
                    return Err(Error::Authn("unsupported client authentication".into()));
                }
                for name in [
                    "id_token_signed_response_alg",
                    "userinfo_signed_response_alg",
                ] {
                    if rp_meta.get(name).and_then(Value::as_str).is_some_and(|a| {
                        self.protocol_keys.published.keys[0].alg.as_deref() != Some(a)
                    }) {
                        return Err(Error::Authn(
                            "registered response signing algorithm unavailable".into(),
                        ));
                    }
                }
                Some(
                    federation::entity_metadata_jwks(
                        &self.http,
                        rp_meta,
                        client_id,
                        &resolved.subject_jwks,
                    )
                    .await?,
                )
            } else {
                jwks
            };
        let client = Client {
            response_policy: if self.profile {
                serde_json::from_value(rp_meta.clone())?
            } else {
                Default::default()
            },
            client_id: client_id.to_string(),
            client_secret: None,
            redirect_uris,
            response_types: vec!["code".to_string()],
            grant_types: vec!["authorization_code".to_string()],
            token_endpoint_auth_method: AUTH_PRIVATE_KEY_JWT.to_string(),
            jwks,
            scope: rp_meta
                .get("scope")
                .and_then(|v| v.as_str())
                .map(String::from),
            // Preserve the federation frontend's historical pairwise default.
            // The configured response pipeline owns the final subject mapping.
            subject_type: rp_meta
                .get("subject_type")
                .and_then(|v| v.as_str())
                .unwrap_or("pairwise")
                .to_string(),
            client_name,
        };
        if self.profile {
            if !matches!(client.subject_type.as_str(), "public" | "pairwise") {
                return Err(Error::Authn("unsupported registered subject type".into()));
            }
            if let Some(uri) = &client.response_policy.sector_identifier_uri {
                crate::url_check::require_https(uri, "sector_identifier_uri")?;
                let doc = self.http.get(uri).await?;
                if doc.status != 200 || doc.body.len() > 64 * 1024 {
                    return Err(Error::Authn("invalid sector redirect list".into()));
                }
                let registered: Vec<String> = serde_json::from_slice(&doc.body)?;
                if client.redirect_uris.is_empty()
                    || !client
                        .redirect_uris
                        .iter()
                        .all(|url| registered.contains(url))
                {
                    return Err(Error::Authn(
                        "sector did not register this client's redirect URIs".into(),
                    ));
                }
            }
        }
        let cache_ttl =
            cache_ttl_bounded_by_trust(self.rp_cache_ttl, resolved.exp, "resolved federation RP")?;
        self.clients.put_with_ttl(client.clone(), cache_ttl).await;
        tracing::info!(client_id = %client_id, "auto-registered federation RP");
        Ok(client)
    }

    /// Unpack and verify an RFC 9101 request object, merging its claims into the
    /// ordered parameters without discarding repeated resource indicators.
    async fn unpack_request_object(
        &self,
        params: &mut Vec<(String, String)>,
        client: &Client,
    ) -> Result<()> {
        let Some(index) = params.iter().position(|(name, _)| name == "request") else {
            return Ok(());
        };
        let (_, mut request_jwt) = params.remove(index);
        if self.profile && request_jwt.split('.').count() == 5 {
            request_jwt = self.protocol_keys.open(&request_jwt)?;
        }
        let jwks = client
            .jwks
            .as_ref()
            .ok_or_else(|| Error::Authn("client has no keys to verify request object".into()))?;
        let validation = jose_rs::jwt::Validation::new()
            .with_issuer(&client.client_id)
            .with_audience(&self.issuer)
            .with_max_age(self.request_object_max_age)
            .require_exp();
        let validation = if self.profile {
            let algs = match client.response_policy.request_object_signing_alg.as_deref() {
                Some(alg) => vec![alg.parse::<jose_rs::JwsAlgorithm>()?],
                None => vec![
                    jose_rs::JwsAlgorithm::RS256,
                    jose_rs::JwsAlgorithm::RS384,
                    jose_rs::JwsAlgorithm::RS512,
                    jose_rs::JwsAlgorithm::ES256,
                    jose_rs::JwsAlgorithm::ES384,
                    jose_rs::JwsAlgorithm::ES512,
                ],
            };
            for alg in &algs {
                crate::oidc_common::validate_id_token_algorithm(*alg)?;
            }
            validation.with_allowed_algorithms(algs).require_kid()
        } else {
            validation
        };
        let claims = tunnelbana_oidc::jwt::verify_with_jwks(jwks, &request_jwt, &validation)?;

        let inner_client_id = claims
            .extra
            .get("client_id")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::Authn("request object missing client_id".into()))?;
        if inner_client_id != client.client_id {
            return Err(Error::Authn(
                "request object client_id does not match outer client_id".into(),
            ));
        }

        // Outer parameters are often duplicated inside JAR. They may agree,
        // but a signed claim must never silently overwrite a different outer
        // value because that would split client lookup from request handling.
        if self.profile {
            // All outer protocol parameters must be covered by the JAR signature.
            for (name, outer) in params.iter() {
                let signed = claims
                    .extra
                    .get(name)
                    .ok_or_else(|| Error::Authn("unsigned request parameter".into()))?;
                if signed.as_str() != Some(outer)
                    && serde_json::from_str::<Value>(outer).ok().as_ref() != Some(signed)
                {
                    return Err(Error::Authn(
                        "request object conflicts with outer parameters".into(),
                    ));
                }
            }
            params.clear();
            for (name, value) in &claims.extra {
                let text = match value {
                    Value::String(s) => s.clone(),
                    Value::Object(_)
                        if name == "claims" || name == crate::sweden_connect::SIGN_REQUEST =>
                    {
                        value.to_string()
                    }
                    Value::Number(_) if name == "max_age" => value.to_string(),
                    _ => {
                        return Err(Error::BadRequest(
                            "unsupported structured request parameter".into(),
                        ))
                    }
                };
                params.push((name.clone(), text));
            }
            // A signed OIDC nonce identifies the request when the RP omits
            // the optional JWT ID. Consume it under a separate namespace.
            let request_id = match &claims.jti {
                Some(id) if !id.is_empty() => format!("jti:{id}"),
                None => format!(
                    "nonce:{}",
                    claims
                        .extra
                        .get("nonce")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| Error::Authn("missing signed request identifier".into()))?
                ),
                _ => return Err(Error::Authn("empty request identifier".into())),
            };
            let expiry = claims.exp.map(|e| e.as_secs()).unwrap_or(0);
            self.provider
                .consume_request_id(
                    &client.client_id,
                    &request_id,
                    expiry.min(
                        now_secs().saturating_add(self.request_object_max_age.saturating_add(120)),
                    ),
                )
                .await
                .map_err(|_| Error::Authn("request object expired or already used".into()))?;
            return Ok(());
        }
        let merged = serde_json::to_value(&claims.extra).unwrap_or_default();
        if let Some(obj) = merged.as_object() {
            for (k, v) in obj {
                if let Some(s) = v.as_str() {
                    if params.iter().any(|(name, outer)| name == k && outer != s) {
                        return Err(Error::Authn(format!(
                            "request object parameter {k} conflicts with outer request"
                        )));
                    }
                    if !params.iter().any(|(name, _)| name == k) {
                        params.push((k.clone(), s.to_string()));
                    }
                }
            }
        }
        Ok(())
    }

    fn store_authz_request(&self, ctx: &mut Context, req: &AuthorizationRequest) -> Result<()> {
        let value = serde_json::to_value(req)?;
        ctx.state.set_value(&self.name, AUTHZ_KEY, value);
        Ok(())
    }

    fn load_authz_request(&self, ctx: &Context) -> Option<AuthorizationRequest> {
        let value = ctx.state.get_value(&self.name, AUTHZ_KEY)?;
        serde_json::from_value(value.clone()).ok()
    }

    async fn handle_authorization(&self, ctx: &mut Context) -> Result<FrontendAction> {
        let mut params = ctx.request.query_pairs.clone();
        if ctx.request.method == "POST" {
            params.extend(ctx.request.form_pairs.clone());
        }
        // JAR may supply required fields later, but duplicates must be rejected
        // before client lookup or request-object merging can erase ambiguity.
        let mut names = std::collections::BTreeSet::new();
        for (name, _) in &params {
            if name != "resource" && !names.insert(name) {
                return Ok(FrontendAction::Respond(
                    OAuthError::invalid_request(format!(
                        "duplicate authorization parameter: {name}"
                    ))
                    .to_response(),
                ));
            }
        }

        // The client_id is required to look up keys (for request objects) and to
        // auto-register.
        let client_id = params
            .iter()
            .find(|(name, _)| name == "client_id")
            .map(|(_, value)| value.clone())
            .ok_or_else(|| Error::BadRequest("missing client_id".into()))?;

        // Ensure the client is known (auto-register from the federation if not).
        let unresolvable = || {
            FrontendAction::Respond(
                OAuthError::new(
                    OAuthErrorCode::InvalidRequest,
                    "client could not be resolved",
                )
                .to_response(),
            )
        };
        let client = match self.provider.clients.get(&client_id).await {
            Some(c) => c,
            // A recently failed resolution is negatively cached for a short
            // window: do not fan out to the trust anchors again right away.
            None if self.resolution_failures.get(&client_id).is_some() => {
                return Ok(unresolvable());
            }
            None => match self.auto_register(&client_id).await {
                Ok(c) => c,
                Err(e) => {
                    self.note_resolution_failure(&client_id);
                    tracing::warn!(frontend = %self.name, client_id = %client_id, error = %e, "federation RP resolution failed");
                    return Ok(unresolvable());
                }
            },
        };

        if self.profile && !params.iter().any(|(name, _)| name == "request") {
            return Ok(FrontendAction::Respond(
                OAuthError::invalid_request("signed request object required").to_response(),
            ));
        }
        // Unpack a request object if present.
        if params.iter().any(|(name, _)| name == "request") {
            if let Err(e) = self.unpack_request_object(&mut params, &client).await {
                tracing::warn!(frontend = %self.name, client_id = %client_id, error = %e, "request object validation failed");
                return Ok(FrontendAction::Respond(
                    OAuthError::new(OAuthErrorCode::InvalidRequest, "request object is invalid")
                        .to_response(),
                ));
            }
        }

        let req = match AuthorizationRequest::from_pairs(&params) {
            Ok(r) => r,
            Err(e) => return Ok(FrontendAction::Respond(e.to_response())),
        };
        let client = match self.provider.validate_authorization_request(&req).await {
            Ok(client) => client,
            Err(error) => return Ok(FrontendAction::Respond(error.to_response())),
        };

        let mut request = InternalData::request(req.client_id.clone());
        if let Err(error) = crate::oidc_common::apply_prompt_constraints(&req, &mut request) {
            return Ok(FrontendAction::Respond(
                error.to_redirect(&req.redirect_uri, req.use_fragment()),
            ));
        }
        if self.profile {
            if !req.is_oidc()
                || req.response_type != "code"
                || req.nonce.as_ref().is_none_or(String::is_empty)
                || req.code_challenge_method.as_deref() != Some("S256")
            {
                return Ok(FrontendAction::Respond(
                    OAuthError::invalid_request("code, openid, nonce and S256 are required")
                        .to_response(),
                ));
            }
            let approval = self.approval_clients.contains(&client.client_id);
            if req.scopes().contains(&crate::sweden_connect::APPROVAL) && !approval {
                return Ok(FrontendAction::Respond(
                    OAuthError::new(
                        OAuthErrorCode::UnauthorizedClient,
                        "client cannot request signature approval",
                    )
                    .with_state(req.state.clone())
                    .to_redirect(&req.redirect_uri, req.use_fragment()),
                ));
            }
            if crate::sweden_connect::validate_approval(&req, approval).is_err() {
                return Ok(FrontendAction::Respond(
                    OAuthError::invalid_request("invalid or unauthorized approval request")
                        .to_response(),
                ));
            }
            ctx.state
                .set_value(&self.name, "approved_signature_client", approval.into());
        }
        self.store_authz_request(ctx, &req)?;
        crate::oidc_common::bind_authorization_client(ctx, &self.name, &client)?;
        crate::oidc_common::publish_authorization_context(
            ctx,
            &self.issuer,
            &req,
            &client,
            request.force_authn,
        )?;
        if let Some(name) = client.client_name {
            request.requester_name = vec![name];
        }
        Ok(FrontendAction::StartAuth {
            request,
            target_backend: self.backend.clone(),
        })
    }

    async fn handle_token(&self, ctx: &mut Context) -> Response {
        let form = ctx.request.form_pairs.clone();
        let auth_header = ctx.request.authorization().map(|s| s.to_string());
        // Audience for `private_key_jwt` is the advertised token endpoint, which
        // lives under the endpoint base — not necessarily the issuer/entity_id.
        let token_url = format!("{}/token", self.endpoint_base);
        match self
            .provider
            .handle_token_request(&form, auth_header.as_deref(), &token_url, None)
            .await
        {
            Ok(resp) => Response::json(&resp)
                .map(|r| r.with_header("cache-control", "no-store"))
                .unwrap_or_else(|e| {
                    tracing::error!(frontend = %self.name, error = %e, "token response serialization failed");
                    OAuthError::new(OAuthErrorCode::ServerError, "response could not be created")
                        .to_response()
                }),
            Err(e) => e.to_response(),
        }
    }

    async fn handle_userinfo(&self, ctx: &mut Context) -> Response {
        let Some(token) = ctx.request.bearer_token() else {
            return OAuthError::new(OAuthErrorCode::AccessDenied, "missing bearer token")
                .to_response();
        };
        // The federation frontend does not offer DPoP, so no proof is presented;
        // a DPoP-bound token reaching here is rejected by the provider.
        if self.profile {
            return match crate::sweden_connect::signed_userinfo(&self.provider, token).await {
                Ok(jwt) => Response::new(200)
                    .with_header("content-type", "application/jwt")
                    .with_header("cache-control", "no-store")
                    .with_body(jwt.into_bytes()),
                Err(e) => e.to_response(),
            };
        }
        match self.provider.userinfo(token, None).await {
            Ok(claims) => Response::json(&claims).unwrap_or_else(|e| {
                tracing::error!(frontend = %self.name, error = %e, "UserInfo serialization failed");
                OAuthError::new(OAuthErrorCode::ServerError, "response could not be created")
                    .to_response()
            }),
            Err(e) => e.to_response(),
        }
    }

    async fn render_authn_response(
        &self,
        ctx: &mut Context,
        response: InternalData,
    ) -> Result<FrontendAuthnOutcome> {
        let req = self
            .load_authz_request(ctx)
            .ok_or_else(|| Error::State("no in-flight authorization request".into()))?;
        let mut external = self.mapper.from_internal("openid", &response.attributes);
        let acr = response.auth_info.auth_class_ref.clone();
        let auth_time =
            crate::authentication_time::unix_seconds(response.auth_info.timestamp.as_deref())?;
        let extra_claims = crate::oidc_common::authenticating_authority_claims(
            &self.mapper,
            &mut external,
            response.auth_info.issuer.as_deref(),
        );
        if self.profile && ctx.verified_oidc.is_none() {
            return Err(Error::Authn(
                "Sweden Connect issuance requires a verified upstream callback".into(),
            ));
        }
        let resolve = |client: &Client| {
            let subject = crate::oidc_common::resolve_authorization_subject(
                ctx,
                &self.name,
                client,
                &response,
                &self.mapper,
            )
            .map_err(|error| error.with_state(req.state.clone()))?;
            if let Some(verified) = ctx.verified_oidc.as_ref().filter(|_| self.profile) {
                return crate::sweden_connect::subject(
                    &self.subject_secret,
                    &self.issuer,
                    client,
                    response.auth_info.issuer.as_deref().unwrap_or_default(),
                    &verified.subject,
                );
            }
            Ok(subject)
        };
        let result = if let Some(verified) = &ctx.verified_oidc {
            if req.scopes().contains(&crate::sweden_connect::APPROVAL) != verified.approval {
                return Err(Error::Authn("approval transaction mismatch".into()));
            }
            if self.profile
                && !acr
                    .as_ref()
                    .is_some_and(|value| self.acr_values_supported.contains(value))
            {
                return Err(Error::UnmetAuthenticationRequirements);
            }
            let claims = crate::sweden_connect::release(
                &req,
                verified,
                &external,
                self.profile.then_some(self.release_claims.as_slice()),
            );
            self.provider
                .authorization_redirect_with_authorized_claims(
                    &req, resolve, claims, acr, auth_time,
                )
                .await
        } else {
            self.provider
                .authorization_redirect_with_claims_subject_resolver_and_auth_time(
                    &req,
                    resolve,
                    &external,
                    acr,
                    &extra_claims,
                    auth_time,
                )
                .await
        };
        match result {
            Ok(response) => Ok(FrontendAuthnOutcome::Completed(response)),
            Err(error) => Ok(FrontendAuthnOutcome::Rejected(
                crate::oidc_common::authorization_error_response(&self.provider, &req, error).await,
            )),
        }
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn cache_ttl_bounded_by_trust(
    configured_ttl: u64,
    trust_expiry: Option<u64>,
    object: &str,
) -> Result<u64> {
    let expiry =
        trust_expiry.ok_or_else(|| Error::Authn(format!("{object} has no trust-anchor expiry")))?;
    let remaining = expiry
        .checked_sub(now_secs())
        .filter(|remaining| *remaining > 0)
        .ok_or_else(|| Error::Authn(format!("{object} trust decision is expired")))?;
    // Never retain metadata after the trust anchor stops vouching for it,
    // even when an operator configured a longer performance cache.
    Ok(configured_ttl.min(remaining))
}

#[async_trait]
impl Frontend for FederationFrontend {
    fn name(&self) -> &str {
        &self.name
    }

    fn register_endpoints(&self, _backend_names: &[String]) -> Vec<Route> {
        vec![
            Route::exact(
                self.route(".well-known/openid-federation"),
                "entity_configuration",
            ),
            Route::exact(self.route(".well-known/openid-configuration"), "discovery"),
            Route::exact(self.route("jwks"), "jwks"),
            Route::exact(self.route("authorization"), "authorization"),
            Route::exact(self.route("token"), "token"),
            Route::exact(self.route("userinfo"), "userinfo"),
        ]
    }

    async fn handle_endpoint(&self, ctx: &mut Context, route_id: &str) -> Result<FrontendAction> {
        match route_id {
            "entity_configuration" => {
                let jwt = self.entity_configuration()?;
                Ok(FrontendAction::Respond(
                    Response::new(200)
                        .with_header("content-type", "application/entity-statement+jwt")
                        .with_body(jwt.into_bytes()),
                ))
            }
            "discovery" => Ok(FrontendAction::Respond(Response::json(
                &self.provider.discovery_document(),
            )?)),
            "jwks" => Ok(FrontendAction::Respond(Response::json(
                &self.protocol_keys.published,
            )?)),
            "authorization" => self.handle_authorization(ctx).await,
            "token" => Ok(FrontendAction::Respond(self.handle_token(ctx).await)),
            "userinfo" => Ok(FrontendAction::Respond(self.handle_userinfo(ctx).await)),
            other => Err(Error::NoBoundEndpoint(other.to_string())),
        }
    }

    async fn handle_authn_response(
        &self,
        ctx: &mut Context,
        response: InternalData,
    ) -> Result<Response> {
        Ok(self
            .render_authn_response(ctx, response)
            .await?
            .into_response())
    }

    async fn handle_authn_response_outcome(
        &self,
        ctx: &mut Context,
        response: InternalData,
    ) -> Result<FrontendAuthnOutcome> {
        self.render_authn_response(ctx, response).await
    }

    async fn handle_backend_error(&self, ctx: &mut Context, error: &Error) -> Result<Response> {
        tracing::warn!(frontend = %self.name, error = %error, "backend authentication failed");
        if let Some(req) = self.load_authz_request(ctx) {
            if let Some(response) =
                crate::oidc_common::consent_error_response(ctx, &self.provider, &req).await
            {
                return Ok(response);
            }
            let oerr = crate::oidc_common::backend_authorization_error(
                &req,
                error,
                ctx.interaction_required(),
            );
            return Ok(crate::oidc_common::authorization_error_response(
                &self.provider,
                &req,
                oerr,
            )
            .await);
        }
        Ok(Response::text(500, "authentication could not be completed"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnelbana_core::plugin::NullHttpClient;

    #[test]
    fn frontend_build_rejects_reserved_authenticating_authority_claim_name() {
        let mapper = Arc::new(
            AttributeMapper::from_toml(
                r#"
                [attributes.authenticating_authority]
                openid = ["sub"]
                "#,
            )
            .unwrap(),
        );
        let bx = BuildContext {
            name: "OIDFed".to_string(),
            base_url: "https://proxy.example.com".to_string(),
            config: serde_json::json!({ "federation": {} }),
            attribute_mapper: mapper,
            http_client: Arc::new(NullHttpClient),
            secret: "test-secret".to_string(),
            previous_secrets: Vec::new(),
        };

        let error = match FederationFrontend::build(&bx) {
            Ok(_) => panic!("reserved claim was accepted"),
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("authenticating_authority cannot map to reserved ID-token claim sub"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn federation_cache_never_outlives_signed_trust() {
        let now = now_secs();
        let ttl = cache_ttl_bounded_by_trust(3600, Some(now + 10), "test entity").unwrap();
        assert!(ttl <= 10);
        assert!(cache_ttl_bounded_by_trust(3600, Some(now), "test entity").is_err());
        assert!(cache_ttl_bounded_by_trust(3600, None, "test entity").is_err());
    }
}
