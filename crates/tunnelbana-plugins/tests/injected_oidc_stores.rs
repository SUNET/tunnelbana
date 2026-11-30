//! Application-provided storage is shared by independently built replicas.
use std::sync::Arc;
use tunnelbana_core::plugin::{BuildContext, Frontend, FrontendAction, NullHttpClient};
use tunnelbana_core::{
    context::Context,
    http::HttpRequestData,
    state::{State, StateSealer},
};
use tunnelbana_oidc::provider::{InMemoryTokenUseStore, TokenUseStore};
use tunnelbana_oidc::{Client, ClientStore, InMemoryClientStore, ReplayStore};
use tunnelbana_plugins::{dpop::CacheReplayStore, oidc_frontend::OidcFrontend};

fn registration() -> Client {
    serde_json::from_value(serde_json::json!({
        "client_id":"rp", "client_secret":"secret", "client_name":"Trusted registration",
        "redirect_uris":["https://rp.test/cb"], "scope":"openid email",
        "grant_types":["authorization_code", "refresh_token"], "token_endpoint_auth_method":"client_secret_post"
    })).unwrap()
}
fn replica(
    clients: Arc<dyn ClientStore>,
    tokens: Arc<dyn TokenUseStore>,
    replay: Arc<dyn ReplayStore>,
) -> Box<dyn Frontend> {
    let mut key = jose_rs::jwk::generate_ec("P-256").unwrap();
    key.alg = Some("ES256".into());
    OidcFrontend::build_with_stores(&BuildContext {
        name:"OP".into(), base_url:"https://op.test".into(),
        config:serde_json::json!({"signing_jwk":key, "signing_algorithm":"ES256", "dpop":{"enabled":true}}),
        attribute_mapper:Arc::new(Default::default()), http_client:Arc::new(NullHttpClient),
        secret:"same-shared-secret-for-all-replicas".into(), previous_secrets:vec![],
    }, clients, tokens, replay).unwrap()
}
fn authorization() -> Context {
    let mut ctx = Context::new(HttpRequestData::default(), State::new());
    ctx.request.query_pairs = [
        ("client_id", "rp"),
        ("redirect_uri", "https://rp.test/cb"),
        ("response_type", "code"),
        ("scope", "openid"),
        ("state", "opaque"),
        ("client_name", "Attacker"),
        ("subject_type", "pairwise"),
    ]
    .into_iter()
    .map(|(k, v)| (k.into(), v.into()))
    .collect();
    ctx
}
async fn exchange(op: &dyn Frontend, grant: &str, value: &str) -> serde_json::Value {
    let mut ctx = Context::new(HttpRequestData::default(), State::new());
    ctx.request.form_pairs = [
        ("client_id", "rp"),
        ("client_secret", "secret"),
        ("grant_type", grant),
        (
            if grant == "refresh_token" {
                "refresh_token"
            } else {
                "code"
            },
            value,
        ),
        ("redirect_uri", "https://rp.test/cb"),
    ]
    .into_iter()
    .map(|(k, v)| (k.into(), v.into()))
    .collect();
    let FrontendAction::Respond(response) = op.handle_endpoint(&mut ctx, "token").await.unwrap()
    else {
        panic!()
    };
    serde_json::from_slice(&response.body).unwrap()
}

#[tokio::test]
async fn live_clients_context_and_atomic_code_refresh_use_across_replicas() {
    let clients = Arc::new(InMemoryClientStore::new());
    let tokens = Arc::new(InMemoryTokenUseStore::new());
    let replay = Arc::new(CacheReplayStore::new(300));
    let a = replica(clients.clone(), tokens.clone(), replay.clone());
    let b = replica(clients.clone(), tokens, replay);
    assert!(matches!(
        a.handle_endpoint(&mut authorization(), "authorization")
            .await
            .unwrap(),
        FrontendAction::Respond(_)
    ));
    clients.put(registration()).await;
    let mut ctx = authorization();
    assert!(matches!(
        a.handle_endpoint(&mut ctx, "authorization").await.unwrap(),
        FrontendAction::StartAuth { .. }
    ));
    let view = ctx.oidc_authorization().unwrap();
    assert_eq!(view.client_name.as_deref(), Some("Trusted registration"));
    assert_eq!(view.subject_type, "public");
    assert_eq!(view.requested_scopes, vec!["openid"]);
    assert_eq!(
        view.registered_scopes,
        Some(vec!["openid".into(), "email".into()])
    );
    let sealer = StateSealer::new("same-cookie-secret", "state");
    let cookie = sealer.seal(&ctx.state).unwrap();
    let value = cookie.split(';').next().unwrap().split_once('=').unwrap().1;
    ctx = Context::new(HttpRequestData::default(), sealer.unseal(Some(value)));
    assert_eq!(ctx.oidc_authorization(), Some(view));
    let response = b
        .handle_authn_response(
            &mut ctx,
            tunnelbana_core::internal::InternalData {
                subject_id: Some("user".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let location = response
        .headers
        .iter()
        .find(|(k, _)| k == "location")
        .unwrap()
        .1
        .clone();
    let code = url::Url::parse(&location)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
    let (one, two) = tokio::join!(
        exchange(a.as_ref(), "authorization_code", &code),
        exchange(b.as_ref(), "authorization_code", &code)
    );
    let (success, fail) = if one.get("access_token").is_some() {
        (one, two)
    } else {
        (two, one)
    };
    assert_eq!(fail["error"], "invalid_grant");
    let refresh = success["refresh_token"].as_str().unwrap();
    let (one, two) = tokio::join!(
        exchange(a.as_ref(), "refresh_token", refresh),
        exchange(b.as_ref(), "refresh_token", refresh)
    );
    assert_ne!(
        one.get("access_token").is_some(),
        two.get("access_token").is_some()
    );
    let mut changed = registration();
    changed.scope = Some("email".into());
    clients.put(changed).await;
    assert!(matches!(
        b.handle_endpoint(&mut authorization(), "authorization")
            .await
            .unwrap(),
        FrontendAction::Respond(_)
    ));
}

struct FailingStore;
#[async_trait::async_trait]
impl TokenUseStore for FailingStore {
    async fn consume(&self, _: &str, _: u64) -> Result<bool, String> {
        Err("private database diagnostics".into())
    }
}
#[async_trait::async_trait]
impl ReplayStore for FailingStore {
    async fn record(&self, _: &str, _: u64) -> Result<bool, String> {
        Err("private database diagnostics".into())
    }
}

#[tokio::test]
async fn token_store_errors_are_safe() {
    let clients = Arc::new(InMemoryClientStore::with_clients(vec![registration()]));
    let op = replica(clients, Arc::new(FailingStore), Arc::new(FailingStore));
    let mut ctx = authorization();
    assert!(matches!(
        op.handle_endpoint(&mut ctx, "authorization").await.unwrap(),
        FrontendAction::StartAuth { .. }
    ));
    let response = op
        .handle_authn_response(
            &mut ctx,
            tunnelbana_core::internal::InternalData {
                subject_id: Some("user".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let location = &response
        .headers
        .iter()
        .find(|(k, _)| k == "location")
        .unwrap()
        .1;
    let code = url::Url::parse(location)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
    let result = exchange(op.as_ref(), "authorization_code", &code).await;
    assert!(result.get("access_token").is_none());
    assert!(!result.to_string().contains("private database"));
}
