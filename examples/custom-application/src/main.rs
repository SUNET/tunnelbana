//! UNSAFE DEVELOPMENT-ONLY backendless OIDC example.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use subtle::ConstantTimeEq;
use tunnelbana_runtime::actix_web::{web, HttpResponse};
use tunnelbana_runtime::core::{
    AuthenticationInformation, BuildContext, Context, Error, InternalData,
    LocalAuthenticationAction, LocalAuthenticationCommit, MicroService, MicroServiceAction,
    Registry, Response, Result, Route, SubjectType,
};
use tunnelbana_runtime::ServerBuilder;

const SERVICE_KIND: &str = "example_local_login";
const SERVICE_NAME: &str = "local-login";
const SESSION_COOKIE: &str = "TB_EXAMPLE_SESSION";
const NONCE_KEY: &str = "selection_nonce";
const SESSION_TTL: Duration = Duration::from_secs(60 * 60);
const MAX_SESSIONS: usize = 128;

#[derive(Clone, Copy)]
struct Profile {
    id: &'static str,
    subject: &'static str,
    name: &'static str,
    email: &'static str,
    affiliation: &'static str,
    roles: &'static [&'static str],
    groups: &'static [&'static str],
}

const PROFILES: [Profile; 3] = [
    Profile {
        id: "ada",
        subject: "ada.admin@example.test",
        name: "Ada Admin",
        email: "ada.admin@example.test",
        affiliation: "staff",
        roles: &["administrator"],
        groups: &["operations", "platform-operations"],
    },
    Profile {
        id: "sam",
        subject: "sam.student@example.test",
        name: "Sam Student",
        email: "sam.student@example.test",
        affiliation: "student",
        roles: &["learner"],
        groups: &["students", "course-demo"],
    },
    Profile {
        id: "riley",
        subject: "riley.reviewer@example.test",
        name: "Riley Reviewer",
        email: "riley.reviewer@example.test",
        affiliation: "affiliate",
        roles: &["reviewer"],
        groups: &["external-review"],
    },
];

#[derive(Clone)]
struct Session {
    profile: Profile,
    auth_time: String,
    expires: Instant,
}

#[derive(Default)]
struct Sessions {
    active: Mutex<HashMap<String, Session>>,
    consumed_nonces: Mutex<HashMap<String, Instant>>,
}

struct LocalLogin {
    name: String,
    sessions: Arc<Sessions>,
}

/// A prepared example session that is published only after the proxy accepts
/// and finalizes the backendless authentication response.
struct SessionCommit {
    sessions: Arc<Sessions>,
    session_id: String,
    previous_session_id: Option<String>,
    profile: Profile,
    auth_time: String,
}

#[async_trait::async_trait]
impl LocalAuthenticationCommit for SessionCommit {
    /// Atomically replace the previous example session and return its cookie.
    async fn commit(self: Box<Self>) -> Result<Vec<String>> {
        let now = Instant::now();
        let mut sessions = self
            .sessions
            .active
            .lock()
            .map_err(|_| Error::Internal("example session cache lock was poisoned".into()))?;
        // Validate capacity before removing or inserting anything so every
        // error leaves the application session store unchanged.
        sessions.retain(|_, session| session.expires > now);
        let replaces_live_session = self
            .previous_session_id
            .as_ref()
            .is_some_and(|id| sessions.contains_key(id));
        if sessions.len() >= MAX_SESSIONS && !replaces_live_session {
            return Err(Error::Authn("example session capacity is exhausted".into()));
        }
        if let Some(previous_session_id) = &self.previous_session_id {
            sessions.remove(previous_session_id);
        }
        sessions.insert(
            self.session_id.clone(),
            Session {
                profile: self.profile,
                auth_time: self.auth_time,
                expires: now + SESSION_TTL,
            },
        );
        drop(sessions);

        // Secure is intentionally absent because this demo is bound to plain
        // HTTP localhost. Production authentication must not copy this cookie.
        Ok(vec![format!(
            "{SESSION_COOKIE}={}; Path=/; Max-Age=3600; HttpOnly; SameSite=Lax",
            self.session_id
        )])
    }
}

impl LocalLogin {
    fn build(context: &BuildContext, sessions: Arc<Sessions>) -> Result<Box<dyn MicroService>> {
        Ok(Box::new(Self {
            name: context.name.clone(),
            sessions,
        }))
    }

    fn session(&self, id: &str) -> Result<Option<Session>> {
        let now = Instant::now();
        let mut sessions = self
            .sessions
            .active
            .lock()
            .map_err(|_| Error::Internal("example session cache lock was poisoned".into()))?;
        sessions.retain(|_, session| session.expires > now);
        Ok(sessions.get(id).cloned())
    }

    fn select(&self, context: &mut Context) -> Result<MicroServiceAction> {
        if context.request.method != "POST" {
            return Err(Error::Authn("profile selection requires POST".into()));
        }
        let supplied_nonce = unique_form_value(context, "nonce")?;
        let profile_id = unique_form_value(context, "profile")?;
        // Remove the encrypted-flow copy before validation so every response
        // path seals state without a reusable nonce.
        let expected_nonce = context
            .state
            .take_value(SERVICE_NAME, NONCE_KEY)
            .and_then(|value| value.as_str().map(str::to_owned))
            .ok_or_else(|| Error::Authn("profile selection has no active nonce".into()))?;
        if expected_nonce.len() != supplied_nonce.len()
            || !bool::from(expected_nonce.as_bytes().ct_eq(supplied_nonce.as_bytes()))
        {
            return Err(Error::Authn("profile selection nonce is invalid".into()));
        }
        {
            // The core continuation marker also has replay protection. This
            // application-level cache independently makes the submitted form
            // nonce one-time, including when an old flow cookie is replayed.
            let now = Instant::now();
            let mut consumed = self.sessions.consumed_nonces.lock().map_err(|_| {
                Error::Internal("example nonce replay cache lock was poisoned".into())
            })?;
            consumed.retain(|_, expires| *expires > now);
            if consumed.insert(expected_nonce, now + SESSION_TTL).is_some() {
                return Err(Error::Authn(
                    "profile selection nonce was already used".into(),
                ));
            }
        }
        let profile = PROFILES
            .iter()
            .find(|profile| profile.id == profile_id)
            .copied()
            .ok_or_else(|| Error::Authn("unknown example profile".into()))?;
        let session_id = random_token();
        let auth_time = current_auth_time()?;
        let commit = SessionCommit {
            sessions: Arc::clone(&self.sessions),
            session_id,
            previous_session_id: context.request.cookies.get(SESSION_COOKIE).cloned(),
            profile,
            auth_time: auth_time.clone(),
        };
        Ok(MicroServiceAction::CompleteAuthenticationWithCommit {
            response: profile_response(profile, auth_time),
            commit: Box::new(commit),
        })
    }

    fn logout(&self, context: &mut Context) -> Result<MicroServiceAction> {
        if let Some(session_id) = context.request.cookies.get(SESSION_COOKIE) {
            self.sessions
                .active
                .lock()
                .map_err(|_| Error::Internal("example session cache lock was poisoned".into()))?
                .remove(session_id);
        }
        Ok(MicroServiceAction::Respond(
            Response::text(200, "Unsafe example session cleared.").with_header(
                "set-cookie",
                format!("{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"),
            ),
        ))
    }
}

#[async_trait::async_trait]
impl MicroService for LocalLogin {
    fn name(&self) -> &str {
        &self.name
    }

    async fn authenticate_locally(
        &self,
        context: &mut Context,
        request: &InternalData,
    ) -> Result<LocalAuthenticationAction> {
        if !request.force_authn {
            if let Some(session_id) = context.request.cookies.get(SESSION_COOKIE) {
                if let Some(session) = self.session(session_id)? {
                    return Ok(LocalAuthenticationAction::Authenticated(profile_response(
                        session.profile,
                        session.auth_time,
                    )));
                }
            }
        }
        // A fresh nonce is kept only in the encrypted flow cookie; the HTML
        // carries the matching value back as an explicit form field.
        let nonce = random_token();
        context
            .state
            .set_str(SERVICE_NAME, NONCE_KEY, nonce.clone());
        Ok(LocalAuthenticationAction::Respond(chooser(&nonce)))
    }

    fn register_endpoints(&self) -> Vec<Route> {
        vec![
            Route::exact(format!("{SERVICE_NAME}/select"), "select"),
            Route::exact(format!("{SERVICE_NAME}/logout"), "logout"),
        ]
    }

    async fn handle_endpoint(
        &self,
        context: &mut Context,
        route_id: &str,
    ) -> Result<MicroServiceAction> {
        match route_id {
            "select" => self.select(context),
            "logout" => self.logout(context),
            _ => Err(Error::NoBoundEndpoint(route_id.to_string())),
        }
    }
}

fn unique_form_value(context: &Context, name: &str) -> Result<String> {
    let mut values = context
        .request
        .form_pairs
        .iter()
        .filter(|(key, _)| key == name)
        .map(|(_, value)| value.as_str());
    let value = values
        .next()
        .ok_or_else(|| Error::Authn(format!("missing {name} field")))?;
    if values.next().is_some() {
        return Err(Error::Authn(format!("duplicate {name} field")));
    }
    Ok(value.to_string())
}

fn profile_response(profile: Profile, auth_time: String) -> InternalData {
    let mut response = InternalData {
        auth_info: AuthenticationInformation {
            auth_class_ref: Some("urn:example:unsafe-local-login".into()),
            timestamp: Some(auth_time),
            issuer: Some("unsafe-local-example".into()),
        },
        subject_id: Some(profile.subject.into()),
        subject_type: SubjectType::Public,
        ..Default::default()
    };
    response.set_attr("name", profile.name);
    response.set_attr("mail", profile.email);
    response.set_attr("affiliation", profile.affiliation);
    response.attributes.insert(
        "roles".into(),
        profile.roles.iter().map(|value| (*value).into()).collect(),
    );
    response.attributes.insert(
        "groups".into(),
        profile.groups.iter().map(|value| (*value).into()).collect(),
    );
    response
}

fn current_auth_time() -> Result<String> {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|error| Error::Internal(format!("formatting authentication time: {error}")))
}

fn random_token() -> String {
    hex::encode(rand::random::<[u8; 32]>())
}

fn chooser(nonce: &str) -> Response {
    let html = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Unsafe local login</title><style>
@import url('https://fonts.googleapis.com/css2?family=DM+Mono:wght@400;500&family=Fraunces:opsz,wght@9..144,700&display=swap');
:root{{--ink:#10212c;--paper:#f4f0e5;--red:#e43b2f;--blue:#1479bd;--green:#168668}}*{{box-sizing:border-box}}body{{margin:0;color:var(--ink);background:var(--paper);font-family:'DM Mono',monospace}}body:before{{content:'';position:fixed;inset:0;pointer-events:none;opacity:.22;background-image:repeating-linear-gradient(90deg,transparent 0 39px,#10212c12 40px),repeating-linear-gradient(0deg,transparent 0 39px,#10212c12 40px)}}main{{position:relative;max-width:980px;margin:auto;padding:36px 22px 64px}}.warning{{background:var(--red);color:white;padding:10px 14px;font-weight:500;letter-spacing:.08em;text-transform:uppercase;box-shadow:6px 6px 0 var(--ink)}}h1{{font-family:Fraunces,serif;font-size:clamp(2.8rem,8vw,6.6rem);line-height:.88;margin:62px 0 18px;max-width:850px}}.lead{{max-width:680px;line-height:1.6;margin-bottom:42px}}.line{{height:8px;background:linear-gradient(90deg,var(--red) 0 32%,var(--blue) 32% 66%,var(--green) 66%);margin:0 0 28px}}.profiles{{display:grid;grid-template-columns:repeat(3,1fr);gap:18px}}label{{display:block;position:relative;cursor:pointer}}input{{position:absolute;opacity:0}}.card{{height:100%;min-height:250px;padding:24px;border:2px solid var(--ink);background:#fffaf0;box-shadow:7px 7px 0 var(--ink);transition:.15s transform,.15s box-shadow}}label:hover .card,input:focus-visible+.card{{transform:translate(-3px,-3px);box-shadow:10px 10px 0 var(--ink)}}input:checked+.card{{background:var(--ink);color:var(--paper)}}.station{{display:flex;align-items:center;gap:12px;margin-bottom:34px}}.dot{{width:22px;height:22px;border:6px solid currentColor;border-radius:50%}}h2{{font-family:Fraunces,serif;font-size:2rem;margin:0 0 12px}}small{{line-height:1.6}}button{{margin-top:30px;border:0;background:var(--red);color:white;padding:18px 24px;font:500 1rem 'DM Mono';box-shadow:6px 6px 0 var(--ink);cursor:pointer}}button:hover{{transform:translate(-2px,-2px);box-shadow:8px 8px 0 var(--ink)}}footer{{margin-top:42px;font-size:.75rem}}@media(max-width:720px){{.profiles{{grid-template-columns:1fr}}h1{{margin-top:42px}}}}
</style></head><body><main><div class="warning">Unsafe development-only identity chooser - no authentication occurs</div><h1>Choose a fictional traveler.</h1><p class="lead">This local OIDC example trusts whichever profile you select. It must never be exposed as a real identity provider.</p><div class="line"></div><form method="post" action="/{SERVICE_NAME}/select"><input type="hidden" name="nonce" value="{nonce}"><div class="profiles">
<label><input type="radio" name="profile" value="ada" required><span class="card"><span class="station"><span class="dot"></span>01 / STAFF</span><h2>Ada Admin</h2><small>Administrator<br>Operations lines</small></span></label>
<label><input type="radio" name="profile" value="sam" required><span class="card"><span class="station"><span class="dot"></span>02 / STUDENT</span><h2>Sam Student</h2><small>Learner<br>Student lines</small></span></label>
<label><input type="radio" name="profile" value="riley" required><span class="card"><span class="station"><span class="dot"></span>03 / AFFILIATE</span><h2>Riley Reviewer</h2><small>Reviewer<br>External review line</small></span></label>
</div><button type="submit">Continue to the demo RP -&gt;</button></form><footer>Session: process-local / 1 hour / HttpOnly / SameSite=Lax</footer></main></body></html>"#
    );
    Response::html(html).with_header("cache-control", "no-store")
}

async fn example_status() -> HttpResponse {
    HttpResponse::Ok().json(serde_json::json!({
        "status": "ok",
        "mode": "unsafe-development-only",
        "profiles": PROFILES.len(),
    }))
}

fn register_example(registry: &mut Registry, sessions: Arc<Sessions>) {
    registry.register_microservice(SERVICE_KIND, move |context| {
        LocalLogin::build(context, Arc::clone(&sessions))
    });
}

fn main() -> anyhow::Result<()> {
    tunnelbana_runtime::actix_web::rt::System::new().block_on(run())
}

async fn run() -> anyhow::Result<()> {
    let config_path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "examples/custom-application/config/proxy.toml".into());
    let sessions = Arc::new(Sessions::default());
    ServerBuilder::new()
        .initialize_tracing()
        .extend_registry(move |registry| register_example(registry, Arc::clone(&sessions)))
        .configure_routes(|routes| {
            routes.route("/example/status", web::get().to(example_status));
        })
        .bind("127.0.0.1:8080")
        .run(config_path)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnelbana_runtime::core::{HttpRequestData, State};

    const PKCE_VERIFIER: &str = "tunnelbana-example-pkce-verifier-0123456789abcdef";
    const PKCE_CHALLENGE: &str = "lU7exj5GF_edSsFwtKQTBw2g1dHA3wUEcCMVGDWOTNE";

    fn service() -> LocalLogin {
        LocalLogin {
            name: SERVICE_NAME.into(),
            sessions: Arc::new(Sessions::default()),
        }
    }

    fn selection_context(nonce: &str, fields: &[(&str, &str)]) -> Context {
        let mut state = State::new();
        state.set_str(SERVICE_NAME, NONCE_KEY, nonce);
        Context::new(
            HttpRequestData {
                path: format!("{SERVICE_NAME}/select"),
                method: "POST".into(),
                form_pairs: fields
                    .iter()
                    .map(|(key, value)| ((*key).into(), (*value).into()))
                    .collect(),
                ..Default::default()
            },
            state,
        )
    }

    async fn select(service: &LocalLogin, profile: &str) -> (Context, InternalData) {
        let nonce = random_token();
        let mut context = selection_context(&nonce, &[("nonce", &nonce), ("profile", profile)]);
        let (response, commit) = match service.select(&mut context).unwrap() {
            MicroServiceAction::CompleteAuthenticationWithCommit { response, commit } => {
                (response, commit)
            }
            _ => panic!("selection did not complete authentication"),
        };
        context.set_cookies.extend(commit.commit().await.unwrap());
        (context, response)
    }

    #[test]
    fn chooser_contains_exactly_three_profiles_and_unsafe_warning() {
        let response = chooser("fixed-nonce");
        let html = String::from_utf8(response.body).unwrap();
        assert_eq!(html.matches("name=\"profile\"").count(), 3);
        assert!(html.contains("Unsafe development-only identity chooser"));
        assert!(html.contains("Ada Admin"));
        assert!(html.contains("Sam Student"));
        assert!(html.contains("Riley Reviewer"));
    }

    #[test]
    fn every_profile_completes_with_expected_identity_and_claims() {
        tunnelbana_runtime::actix_web::rt::System::new().block_on(async {
            for profile in PROFILES {
                let service = service();
                let (context, response) = select(&service, profile.id).await;
                assert_eq!(response.subject_id.as_deref(), Some(profile.subject));
                assert_eq!(response.attr_first("name"), Some(profile.name));
                assert_eq!(response.attr_first("mail"), Some(profile.email));
                assert_eq!(
                    response.attr_first("affiliation"),
                    Some(profile.affiliation)
                );
                assert_eq!(
                    response.attributes["roles"],
                    profile
                        .roles
                        .iter()
                        .copied()
                        .map(String::from)
                        .collect::<Vec<_>>()
                );
                assert_eq!(
                    response.attributes["groups"],
                    profile
                        .groups
                        .iter()
                        .copied()
                        .map(String::from)
                        .collect::<Vec<_>>()
                );
                assert!(context.set_cookies[0].contains("HttpOnly"));
                assert!(context.set_cookies[0].contains("SameSite=Lax"));
            }
        });
    }

    #[test]
    fn invalid_duplicate_bad_nonce_and_replay_are_rejected() {
        let service = service();
        let nonce = random_token();
        let mut invalid =
            selection_context(&nonce, &[("nonce", &nonce), ("profile", "not-a-profile")]);
        assert!(service.select(&mut invalid).is_err());

        let nonce = random_token();
        let mut duplicate = selection_context(
            &nonce,
            &[("nonce", &nonce), ("profile", "ada"), ("profile", "sam")],
        );
        assert!(service.select(&mut duplicate).is_err());

        let nonce = random_token();
        let mut bad_nonce = selection_context(&nonce, &[("nonce", "wrong"), ("profile", "ada")]);
        assert!(service.select(&mut bad_nonce).is_err());

        let nonce = random_token();
        let fields = [("nonce", nonce.as_str()), ("profile", "ada")];
        let mut first = selection_context(&nonce, &fields);
        assert!(service.select(&mut first).is_ok());
        let mut replay = selection_context(&nonce, &fields);
        assert!(service.select(&mut replay).is_err());
    }

    #[test]
    fn capacity_is_enforced_after_expiry_pruning() {
        tunnelbana_runtime::actix_web::rt::System::new().block_on(async {
            let service = service();
            {
                let mut active = service.sessions.active.lock().unwrap();
                for index in 0..MAX_SESSIONS {
                    active.insert(
                        format!("session-{index}"),
                        Session {
                            profile: PROFILES[0],
                            auth_time: "2026-01-01T00:00:00Z".into(),
                            expires: Instant::now() + SESSION_TTL,
                        },
                    );
                }
            }
            let nonce = random_token();
            let mut full = selection_context(&nonce, &[("nonce", &nonce), ("profile", "ada")]);
            let commit = match service.select(&mut full).unwrap() {
                MicroServiceAction::CompleteAuthenticationWithCommit { commit, .. } => commit,
                _ => panic!("selection did not stage authentication"),
            };
            assert!(full.set_cookies.is_empty());
            assert!(commit.commit().await.is_err());
            assert_eq!(service.sessions.active.lock().unwrap().len(), MAX_SESSIONS);

            service.sessions.active.lock().unwrap().insert(
                "expired".into(),
                Session {
                    profile: PROFILES[0],
                    auth_time: "2026-01-01T00:00:00Z".into(),
                    expires: Instant::now(),
                },
            );
            service.sessions.active.lock().unwrap().remove("session-0");
            let nonce = random_token();
            let mut after_prune =
                selection_context(&nonce, &[("nonce", &nonce), ("profile", "ada")]);
            let commit = match service.select(&mut after_prune).unwrap() {
                MicroServiceAction::CompleteAuthenticationWithCommit { commit, .. } => commit,
                _ => panic!("selection did not stage authentication"),
            };
            assert!(after_prune.set_cookies.is_empty());
            let cookies = commit.commit().await.unwrap();
            assert_eq!(cookies.len(), 1);
            assert!(cookies[0].starts_with(SESSION_COOKIE));
        });
    }

    #[test]
    fn session_reuse_force_login_and_logout_work() {
        tunnelbana_runtime::actix_web::rt::System::new().block_on(async {
            let service = service();
            let (selected, _) = select(&service, "sam").await;
            let session_id = selected.set_cookies[0]
                .split(';')
                .next()
                .and_then(|pair| pair.split_once('='))
                .map(|(_, value)| value.to_string())
                .unwrap();
            let mut context = Context::new(HttpRequestData::default(), State::new());
            context
                .request
                .cookies
                .insert(SESSION_COOKIE.into(), session_id.clone());
            let reused = service
                .authenticate_locally(&mut context, &InternalData::default())
                .await
                .unwrap();
            assert!(matches!(
                reused,
                LocalAuthenticationAction::Authenticated(_)
            ));

            let forced = service
                .authenticate_locally(
                    &mut context,
                    &InternalData {
                        force_authn: true,
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            assert!(matches!(forced, LocalAuthenticationAction::Respond(_)));

            let mut logout = Context::new(HttpRequestData::default(), State::new());
            logout
                .request
                .cookies
                .insert(SESSION_COOKIE.into(), session_id.clone());
            let response = match service.logout(&mut logout).unwrap() {
                MicroServiceAction::Respond(response) => response,
                _ => panic!("logout did not respond"),
            };
            assert!(response
                .headers
                .iter()
                .any(|(name, value)| name == "set-cookie" && value.contains("Max-Age=0")));
            assert!(service.session(&session_id).unwrap().is_none());
        });
    }

    fn example_proxy(sessions: Arc<Sessions>) -> tunnelbana_runtime::core::Proxy {
        let signing_key =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("config/demo-signing-key.pem");
        let config = tunnelbana_runtime::core::config::ProxyConfig::from_str(&format!(
            r#"
                base_url = "http://127.0.0.1:8080"
                state_encryption_key = "unsafe-example-state-key-32-bytes-minimum"
                cookie_name = "TB_EXAMPLE_FLOW"
                cookie_secure = false
                cookie_same_site = "Lax"

                [[frontend]]
                type = "oidc"
                name = "oidc"
                [frontend.config]
                signing_key_path = "{}"
                signing_algorithm = "ES256"
                signing_key_id = "unsafe-demo-key"
                [[frontend.config.clients]]
                client_id = "example-public-client"
                redirect_uris = ["http://127.0.0.1:9000/callback"]
                response_types = ["code"]
                grant_types = ["authorization_code"]
                token_endpoint_auth_method = "none"
                scope = "openid profile email"
                subject_type = "public"

                [[microservice]]
                type = "example_local_login"
                name = "local-login"
            "#,
            signing_key.display()
        ))
        .unwrap();
        let mapper = tunnelbana_runtime::core::attributes::AttributeMapper::from_toml(
            include_str!("../config/attributes.toml"),
        )
        .unwrap();
        let mut registry = Registry::new();
        tunnelbana_plugins::register_all(&mut registry);
        register_example(&mut registry, sessions);
        tunnelbana_runtime::core::ProxyBuilder::new(
            config,
            registry,
            Arc::new(mapper),
            Arc::new(tunnelbana_runtime::core::plugin::NullHttpClient),
        )
        .build()
        .unwrap()
    }

    fn authorization_request(prompt: Option<&str>) -> HttpRequestData {
        let mut query_pairs = vec![
            ("response_type".into(), "code".into()),
            ("client_id".into(), "example-public-client".into()),
            (
                "redirect_uri".into(),
                "http://127.0.0.1:9000/callback".into(),
            ),
            ("scope".into(), "openid profile email".into()),
            ("state".into(), "e2e".into()),
            ("code_challenge".into(), PKCE_CHALLENGE.into()),
            ("code_challenge_method".into(), "S256".into()),
        ];
        if let Some(prompt) = prompt {
            query_pairs.push(("prompt".into(), prompt.into()));
        }
        HttpRequestData {
            path: "oidc/authorization".into(),
            query: query_pairs.iter().cloned().collect(),
            query_pairs,
            ..Default::default()
        }
    }

    fn cookie(response: &Response, name: &str) -> Option<String> {
        response.headers.iter().find_map(|(header, value)| {
            (header == "set-cookie")
                .then(|| value.split(';').next()?.split_once('='))
                .flatten()
                .filter(|(cookie_name, _)| *cookie_name == name)
                .map(|(_, value)| value.to_string())
        })
    }

    fn location_parameter(response: &Response, name: &str) -> String {
        let location = response
            .headers
            .iter()
            .find(|(header, _)| header == "location")
            .map(|(_, value)| value)
            .unwrap();
        location
            .split_once('?')
            .map(|(_, query)| query)
            .unwrap_or_default()
            .split('&')
            .find_map(|pair| pair.split_once('='))
            .filter(|(key, _)| *key == name)
            .map(|(_, value)| value.to_string())
            .unwrap()
    }

    #[test]
    fn oidc_code_token_userinfo_sessions_prompts_and_logout_end_to_end() {
        tunnelbana_runtime::actix_web::rt::System::new().block_on(async {
            for profile in PROFILES {
                let sessions = Arc::new(Sessions::default());
                let proxy = example_proxy(Arc::clone(&sessions));
                let chooser = proxy.run(authorization_request(None)).await;
                let chooser_html = String::from_utf8(chooser.body.clone()).unwrap();
                assert_eq!(chooser_html.matches("name=\"profile\"").count(), 3);
                let flow_cookie = cookie(&chooser, "TB_EXAMPLE_FLOW").unwrap();
                let nonce = chooser_html
                    .split("name=\"nonce\" value=\"")
                    .nth(1)
                    .and_then(|tail| tail.split('"').next())
                    .unwrap();

                let form_pairs = vec![
                    ("nonce".into(), nonce.into()),
                    ("profile".into(), profile.id.into()),
                ];
                let mut selection = HttpRequestData {
                    path: "local-login/select".into(),
                    method: "POST".into(),
                    form: form_pairs.iter().cloned().collect(),
                    form_pairs,
                    ..Default::default()
                };
                selection
                    .cookies
                    .insert("TB_EXAMPLE_FLOW".into(), flow_cookie);
                let authorization = proxy.run(selection).await;
                assert_eq!(authorization.status, 302);
                let code = location_parameter(&authorization, "code");
                let session_cookie = cookie(&authorization, SESSION_COOKIE).unwrap();

                let form_pairs = vec![
                    ("grant_type".into(), "authorization_code".into()),
                    ("client_id".into(), "example-public-client".into()),
                    (
                        "redirect_uri".into(),
                        "http://127.0.0.1:9000/callback".into(),
                    ),
                    ("code".into(), code),
                    ("code_verifier".into(), PKCE_VERIFIER.into()),
                ];
                let token = proxy
                    .run(HttpRequestData {
                        path: "oidc/token".into(),
                        method: "POST".into(),
                        form: form_pairs.iter().cloned().collect(),
                        form_pairs,
                        ..Default::default()
                    })
                    .await;
                assert_eq!(token.status, 200);
                let token: serde_json::Value = serde_json::from_slice(&token.body).unwrap();
                let access_token = token["access_token"].as_str().unwrap();
                let mut userinfo_request = HttpRequestData {
                    path: "oidc/userinfo".into(),
                    method: "GET".into(),
                    ..Default::default()
                };
                userinfo_request
                    .headers
                    .insert("authorization".into(), format!("Bearer {access_token}"));
                let userinfo = proxy.run(userinfo_request).await;
                let claims: serde_json::Value = serde_json::from_slice(&userinfo.body).unwrap();
                assert_eq!(claims["sub"], profile.subject);
                assert_eq!(claims["name"], profile.name);
                assert_eq!(claims["email"], profile.email);
                assert_eq!(claims["affiliation"], profile.affiliation);

                let mut reuse = authorization_request(None);
                reuse
                    .cookies
                    .insert(SESSION_COOKIE.into(), session_cookie.clone());
                assert_eq!(proxy.run(reuse).await.status, 302);

                let mut forced = authorization_request(Some("login"));
                forced
                    .cookies
                    .insert(SESSION_COOKIE.into(), session_cookie.clone());
                let forced = proxy.run(forced).await;
                assert_eq!(forced.status, 200);
                assert!(String::from_utf8(forced.body)
                    .unwrap()
                    .contains("Choose a fictional traveler"));

                let passive = proxy.run(authorization_request(Some("none"))).await;
                assert_eq!(passive.status, 302);
                assert_eq!(location_parameter(&passive, "error"), "login_required");

                let mut logout = HttpRequestData {
                    path: "local-login/logout".into(),
                    ..Default::default()
                };
                logout
                    .cookies
                    .insert(SESSION_COOKIE.into(), session_cookie.clone());
                let logout = proxy.run(logout).await;
                assert!(logout.headers.iter().any(|(name, value)| {
                    name == "set-cookie"
                        && value.starts_with(SESSION_COOKIE)
                        && value.contains("Max-Age=0")
                }));
                assert!(sessions.active.lock().unwrap().is_empty());
            }
        });
    }
}
