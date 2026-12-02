//! Reusable Actix runtime for Tunnelbana applications.

mod reqwest_client;
mod tls;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use actix_web::{web, App, HttpRequest, HttpResponse, HttpServer};
use reqwest_client::ReqwestClient;
use tunnelbana_core::attributes::AttributeMapper;
use tunnelbana_core::config::{LoggingConfig, ProxyConfig};
use tunnelbana_core::http::{HttpClient, HttpRequestData, Response};
use tunnelbana_core::plugin::Registry;
use tunnelbana_core::proxy::ProxyBuilder;

/// Re-export Actix so route hooks use exactly the runtime's Actix types.
pub use actix_web;
/// Re-export the framework-agnostic API for downstream applications.
pub use tunnelbana_core as core;

type RegistryExtension = Box<dyn Fn(&mut Registry) + Send + Sync>;
type RouteConfigurator = Arc<dyn Fn(&mut web::ServiceConfig) + Send + Sync>;

/// Configure and run a reusable Tunnelbana server.
///
/// The builder preserves the standalone server's TLS, Python, static-route,
/// request-adaptation, and signal behavior while allowing a downstream
/// application to extend the plugin registry and Actix route table.
pub struct ServerBuilder {
    registry_extensions: Vec<RegistryExtension>,
    route_configurators: Vec<RouteConfigurator>,
    bind: Option<String>,
    initialize_tracing: bool,
    completion_store: Option<Arc<dyn tunnelbana_oidc::ReplayStore>>,
}

impl Default for ServerBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerBuilder {
    /// Create a server with all built-in plugins available at run time.
    ///
    /// Tracing is not installed by default, allowing an embedding application
    /// to own the process-global subscriber.
    pub fn new() -> Self {
        Self {
            registry_extensions: Vec::new(),
            route_configurators: Vec::new(),
            bind: None,
            initialize_tracing: false,
            completion_store: None,
        }
    }

    /// Configure shared atomic local-authentication completion protection.
    pub fn with_local_completion_store(
        mut self,
        store: Arc<dyn tunnelbana_oidc::ReplayStore>,
    ) -> Self {
        self.completion_store = Some(store);
        self
    }

    /// Register downstream plugin constructors after built-ins and Python.
    ///
    /// Registry semantics remain last-registration-wins, so an extension may
    /// intentionally replace a built-in constructor under the same type name.
    pub fn extend_registry<F>(mut self, extension: F) -> Self
    where
        F: Fn(&mut Registry) + Send + Sync + 'static,
    {
        self.registry_extensions.push(Box::new(extension));
        self
    }

    /// Add downstream Actix routes after reserved routes and before the proxy.
    ///
    /// The reserved `/`, `/assets/tunnelbana.png`, and `/health` registrations
    /// are installed first and therefore cannot be replaced by this hook.
    pub fn configure_routes<F>(mut self, configure: F) -> Self
    where
        F: Fn(&mut web::ServiceConfig) + Send + Sync + 'static,
    {
        self.route_configurators.push(Arc::new(configure));
        self
    }

    /// Set an explicit listener address, overriding `TUNNELBANA_BIND` and the
    /// `127.0.0.1:8080` default.
    pub fn bind(mut self, bind: impl Into<String>) -> Self {
        self.bind = Some(bind.into());
        self
    }

    /// Ask the runtime to install its configured tracing subscriber.
    ///
    /// Do not call this when the embedding application already installed a
    /// subscriber; leaving it unset avoids a second global installation.
    pub fn initialize_tracing(mut self) -> Self {
        self.initialize_tracing = true;
        self
    }

    /// Load configuration, assemble the proxy, and run until shutdown.
    ///
    /// # Errors
    ///
    /// Returns configuration, plugin-construction, tracing-initialization,
    /// listener, TLS, signal, and Actix server errors to the embedding
    /// application. Library code never terminates the process.
    pub async fn run(self, config_path: impl AsRef<Path>) -> anyhow::Result<()> {
        let config_path = config_path.as_ref().to_path_buf();
        let config_path_text = config_path.to_string_lossy().into_owned();
        let config = ProxyConfig::load(&config_path)?;

        if self.initialize_tracing {
            init_tracing(&config.logging)?;
        }

        #[cfg(unix)]
        let hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;

        let tls = config
            .tls
            .as_ref()
            .map(|tls_config| tls::ReloadableTls::new(tls_config, &config_path_text))
            .transpose()?;
        let bind = self
            .bind
            .or_else(|| std::env::var("TUNNELBANA_BIND").ok())
            .unwrap_or_else(|| "127.0.0.1:8080".to_string());
        let scheme = if tls.is_some() { "https" } else { "http" };
        tracing::info!(base_url = %config.base_url, %bind, scheme, "starting tunnelbana");

        let index_page = web::Data::new(load_index_page(&config, &config_path)?);
        let mut proxy = build_proxy(config, &config_path, self.registry_extensions)?;
        if let Some(store) = self.completion_store {
            proxy = proxy.with_local_completion_store(store);
        }
        let proxy = web::Data::new(Arc::new(proxy));
        let route_configurators = self.route_configurators;

        let factory = move || {
            // Actix selects the first matching resource. Keep reserved routes
            // first, application hooks second, and the proxy catch-all last.
            let mut app = App::new()
                .wrap_fn(|mut request, service| {
                    // AppConfig has no public secure constructor. Set the URI
                    // scheme from authenticated transport before Actix builds
                    // ConnectionInfo for application handlers.
                    if request.conn_data::<TlsConnection>().is_some() {
                        let mut parts = request.uri().clone().into_parts();
                        parts.scheme = Some(actix_web::http::uri::Scheme::HTTPS);
                        if parts.authority.is_none() {
                            parts.authority = request
                                .headers()
                                .get("host")
                                .and_then(|v| v.to_str().ok())
                                .and_then(|v| v.parse().ok())
                                .or_else(|| {
                                    Some(actix_web::http::uri::Authority::from_static("localhost"))
                                });
                        }
                        if let Ok(uri) = actix_web::http::Uri::from_parts(parts) {
                            request.head_mut().uri = uri;
                        }
                    }
                    actix_service::Service::call(service, request)
                })
                .app_data(proxy.clone())
                .app_data(index_page.clone())
                .route("/", web::get().to(index))
                .route("/assets/tunnelbana.png", web::get().to(logo))
                .route("/health", web::get().to(health));
            for configure in &route_configurators {
                let configure = Arc::clone(configure);
                app = app.configure(move |service| configure(service));
            }
            app.default_service(web::to(handle))
        };
        let server = match &tls {
            Some(tls) => {
                use actix_service::{
                    fn_service, map_config, IntoServiceFactory, ServiceFactoryExt,
                };
                let configs = tls.configs();
                actix_server::Server::build()
                    .bind("https", &bind, move || {
                        let configs = configs.clone();
                        let handshakes = Arc::new(tokio::sync::Semaphore::new(256));
                        let accept = fn_service(move |stream: actix_rt::net::TcpStream| {
                            let config = configs.read().unwrap_or_else(|e| e.into_inner()).clone();
                            let permit = handshakes.clone().try_acquire_owned();
                            async move {
                                let _permit = permit.map_err(|_| {
                                    std::io::Error::new(
                                        std::io::ErrorKind::WouldBlock,
                                        "TLS handshake capacity exhausted",
                                    )
                                })?;
                                let peer = stream.peer_addr().ok();
                                let stream = tokio::time::timeout(
                                    std::time::Duration::from_secs(3),
                                    tokio_rustls::TlsAcceptor::from(config).accept(stream),
                                )
                                .await
                                .map_err(|_| {
                                    std::io::Error::new(
                                        std::io::ErrorKind::TimedOut,
                                        "TLS handshake timed out",
                                    )
                                })??;
                                let protocol = if stream.get_ref().1.alpn_protocol() == Some(b"h2")
                                {
                                    actix_http::Protocol::Http2
                                } else {
                                    actix_http::Protocol::Http1
                                };
                                Ok::<_, std::io::Error>((stream, protocol, peer))
                            }
                        });
                        let app = factory()
                            .into_factory()
                            .map_err(|e: actix_web::Error| e.error_response());
                        let http = actix_http::HttpService::build()
                            .on_connect_ext(
                                |stream: &tokio_rustls::server::TlsStream<
                                    actix_rt::net::TcpStream,
                                >,
                                 ext| {
                                    ext.insert(TlsConnection);
                                    if let Some(chain) = stream.get_ref().1.peer_certificates() {
                                        ext.insert(core::context::VerifiedPeerCertificate {
                                            chain: chain.iter().map(|cert| cert.to_vec()).collect(),
                                        });
                                    }
                                },
                            )
                            .finish(map_config(app, |_| actix_web::dev::AppConfig::default()))
                            .map_err(|e| std::io::Error::other(format!("{e}")));
                        accept.and_then(http)
                    })?
                    .run()
            }
            None => HttpServer::new(factory).bind(&bind)?.run(),
        };

        #[cfg(unix)]
        {
            tokio::pin!(server);
            tokio::select! {
                result = &mut server => result?,
                () = tls::reload_on_hup(hup, tls) => {
                    tracing::error!("SIGHUP listener closed; certificate reload is unavailable");
                    server.await?;
                }
            }
        }
        #[cfg(not(unix))]
        server.await?;
        Ok(())
    }
}

fn init_tracing(logging: &LoggingConfig) -> anyhow::Result<()> {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_new(&logging.level).unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    let result = if logging.format == "json" {
        builder.json().try_init()
    } else {
        builder.try_init()
    };
    result.map_err(|error| anyhow::anyhow!("installing tracing subscriber: {error}"))
}

fn build_proxy(
    config: ProxyConfig,
    config_path: &Path,
    extensions: Vec<RegistryExtension>,
) -> anyhow::Result<tunnelbana_core::Proxy> {
    // Ordering is part of the public extension contract: downstream code may
    // deliberately replace Python or built-in constructors.
    let mut registry = Registry::new();
    tunnelbana_plugins::register_all(&mut registry);
    if let Some(python) = &config.python {
        let module_path = resolve_sibling(config_path, &python.module_path);
        let venv = python
            .venv
            .as_ref()
            .map(|path| resolve_sibling(config_path, path));
        let runtime = tunnelbana_python::PythonRuntime::initialize(
            &module_path,
            venv.as_deref(),
            python.max_concurrent_calls,
            std::time::Duration::from_secs(python.call_timeout_seconds),
        )?;
        let constructor_runtime = runtime.clone();
        let backend_names: Vec<String> = config
            .backends
            .iter()
            .map(|backend| backend.name.clone())
            .collect();
        registry.register_microservice("python", move |context| {
            constructor_runtime.build_microservice(context, &backend_names)
        });
        tracing::info!("initialized embedded CPython");
    }
    for extension in extensions {
        extension(&mut registry);
    }

    let mapper = match &config.attributes {
        Some(path) => {
            let path = resolve_configured_file(config_path, path);
            AttributeMapper::from_toml(&std::fs::read_to_string(path)?)?
        }
        None => AttributeMapper::default(),
    };
    let client: Arc<dyn HttpClient> = Arc::new(ReqwestClient::with_limits(
        config.http_connect_timeout_seconds,
        config.http_read_timeout_seconds,
        config.http_request_timeout_seconds,
        config.http_max_response_bytes,
    ));
    Ok(ProxyBuilder::new(config, registry, Arc::new(mapper), client).build()?)
}

async fn health() -> HttpResponse {
    HttpResponse::Ok().json(serde_json::json!({ "status": "ok" }))
}

const LOGO_PNG: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../assets/tunnelbana.png"
));

const DEFAULT_INDEX_HTML: &str = r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tunnelbana</title><style>html,body{height:100%;margin:0}body{background:#fff;color:#001b39;font-family:system-ui,sans-serif;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:1rem;text-align:center}img{width:min(500px,90vw);height:auto}p{font-size:1.1rem;margin:0}a{color:#0b63dd;text-decoration:none}a:hover{text-decoration:underline}</style></head>
<body><img src="/assets/tunnelbana.png" alt="Tunnelbana logo"><p>Tunnelbana, the fast identity proxy from Sunet.</p><p><a href="https://github.com/SUNET/tunnelbana">https://github.com/SUNET/tunnelbana</a></p></body></html>"#;

type IndexPage = web::Bytes;

fn load_index_page(config: &ProxyConfig, config_path: &Path) -> std::io::Result<IndexPage> {
    match &config.index_html {
        Some(path) => {
            let path = resolve_sibling(config_path, path);
            let html = std::fs::read_to_string(&path).map_err(|error| {
                std::io::Error::new(
                    error.kind(),
                    format!("reading index_html {}: {error}", path.display()),
                )
            })?;
            tracing::info!(path = %path.display(), "serving custom index page at /");
            Ok(web::Bytes::from(html))
        }
        None => Ok(web::Bytes::from_static(DEFAULT_INDEX_HTML.as_bytes())),
    }
}

fn resolve_sibling(config_path: impl AsRef<Path>, relative: &str) -> PathBuf {
    let config_path = config_path.as_ref();
    let path = Path::new(relative);
    if path.is_absolute() {
        return path.to_path_buf();
    }
    config_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(path)
}

/// Preserve legacy working-directory paths, falling back to config-relative.
fn resolve_configured_file(config_path: &Path, configured: &str) -> PathBuf {
    let path = Path::new(configured);
    if path.is_absolute() || path.exists() {
        path.to_path_buf()
    } else {
        resolve_sibling(config_path, configured)
    }
}

async fn index(page: web::Data<IndexPage>) -> HttpResponse {
    HttpResponse::Ok()
        .content_type("text/html; charset=utf-8")
        .body(page.get_ref().clone())
}

async fn logo() -> HttpResponse {
    HttpResponse::Ok().content_type("image/png").body(LOGO_PNG)
}

async fn handle(
    req: HttpRequest,
    body: web::Bytes,
    proxy: web::Data<Arc<core::Proxy>>,
) -> HttpResponse {
    to_actix(
        proxy
            .run_with_peer_certificate(
                build_request_data(&req, &body),
                req.conn_data::<core::context::VerifiedPeerCertificate>()
                    .cloned(),
            )
            .await,
    )
}

#[derive(Clone)]
struct TlsConnection;

fn build_request_data(req: &HttpRequest, body: &web::Bytes) -> HttpRequestData {
    let query_pairs = form_urlencoded_parse(req.query_string());
    let query = query_pairs.iter().cloned().collect();
    let mut headers = BTreeMap::new();
    for (name, value) in req.headers() {
        if let Ok(value) = value.to_str() {
            headers.insert(name.as_str().to_lowercase(), value.to_string());
        }
    }
    let form_pairs = if headers
        .get("content-type")
        .is_some_and(|content_type| content_type.starts_with("application/x-www-form-urlencoded"))
    {
        form_urlencoded_parse(std::str::from_utf8(body).unwrap_or(""))
    } else {
        Vec::new()
    };
    let form = form_pairs.iter().cloned().collect();
    let cookies = req
        .headers()
        .get_all(actix_web::http::header::COOKIE)
        .filter_map(|value| value.to_str().ok())
        .flat_map(parse_cookies)
        .collect();
    let connection_info = req.connection_info();
    let uri = format!(
        "{}://{}{}",
        if req.conn_data::<TlsConnection>().is_some() {
            "https"
        } else {
            connection_info.scheme()
        },
        req.connection_info().host(),
        req.uri()
            .path_and_query()
            .map(|value| value.as_str())
            .unwrap_or("/")
    );
    HttpRequestData {
        path: req.path().trim_start_matches('/').to_string(),
        method: req.method().as_str().to_uppercase(),
        uri,
        query_pairs,
        query,
        form_pairs,
        form,
        body: body.to_vec(),
        headers,
        cookies,
    }
}

fn form_urlencoded_parse(value: &str) -> Vec<(String, String)> {
    form_urlencoded::parse(value.as_bytes())
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect()
}

fn parse_cookies(header: &str) -> BTreeMap<String, String> {
    header
        .split(';')
        .filter_map(|part| part.trim().split_once('='))
        .map(|(key, value)| (key.trim().to_string(), value.trim().to_string()))
        .collect()
}

fn to_actix(response: Response) -> HttpResponse {
    let status = actix_web::http::StatusCode::from_u16(response.status)
        .unwrap_or(actix_web::http::StatusCode::INTERNAL_SERVER_ERROR);
    let mut builder = HttpResponse::build(status);
    for (name, value) in response.headers {
        builder.append_header((name, value));
    }
    builder.body(response.body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::{http::StatusCode, test as awtest};
    use tunnelbana_core::{Context, Error, Frontend, FrontendAction, InternalData, Result, Route};

    #[tokio::test]
    async fn tls_routes_receive_transport_identity_over_http1_and_http2() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = tempfile::tempdir().unwrap();
        let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        std::fs::write(dir.path().join("cert.pem"), pair.cert.pem()).unwrap();
        std::fs::write(dir.path().join("key.pem"), pair.signing_key.serialize_pem()).unwrap();
        let config_path = dir.path().join("proxy.toml");
        std::fs::write(
            &config_path,
            r#"
base_url = "https://localhost"
state_encryption_key = "a-shared-secret-with-at-least-32-bytes"
[tls]
cert_path = "cert.pem"
key_path = "key.pem"
[tls.client_auth]
ca_paths = ["cert.pem"]
required = false
"#,
        )
        .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let thread = std::thread::spawn(move || {
            actix_web::rt::System::new().block_on(async move {
                let server = ServerBuilder::new()
                    .bind(address.to_string())
                    .configure_routes(|routes| {
                        routes.route(
                            "/peer",
                            web::get().to(|request: HttpRequest| async move {
                                HttpResponse::Ok().body(format!(
                                    "{}:{}",
                                    request
                                        .conn_data::<core::context::VerifiedPeerCertificate>()
                                        .is_some(),
                                    request.connection_info().scheme()
                                ))
                            }),
                        );
                    })
                    .run(config_path);
                tokio::select! { result = server => result.unwrap(), _ = stopped => {} }
                actix_web::rt::System::current().stop();
            });
        });
        let mut roots = rustls::RootCertStore::empty();
        roots.add(pair.cert.der().clone()).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let connection = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                if let Ok(stream) = tokio::net::TcpStream::connect(address).await {
                    break stream;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let mut stream = tokio_rustls::TlsConnector::from(Arc::new(client))
            .connect(
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                connection,
            )
            .await
            .unwrap();
        stream.write_all(b"GET /peer HTTP/1.1\r\nHost: localhost\r\nX-Client-Cert: forged\r\nX-SSL-Client-Verify: SUCCESS\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            stream.read_to_end(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(String::from_utf8_lossy(&response).ends_with("false:https"));
        let mut roots = rustls::RootCertStore::empty();
        roots.add(pair.cert.der().clone()).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![pair.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der()).into(),
        )
        .unwrap();
        let mut stream = tokio_rustls::TlsConnector::from(Arc::new(client))
            .connect(
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                tokio::net::TcpStream::connect(address).await.unwrap(),
            )
            .await
            .unwrap();
        stream
            .write_all(b"GET /peer HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        response.clear();
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            stream.read_to_end(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(String::from_utf8_lossy(&response).ends_with("true:https"));

        let root = reqwest::Certificate::from_pem(pair.cert.pem().as_bytes()).unwrap();
        // Force h2 so protocol fallback cannot hide a connection-data regression.
        let anonymous_h2 = reqwest::Client::builder()
            .add_root_certificate(root.clone())
            .http2_prior_knowledge()
            .build()
            .unwrap();
        let response = anonymous_h2
            .get(format!("https://localhost:{}/peer", address.port()))
            .header("X-Client-Cert", "forged")
            .header("X-SSL-Client-Verify", "SUCCESS")
            .send()
            .await
            .unwrap();
        assert_eq!(response.version(), reqwest::Version::HTTP_2);
        assert_eq!(response.text().await.unwrap(), "false:https");

        // A verified TLS identity must reach every h2 stream on the connection.
        let identity_pem = format!("{}{}", pair.cert.pem(), pair.signing_key.serialize_pem());
        let authenticated_h2 = reqwest::Client::builder()
            .add_root_certificate(root)
            .identity(reqwest::Identity::from_pem(identity_pem.as_bytes()).unwrap())
            .http2_prior_knowledge()
            .build()
            .unwrap();
        let response = authenticated_h2
            .get(format!("https://localhost:{}/peer", address.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(response.version(), reqwest::Version::HTTP_2);
        assert_eq!(response.text().await.unwrap(), "true:https");

        let _ = stop.send(());
        thread.join().unwrap();
    }

    #[actix_web::test]
    async fn request_adapter_preserves_duplicate_protocol_parameters() {
        let request = awtest::TestRequest::post()
            .uri("/oidc/token?resource=first&resource=second&state=one&state=two")
            .insert_header(("content-type", "application/x-www-form-urlencoded"))
            .to_http_request();
        let data = build_request_data(
            &request,
            &web::Bytes::from_static(b"grant_type=first&grant_type=second"),
        );
        assert_eq!(
            data.query_pairs,
            vec![
                ("resource".into(), "first".into()),
                ("resource".into(), "second".into()),
                ("state".into(), "one".into()),
                ("state".into(), "two".into()),
            ]
        );
        assert_eq!(
            data.form_pairs,
            vec![
                ("grant_type".into(), "first".into()),
                ("grant_type".into(), "second".into()),
            ]
        );
    }

    async fn custom_root() -> HttpResponse {
        HttpResponse::Ok().body("custom-root")
    }

    async fn custom_status() -> HttpResponse {
        HttpResponse::Ok().body("custom-status")
    }

    async fn fallback() -> HttpResponse {
        HttpResponse::NotFound().body("proxy-fallback")
    }

    #[actix_web::test]
    async fn reserved_routes_win_and_custom_routes_precede_fallback() {
        let page = web::Data::new(web::Bytes::from_static(b"built-in-root"));
        let app = awtest::init_service(
            App::new()
                .app_data(page)
                .route("/", web::get().to(index))
                .route("/health", web::get().to(health))
                .configure(|routes| {
                    routes.route("/", web::get().to(custom_root));
                    routes.route("/example/status", web::get().to(custom_status));
                })
                .default_service(web::to(fallback)),
        )
        .await;

        let root =
            awtest::call_and_read_body(&app, awtest::TestRequest::get().uri("/").to_request())
                .await;
        assert_eq!(root, "built-in-root");
        let status = awtest::call_and_read_body(
            &app,
            awtest::TestRequest::get()
                .uri("/example/status")
                .to_request(),
        )
        .await;
        assert_eq!(status, "custom-status");
        let missing = awtest::call_service(
            &app,
            awtest::TestRequest::get().uri("/not-custom").to_request(),
        )
        .await;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        assert_eq!(awtest::read_body(missing).await, "proxy-fallback");
    }

    #[test]
    fn external_tracing_mode_does_not_request_subscriber_installation() {
        assert!(!ServerBuilder::new().initialize_tracing);
        assert!(ServerBuilder::new().initialize_tracing().initialize_tracing);
    }

    #[test]
    fn configured_files_preserve_existing_paths_and_fall_back_to_config_directory() {
        let directory = tempfile::tempdir().unwrap();
        let config_path = directory.path().join("proxy.toml");
        let adjacent = directory.path().join("attributes.toml");
        std::fs::write(&adjacent, "").unwrap();
        assert_eq!(
            resolve_configured_file(&config_path, adjacent.to_str().unwrap()),
            adjacent
        );
        assert_eq!(
            resolve_configured_file(&config_path, "attributes.toml"),
            directory.path().join("attributes.toml")
        );
    }

    struct OverrideFrontend {
        name: String,
    }

    #[async_trait::async_trait]
    impl Frontend for OverrideFrontend {
        fn name(&self) -> &str {
            &self.name
        }

        fn register_endpoints(&self, _backend_names: &[String]) -> Vec<Route> {
            vec![Route::exact("override", "override")]
        }

        async fn handle_endpoint(
            &self,
            _context: &mut Context,
            _route_id: &str,
        ) -> Result<FrontendAction> {
            Ok(FrontendAction::Respond(Response::text(
                200,
                "downstream override",
            )))
        }

        async fn handle_authn_response(
            &self,
            _context: &mut Context,
            _response: InternalData,
        ) -> Result<Response> {
            Ok(Response::new(200))
        }

        async fn handle_backend_error(
            &self,
            _context: &mut Context,
            _error: &Error,
        ) -> Result<Response> {
            Ok(Response::new(400))
        }
    }

    fn override_frontend(context: &tunnelbana_core::BuildContext) -> Result<Box<dyn Frontend>> {
        Ok(Box::new(OverrideFrontend {
            name: context.name.clone(),
        }))
    }

    #[actix_web::test]
    async fn downstream_registry_extensions_load_after_builtins() {
        let config = ProxyConfig::from_str(
            r#"
                base_url = "http://localhost"
                state_encryption_key = "a-32-byte-or-longer-test-secret!!"

                [[frontend]]
                type = "oidc"
                name = "oidc"
            "#,
        )
        .unwrap();
        let proxy = build_proxy(
            config,
            Path::new("proxy.toml"),
            vec![Box::new(|registry| {
                registry.register_frontend("oidc", override_frontend);
            })],
        )
        .unwrap();
        let response = proxy
            .run(HttpRequestData {
                path: "override".into(),
                ..Default::default()
            })
            .await;
        assert_eq!(response.body, b"downstream override");
    }
}
