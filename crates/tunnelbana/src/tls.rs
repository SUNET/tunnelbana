//! Inbound TLS identity loading and atomic certificate renewal.

use std::io;
use std::path::Path;
use std::sync::{Arc, RwLock};

use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ParsedCertificate, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig;
use tunnelbana_core::config::TlsConfig;

/// A complete configuration is selected once per handshake. Reload never
/// changes a verifier or identity underneath an in-progress handshake.
pub(crate) struct ReloadableTls {
    config: TlsConfig,
    config_path: String,
    current: Arc<RwLock<Arc<ServerConfig>>>,
}

impl ReloadableTls {
    pub(crate) fn new(config: &TlsConfig, config_path: &str) -> io::Result<Self> {
        // Preserve the startup working directory while following replaced
        // symlink targets on each reload.
        let config_path = std::env::current_dir()?
            .join(config_path)
            .to_string_lossy()
            .into_owned();
        let current = load_config(config, &config_path)?;
        Ok(Self {
            config: config.clone(),
            config_path,
            current: Arc::new(RwLock::new(Arc::new(current))),
        })
    }

    pub(crate) fn configs(&self) -> Arc<RwLock<Arc<ServerConfig>>> {
        self.current.clone()
    }

    #[cfg(any(unix, test))]
    async fn reload(&self) -> io::Result<()> {
        let config = self.config.clone();
        let path = self.config_path.clone();
        let candidate = tokio::task::spawn_blocking(move || load_config(&config, &path))
            .await
            .map_err(|_| io::Error::other("TLS loading task failed"))??;
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(candidate);
        Ok(())
    }
}

fn load_config(config: &TlsConfig, config_path: &str) -> io::Result<ServerConfig> {
    let resolve = |path: &str| super::resolve_sibling(config_path, path);
    let identity = load_identity(&resolve(&config.cert_path), &resolve(&config.key_path))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?;
    let builder = if let Some(auth) = &config.client_auth {
        let mut roots = rustls::RootCertStore::empty();
        for path in &auth.ca_paths {
            let path = resolve(path);
            let pem = read(&path)?;
            let certs = CertificateDer::pem_slice_iter(&pem)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| invalid(&path, "invalid client CA PEM"))?;
            if certs.is_empty() {
                return Err(invalid(&path, "no client CAs found"));
            }
            for cert in certs {
                roots
                    .add(cert)
                    .map_err(|_| invalid(&path, "invalid client CA certificate"))?;
            }
        }
        let mut verifier =
            rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
        let mut crls = Vec::new();
        for path in &auth.crl_paths {
            let path = resolve(path);
            let pem = read(&path)?;
            let parsed = rustls::pki_types::CertificateRevocationListDer::pem_slice_iter(&pem)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| invalid(&path, "invalid CRL PEM"))?;
            if parsed.is_empty() {
                return Err(invalid(&path, "no CRLs found"));
            }
            crls.extend(parsed);
        }
        if !crls.is_empty() {
            verifier = verifier.with_crls(crls).enforce_revocation_expiration();
        }
        if !auth.required {
            verifier = verifier.allow_unauthenticated();
        }
        builder.with_client_cert_verifier(verifier.build().map_err(io::Error::other)?)
    } else {
        builder.with_no_client_auth()
    };
    let mut result = builder.with_cert_resolver(Arc::new(FixedIdentity(Arc::new(identity))));
    result.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    // Fresh configs deliberately do not share resumption state across trust
    // changes, so a resumed session cannot bypass the new client policy.
    Ok(result)
}

struct FixedIdentity(Arc<CertifiedKey>);
impl std::fmt::Debug for FixedIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FixedIdentity").finish_non_exhaustive()
    }
}
impl ResolvesServerCert for FixedIdentity {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// Attach a file path to a caller-supplied diagnostic without echoing PEM input.
fn invalid(path: &Path, message: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{}: {message}", path.display()),
    )
}

/// Read the current file target, retaining the OS error kind and path context.
fn read(path: &Path) -> io::Result<Vec<u8>> {
    std::fs::read(path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("reading TLS file {}: {e}", path.display()),
        )
    })
}

/// Parse a leaf-first chain and one private key into a validated candidate.
/// This checks certificate syntax and key matching; clients validate the chain's
/// trust, validity dates and hostname during their handshake.
fn load_identity(cert_path: &Path, key_path: &Path) -> io::Result<CertifiedKey> {
    let cert_pem = read(cert_path)?;
    let certs = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<Vec<_>, _>>()
        // PEM parser errors can contain input lines. Never log those lines.
        .map_err(|_| invalid(cert_path, "invalid certificate PEM"))?;
    if certs.is_empty() {
        return Err(invalid(cert_path, "no certificates found"));
    }
    // Validate every chain entry, not just the leaf checked by keys_match.
    for cert in &certs {
        ParsedCertificate::try_from(cert)
            .map_err(|_| invalid(cert_path, "invalid X.509 certificate"))?;
    }

    let key_pem = read(key_path)?;
    let mut key: Option<PrivateKeyDer<'static>> = None;
    // Scan the entire PEM instead of selecting the first key, so an ambiguous
    // bundle or malformed trailing section cannot silently pass loading.
    for item in PrivateKeyDer::pem_slice_iter(&key_pem) {
        let candidate = item.map_err(|_| invalid(key_path, "invalid private-key PEM"))?;
        if key.replace(candidate).is_some() {
            return Err(invalid(key_path, "expected exactly one private key"));
        }
    }
    let key = key.ok_or_else(|| invalid(key_path, "no supported unencrypted private key found"))?;
    let identity = CertifiedKey::from_der(certs, key, &rustls::crypto::ring::default_provider())
        .map_err(|_| invalid(key_path, "invalid private key or certificate/key mismatch"))?;
    // from_der can accept a provider that cannot determine key consistency;
    // require a positive match before publishing a custom resolver identity.
    identity
        .keys_match()
        .map_err(|_| invalid(key_path, "cannot verify certificate/key match"))?;
    Ok(identity)
}

/// Process renewals serially. Unix may coalesce repeated HUPs; each delivered
/// signal reads both files afresh, and a rejected candidate never changes state.
#[cfg(unix)]
pub(crate) async fn reload_on_hup(
    mut hup: tokio::signal::unix::Signal,
    tls: Option<ReloadableTls>,
) {
    while hup.recv().await.is_some() {
        match &tls {
            Some(tls) => match tls.reload().await {
                Ok(()) => tracing::info!("TLS certificate reloaded"),
                Err(error) => {
                    tracing::error!(%error, "TLS certificate reload failed; retaining previous certificate")
                }
            },
            None => tracing::info!("SIGHUP ignored: TLS is not configured"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_identity(dir: &Path) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        use rcgen::*;
        let mut ca = CertificateParams::new(Vec::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        std::fs::write(dir.join("ca.pem"), ca_cert.pem()).unwrap();
        let issuer = Issuer::new(ca, ca_key);
        let mut leaf = CertificateParams::new(Vec::new()).unwrap();
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let key = KeyPair::generate().unwrap();
        let cert = leaf.signed_by(&key, &issuer).unwrap();
        (
            cert.der().clone(),
            rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
    }

    async fn handshake(
        server: Arc<ServerConfig>,
        root: Vec<u8>,
        identity: Option<(CertificateDer<'static>, PrivateKeyDer<'static>)>,
    ) -> io::Result<Option<Vec<u8>>> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(root)).unwrap();
        let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
        let client = match identity {
            Some((cert, key)) => builder.with_client_auth_cert(vec![cert], key).unwrap(),
            None => builder.with_no_client_auth(),
        };
        let (a, b) = tokio::io::duplex(65536);
        let (server, _) = tokio::join!(
            tokio_rustls::TlsAcceptor::from(server).accept(a),
            tokio_rustls::TlsConnector::from(Arc::new(client)).connect(
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                b
            )
        );
        Ok(server?
            .get_ref()
            .1
            .peer_certificates()
            .map(|chain| chain[0].to_vec()))
    }

    #[tokio::test]
    async fn client_auth_modes_and_atomic_trust_reload() {
        let dir = tempfile::tempdir().unwrap();
        let root = write_pair(dir.path());
        let identity = client_identity(dir.path());
        let leaf = identity.0.to_vec();
        let old_identity = (identity.0.clone(), identity.1.clone_key());
        let mut cfg = config();
        cfg.client_auth = Some(tunnelbana_core::config::ClientAuthConfig {
            ca_paths: vec!["ca.pem".into()],
            required: true,
            crl_paths: vec![],
        });
        let path = dir.path().join("proxy.toml");
        let tls = ReloadableTls::new(&cfg, path.to_str().unwrap()).unwrap();
        let old = tls.current.read().unwrap().clone();
        assert!(handshake(old.clone(), root.clone(), None).await.is_err());
        assert_eq!(
            handshake(old.clone(), root.clone(), Some(identity))
                .await
                .unwrap(),
            Some(leaf)
        );
        let outsider = tempfile::tempdir().unwrap();
        assert!(handshake(
            old.clone(),
            root.clone(),
            Some(client_identity(outsider.path()))
        )
        .await
        .is_err());
        // Bad trust material must prevent publication of a new server identity.
        write_pair(dir.path());
        std::fs::write(dir.path().join("ca.pem"), "bad CA").unwrap();
        assert!(tls.reload().await.is_err());
        assert!(Arc::ptr_eq(&old, &tls.current.read().unwrap()));
        let new_client = client_identity(dir.path());
        tls.reload().await.unwrap();
        assert!(!Arc::ptr_eq(&old, &tls.current.read().unwrap()));
        cfg.client_auth.as_mut().unwrap().required = false;
        let optional = Arc::new(load_config(&cfg, path.to_str().unwrap()).unwrap());
        let new_root = load_identity(&dir.path().join("cert.pem"), &dir.path().join("key.pem"))
            .unwrap()
            .cert[0]
            .to_vec();
        let current = tls.current.read().unwrap().clone();
        assert!(handshake(current, new_root.clone(), Some(old_identity))
            .await
            .is_err());
        assert_eq!(
            handshake(optional.clone(), new_root.clone(), None)
                .await
                .unwrap(),
            None
        );
        assert!(
            handshake(optional.clone(), new_root.clone(), Some(new_client))
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            handshake(optional, new_root, Some(client_identity(outsider.path())))
                .await
                .is_err()
        );
    }

    /// Write a fresh localhost identity and return its DER certificate for
    /// comparisons independent of the loader's representation.
    fn write_pair(dir: &Path) -> Vec<u8> {
        let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        std::fs::write(dir.join("cert.pem"), pair.cert.pem()).unwrap();
        std::fs::write(dir.join("key.pem"), pair.signing_key.serialize_pem()).unwrap();
        pair.cert.der().to_vec()
    }

    /// Use config-relative paths matching the filenames created by write_pair.
    fn config() -> TlsConfig {
        TlsConfig {
            cert_path: "cert.pem".into(),
            key_path: "key.pem".into(),
            client_auth: None,
        }
    }

    /// Publish a valid replacement while preserving existing Arc snapshots,
    /// then retain that replacement after mismatched-key and missing-file errors.
    #[tokio::test]
    async fn reload_commits_complete_identity_and_preserves_old_on_failure() {
        let dir = tempfile::tempdir().unwrap();
        let first = write_pair(dir.path());
        let config_path = dir.path().join("proxy.toml");
        let tls = ReloadableTls::new(&config(), config_path.to_str().unwrap()).unwrap();
        // Model a handshake holding the old identity while a reload commits.
        let in_flight = tls.current.read().unwrap().clone();
        assert!(!first.is_empty());
        let second = write_pair(dir.path());
        tls.reload().await.unwrap();
        assert!(!Arc::ptr_eq(&tls.current.read().unwrap(), &in_flight));
        let after_reload = tls.current.read().unwrap().clone();
        assert!(!second.is_empty());

        let unrelated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        std::fs::write(
            dir.path().join("key.pem"),
            unrelated.signing_key.serialize_pem(),
        )
        .unwrap();
        assert!(tls.reload().await.is_err());
        assert!(Arc::ptr_eq(&tls.current.read().unwrap(), &after_reload));
        std::fs::remove_file(dir.path().join("cert.pem")).unwrap();
        assert!(tls.reload().await.is_err());
        assert!(Arc::ptr_eq(&tls.current.read().unwrap(), &after_reload));
    }

    /// Reject absent, malformed, invalid-DER and multiple-key inputs, ensuring
    /// that parser diagnostics never echo a marker embedded in private-key PEM.
    #[test]
    fn loader_rejects_invalid_material_without_echoing_input() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        for bad in [
            "",
            "not PEM",
            "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
            "-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n",
        ] {
            write_pair(dir.path());
            std::fs::write(&cert, bad).unwrap();
            assert!(load_identity(&cert, &key).is_err());
        }
        for bad in [
            "",
            "not PEM",
            "-----BEGIN PRIVATE KEY-----\n!!!\n-----END PRIVATE KEY-----\n",
            "-----BEGIN PRIVATE KEY-----\nYWJj\n-----END PRIVATE KEY-----\n",
            "-----BEGIN PRIVATE KEY-----secret-do-not-log",
        ] {
            write_pair(dir.path());
            std::fs::write(&key, bad).unwrap();
            let err = load_identity(&cert, &key).unwrap_err();
            assert!(!err.to_string().contains("secret-do-not-log"));
        }
        write_pair(dir.path());
        let pem = std::fs::read_to_string(&key).unwrap();
        std::fs::write(&key, pem.repeat(2)).unwrap();
        assert!(load_identity(&cert, &key).is_err());
        std::fs::remove_file(&key).unwrap();
        assert!(load_identity(&cert, &key).is_err());
    }

    /// The supported PEM API must scan beyond a valid item: unrelated valid
    /// sections are allowed, but malformed trailing sections still reject the
    /// complete identity instead of silently accepting its valid prefix.
    #[test]
    fn loader_scans_all_pem_sections_after_parser_migration() {
        let dir = tempfile::tempdir().unwrap();
        write_pair(dir.path());
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        let cert_pem = std::fs::read_to_string(&cert).unwrap();
        let key_pem = std::fs::read_to_string(&key).unwrap();

        // Preserve mixed-file compatibility: only supported private keys count
        // toward the one-key rule, and only certificates form the chain.
        std::fs::write(&key, format!("{cert_pem}{key_pem}{cert_pem}")).unwrap();
        std::fs::write(&cert, format!("{key_pem}{cert_pem}")).unwrap();
        assert!(load_identity(&cert, &key).is_ok());

        let malformed = "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n";
        // Even a malformed non-key section after a valid key must be noticed.
        std::fs::write(&key, format!("{key_pem}{malformed}")).unwrap();
        assert!(load_identity(&cert, &key).is_err());
        std::fs::write(&key, &key_pem).unwrap();
        std::fs::write(&cert, format!("{cert_pem}{malformed}")).unwrap();
        assert!(load_identity(&cert, &key).is_err());
    }

    /// Preserve certificate order and all chain entries while resolving absolute
    /// file paths independently of the main configuration's directory.
    #[test]
    fn loader_preserves_the_full_chain_and_accepts_absolute_paths() {
        let dir = tempfile::tempdir().unwrap();
        let leaf = write_pair(dir.path());
        // The extra certificate tests bundle preservation, not trust-chain
        // validation; it deliberately need not sign the leaf certificate.
        let other = rcgen::generate_simple_self_signed(vec!["issuer".into()]).unwrap();
        let cert = dir.path().join("cert.pem");
        let chain = std::fs::read_to_string(&cert).unwrap() + &other.cert.pem();
        std::fs::write(&cert, chain).unwrap();
        let cfg = TlsConfig {
            cert_path: cert.to_str().unwrap().into(),
            key_path: dir.path().join("key.pem").to_str().unwrap().into(),
            client_auth: None,
        };
        let tls = ReloadableTls::new(&cfg, "/unrelated/proxy.toml").unwrap();
        let identity = load_identity(&cert, &dir.path().join("key.pem")).unwrap();
        assert!(tls.config.client_auth.is_none());
        assert_eq!(identity.cert.len(), 2);
        assert_eq!(identity.cert[0].as_ref(), leaf);
        assert_eq!(identity.cert[1], *other.cert.der());
    }

    /// Follow a newly published directory symlink on reload instead of retaining
    /// the target that existed when the server first loaded its identity.
    #[cfg(unix)]
    #[tokio::test]
    async fn reload_follows_replaced_symlinks() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        std::fs::create_dir(&a).unwrap();
        std::fs::create_dir(&b).unwrap();
        write_pair(&a);
        let second = write_pair(&b);
        symlink("a", dir.path().join("live")).unwrap();
        let cfg = TlsConfig {
            cert_path: "live/cert.pem".into(),
            key_path: "live/key.pem".into(),
            client_auth: None,
        };
        let tls =
            ReloadableTls::new(&cfg, dir.path().join("proxy.toml").to_str().unwrap()).unwrap();
        symlink("b", dir.path().join("next")).unwrap();
        // Publish both files together using the layout common to renewal tools.
        std::fs::rename(dir.path().join("next"), dir.path().join("live")).unwrap();
        let before = tls.current.read().unwrap().clone();
        tls.reload().await.unwrap();
        assert!(!Arc::ptr_eq(&tls.current.read().unwrap(), &before));
        assert_eq!(
            load_identity(
                &dir.path().join("live/cert.pem"),
                &dir.path().join("live/key.pem")
            )
            .unwrap()
            .cert[0]
                .as_ref(),
            second
        );
    }
}
