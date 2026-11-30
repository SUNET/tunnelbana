//! Shared SAML metadata-publishing support used by both the SAML2 backend (SP
//! metadata) and frontend (IdP metadata). This includes organization/contact
//! fields and optional enveloped XML signatures from a named publisher key.

use std::str::FromStr;

use base64::Engine;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use gamlastan::crypto::{KeyUsage, KeysManager, SamlSigner, VerifyResult};
use gamlastan::metadata::types::contact::{ContactPerson, ContactType};
use gamlastan::metadata::types::organization::Organization;
use gamlastan::metadata::MetadataSigningProfile;

use tunnelbana_core::error::{Error, Result};

use crate::saml_common::{extract_cert_b64, verifier_from_cert_ders};

/// Expanded form of a top-level `[[saml_metadata_signer]]` reference.
///
/// The server replaces a plugin's signer name with this private structure
/// before invoking its constructor. It is intentionally distinct from the
/// entity's protocol key configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MetadataSignerConfig {
    pub key_path: String,
    pub cert_path: String,
}

/// A dedicated signer for generated `EntityDescriptor` documents.
pub(crate) struct MetadataSigner {
    signer: SamlSigner,
    cert_b64: String,
}

impl MetadataSigner {
    pub(crate) fn load(config: &MetadataSignerConfig) -> Result<Self> {
        let key_pem = std::fs::read(&config.key_path)
            .map_err(|e| Error::Config(format!("reading metadata signer key_path: {e}")))?;
        let cert_pem = std::fs::read(&config.cert_path)
            .map_err(|e| Error::Config(format!("reading metadata signer cert_path: {e}")))?;
        let cert_b64 = extract_cert_b64(&cert_pem);
        if cert_b64.is_empty() {
            return Err(Error::Config(
                "metadata signer cert_path contains no PEM certificate".into(),
            ));
        }
        let cert_der = base64::engine::general_purpose::STANDARD
            .decode(&cert_b64)
            .map_err(|e| Error::Config(format!("decoding metadata signer certificate: {e}")))?;

        let mut key = gamlastan::crypto::keys::loader::load_pem_auto(&key_pem, None)
            .map_err(|e| Error::Crypto(format!("loading metadata signer key: {e}")))?;
        key.usage = KeyUsage::Sign;
        key.x509_chain = vec![cert_der.clone()];
        let mut keys = KeysManager::new();
        keys.add_key(key);
        let metadata_signer = Self {
            signer: SamlSigner::new(keys),
            cert_b64,
        };

        // Fail at startup if the configured certificate is not the public half
        // of the configured private key. Otherwise metadata would be emitted
        // with a plausible KeyInfo that cannot verify its own signature.
        let probe_id = "_tunnelbana_metadata_signer_probe";
        let probe = format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="urn:tunnelbana:metadata-signer-probe" ID="{probe_id}"></md:EntityDescriptor>"#
        );
        let signed_probe = metadata_signer.sign_entity_descriptor(&probe, probe_id)?;
        let verifier = verifier_from_cert_ders(&[cert_der])?;
        match verifier
            .verify_enveloped(&signed_probe)
            .map_err(|e| Error::Config(format!("checking metadata signer key pair: {e}")))?
        {
            VerifyResult::Valid { references, .. }
                if references
                    .iter()
                    .any(|reference| reference.uri == format!("#{probe_id}")) =>
            {
                Ok(metadata_signer)
            }
            VerifyResult::Valid { .. } => Err(Error::Config(
                "metadata signer probe signature did not cover its EntityDescriptor".into(),
            )),
            VerifyResult::Invalid { reason } => Err(Error::Config(format!(
                "metadata signer key and certificate do not match: {reason}"
            ))),
        }
    }

    /// Add and populate an enveloped signature covering the root descriptor.
    pub(crate) fn sign_entity_descriptor(&self, xml: &str, id: &str) -> Result<String> {
        let signature_method = self
            .signer
            .signature_method_uri()
            .map_err(|e| Error::Crypto(format!("metadata signature algorithm: {e}")))?;
        let signature =
            gamlastan::profiles::sso::idp::signature_template(id, &self.cert_b64, signature_method);
        MetadataSigningProfile::validate_signature_profile(&signature, id)
            .map_err(|e| Error::Crypto(format!("metadata signature profile: {e}")))?;

        // Gamlastan serializes the root element itself, so the first closing
        // angle bracket is the end of EntityDescriptor's opening tag. XML
        // escaping prevents attribute values from containing a literal `>`.
        let open_end = xml.find('>').ok_or_else(|| {
            Error::Internal("serialized SAML metadata has no root opening tag".into())
        })?;
        let with_template = format!("{}{}{}", &xml[..=open_end], signature, &xml[open_end + 1..]);
        self.signer
            .sign_enveloped(&with_template)
            .map_err(|e| Error::Crypto(format!("signing SAML metadata: {e}")))
    }
}

/// Stable, valid XML ID used as the signature reference target for an entity.
pub(crate) fn entity_descriptor_id(entity_id: &str) -> String {
    format!("_tunnelbana_{}", hex::encode(Sha256::digest(entity_id)))
}

/// `[*.config.organization]` — published as `<md:Organization>`.
#[derive(Debug, Clone, Deserialize)]
pub struct OrganizationConfig {
    pub name: String,
    pub display_name: String,
    pub url: String,
    /// xml:lang for the localized strings.
    #[serde(default = "default_lang")]
    pub lang: String,
}

fn default_lang() -> String {
    "en".to_string()
}

impl OrganizationConfig {
    pub fn to_organization(&self) -> Organization {
        Organization::simple(&self.lang, &self.name, &self.display_name, &self.url)
    }
}

/// `[[*.config.contact_person]]` — published as `<md:ContactPerson>`.
#[derive(Debug, Clone, Deserialize)]
pub struct ContactPersonConfig {
    /// `technical`, `support`, `administrative`, `billing` or `other`.
    pub contact_type: String,
    #[serde(default)]
    pub email_address: Option<String>,
    #[serde(default)]
    pub given_name: Option<String>,
    #[serde(default)]
    pub sur_name: Option<String>,
    #[serde(default)]
    pub company: Option<String>,
}

impl ContactPersonConfig {
    pub fn to_contact_person(&self) -> Result<ContactPerson> {
        let contact_type = ContactType::from_str(&self.contact_type).map_err(|_| {
            Error::Config(format!(
                "unknown contact_person.contact_type: {} (expected technical, support, \
                 administrative, billing or other)",
                self.contact_type
            ))
        })?;
        Ok(ContactPerson {
            contact_type,
            extensions: None,
            company: self.company.clone(),
            given_name: self.given_name.clone(),
            sur_name: self.sur_name.clone(),
            email_addresses: self.email_address.iter().cloned().collect(),
            telephone_numbers: vec![],
        })
    }
}

/// Convert the configured contact persons, surfacing the first config error.
pub fn contact_persons(configs: &[ContactPersonConfig]) -> Result<Vec<ContactPerson>> {
    configs.iter().map(|c| c.to_contact_person()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn organization_converts_with_default_lang() {
        let cfg: OrganizationConfig = serde_json::from_value(serde_json::json!({
            "name": "SUNET",
            "display_name": "Vetenskapsrådet / SUNET",
            "url": "https://sunet.se"
        }))
        .unwrap();
        assert_eq!(cfg.lang, "en");
        let org = cfg.to_organization();
        assert_eq!(org.organization_names[0].value, "SUNET");
        assert_eq!(
            org.organization_display_names[0].value,
            "Vetenskapsrådet / SUNET"
        );
        assert_eq!(org.organization_urls[0].value, "https://sunet.se");
    }

    #[test]
    fn contact_person_converts() {
        let cfg: ContactPersonConfig = serde_json::from_value(serde_json::json!({
            "contact_type": "technical",
            "email_address": "noc@sunet.se",
            "given_name": "Ops"
        }))
        .unwrap();
        let cp = cfg.to_contact_person().unwrap();
        assert_eq!(cp.contact_type, ContactType::Technical);
        assert_eq!(cp.email_addresses, vec!["noc@sunet.se".to_string()]);
        assert_eq!(cp.given_name.as_deref(), Some("Ops"));
    }

    #[test]
    fn unknown_contact_type_is_a_config_error() {
        let cfg: ContactPersonConfig = serde_json::from_value(serde_json::json!({
            "contact_type": "security"
        }))
        .unwrap();
        assert!(cfg.to_contact_person().is_err());
    }
}
