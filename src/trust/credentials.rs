//! X.509 credentials for C2PA signing, and throwaway ones for development.

use anyhow::{bail, ensure, Context, Result};
use c2pa::SigningAlg;
use chrono::Duration;
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{HasPublic, Id, PKey, PKeyRef, Private};
use openssl::stack::Stack;
use openssl::x509::extension::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectKeyIdentifier,
};
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::verify::{X509VerifyFlags, X509VerifyParam};
use openssl::x509::{X509Name, X509Ref, X509StoreContext, X509VerifyResult, X509};
use std::path::Path;

/// A certificate chain (leaf first) and its private key.
pub struct Credential {
    pub chain_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub alg: SigningAlg,
}

impl Credential {
    pub fn from_files(chain: &Path, key: &Path) -> Result<Self> {
        let read = |path: &Path| {
            std::fs::read(path).with_context(|| format!("Failed to read {:?}", path))
        };
        Self::from_pem(read(chain)?, read(key)?)
    }

    /// Checks that the key belongs to the certificate and picks the algorithm.
    pub fn from_pem(chain_pem: Vec<u8>, key_pem: Vec<u8>) -> Result<Self> {
        let chain = X509::stack_from_pem(&chain_pem).context("Invalid certificate PEM")?;
        let leaf = chain.first().context("The certificate file is empty")?;
        let key = PKey::private_key_from_pem(&key_pem).context("Invalid private key PEM")?;
        ensure!(
            leaf.public_key()?.public_eq(&key),
            "The private key does not belong to the signing certificate"
        );
        for pair in chain.windows(2) {
            ensure!(
                pair[1].issued(&pair[0]) == X509VerifyResult::OK
                    && pair[0].verify(pair[1].public_key()?.as_ref())?,
                "The certificate chain is broken or out of order (leaf first)"
            );
        }
        let alg = signing_algorithm(&key)?;
        Ok(Self {
            chain_pem,
            key_pem,
            alg,
        })
    }

    pub fn signer(&self, tsa_url: Option<String>) -> Result<c2pa::BoxedSigner> {
        ensure!(
            may_sign_media(X509::from_pem(&self.chain_pem)?.as_ref()),
            "This certificate is for timestamps or status responses, not for signing media"
        );
        Ok(c2pa::create_signer::from_keys(
            &self.chain_pem,
            &self.key_pem,
            self.alg,
            tsa_url,
        )?)
    }
}

fn signing_algorithm(key: &PKey<Private>) -> Result<SigningAlg> {
    Ok(match key.id() {
        Id::ED25519 => SigningAlg::Ed25519,
        Id::RSA | Id::RSA_PSS => SigningAlg::Ps256,
        Id::EC => match key.ec_key()?.group().curve_name() {
            Some(Nid::X9_62_PRIME256V1) => SigningAlg::Es256,
            Some(Nid::SECP384R1) => SigningAlg::Es384,
            Some(Nid::SECP521R1) => SigningAlg::Es512,
            _ => bail!("Unsupported elliptic curve (use P-256, P-384 or P-521)"),
        },
        _ => bail!("Unsupported key type (use EC, Ed25519 or RSA)"),
    })
}

/// Whether a certificate may sign media. The SDK also accepts those of timestamp and
/// OCSP servers, which are often issued by the same authority.
pub fn may_sign_media(cert: &X509Ref) -> bool {
    use x509_parser::prelude::{FromDer, X509Certificate};
    let Ok(der) = cert.to_der() else {
        return false;
    };
    let Ok((_, parsed)) = X509Certificate::from_der(&der) else {
        return false;
    };
    match parsed.extended_key_usage() {
        Ok(Some(usage)) => !usage.value.time_stamping && !usage.value.ocsp_signing,
        _ => false,
    }
}

/// Checks a certificate chain against root certificates at the current time.
pub fn verify_chain(chain: &[X509], anchors_pem: &str) -> Result<()> {
    let leaf = chain.first().context("No certificate")?;
    ensure!(!anchors_pem.trim().is_empty(), "No trust anchors are configured");
    let mut store = X509StoreBuilder::new()?;
    for anchor in X509::stack_from_pem(anchors_pem.as_bytes())? {
        store.add_cert(anchor)?;
    }
    let mut param = X509VerifyParam::new()?;
    param.set_flags(X509VerifyFlags::X509_STRICT)?;
    store.set_param(&param)?;
    let mut intermediates = Stack::new()?;
    for cert in &chain[1..] {
        intermediates.push(cert.clone())?;
    }
    let store = store.build();
    let mut context = X509StoreContext::new()?;
    let (is_valid, error) = context.init(&store, leaf, &intermediates, |context| {
        Ok((context.verify_cert()?, context.error()))
    })?;
    ensure!(is_valid, "Certificate not trusted: {}", error.error_string());
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeafUse {
    C2paSigner,
    TimestampAuthority,
    OcspResponder,
    Device,
}

/// A private certificate authority for development and tests.
///
/// Nothing it issues is trusted by anyone who was not given its root. It is not
/// enrollment in the C2PA Trust List.
pub struct DevCa {
    pub cert: X509,
    key: PKey<Private>,
}

impl DevCa {
    pub fn generate(common_name: &str) -> Result<Self> {
        let key = new_ec_key()?;
        let mut builder = X509::builder()?;
        fill_basics(&mut builder, common_name, Duration::days(3650))?;
        builder.set_pubkey(&key)?;
        let name = subject(common_name)?;
        builder.set_issuer_name(&name)?;
        builder.append_extension(BasicConstraints::new().critical().ca().build()?)?;
        builder.append_extension(KeyUsage::new().critical().key_cert_sign().crl_sign().build()?)?;
        let ski = SubjectKeyIdentifier::new().build(&builder.x509v3_context(None, None))?;
        builder.append_extension(ski)?;
        builder.sign(&key, MessageDigest::sha256())?;
        Ok(Self {
            cert: builder.build(),
            key,
        })
    }

    pub fn from_pem(cert: &[u8], key: &[u8]) -> Result<Self> {
        Ok(Self {
            cert: X509::from_pem(cert)?,
            key: PKey::private_key_from_pem(key)?,
        })
    }

    /// Issues a certificate for a public key. `lifetime` may be negative for tests that
    /// need an expired certificate.
    pub fn issue<T: HasPublic>(
        &self,
        common_name: &str,
        key: &PKeyRef<T>,
        usage: LeafUse,
        lifetime: Duration,
    ) -> Result<X509> {
        let mut builder = X509::builder()?;
        fill_basics(&mut builder, common_name, lifetime)?;
        builder.set_pubkey(key)?;
        builder.set_issuer_name(self.cert.subject_name())?;
        builder.append_extension(BasicConstraints::new().critical().build()?)?;
        builder.append_extension(KeyUsage::new().critical().digital_signature().build()?)?;
        let eku = match usage {
            // Document signing, one of the purposes C2PA accepts.
            LeafUse::C2paSigner => ExtendedKeyUsage::new().other("1.3.6.1.5.5.7.3.36").build()?,
            LeafUse::TimestampAuthority => {
                ExtendedKeyUsage::new().critical().time_stamping().build()?
            }
            LeafUse::OcspResponder => ExtendedKeyUsage::new().other("1.3.6.1.5.5.7.3.9").build()?,
            LeafUse::Device => ExtendedKeyUsage::new().client_auth().build()?,
        };
        builder.append_extension(eku)?;
        let context = builder.x509v3_context(Some(&self.cert), None);
        let ski = SubjectKeyIdentifier::new().build(&context)?;
        let aki = AuthorityKeyIdentifier::new().keyid(true).build(&context)?;
        builder.append_extension(ski)?;
        builder.append_extension(aki)?;
        builder.sign(&self.key, MessageDigest::sha256())?;
        Ok(builder.build())
    }

    /// Issues a certificate for a new key.
    pub fn credential(
        &self,
        common_name: &str,
        usage: LeafUse,
        lifetime: Duration,
    ) -> Result<Credential> {
        let key = new_ec_key()?;
        let cert = self.issue(common_name, &key, usage, lifetime)?;
        Credential::from_pem(cert.to_pem()?, key.private_key_to_pem_pkcs8()?)
    }

    pub fn cert_pem(&self) -> Result<String> {
        Ok(String::from_utf8(self.cert.to_pem()?)?)
    }

    pub fn key_pem(&self) -> Result<Vec<u8>> {
        Ok(self.key.private_key_to_pem_pkcs8()?)
    }
}

pub fn new_ec_key() -> Result<PKey<Private>> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    Ok(PKey::from_ec_key(EcKey::generate(&group)?)?)
}

fn subject(common_name: &str) -> Result<X509Name> {
    let mut name = X509Name::builder()?;
    name.append_entry_by_text("O", "SignMedia development only")?;
    name.append_entry_by_text("CN", common_name)?;
    Ok(name.build())
}

fn fill_basics(
    builder: &mut openssl::x509::X509Builder,
    common_name: &str,
    lifetime: Duration,
) -> Result<()> {
    let now = chrono::Utc::now().timestamp();
    let mut serial = BigNum::new()?;
    serial.rand(127, MsbOption::MAYBE_ZERO, false)?;
    builder.set_version(2)?;
    builder.set_serial_number(serial.to_asn1_integer()?.as_ref())?;
    builder.set_subject_name(subject(common_name)?.as_ref())?;
    // Backdated a little for clocks that disagree. Expired ones started long ago.
    let end = lifetime.num_seconds();
    let start = if end < 0 { end * 2 } else { -60 * 60 };
    builder.set_not_before(Asn1Time::from_unix(now + start)?.as_ref())?;
    builder.set_not_after(Asn1Time::from_unix(now + end)?.as_ref())?;
    Ok(())
}

/// The certificate's common name, for display.
pub fn common_name(cert: &X509Ref) -> String {
    cert.subject_name()
        .entries_by_nid(Nid::COMMONNAME)
        .next()
        .map(|entry| String::from_utf8_lossy(entry.data().as_slice()).into_owned())
        .unwrap_or_default()
}

