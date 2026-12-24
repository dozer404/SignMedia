//! Device keys in a PKCS#11 token, such as a smart card, a YubiKey or an HSM.
//!
//! Tested with SoftHSM, which has the interface of a hardware token but is software.

use super::{Algorithm, Backend, CaptureAttestor};
use anyhow::{ensure, Context, Result};
use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error, RvError};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::types::AuthPin;
use openssl::bn::BigNum;
use openssl::ecdsa::EcdsaSig;
use openssl::pkey::{PKey, Public};
use openssl::x509::X509;
use sha2::{Digest, Sha256};
use std::path::Path;

pub struct Pkcs11Attestor {
    session: Session,
    key: ObjectHandle,
    certificates: String,
}

impl Pkcs11Attestor {
    /// Opens the P-256 key called `key_label` on the token called `token_label`.
    ///
    /// Refuses keys that the token would hand out, since those give no protection.
    pub fn open(
        module: &Path,
        token_label: &str,
        pin: &str,
        key_label: &str,
        certificates_pem: String,
    ) -> Result<Self> {
        let session = open_session(module, token_label, pin)?;
        let template = [
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::Label(key_label.as_bytes().to_vec()),
        ];
        let found = session.find_objects(&template)?;
        ensure!(found.len() == 1, "{} private keys are called {:?}", found.len(), key_label);
        let key = found[0];
        let attributes =
            session.get_attributes(key, &[AttributeType::Extractable, AttributeType::Sensitive])?;
        ensure!(
            attributes.contains(&Attribute::Extractable(false))
                && attributes.contains(&Attribute::Sensitive(true)),
            "The key {:?} can be copied out of the token",
            key_label
        );
        let attestor = Self {
            session,
            key,
            certificates: certificates_pem,
        };
        // A wrong certificate would make every attestation useless, so find out now.
        let probe = attestor.sign(b"probe")?;
        let public = X509::from_pem(attestor.certificates.as_bytes())?.public_key()?;
        ensure!(
            EcdsaSig::from_der(&probe)?.verify(&Sha256::digest(b"probe"), public.ec_key()?.as_ref())?,
            "The device certificate belongs to another key"
        );
        Ok(attestor)
    }
}

fn open_session(module: &Path, token_label: &str, pin: &str) -> Result<Session> {
    let library = Pkcs11::new(module).context("Could not load the PKCS#11 module")?;
    match library.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
        Ok(()) | Err(Error::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => {}
        Err(error) => return Err(error.into()),
    }
    let mut slot = None;
    for candidate in library.get_slots_with_token()? {
        if library.get_token_info(candidate)?.label().trim() == token_label {
            slot = Some(candidate);
        }
    }
    let slot = slot.with_context(|| format!("There is no token called {:?}", token_label))?;
    let session = library.open_ro_session(slot)?;
    session.login(UserType::User, Some(&AuthPin::new(pin.into())))?;
    Ok(session)
}

/// Reads a P-256 public key from the token, to have a certificate issued for it.
pub fn public_key(
    module: &Path,
    token_label: &str,
    pin: &str,
    key_label: &str,
) -> Result<PKey<Public>> {
    use openssl::ec::{EcGroup, EcKey, EcPoint};
    let session = open_session(module, token_label, pin)?;
    let template = [
        Attribute::Class(ObjectClass::PUBLIC_KEY),
        Attribute::Label(key_label.as_bytes().to_vec()),
    ];
    let found = session.find_objects(&template)?;
    let handle = *found.first().context("The token has no such public key")?;
    let attributes = session.get_attributes(handle, &[AttributeType::EcPoint])?;
    let Some(Attribute::EcPoint(point)) = attributes.first() else {
        anyhow::bail!("The key is not an elliptic curve key");
    };
    // The point is wrapped in a DER octet string: tag, length, then 65 bytes.
    let point = point.strip_prefix(&[0x04, 0x41]).context("Not a P-256 key")?;
    let group = EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1)?;
    let mut context = openssl::bn::BigNumContext::new()?;
    let point = EcPoint::from_bytes(&group, point, &mut context)?;
    Ok(PKey::from_ec_key(EcKey::from_public_key(&group, &point)?)?)
}

impl CaptureAttestor for Pkcs11Attestor {
    fn backend(&self) -> Backend {
        Backend::Pkcs11
    }

    fn algorithm(&self) -> Algorithm {
        Algorithm::EcdsaP256Sha256
    }

    fn certificates_pem(&self) -> &str {
        &self.certificates
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let raw = self.session.sign(&Mechanism::Ecdsa, self.key, &Sha256::digest(message))?;
        ensure!(raw.len() == 64, "The key is not a P-256 key");
        let (r, s) = raw.split_at(32);
        let signature =
            EcdsaSig::from_private_components(BigNum::from_slice(r)?, BigNum::from_slice(s)?)?;
        Ok(signature.to_der()?)
    }
}
