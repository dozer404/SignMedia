//! Who is said to have captured, made, edited and published a work, and how much
//! each statement is worth.
//!
//! A signature shows that a key holder made a statement. It never shows that the
//! statement is true, or who the key holder is.

use crate::models::{ManifestContent, SignedManifest};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClaimKind {
    Capture,
    Authorship,
    Edit,
    Publication,
    /// A name that is attached to a key and nothing more.
    DisplayName,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorRef {
    /// Public key or certificate of the actor, if they have one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub role: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Assurance {
    /// The actor signed for themselves with a credential that the verifier trusts.
    TrustedCredential,
    /// The actor's own key signed the statement. The name next to it is unverified.
    KeySigned,
    /// A capture device signed the content, at the level given in the detail.
    DeviceAttested,
    /// Somebody else, the signer of the file, states this about the actor.
    SignerDeclared,
    /// Nothing available here supports the statement.
    Unsupported,
    /// The text is outside the signed data. Anyone could have written it.
    UnsignedDisplay,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimReport {
    pub kind: ClaimKind,
    pub actor: ActorRef,
    pub assurance: Assurance,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl ClaimReport {
    /// Removes the human name, for reports that will be passed on. Keys stay, since
    /// the file's signatures expose them anyway.
    pub fn redact(&mut self) {
        self.actor.display_name = None;
    }
}

/// Lists the statements in a legacy `.smed` manifest.
///
/// Call this only for manifests whose signatures and lineage verified.
pub fn smed_claims(manifest: &SignedManifest) -> Vec<ClaimReport> {
    let mut claims = Vec::new();
    let work = match &manifest.content {
        ManifestContent::Original(owd) => owd,
        ManifestContent::Derivative(dwd) => &dwd.original_owd,
    };
    for author in &work.authors {
        claims.push(ClaimReport {
            kind: ClaimKind::Authorship,
            actor: ActorRef {
                key_id: Some(author.author_id.clone()),
                display_name: Some(author.name.clone()),
                role: author.role.clone(),
            },
            assurance: Assurance::KeySigned,
            detail: None,
        });
    }
    if let ManifestContent::Derivative(dwd) = &manifest.content {
        claims.push(ClaimReport {
            kind: ClaimKind::Edit,
            actor: ActorRef {
                key_id: Some(dwd.clipper_id.clone()),
                display_name: None,
                role: "editor".into(),
            },
            assurance: Assurance::KeySigned,
            detail: Some("clip".into()),
        });
    }
    for entry in &manifest.signatures {
        let name = entry.display_name.as_deref().map(str::trim).unwrap_or_default();
        if !name.is_empty() {
            claims.push(ClaimReport {
                kind: ClaimKind::DisplayName,
                actor: ActorRef {
                    key_id: Some(entry.public_key.clone()),
                    display_name: Some(name.into()),
                    role: "signer".into(),
                },
                assurance: Assurance::UnsignedDisplay,
                detail: None,
            });
        }
    }
    claims
}
