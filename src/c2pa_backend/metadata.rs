//! Statements about people and capture, in the standard `cawg.metadata` assertion.
//!
//! They are the signer's word. A person can back up their own part with a CAWG
//! identity certificate, which `verify` reports separately.

use crate::provenance::claims::{ActorRef, Assurance, ClaimKind, ClaimReport};
use serde_json::{json, Value};

pub const LABEL: &str = "cawg.metadata";
const ROLES: &str = "http://cv.iptc.org/newscodes/contentproductionpartyrole/";

/// What the signer states. Everything is optional and nothing is guessed.
#[derive(Debug, Clone, Default)]
pub struct Declared {
    pub author: Option<String>,
    pub editor: Option<String>,
    pub publisher: Option<String>,
    pub captured_by: Option<String>,
    /// Text such as `2026-05-01T12:00:00Z`.
    pub captured_at: Option<String>,
    pub device: Option<String>,
}

impl Declared {
    pub fn to_assertion(&self) -> Option<Value> {
        let mut data = json!({
            "@context": {
                "dc": "http://purl.org/dc/elements/1.1/",
                "exif": "http://ns.adobe.com/exif/1.0/",
                "tiff": "http://ns.adobe.com/tiff/1.0/",
                "Iptc4xmpExt": "http://iptc.org/std/Iptc4xmpExt/2008-02-29/"
            }
        });
        let empty = data.as_object().map_or(0, |map| map.len());
        if let Some(author) = &self.author {
            data["dc:creator"] = json!([author]);
        }
        if let Some(publisher) = &self.publisher {
            data["dc:publisher"] = json!([publisher]);
        }
        let contributors: Vec<Value> = [(&self.captured_by, "camera"), (&self.editor, "editor")]
            .into_iter()
            .filter_map(|(name, role)| {
                name.as_ref().map(|name| {
                    json!({
                        "Iptc4xmpExt:Name": name,
                        "Iptc4xmpExt:Role": [format!("{ROLES}{role}")]
                    })
                })
            })
            .collect();
        if !contributors.is_empty() {
            data["Iptc4xmpExt:Contributor"] = contributors.into();
        }
        if let Some(time) = &self.captured_at {
            data["exif:DateTimeOriginal"] = json!(time);
        }
        if let Some(device) = &self.device {
            data["tiff:Model"] = json!(device);
        }
        (data.as_object().map_or(0, |map| map.len()) > empty).then_some(data)
    }
}

/// Reads the statements back. Whoever they name, only the signer vouches for them.
pub fn claims_in(data: &Value) -> Vec<ClaimReport> {
    let claim = |kind, name: Option<&str>, role: &str, assurance, detail| ClaimReport {
        kind,
        actor: ActorRef {
            key_id: None,
            display_name: name.map(str::to_string),
            role: role.into(),
        },
        assurance,
        detail,
    };
    // XMP allows both a single value and a list.
    let texts = |value: &Value| -> Vec<String> {
        match value {
            Value::String(text) => vec![text.clone()],
            Value::Array(items) => {
                items.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()
            }
            _ => Vec::new(),
        }
    };
    let mut claims = Vec::new();
    for name in texts(&data["dc:creator"]) {
        claims.push(claim(
            ClaimKind::Authorship,
            Some(&name),
            "author",
            Assurance::SignerDeclared,
            None,
        ));
    }
    for name in texts(&data["dc:publisher"]) {
        claims.push(claim(
            ClaimKind::Publication,
            Some(&name),
            "publisher",
            Assurance::SignerDeclared,
            None,
        ));
    }
    let mut operator = None;
    for person in data["Iptc4xmpExt:Contributor"].as_array().into_iter().flatten() {
        let name = person["Iptc4xmpExt:Name"].as_str();
        let roles = texts(&person["Iptc4xmpExt:Role"]);
        if roles.iter().any(|role| role.ends_with("/editor")) {
            claims.push(claim(ClaimKind::Edit, name, "editor", Assurance::SignerDeclared, None));
        } else if roles.iter().any(|role| role.ends_with("/camera")) {
            operator = name;
        }
    }
    let details: Vec<String> = [
        ("stated time", &data["exif:DateTimeOriginal"]),
        ("stated device", &data["tiff:Model"]),
    ]
    .into_iter()
    .filter_map(|(label, value)| Some(format!("{label} {}", value.as_str()?)))
    .collect();
    if operator.is_some() || !details.is_empty() {
        let detail = (!details.is_empty()).then(|| details.join(", "));
        // A signature on a file says nothing about a sensor.
        claims.push(claim(ClaimKind::Capture, operator, "camera", Assurance::Unsupported, detail));
    }
    claims
}
