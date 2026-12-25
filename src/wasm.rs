use crate::container::StreamingVerifier;
use crate::models::SignedManifest;
use crate::provenance::{validate_signed_manifest, Outcome, ValidationReport};
use wasm_bindgen::prelude::*;

/// Verifies media chunks against a manifest whose signatures have been checked.
#[wasm_bindgen]
pub struct WasmVerifier {
    verifier: StreamingVerifier,
}

#[wasm_bindgen]
impl WasmVerifier {
    #[wasm_bindgen(constructor)]
    pub fn new(manifest_json: &str) -> Result<WasmVerifier, JsValue> {
        let manifest: SignedManifest =
            serde_json::from_str(manifest_json).map_err(|e| JsValue::from_str(&e.to_string()))?;
        let report = validate_signed_manifest(&manifest);
        if !is_valid(&report) {
            return Err(JsValue::from_str(&report.details.join("; ")));
        }
        let verifier =
            StreamingVerifier::new(manifest).map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(WasmVerifier { verifier })
    }

    pub fn verify_chunk(&self, index: u32, data: &[u8]) -> bool {
        self.verifier.verify_chunk(index as u64, data)
    }

    pub fn verify_track_chunk(&self, track_id: u32, index: u32, data: &[u8]) -> bool {
        self.verifier.verify_track_chunk(track_id, index as u64, data)
    }
}

/// Whether a manifest's signatures and lineage are valid. This does not check media,
/// and does not say whether the signers can be trusted.
#[wasm_bindgen]
pub fn verify_original_signature(manifest_json: &str) -> bool {
    manifest_report(manifest_json).is_some_and(|report| is_valid(&report))
}

/// The same report as `signmedia verify-smed --json`, for the manifest alone.
/// Returns `undefined` if the input is not a manifest.
#[wasm_bindgen]
pub fn validation_report(manifest_json: &str) -> Option<String> {
    serde_json::to_string(&manifest_report(manifest_json)?).ok()
}

fn manifest_report(manifest_json: &str) -> Option<ValidationReport> {
    let manifest: SignedManifest = serde_json::from_str(manifest_json).ok()?;
    Some(validate_signed_manifest(&manifest))
}

fn is_valid(report: &ValidationReport) -> bool {
    report.outcome == Outcome::Valid
}
