use crate::container::StreamingVerifier;
use crate::models::SignedManifest;
use crate::provenance::{
    validate_signed_manifest, IntegrityStatus, LineageStatus, ValidationReport,
};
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

#[wasm_bindgen]
pub fn verify_original_signature(manifest_json: &str) -> bool {
    let manifest: SignedManifest = match serde_json::from_str(manifest_json) {
        Ok(m) => m,
        Err(_) => return false,
    };

    is_valid(&validate_signed_manifest(&manifest))
}

fn is_valid(report: &ValidationReport) -> bool {
    report.content_integrity == IntegrityStatus::Verified
        && report.lineage_status != LineageStatus::Broken
}
