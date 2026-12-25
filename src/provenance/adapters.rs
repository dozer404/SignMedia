//! Reads SMED manifests into the format-independent model without changing them.

use crate::container::tracks_of;
use crate::models::{ManifestContent, SignedManifest};
use crate::provenance::claims::smed_claims;
use crate::provenance::integrity::{ancestor_chain, hash_manifest_content};
use crate::provenance::types::{Action, Assertion, Asset, ContentBinding, Ingredient};
use anyhow::Result;

pub fn manifest_id(content: &ManifestContent) -> String {
    match content {
        ManifestContent::Original(owd) => owd.work_id.to_string(),
        ManifestContent::Derivative(dwd) => dwd.derivative_id.to_string(),
    }
}

/// Imports a manifest. This does not verify anything.
pub fn manifest_to_asset(manifest: &SignedManifest) -> Result<Asset> {
    let bindings = tracks_of(manifest)
        .iter()
        .map(|track| ContentBinding {
            track_id: track.track_id,
            algorithm: "smed-merkle-v1".into(),
            root: track.merkle_root.clone(),
            leaf_count: track.total_chunks,
            timebase: track.timebase_num.zip(track.timebase_den),
        })
        .collect();
    let (title, stated_time, ingredients, actions) = match &manifest.content {
        // An imported file is not a capture or a creation, so neither is claimed.
        ManifestContent::Original(owd) => (&owd.title, owd.created_at, vec![], vec![]),
        ManifestContent::Derivative(dwd) => {
            let mut ingredients = vec![(
                dwd.original_owd.work_id.to_string(),
                hash_manifest_content(&ManifestContent::Original(dwd.original_owd.clone()))?,
            )];
            for ancestor in ancestor_chain(dwd)? {
                if matches!(ancestor.content, ManifestContent::Derivative(_)) {
                    ingredients.push((
                        manifest_id(&ancestor.content),
                        hash_manifest_content(&ancestor.content)?,
                    ));
                }
            }
            let parent = ingredients.len() - 1;
            let ingredients = ingredients
                .into_iter()
                .enumerate()
                .map(|(i, (id, hash))| Ingredient {
                    id,
                    relationship: if i == parent { "parent" } else { "ancestor" }.into(),
                    content_hash: hex::encode(hash),
                })
                .collect();
            let action = Action {
                action: "clip".into(),
                track_ranges: dwd
                    .clip_mappings
                    .iter()
                    .map(|m| (m.track_id, m.start_chunk_index, m.end_chunk_index))
                    .collect(),
            };
            (&dwd.original_owd.title, dwd.created_at, ingredients, vec![action])
        }
    };
    Ok(Asset {
        id: manifest_id(&manifest.content),
        title: Some(title.clone()),
        stated_time,
        claims: smed_claims(manifest),
        assertions: vec![Assertion {
            label: "io.github.dozer404.signmedia.manifest".into(),
            value: serde_json::to_value(manifest)?,
        }],
        ingredients,
        actions,
        bindings,
        signed_content: serde_json::to_vec(&manifest.content)?,
    })
}
