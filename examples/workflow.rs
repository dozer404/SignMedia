//! Signs `raw.mp4`, cuts a clip out of it and checks the clip. Make the keys first:
//! `signmedia dev-credentials --output-dir keys`

use signmedia::c2pa_backend::{clip_file, sign_file, verify_file, Origin, SignOptions};
use signmedia::lineage::RequestedRange;
use signmedia::provenance::Outcome;
use signmedia::trust::{credentials::Credential, policy::TrustConfig};
use std::path::Path;

fn main() -> anyhow::Result<()> {
    let me = Credential::from_files(Path::new("keys/signer.pem"), Path::new("keys/signer.key"))?;
    let (raw, signed, clip) = (Path::new("raw.mp4"), Path::new("signed.mp4"), Path::new("clip.mp4"));
    sign_file(raw, signed, Origin::Import, SignOptions::new(&me))?;

    let range = RequestedRange { start_us: 10_000_000, end_us: 25_000_000 };
    clip_file(signed, clip, range, SignOptions::new(&me))?;

    let trust = TrustConfig::load(Path::new("keys/trust.json"))?;
    let report = verify_file(clip, &trust, chrono::Utc::now())?;
    assert_eq!(report.outcome, Outcome::Valid);
    Ok(())
}
