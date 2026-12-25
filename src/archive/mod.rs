//! Archives that keep media together with everything needed to check it later.

pub mod bag;
pub mod legacy;

pub use bag::{pack, unpack, verify, ArchiveReport, Contents};
pub use legacy::*;
