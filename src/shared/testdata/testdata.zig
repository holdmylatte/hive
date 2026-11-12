//! The tests' git bundles and their pack indexes (`git index-pack`), for
//! the comb contract's tests and packindex's: a module of their own, since a
//! file can only embed files under its own module's folder.

/// two commits on main, in a SHA-1 repository
pub const sha1_bundle = @embedFile("sha1.bundle");
/// the second of them alone (needs the first)
pub const sha1_inc_bundle = @embedFile("sha1-inc.bundle");
/// one commit in a SHA-256 repository (a v3 bundle)
pub const sha256_bundle = @embedFile("sha256.bundle");
pub const sha1_idx = @embedFile("sha1.idx");
pub const sha1_inc_idx = @embedFile("sha1-inc.idx");
pub const sha256_idx = @embedFile("sha256.idx");
/// a thin pack and its base, and the object ids its index should list
pub const thin_bundle = @embedFile("thin.bundle");
pub const thin_base_bundle = @embedFile("thin-base.bundle");
pub const thin_ids = @embedFile("thin.ids");
