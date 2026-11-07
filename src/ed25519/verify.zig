//! Ed25519 signature verification with the same rules as Zig 0.17's
//! `std.crypto.sign.Ed25519` `Verifier.verifyStrict` (cofactorless), on
//! field arithmetic that is fast on wasm32 (field.zig, HV-06). Signing stays
//! with std: this is for contracts, which only verify.
//!
//! The steps are std's (lib/std/crypto/25519/ed25519.zig: PublicKey.fromBytes,
//! Verifier.init, Verifier.verifyStrict), in the same order, with the curve
//! swapped for edwards25519.zig. tests.zig checks it against std.

const std = @import("std");
const Curve = @import("edwards25519.zig").Edwards25519;
const Sha512 = std.crypto.hash.sha2.Sha512;

pub const Error = std.crypto.errors.NonCanonicalError || std.crypto.errors.EncodingError ||
    std.crypto.errors.IdentityElementError || std.crypto.errors.WeakPublicKeyError ||
    std.crypto.errors.SignatureVerificationError;

/// Checks `signature` by `public_key` over the concatenation of `message_parts`.
pub fn verifyStrict(signature: [64]u8, public_key: [32]u8, message_parts: []const []const u8) Error!void {
    // PublicKey.fromBytes
    try Curve.rejectNonCanonical(public_key);

    // Signature.fromBytes
    const r: [32]u8 = signature[0..32].*;
    const s: [32]u8 = signature[32..64].*;

    // Verifier.init
    try Curve.scalar.rejectNonCanonical(s);
    const a = try Curve.fromBytes(public_key);
    try a.rejectIdentity();
    try Curve.rejectNonCanonical(r);
    const expected_r = try Curve.fromBytes(r);
    try expected_r.rejectIdentity();

    var h = Sha512.init(.{});
    h.update(&r);
    h.update(&public_key);

    // Verifier.update
    for (message_parts) |part| h.update(part);

    // Verifier.verifyStrict
    var hram64: [Sha512.digest_length]u8 = undefined;
    h.final(&hram64);
    const hram = Curve.scalar.reduce64(hram64);
    const sb_ah = (try Curve.basePoint.mulDoubleBasePublic(
        s,
        a.neg(),
        hram,
    ));
    const check = sb_ah.sub(expected_r);
    if (!isIdentity(check)) {
        return error.SignatureVerificationFailed;
    }
}

fn isIdentity(p: Curve) bool {
    return p.x.isZero() and p.y.equivalent(p.z);
}
