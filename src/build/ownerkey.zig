//! HV-161: the public meadow's owner key (`-Dmeadow-owner`, HV-63) in one
//! spelling, 64 lowercase hex, from hex in any case or base58 as the page's
//! "Copy your key" gives it. build.zig turns the option into it before
//! anything embeds it (the git helper's options, the release tool's
//! `meadow-owner:` argument, so versions.js), so the two spellings of one key
//! build the same helper, tools archive and site. src/build/release.zig uses it
//! too. Only std: build.zig imports it as a plain file.

const std = @import("std");

pub const Hex = [64]u8;

/// The meadow owner's key as 64 lowercase hex: given in hex, or in base58 as
/// the page shows keys ("Copy your key").
pub fn ownerHex(text: []const u8) error{InvalidKey}!Hex {
    var key: [32]u8 = undefined;
    if (text.len == 64) {
        _ = std.fmt.hexToBytes(&key, text) catch return error.InvalidKey;
    } else {
        key = try base58Key(text);
    }
    return std.fmt.bytesToHex(key, .lower);
}

fn base58Key(text: []const u8) error{InvalidKey}![32]u8 {
    const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    if (text.len == 0 or text.len > 50) return error.InvalidKey;
    var n: [40]u8 = @splat(0); // big-endian, with room to spot overflow
    for (text) |ch| {
        var carry: u32 = @intCast(std.mem.indexOfScalar(u8, alphabet, ch) orelse return error.InvalidKey);
        var i: usize = n.len;
        while (i > 0) {
            i -= 1;
            carry += @as(u32, n[i]) * 58;
            n[i] = @truncate(carry);
            carry >>= 8;
        }
        if (carry != 0) return error.InvalidKey;
    }
    var zeros: usize = 0; // leading '1's are leading zero bytes
    while (zeros < text.len and text[zeros] == '1') zeros += 1;
    var first: usize = 0;
    while (first < n.len and n[first] == 0) first += 1;
    if (n.len - first + zeros != 32) return error.InvalidKey;
    var out: [32]u8 = @splat(0);
    @memcpy(out[zeros..], n[first..]);
    return out;
}

test "the meadow owner in hex or base58" {
    const hex = "62a611b472d89b0e5fc93c069b9f700b4c552d55bc0e87b56008ef17b6b2bebe";
    try std.testing.expectEqualStrings(hex, &try ownerHex(hex));
    // base58 of the same key, as the page shows it
    var key: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&key, hex);
    try std.testing.expectEqualStrings(hex, &try ownerHex(try encodeBase58(&key)));
    // hex in capitals is the same key, so the same spelling (HV-161)
    try std.testing.expectEqualStrings(hex, &try ownerHex("62A611B472D89B0E5FC93C069B9F700B4C552D55BC0E87B56008EF17B6B2BEBE"));
    // the public meadow's real owner, as "Copy your key" gives it
    try std.testing.expectEqualStrings("5d81bdf7", (try ownerHex("7J1fJevnSjgovwroYUD2HVz132QHJ3UfyC7fm2nQRd2v"))[0..8]);
    try std.testing.expectError(error.InvalidKey, ownerHex("zz"));
    try std.testing.expectError(error.InvalidKey, ownerHex("0OIl"));
}

/// For the test: base58 the way the page writes keys.
fn encodeBase58(key: *const [32]u8) ![]const u8 {
    const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    const S = struct {
        var out: [64]u8 = undefined;
    };
    var digits: [64]u8 = @splat(0);
    var len: usize = 0;
    for (key) |byte| {
        var carry: u32 = byte;
        for (digits[0..len]) |*d| {
            carry += @as(u32, d.*) << 8;
            d.* = @intCast(carry % 58);
            carry /= 58;
        }
        while (carry > 0) : (carry /= 58) {
            digits[len] = @intCast(carry % 58);
            len += 1;
        }
    }
    var zeros: usize = 0;
    while (zeros < key.len and key[zeros] == 0) zeros += 1;
    var n: usize = 0;
    for (0..zeros) |_| {
        S.out[n] = '1';
        n += 1;
    }
    var i = len;
    while (i > 0) {
        i -= 1;
        S.out[n] = alphabet[digits[i]];
        n += 1;
    }
    return S.out[0..n];
}
