//! HV-166: SSH signatures (OpenSSH's PROTOCOL.sshsig) made with a Hive key,
//! which is Ed25519 like an `ssh-ed25519` key, so git's SSH signing
//! (`gpg.format = ssh`) can sign commits with it and anyone can check them.
//! web/model.js has the page's twin of `verify`; the keeper builds `signedData`
//! itself (src/keeper/keeper.zig `gitSignedData`, the same bytes: a test there).
//!
//! What is signed (the keeper's only form for git):
//!
//!     "SSHSIG" ‖ string(namespace) ‖ string(reserved) ‖ string(hash algorithm) ‖ string(H(message))
//!
//! The signature git stores (armored, in a commit's `gpgsig` header or after a
//! tag's message):
//!
//!     "SSHSIG" ‖ uint32 1 ‖ string(public key) ‖ string(namespace) ‖ string(reserved)
//!       ‖ string(hash algorithm) ‖ string(signature)
//!
//! with `string` a uint32 big-endian length and the bytes, the public key
//! string("ssh-ed25519") ‖ string(32 bytes) and the signature
//! string("ssh-ed25519") ‖ string(64 bytes).

const std = @import("std");
const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
const Sha512 = std.crypto.hash.sha2.Sha512;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const magic = "SSHSIG";
pub const namespace = "git";
pub const begin = "-----BEGIN SSH SIGNATURE-----";
pub const end = "-----END SSH SIGNATURE-----";
const key_type = "ssh-ed25519";
/// ssh-keygen's line length for the armored signature (SSHSIG_LINE_LEN).
const line_len = 70;

fn putString(out: *std.ArrayList(u8), gpa: Allocator, s: []const u8) !void {
    var len: [4]u8 = undefined;
    std.mem.writeInt(u32, &len, @intCast(s.len), .big);
    try out.appendSlice(gpa, &len);
    try out.appendSlice(gpa, s);
}

/// The bytes an SSH signature signs for `hash` (sha512 of the message) in `ns`.
pub fn signedData(gpa: Allocator, ns: []const u8, hash: *const [64]u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(gpa, magic);
    try putString(&out, gpa, ns);
    try putString(&out, gpa, "");
    try putString(&out, gpa, "sha512");
    try putString(&out, gpa, hash);
    return out.items;
}

/// sha512 of `message`: what git's signer sends the keeper.
pub fn hashOf(message: []const u8) [64]u8 {
    var h: [64]u8 = undefined;
    Sha512.hash(message, &h, .{});
    return h;
}

fn keyBlob(gpa: Allocator, pk: *const [32]u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    try putString(&out, gpa, key_type);
    try putString(&out, gpa, pk);
    return out.items;
}

/// "ssh-ed25519 <base64>": the public key as git's `user.signingkey` takes it (after "key::")
/// and as an allowed-signers file lists it.
pub fn publicKeyLine(gpa: Allocator, pk: *const [32]u8) ![]u8 {
    const blob = try keyBlob(gpa, pk);
    const enc = std.base64.standard.Encoder;
    const b64 = try gpa.alloc(u8, enc.calcSize(blob.len));
    _ = enc.encode(b64, blob);
    return std.fmt.allocPrint(gpa, "{s} {s}", .{ key_type, b64 });
}

/// The public key in an "ssh-ed25519 <base64> [comment]" line (a key file git
/// passes with -f), or null for any other key.
pub fn parsePublicKeyLine(gpa: Allocator, line: []const u8) ?[32]u8 {
    var it = std.mem.tokenizeAny(u8, line, " \t\r\n");
    const kind = it.next() orelse return null;
    if (!std.mem.eql(u8, kind, key_type)) return null;
    const b64 = it.next() orelse return null;
    const dec = std.base64.standard.Decoder;
    const n = dec.calcSizeForSlice(b64) catch return null;
    const blob = gpa.alloc(u8, n) catch return null;
    dec.decode(blob, b64) catch return null;
    var r: Reader = .{ .b = blob };
    const t = r.string() orelse return null;
    const k = r.string() orelse return null;
    if (!std.mem.eql(u8, t, key_type) or k.len != 32 or r.b.len != 0) return null;
    return k[0..32].*;
}

/// The armored signature git reads from `<file>.sig`, for `sig` by `pk` over
/// signedData(namespace, H(message)).
pub fn armor(gpa: Allocator, pk: *const [32]u8, sig: *const [64]u8) ![]u8 {
    var blob: std.ArrayList(u8) = .empty;
    try blob.appendSlice(gpa, magic);
    try blob.appendSlice(gpa, &.{ 0, 0, 0, 1 });
    try putString(&blob, gpa, try keyBlob(gpa, pk));
    try putString(&blob, gpa, namespace);
    try putString(&blob, gpa, "");
    try putString(&blob, gpa, "sha512");
    var sig_blob: std.ArrayList(u8) = .empty;
    try putString(&sig_blob, gpa, key_type);
    try putString(&sig_blob, gpa, sig);
    try putString(&blob, gpa, sig_blob.items);
    const enc = std.base64.standard.Encoder;
    const b64 = try gpa.alloc(u8, enc.calcSize(blob.items.len));
    _ = enc.encode(b64, blob.items);
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(gpa, begin ++ "\n");
    var i: usize = 0;
    while (i < b64.len) : (i += line_len) {
        try out.appendSlice(gpa, b64[i..@min(b64.len, i + line_len)]);
        try out.append(gpa, '\n');
    }
    try out.appendSlice(gpa, end ++ "\n");
    return out.items;
}

const Reader = struct {
    b: []const u8,
    fn string(r: *Reader) ?[]const u8 {
        if (r.b.len < 4) return null;
        const n = std.mem.readInt(u32, r.b[0..4], .big);
        if (n > r.b.len - 4) return null;
        const s = r.b[4..][0..n];
        r.b = r.b[4 + n ..];
        return s;
    }
};

pub const Error = error{ BadSignature, Unsupported, OutOfMemory };

/// An SSH signature's parts.
pub const Parsed = struct { key: [32]u8, namespace: []const u8, hash_alg: []const u8, sig: [64]u8 };

/// Reads an armored SSH signature (an ed25519 one; anything else is Unsupported).
pub fn parse(gpa: Allocator, armored: []const u8) Error!Parsed {
    const text = std.mem.trim(u8, armored, " \t\r\n");
    if (!std.mem.startsWith(u8, text, begin) or !std.mem.endsWith(u8, text, end)) return error.BadSignature;
    const body = text[begin.len .. text.len - end.len];
    var b64: std.ArrayList(u8) = .empty;
    for (body) |ch| if (!std.ascii.isWhitespace(ch)) try b64.append(gpa, ch);
    const dec = std.base64.standard.Decoder;
    const n = dec.calcSizeForSlice(b64.items) catch return error.BadSignature;
    const blob = try gpa.alloc(u8, n);
    dec.decode(blob, b64.items) catch return error.BadSignature;
    if (blob.len < 10 or !std.mem.eql(u8, blob[0..6], magic)) return error.BadSignature;
    if (std.mem.readInt(u32, blob[6..10], .big) != 1) return error.Unsupported;
    var r: Reader = .{ .b = blob[10..] };
    const kb = r.string() orelse return error.BadSignature;
    const ns = r.string() orelse return error.BadSignature;
    _ = r.string() orelse return error.BadSignature; // reserved
    const alg = r.string() orelse return error.BadSignature;
    const sb = r.string() orelse return error.BadSignature;
    if (r.b.len != 0) return error.BadSignature;
    var kr: Reader = .{ .b = kb };
    const kt = kr.string() orelse return error.BadSignature;
    if (!std.mem.eql(u8, kt, key_type)) return error.Unsupported;
    const k = kr.string() orelse return error.BadSignature;
    if (k.len != 32 or kr.b.len != 0) return error.BadSignature;
    var sr: Reader = .{ .b = sb };
    const st = sr.string() orelse return error.BadSignature;
    if (!std.mem.eql(u8, st, key_type)) return error.Unsupported;
    const s = sr.string() orelse return error.BadSignature;
    if (s.len != 64 or sr.b.len != 0) return error.BadSignature;
    return .{ .key = k[0..32].*, .namespace = ns, .hash_alg = alg, .sig = s[0..64].* };
}

/// The key that signed `message` in namespace "git", if `armored` is a good
/// signature of it; error.BadSignature if not (wrong namespace too).
pub fn verify(gpa: Allocator, armored: []const u8, message: []const u8) Error![32]u8 {
    const p = try parse(gpa, armored);
    if (!std.mem.eql(u8, p.namespace, namespace)) return error.BadSignature;
    var h512: [64]u8 = undefined;
    var h256: [32]u8 = undefined;
    const h: []const u8 = if (std.mem.eql(u8, p.hash_alg, "sha512")) blk: {
        Sha512.hash(message, &h512, .{});
        break :blk &h512;
    } else if (std.mem.eql(u8, p.hash_alg, "sha256")) blk: {
        Sha256.hash(message, &h256, .{});
        break :blk &h256;
    } else return error.Unsupported;
    var data: std.ArrayList(u8) = .empty;
    try data.appendSlice(gpa, magic);
    try putString(&data, gpa, p.namespace);
    try putString(&data, gpa, "");
    try putString(&data, gpa, p.hash_alg);
    try putString(&data, gpa, h);
    const pk = Ed25519.PublicKey.fromBytes(p.key) catch return error.BadSignature;
    Ed25519.Signature.fromBytes(p.sig).verify(data.items, pk) catch return error.BadSignature;
    return p.key;
}

/// A signed git object's signature and what it signs.
pub const Signed = struct { payload: []const u8, signature: []const u8 };

/// A commit's SSH signature (`gpgsig`, or `gpgsig-sha256` in a SHA-256
/// repository) and the commit without its signature headers (every header
/// starting with "gpgsig", as git leaves out), as git checks it; null when it
/// has no SSH signature.
pub fn commitSigned(gpa: Allocator, raw: []const u8, sha256: bool) !?Signed {
    const head_end = std.mem.indexOf(u8, raw, "\n\n") orelse raw.len;
    const want = if (sha256) "gpgsig-sha256 " else "gpgsig ";
    var payload: std.ArrayList(u8) = .empty;
    var sig: std.ArrayList(u8) = .empty;
    var found = false;
    var pos: usize = 0;
    var in_sig: enum { none, mine, other } = .none;
    while (pos < head_end) {
        const nl = std.mem.indexOfScalarPos(u8, raw, pos, '\n') orelse head_end;
        const line = raw[pos..@min(nl, head_end)];
        const next = @min(nl + 1, raw.len);
        if (line.len > 0 and line[0] == ' ' and in_sig != .none) {
            if (in_sig == .mine) {
                try sig.appendSlice(gpa, line[1..]);
                try sig.append(gpa, '\n');
            }
        } else if (std.mem.startsWith(u8, line, want)) {
            in_sig = .mine;
            found = true;
            try sig.appendSlice(gpa, line[want.len..]);
            try sig.append(gpa, '\n');
        } else if (std.mem.startsWith(u8, line, "gpgsig")) {
            // HV-177: git leaves out every header starting with "gpgsig" (and its
            // continuation lines), not only the two it signs with: commit.c's
            // parse_buffer_signed_by_header
            in_sig = .other;
        } else {
            in_sig = .none;
            try payload.appendSlice(gpa, raw[pos..next]);
        }
        pos = next;
    }
    if (!found) return null;
    try payload.appendSlice(gpa, raw[@min(pos, raw.len)..]);
    if (std.mem.indexOf(u8, sig.items, begin) == null) return null; // a PGP or X.509 signature
    return .{ .payload = payload.items, .signature = sig.items };
}

/// A signed tag's SSH signature (after its message) and the tag up to it.
pub fn tagSigned(raw: []const u8) ?Signed {
    const at = std.mem.lastIndexOf(u8, raw, begin) orelse return null;
    if (at != 0 and raw[at - 1] != '\n') return null;
    return .{ .payload = raw[0..at], .signature = raw[at..] };
}

// ---- tests ----------------------------------------------------------------------------

const testing = std.testing;

/// Made with OpenSSH 10.5 (`ssh-keygen -t ed25519`, then `ssh-keygen -Y sign -n git -f key msg`)
/// over "hello hive\n": the format is git's and ssh-keygen's, not only ours.
const vector_pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOe0hMPlSWkGFXm8Dfc0VG77DhQ9e7ds3+E0hcw/Ba48";
const vector_msg = "hello hive\n";
const vector_sig =
    \\-----BEGIN SSH SIGNATURE-----
    \\U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAg57SEw+VJaQYVebwN9zRUbvsOFD
    \\17t2zf4TSFzD8FrjwAAAADZ2l0AAAAAAAAAAZzaGE1MTIAAABTAAAAC3NzaC1lZDI1NTE5
    \\AAAAQDRwd4lbExEoYmC/OobHerJmlk1tYY0XyBn2x420A/9hWi9cxyHBujEOJs65IyzNEK
    \\rX37z2B5L1AttEPDCP0gM=
    \\-----END SSH SIGNATURE-----
    \\
;

test "an ssh-keygen signature verifies; a changed message or namespace doesn't" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const pk = parsePublicKeyLine(a, vector_pub).?;
    const got = try verify(a, vector_sig, vector_msg);
    try testing.expectEqualSlices(u8, &pk, &got);
    try testing.expectError(error.BadSignature, verify(a, vector_sig, "hello hive!\n"));
    try testing.expectEqualStrings(vector_pub, try publicKeyLine(a, &pk));
    try testing.expectEqual(@as(?[32]u8, null), parsePublicKeyLine(a, "ssh-rsa AAAAB3NzaC1yc2E= x"));
}

test "what we sign and armor is what ssh-keygen would check" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(9));
    const pk = kp.public_key.toBytes();
    const msg = "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor A <a@x> 1 +0000\ncommitter A <a@x> 1 +0000\n\nm\n";
    const h = hashOf(msg);
    const sig = (try kp.sign(try signedData(a, namespace, &h), null)).toBytes();
    const armored = try armor(a, &pk, &sig);
    try testing.expect(std.mem.startsWith(u8, armored, begin ++ "\nU1NIU0lH"));
    try testing.expectEqualSlices(u8, &pk, &(try verify(a, armored, msg)));
    try testing.expectError(error.BadSignature, verify(a, armored, msg[1..]));
    // another namespace's signature isn't git's
    const other = (try kp.sign(try signedData(a, "file", &h), null)).toBytes();
    try testing.expectError(error.BadSignature, verify(a, try armor(a, &pk, &other), msg));
    // lines of 70, as ssh-keygen writes them
    var lines = std.mem.splitScalar(u8, armored, '\n');
    _ = lines.next();
    try testing.expectEqual(@as(usize, 70), lines.next().?.len);
}

test "a commit's signature headers come out; the rest is what was signed" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const raw = "tree t\nparent p\nauthor A <a@x> 1 +0000\ncommitter A <a@x> 1 +0000\ngpgsig -----BEGIN SSH SIGNATURE-----\n U1NI\n -----END SSH SIGNATURE-----\nmergetag object o\n type commit\n\nmessage\n\nmore\n";
    const s = (try commitSigned(a, raw, false)).?;
    try testing.expectEqualStrings("tree t\nparent p\nauthor A <a@x> 1 +0000\ncommitter A <a@x> 1 +0000\nmergetag object o\n type commit\n\nmessage\n\nmore\n", s.payload);
    try testing.expectEqualStrings("-----BEGIN SSH SIGNATURE-----\nU1NI\n-----END SSH SIGNATURE-----\n", s.signature);
    try testing.expectEqual(@as(?Signed, null), try commitSigned(a, "tree t\n\nm\n", false));
    try testing.expectEqual(@as(?Signed, null), try commitSigned(a, "tree t\ngpgsig -----BEGIN PGP SIGNATURE-----\n x\n -----END PGP SIGNATURE-----\n\nm\n", false));
    // a SHA-256 repository's header
    try testing.expect((try commitSigned(a, "tree t\ngpgsig-sha256 -----BEGIN SSH SIGNATURE-----\n x\n -----END SSH SIGNATURE-----\n\nm\n", true)) != null);
    const tag = "object o\ntype commit\ntag v1\ntagger A <a@x> 1 +0000\n\nv1\n-----BEGIN SSH SIGNATURE-----\nU1NI\n-----END SSH SIGNATURE-----\n";
    const t = tagSigned(tag).?;
    try testing.expectEqualStrings("object o\ntype commit\ntag v1\ntagger A <a@x> 1 +0000\n\nv1\n", t.payload);
}

test "a commit git signed with ssh-keygen (git commit -S, gpg.format ssh) verifies" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const raw =
        "tree c49897f29f9819a0ab6850d7e22443508a1a29d5\n" ++
        "author Bee <bee@example.invalid> 1700000000 -0800\n" ++
        "committer Bee <bee@example.invalid> 1700000000 -0800\n" ++
        "gpgsig -----BEGIN SSH SIGNATURE-----\n" ++
        " U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAg57SEw+VJaQYVebwN9zRUbvsOFD\n" ++
        " 17t2zf4TSFzD8FrjwAAAADZ2l0AAAAAAAAAAZzaGE1MTIAAABTAAAAC3NzaC1lZDI1NTE5\n" ++
        " AAAAQGWf0IsKpI0CCH43fLB3TglkWUoRk5F1zF02J1IPGU6HHp4OPaSt0weBBAJLtWbcpj\n" ++
        " Icyao0SVUm1OVk5pncpws=\n" ++
        " -----END SSH SIGNATURE-----\n" ++
        "\n" ++
        "signed commit\n";
    const s = (try commitSigned(a, raw, false)).?;
    try testing.expectEqual(@as(usize, 164), s.payload.len);
    const key = try verify(a, s.signature, s.payload);
    try testing.expectEqualSlices(u8, &parsePublicKeyLine(a, vector_pub).?, &key);
    // one byte of the message changed: not this signature's
    const changed = try a.dupe(u8, raw);
    changed[changed.len - 2] = 'T';
    try testing.expectError(error.BadSignature, verify(a, s.signature, (try commitSigned(a, changed, false)).?.payload));
    // HV-177: headers starting with "gpgsig" that aren't the signature (gpgsigfoo, the other
    // hash's gpgsig-sha256), continuation lines and all, are left out as git does: still good
    const extra_at = std.mem.indexOf(u8, raw, "gpgsig ").?;
    const extra = try std.mem.concat(a, u8, &.{ raw[0..extra_at], "gpgsigfoo x\n y\ngpgsig-sha256 -----BEGIN SSH SIGNATURE-----\n z\n -----END SSH SIGNATURE-----\n", raw[extra_at..] });
    const se = (try commitSigned(a, extra, false)).?;
    try testing.expectEqualStrings(s.payload, se.payload);
    try testing.expectEqualStrings(s.signature, se.signature);
    try testing.expectEqualSlices(u8, &key, &(try verify(a, se.signature, se.payload)));
    // …and after the signature too
    const end_at = std.mem.indexOf(u8, raw, "\n\n").? + 1;
    const after = try std.mem.concat(a, u8, &.{ raw[0..end_at], "gpgsigfoo x\n", raw[end_at..] });
    try testing.expectEqualSlices(u8, &key, &(try verify(a, (try commitSigned(a, after, false)).?.signature, (try commitSigned(a, after, false)).?.payload)));
    // a header that only looks alike ("gpgsi") is kept, so a change to it is a change
    try testing.expect(std.mem.indexOf(u8, (try commitSigned(a, try std.mem.concat(a, u8, &.{ raw[0..end_at], "gpgsi x\n", raw[end_at..] }), false)).?.payload, "gpgsi x") != null);
}
