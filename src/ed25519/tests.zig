//! The 32-bit Ed25519 code (field.zig, edwards25519.zig, verify.zig) against
//! Zig std's, which it must match exactly: same field values, same points,
//! same accept/reject (and the same error) for every signature.

const std = @import("std");
const testing = std.testing;
const Fe = @import("field.zig").Fe;
const Curve = @import("edwards25519.zig").Edwards25519;
const verify = @import("verify.zig");
const vectors = @import("vectors.zig");

const StdFe = std.crypto.ecc.Edwards25519.Fe;
const StdCurve = std.crypto.ecc.Edwards25519;
const Ed25519 = std.crypto.sign.Ed25519;

/// p = 2^255 - 19, little-endian
const p_bytes: [32]u8 = .{0xed} ++ @as([30]u8, @splat(0xff)) ++ .{0x7f};

/// Byte strings around the edges: 0, 1, p - 1, p, p + 1, 2^255 - 1, all ones, ...
fn edgeInputs() [12][32]u8 {
    var out: [12][32]u8 = undefined;
    out[0] = @splat(0);
    out[1] = @splat(0);
    out[1][0] = 1;
    out[2] = p_bytes;
    out[2][0] -= 1;
    out[3] = p_bytes;
    out[4] = p_bytes;
    out[4][0] += 1;
    out[5] = p_bytes;
    out[5][0] = 0xff; // 2^255 - 1
    out[6] = @splat(0xff); // top bit set too
    out[7] = @splat(0);
    out[7][31] = 0x80; // only the top bit
    out[8] = @splat(0x55);
    out[9] = @splat(0xaa);
    out[10] = p_bytes;
    out[10][0] += 18; // 2^255 - 1 again, another way
    out[11] = @splat(0);
    out[11][0] = 19;
    return out;
}

fn expectSame(ours: Fe, theirs: StdFe) !void {
    try testing.expectEqual(theirs.toBytes(), ours.toBytes());
}

fn checkPair(a: [32]u8, b: [32]u8) !void {
    const x = Fe.fromBytes(a);
    const y = Fe.fromBytes(b);
    const sx = StdFe.fromBytes(a);
    const sy = StdFe.fromBytes(b);
    try expectSame(x, sx);
    try expectSame(x.add(y), sx.add(sy));
    try expectSame(x.sub(y), sx.sub(sy));
    try expectSame(x.neg(), sx.neg());
    try expectSame(x.mul(y), sx.mul(sy));
    try expectSame(x.sq(), sx.sq());
    try expectSame(x.sq2(), sx.sq2());
    try expectSame(x.mul32(StdFe.edwards25519a_32), sx.mul32(StdFe.edwards25519a_32));
    try expectSame(x.invert(), sx.invert());
    try expectSame(x.pow2523(), sx.pow2523());
    try expectSame(x.abs(), sx.abs());
    try testing.expectEqual(sx.isZero(), x.isZero());
    try testing.expectEqual(sx.isNegative(), x.isNegative());
    try testing.expectEqual(sx.isSquare(), x.isSquare());
    try testing.expectEqual(sx.equivalent(sy), x.equivalent(y));
    if (sx.sqrt()) |r| try expectSame(try x.sqrt(), r) else |_| try testing.expectError(error.NotSquare, x.sqrt());
    const sc = StdFe.rejectNonCanonical(a, false);
    if (sc) |_| try Fe.rejectNonCanonical(a, false) else |_| try testing.expectError(error.NonCanonical, Fe.rejectNonCanonical(a, false));

    var m = x;
    var sm = sx;
    m.cMov(y, 1);
    sm.cMov(sy, 1);
    try expectSame(m, sm);
    m.cMov(x, 0);
    sm.cMov(sx, 0);
    try expectSame(m, sm);
}

test "field: every operation matches std on edge and random inputs" {
    const edges = edgeInputs();
    for (edges) |a| for (edges) |b| try checkPair(a, b);

    var prng: std.Random.DefaultPrng = .init(0x25519);
    const rand = prng.random();
    for (0..2000) |_| {
        var a: [32]u8 = undefined;
        var b: [32]u8 = undefined;
        rand.bytes(&a);
        rand.bytes(&b);
        try checkPair(a, b);
        // near p: random low bytes, the rest p's
        var c = p_bytes;
        c[0] = rand.int(u8);
        c[1] = rand.int(u8);
        try checkPair(c, a);
    }
}

test "field: long random chains of operations match std" {
    // Exercises results of results (carries from every state), not only fresh inputs.
    var prng: std.Random.DefaultPrng = .init(0xc4a1);
    const rand = prng.random();
    for (0..50) |_| {
        var seed: [32]u8 = undefined;
        rand.bytes(&seed);
        var x = Fe.fromBytes(seed);
        var sx = StdFe.fromBytes(seed);
        const k = Fe.fromBytes(edgeInputs()[rand.uintLessThan(usize, 12)]);
        const sk = StdFe.fromBytes(k.toBytes());
        for (0..2000) |_| {
            switch (rand.uintLessThan(u8, 7)) {
                0 => {
                    x = x.add(x);
                    sx = sx.add(sx);
                },
                1 => {
                    x = x.sub(k);
                    sx = sx.sub(sk);
                },
                2 => {
                    x = x.neg();
                    sx = sx.neg();
                },
                3 => {
                    x = x.mul(k.add(x));
                    sx = sx.mul(sk.add(sx));
                },
                4 => {
                    x = x.sq();
                    sx = sx.sq();
                },
                5 => {
                    x = x.add(k).add(x).sub(k); // chained adds, carried each time
                    sx = sx.add(sk).add(sx).sub(sk);
                },
                else => {
                    x = x.sq2().mul32(121666);
                    sx = sx.sq2().mul32(121666);
                },
            }
            // std's add doesn't carry and its callers keep within its bounds; this
            // chain doesn't, so bring the reference back to canonical each step
            sx = StdFe.fromBytes(sx.toBytes());
            if (x.isZero()) { // restart from something non-trivial
                x = Fe.fromBytes(seed);
                sx = StdFe.fromBytes(seed);
            }
            try expectSame(x, sx);
        }
    }
}

test "field: constants and fromBytes64 match std" {
    inline for (.{ "zero", "one", "sqrtm1", "curve25519BasePoint", "edwards25519d", "edwards25519d2", "edwards25519sqrtamd", "edwards25519eonemsqd", "edwards25519sqdmone", "edwards25519sqrtadm1", "edwards25519a", "edwards25519sqrtam2" }) |name|
        try expectSame(@field(Fe, name), @field(StdFe, name));

    var prng: std.Random.DefaultPrng = .init(0x64);
    const rand = prng.random();
    for (0..2000) |i| {
        var s: [64]u8 = undefined;
        rand.bytes(&s);
        if (i < 4) s = @splat(@as(u8, 0xff) >> @intCast(i));
        try expectSame(Fe.fromBytes64(s), StdFe.fromBytes64(s));
    }
}

fn samePoint(ours: anyerror!Curve, theirs: anyerror!StdCurve) !void {
    if (theirs) |t| {
        const o = try ours;
        try testing.expectEqual(t.toBytes(), o.toBytes());
    } else |err| try testing.expectError(err, ours);
}

test "points: decoding, encoding and scalar multiplication match std" {
    var prng: std.Random.DefaultPrng = .init(0xed);
    const rand = prng.random();
    try testing.expectEqual(StdCurve.basePoint.toBytes(), Curve.basePoint.toBytes());
    for (vectors.small_order_points ++ edgeInputs()) |s| {
        try samePoint(Curve.fromBytes(s), StdCurve.fromBytes(s));
        const sp = StdCurve.fromBytes(s) catch continue;
        const op = try Curve.fromBytes(s);
        try testing.expectEqual(if (sp.rejectIdentity()) true else |_| false, if (op.rejectIdentity()) true else |_| false);
        try samePoint(op.clearCofactor(), sp.clearCofactor());
    }
    for (0..300) |_| {
        var s: [32]u8 = undefined;
        rand.bytes(&s);
        try samePoint(Curve.fromBytes(s), StdCurve.fromBytes(s));
        var k: [32]u8 = undefined;
        rand.bytes(&k);
        k[31] &= 0x0f;
        try samePoint(Curve.basePoint.mul(k), StdCurve.basePoint.mul(k));
        const p = Curve.fromBytes(s) catch continue;
        const sp = try StdCurve.fromBytes(s);
        try samePoint(p.mulPublic(k), sp.mulPublic(k));
        try samePoint(p.add(Curve.basePoint), sp.add(StdCurve.basePoint));
        try samePoint(p.dbl(), sp.dbl());
    }
}

/// std's answer for one signature: null if valid, else the error.
fn stdVerify(sig: [64]u8, pk: [32]u8, msg: []const u8) ?anyerror {
    const key = Ed25519.PublicKey.fromBytes(pk) catch |err| return err;
    var v = Ed25519.Signature.fromBytes(sig).verifier(key) catch |err| return err;
    v.update(msg);
    v.verifyStrict() catch |err| return err;
    return null;
}

fn ourVerify(sig: [64]u8, pk: [32]u8, msg: []const u8) ?anyerror {
    verify.verifyStrict(sig, pk, &.{msg}) catch |err| return err;
    return null;
}

fn expectSameVerdict(sig: [64]u8, pk: [32]u8, msg: []const u8) !void {
    try testing.expectEqual(stdVerify(sig, pk, msg), ourVerify(sig, pk, msg));
}

test "signatures: same verdict as std, valid and tampered" {
    var prng: std.Random.DefaultPrng = .init(0x516);
    const rand = prng.random();
    var msg_buf: [200]u8 = undefined;
    var accepted: usize = 0;
    for (0..300) |i| {
        var seed: [32]u8 = undefined;
        rand.bytes(&seed);
        const kp = try Ed25519.KeyPair.generateDeterministic(seed);
        const msg = msg_buf[0..rand.uintLessThan(usize, msg_buf.len)];
        rand.bytes(msg);
        var sig = (try kp.sign(msg, null)).toBytes();
        var pk = kp.public_key.toBytes();
        try testing.expectEqual(@as(?anyerror, null), ourVerify(sig, pk, msg));
        accepted += 1;

        // the message in parts
        const cut = rand.uintAtMost(usize, msg.len);
        try verify.verifyStrict(sig, pk, &.{ msg[0..cut], msg[cut..] });

        // one flipped bit: in the signature, the key or the message
        switch (i % 3) {
            0 => sig[rand.uintLessThan(usize, 64)] ^= @as(u8, 1) << rand.int(u3),
            1 => pk[rand.uintLessThan(usize, 32)] ^= @as(u8, 1) << rand.int(u3),
            else => if (msg.len > 0) {
                msg[rand.uintLessThan(usize, msg.len)] ^= 1;
            },
        }
        try expectSameVerdict(sig, pk, msg);

        // s + L: the same signature with a non-canonical s
        var big = (try kp.sign(msg, null)).toBytes();
        addL(big[32..64]);
        try expectSameVerdict(big, kp.public_key.toBytes(), msg);
        try testing.expect(ourVerify(big, kp.public_key.toBytes(), msg) != null);
    }
    try testing.expectEqual(@as(usize, 300), accepted);
}

/// s += L (the group order), little-endian, mod 2^256
fn addL(s: *[32]u8) void {
    const l: [32]u8 = .{ 0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14 } ++ @as([15]u8, @splat(0)) ++ .{0x10};
    var carry: u16 = 0;
    for (s, l) |*a, b| {
        const sum = @as(u16, a.*) + b + carry;
        a.* = @truncate(sum);
        carry = sum >> 8;
    }
}

test "signatures: same verdict as std on small-order and non-canonical keys and R" {
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(7));
    const msg = "beehive";
    const good = (try kp.sign(msg, null)).toBytes();
    for (vectors.small_order_points ++ edgeInputs()) |weird| {
        // as the key
        try expectSameVerdict(good, weird, msg);
        // as R
        var sig = good;
        sig[0..32].* = weird;
        try expectSameVerdict(sig, kp.public_key.toBytes(), msg);
        // as s
        sig = good;
        sig[32..64].* = weird;
        try expectSameVerdict(sig, kp.public_key.toBytes(), msg);
    }
}

test "signatures: published vectors (Wycheproof, speccheck) give std's verdict" {
    var valid: usize = 0;
    for (vectors.cases) |case| {
        const theirs = stdVerify(case.sig, case.pk, case.msg);
        const ours = ourVerify(case.sig, case.pk, case.msg);
        testing.expectEqual(theirs, ours) catch |err| {
            std.debug.print("vector {s}: std {?}, ours {?}\n", .{ case.name, theirs, ours });
            return err;
        };
        if (ours == null) valid += 1;
    }
    try testing.expect(valid > 0);
}
