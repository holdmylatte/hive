//! Arithmetic mod 2^255 - 19 with the API of Zig 0.17's
//! std.crypto.ecc.Edwards25519.Fe, on fiat-crypto's 32-bit code (BH-06).
//!
//! Why: std's Fe multiplies 51-bit limbs into u128, which wasm32 does in
//! software; signature checks in the hive contract run about 15x slower than
//! natively. fiat-crypto's 32-bit code (curve25519_32.zig, generated and
//! proven correct by https://github.com/mit-plv/fiat-crypto, commit 1e721c6,
//! MIT) uses ten 25.5-bit limbs and u64 products, which wasm32 has.
//!
//! fiat's proofs hold for inputs within its bounds, so every Fe here is kept
//! *tight* (fiat's carried form): operations that give a *loose* result (add,
//! sub, opp) are carried right away. `relax` (loose from tight) is the
//! identity on the bits, so tight values feed carryMul/carrySquare directly.
//!
//! The functions after "Copied from std" are std's, verbatim: they only call
//! the ones above. Constants come from std's own, through bytes, at compile time.

const std = @import("std");
const fiat = @import("curve25519_32.zig");

const NonCanonicalError = std.crypto.errors.NonCanonicalError;
const NotSquareError = std.crypto.errors.NotSquareError;
const StdFe = std.crypto.ecc.Edwards25519.Fe;

pub const Fe = struct {
    /// fiat's TightFieldElement.
    limbs: fiat.TightFieldElement,

    /// std's element with the same value.
    pub fn fromStd(comptime x: StdFe) Fe {
        return comptime fromBytes(x.toBytes());
    }

    pub const zero = fromInt(0);
    pub const one = fromInt(1);
    pub const sqrtm1 = fromStd(StdFe.sqrtm1);
    pub const curve25519BasePoint = fromInt(9);
    pub const edwards25519d = fromStd(StdFe.edwards25519d);
    pub const edwards25519d2 = fromStd(StdFe.edwards25519d2);
    pub const edwards25519sqrtamd = fromStd(StdFe.edwards25519sqrtamd);
    pub const edwards25519eonemsqd = fromStd(StdFe.edwards25519eonemsqd);
    pub const edwards25519sqdmone = fromStd(StdFe.edwards25519sqdmone);
    pub const edwards25519sqrtadm1 = fromStd(StdFe.edwards25519sqrtadm1);
    pub const edwards25519a_32: u32 = StdFe.edwards25519a_32;
    pub const edwards25519a = fromInt(edwards25519a_32);
    pub const edwards25519sqrtam2 = fromStd(StdFe.edwards25519sqrtam2);

    fn fromInt(comptime n: u32) Fe {
        return comptime blk: {
            var s: [32]u8 = @splat(0);
            std.mem.writeInt(u32, s[0..4], n, .little);
            break :blk fromBytes(s);
        };
    }

    /// Unpack a field element (the top bit is ignored, as in std).
    pub fn fromBytes(s: [32]u8) Fe {
        var b = s;
        b[31] &= 0x7f; // fiat's fromBytes takes values below 2^255
        var fe: Fe = undefined;
        fiat.fromBytes(&fe.limbs, b);
        return fe;
    }

    /// Pack a field element: canonical (fully reduced), as in std.
    pub fn toBytes(fe: Fe) [32]u8 {
        var s: [32]u8 = undefined;
        fiat.toBytes(&s, fe.limbs);
        return s;
    }

    pub fn isZero(fe: Fe) bool {
        const s = fe.toBytes();
        var acc: u8 = 0;
        for (s) |b| acc |= b;
        return acc == 0;
    }

    pub fn equivalent(a: Fe, b: Fe) bool {
        return a.sub(b).isZero();
    }

    fn carried(loose: fiat.LooseFieldElement) Fe {
        var fe: Fe = undefined;
        fiat.carry(&fe.limbs, loose);
        return fe;
    }

    pub fn add(a: Fe, b: Fe) Fe {
        var loose: fiat.LooseFieldElement = undefined;
        fiat.add(&loose, a.limbs, b.limbs);
        return carried(loose);
    }

    pub fn sub(a: Fe, b: Fe) Fe {
        var loose: fiat.LooseFieldElement = undefined;
        fiat.sub(&loose, a.limbs, b.limbs);
        return carried(loose);
    }

    pub fn neg(a: Fe) Fe {
        var loose: fiat.LooseFieldElement = undefined;
        fiat.opp(&loose, a.limbs);
        return carried(loose);
    }

    pub fn mul(a: Fe, b: Fe) Fe {
        var la: fiat.LooseFieldElement = undefined;
        var lb: fiat.LooseFieldElement = undefined;
        fiat.relax(&la, a.limbs);
        fiat.relax(&lb, b.limbs);
        var fe: Fe = undefined;
        fiat.carryMul(&fe.limbs, la, lb);
        return fe;
    }

    pub fn sq(a: Fe) Fe {
        var la: fiat.LooseFieldElement = undefined;
        fiat.relax(&la, a.limbs);
        var fe: Fe = undefined;
        fiat.carrySquare(&fe.limbs, la);
        return fe;
    }

    /// 2 * a^2
    pub fn sq2(a: Fe) Fe {
        const s = a.sq();
        return s.add(s);
    }

    /// a * n, for a small n (std uses it only with edwards25519a_32).
    pub fn mul32(a: Fe, comptime n: u32) Fe {
        return a.mul(comptime fromInt(n));
    }

    /// Conditionally replace `fe` with `a` if `c` is 1 (constant time).
    pub fn cMov(fe: *Fe, a: Fe, c: u64) void {
        fiat.selectznz(&fe.limbs, @intCast(c), fe.limbs, a.limbs);
    }

    /// Conditionally swap two pairs of field elements if `c` is 1.
    pub fn cSwap2(a0: *Fe, b0: *Fe, a1: *Fe, b1: *Fe, c: u64) void {
        const x0 = a0.*;
        const y0 = b0.*;
        const x1 = a1.*;
        const y1 = b1.*;
        a0.cMov(y0, c);
        b0.cMov(x0, c);
        a1.cMov(y1, c);
        b1.cMov(x1, c);
    }

    /// A 64-byte big-endian string mod p (std's hash-to-field; not on the
    /// verification path). Written with the operations above: s = hi * 2^256 + lo.
    pub fn fromBytes64(s: [64]u8) Fe {
        var lo: [32]u8 = undefined;
        var hi: [32]u8 = undefined;
        for (0..32) |i| {
            lo[i] = s[63 - i];
            hi[i] = s[31 - i];
        }
        // fromBytes drops bit 255; 2^255 = 19 and 2^256 = 38 (mod p)
        const lo_fe = fromBytes(lo).add(fromInt(19).mul(fromSmall(lo[31] >> 7)));
        const hi_fe = fromBytes(hi).add(fromInt(19).mul(fromSmall(hi[31] >> 7)));
        return lo_fe.add(hi_fe.mul(fromInt(38)));
    }

    fn fromSmall(n: u8) Fe {
        var s: [32]u8 = @splat(0);
        s[0] = n;
        return fromBytes(s);
    }

    // ---- Copied from std (lib/std/crypto/25519/field.zig, Zig 0.17.0) ----

    /// Reject non-canonical encodings of an element, possibly ignoring the top bit
    pub fn rejectNonCanonical(s: [32]u8, comptime ignore_extra_bit: bool) NonCanonicalError!void {
        var c: u16 = (s[31] & 0x7f) ^ 0x7f;
        comptime var i = 30;
        inline while (i > 0) : (i -= 1) {
            c |= s[i] ^ 0xff;
        }
        c = (c -% 1) >> 8;
        const d = (@as(u16, 0xed - 1) -% @as(u16, s[0])) >> 8;
        const x = if (ignore_extra_bit) 0 else s[31] >> 7;
        if ((((c & d) | x) & 1) != 0) {
            return error.NonCanonical;
        }
    }

    /// Return true if a field element is negative
    pub fn isNegative(a: Fe) bool {
        return (a.toBytes()[0] & 1) != 0;
    }

    /// Square a field element `n` times
    fn sqn(a: Fe, n: usize) Fe {
        var i: usize = 0;
        var fe = a;
        while (i < n) : (i += 1) {
            fe = fe.sq();
        }
        return fe;
    }

    /// Return the inverse of a field element, or 0 if a=0.
    pub fn invert(a: Fe) Fe {
        var t0 = a.sq();
        var t1 = t0.sqn(2).mul(a);
        t0 = t0.mul(t1);
        t1 = t1.mul(t0.sq());
        t1 = t1.mul(t1.sqn(5));
        var t2 = t1.sqn(10).mul(t1);
        t2 = t2.mul(t2.sqn(20)).sqn(10);
        t1 = t1.mul(t2);
        t2 = t1.sqn(50).mul(t1);
        return t1.mul(t2.mul(t2.sqn(100)).sqn(50)).sqn(5).mul(t0);
    }

    /// Return a^((p-5)/8) = a^(2^252-3)
    /// Used to compute square roots since we have p=5 (mod 8); see Cohen and Frey.
    pub fn pow2523(a: Fe) Fe {
        var t0 = a.mul(a.sq());
        var t1 = t0.mul(t0.sqn(2)).sq().mul(a);
        t0 = t1.sqn(5).mul(t1);
        var t2 = t0.sqn(5).mul(t1);
        t1 = t2.sqn(15).mul(t2);
        t2 = t1.sqn(30).mul(t1);
        t1 = t2.sqn(60).mul(t2);
        return t1.sqn(120).mul(t1).sqn(10).mul(t0).sqn(2).mul(a);
    }

    /// Return the absolute value of a field element
    pub fn abs(a: Fe) Fe {
        var r = a;
        r.cMov(a.neg(), @intFromBool(a.isNegative()));
        return r;
    }

    /// Return true if the field element is a square
    pub fn isSquare(a: Fe) bool {
        // Compute the Jacobi symbol x^((p-1)/2)
        const _11 = a.mul(a.sq());
        const _1111 = _11.mul(_11.sq().sq());
        const _11111111 = _1111.mul(_1111.sq().sq().sq().sq());
        const u = _11111111.sqn(2).mul(_11);
        const t = u.sqn(10).mul(u).sqn(10).mul(u);
        const t2 = t.sqn(30).mul(t);
        const t3 = t2.sqn(60).mul(t2);
        const t4 = t3.sqn(120).mul(t3).sqn(10).mul(u).sqn(3).mul(_11).sq();
        return @as(bool, @bitCast(@as(u1, @truncate(~(t4.toBytes()[1] & 1)))));
    }

    fn uncheckedSqrt(x2: Fe) Fe {
        var e = x2.pow2523();
        const p_root = e.mul(x2); // positive root
        const m_root = p_root.mul(Fe.sqrtm1); // negative root
        const m_root2 = m_root.sq();
        e = x2.sub(m_root2);
        var x = p_root;
        x.cMov(m_root, @intFromBool(e.isZero()));
        return x;
    }

    /// Compute the square root of `x2`, returning `error.NotSquare` if `x2` was not a square
    pub fn sqrt(x2: Fe) NotSquareError!Fe {
        const x2_copy = x2;
        const x = x2.uncheckedSqrt();
        const check = x.sq().sub(x2_copy);
        if (check.isZero()) {
            return x;
        }
        return error.NotSquare;
    }
};
