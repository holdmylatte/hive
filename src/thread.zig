//! The buzz-thread contract: one issue or pull request of a hive, its
//! opening post, comments, edits and events, past the buzz's limit (HV-73;
//! DESIGN.md, "Issues past the buzz's limit").
//!
//! Parameters: buzz params (hive params ‖ difficulty ‖ series, buzz.zig) ‖
//! thread id (32 bytes: the opening post's id) ‖ part (1 byte). Cutting the
//! last 33 bytes off gives the buzz params, so the owner, the instance and its
//! difficulty.
//!
//! State: "hive-buzz-thread-v1\n" followed by record lines, each ending in
//! '\n', sorted bytewise, after `normalize`. The records are the buzz's,
//! byte for byte (src/buzzlines.zig):
//!
//!     post <author> <time> <kind> <thread> <target> <nonce> <text> <sig>
//!     hide <signer> <reason> <post ids> <sig>
//!     mods <version> <mods> <banned> <sig>
//!
//! post    by anyone, as in the buzz, with the params' thread: every post
//!         names it (`thread` = the id), except the opening post (`issue` or
//!         `pollen`, thread "-"), whose id must be the params' thread id, in
//!         part 0 only. Part 0 without an opening post is allowed: it
//!         continues a thread whose opening is in the old buzz. Its work hash
//!         is BLAKE3 of the message it is signed as, so a stamp counts only
//!         here.
//! hide    by the owner or a mod: post ids dropped for good, as the buzz's.
//! mods    the buzz's own record, signed by the owner for the buzz params
//!         ("hive-v1 buzz <buzz params hex>\n…"): the one record serves the
//!         buzz and every thread and index part of the instance.
//!
//! Records are signed for "hive-v1 buzz-thread <params hex>\n" followed by
//! the unsigned part (the keeper signs any contract type), so a post can't be
//! replayed in another thread or part. The keeper's buzz-only checks don't
//! reach this type, so the contract checks every size itself.
//!
//! normalize keeps what the buzz's does (buzz.zig), with a part's caps: at
//! most 256 posts per author (the owner and mods: no limit), the earliest by
//! (time, line), and refuses a state over 768 posts, 64 hides or 2 MiB (at
//! most 833 signatures). A full part is continued in part p + 1, which the
//! page reads whenever part p is full. Measured on slow cores (HV-73, `zig
//! build mkthreads`): see DESIGN.md.

const std = @import("std");
const freenet = @import("freenet");
const records = @import("records.zig");
const L = @import("buzzlines.zig");

const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
const Key = L.Key;
const Sig = L.Sig;
const Id = L.Id;
const sig_hex_len = L.sig_hex_len;

comptime {
    freenet.exportContract(@This());
}

pub const header = "hive-buzz-thread-v1";
pub const contract_type = "buzz-thread";

pub const max_posts = 768;
pub const max_hides = 64;
pub const max_author_posts = 256;
pub const max_state = 2 * 1024 * 1024;

pub const Kind = L.Kind;
pub const Post = L.Post;
pub const Hide = L.Hide;
pub const Mods = L.Mods;

pub const Body = union(enum) { post: Post, hide: Hide, mods: Mods };

pub const Record = struct {
    body: Body,
    sig: Sig,
    /// The whole line, without '\n'.
    line: []const u8,

    pub fn unsigned(r: Record) []const u8 {
        return r.line[0 .. r.line.len - 1 - sig_hex_len];
    }

    pub fn signer(r: Record, owner: Key) Key {
        return switch (r.body) {
            .post => |p| p.author,
            .hide => |h| h.signer,
            .mods => owner,
        };
    }

    /// A post's id: BLAKE3 of its unsigned part, as in the buzz.
    pub fn id(r: Record) Id {
        return L.recordId(r.unsigned());
    }
};

pub const postId = L.recordId;

// ---- parameters ------------------------------------------------------------------

pub const Params = struct {
    buzz: L.BuzzParams,
    /// The buzz params, as bytes: what a `mods` record is signed for.
    buzz_raw: []const u8,
    thread: Id,
    part: u8,
};

pub fn checkParams(params: []const u8) error{InvalidParams}!Params {
    if (params.len < 33) return error.InvalidParams;
    const buzz_raw = params[0 .. params.len - 33];
    return .{
        .buzz = try L.checkBuzzParams(buzz_raw),
        .buzz_raw = buzz_raw,
        .thread = params[params.len - 33 ..][0..32].*,
        .part = params[params.len - 1],
    };
}

pub fn threadParams(gpa: Allocator, buzz_params: []const u8, thread: Id, part: u8) ![]u8 {
    const p = try std.mem.concat(gpa, u8, &.{ buzz_params, &thread, &.{part} });
    _ = try checkParams(p);
    return p;
}

// ---- formatting and signing ----------------------------------------------------------

pub fn formatBody(gpa: Allocator, body: Body) Allocator.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    (switch (body) {
        .post => |p| L.writePost(&out.writer, p),
        .hide => |h| L.writeHide(&out.writer, h),
        .mods => |m| L.writeMods(&out.writer, m),
    }) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

/// What a record is signed as: a `mods` record as the buzz's, for the buzz
/// params; everything else for this contract's params.
pub fn signedMessage(gpa: Allocator, params: []const u8, body_kind: std.meta.Tag(Body), unsigned_part: []const u8) ![]u8 {
    if (body_kind == .mods) return L.signedMessage(gpa, L.buzz_type, (try checkParams(params)).buzz_raw, unsigned_part);
    return L.signedMessage(gpa, contract_type, params, unsigned_part);
}

/// Checks `body` and returns its signed line. A post must already carry
/// enough work for the params' difficulty (`stamp`).
pub fn sign(gpa: Allocator, key_pair: Ed25519.KeyPair, params: []const u8, body: Body) ![]u8 {
    try checkBody(body);
    const unsigned_part = try formatBody(gpa, body);
    const sig = try key_pair.sign(try signedMessage(gpa, params, body, unsigned_part), null);
    return std.fmt.allocPrint(gpa, "{s} {x}", .{ unsigned_part, &sig.toBytes() });
}

/// `post` with the first nonce (from 0) whose work hash in `params` has the
/// params' difficulty in zero bits.
pub fn stamp(gpa: Allocator, params: []const u8, post: Post) !Post {
    const difficulty = (try checkParams(params)).buzz.difficulty;
    var p = post;
    p.nonce = 0;
    while (true) : (p.nonce += 1) {
        const text = try formatBody(gpa, .{ .post = p });
        defer gpa.free(text);
        if (L.work(L.workId(contract_type, params, text)) >= difficulty) return p;
    }
}

pub const VerifyError = error{ BadSignature, NotEnoughWork, WrongThread, OutOfMemory };

/// The post's thread against the params, its work, and the signature.
pub fn verify(gpa: Allocator, params: Params, raw_params: []const u8, rec: Record) VerifyError!void {
    if (rec.body == .post) {
        const p = rec.body.post;
        if (p.kind.opens()) {
            if (params.part != 0 or !std.mem.eql(u8, &rec.id(), &params.thread)) return error.WrongThread;
        } else if (!std.mem.eql(u8, &p.thread.?, &params.thread)) return error.WrongThread;
        if (L.work(L.workId(contract_type, raw_params, rec.unsigned())) < params.buzz.difficulty) return error.NotEnoughWork;
    }
    if (rec.body == .mods)
        try L.verifySig(gpa, L.buzz_type, params.buzz_raw, rec.unsigned(), rec.sig, params.buzz.owner)
    else
        try L.verifySig(gpa, contract_type, raw_params, rec.unsigned(), rec.sig, rec.signer(params.buzz.owner));
}

// ---- parsing ---------------------------------------------------------------------------

pub const ParseError = L.ParseError;

pub fn parseLine(gpa: Allocator, line: []const u8) ParseError!Record {
    const s = try L.splitSigned(line);
    return .{ .body = try parseBody(gpa, s.unsigned), .sig = s.sig, .line = line };
}

/// The unsigned part of a line; only the canonical encoding parses.
pub fn parseBody(gpa: Allocator, text: []const u8) ParseError!Body {
    if (text.len > L.max_line) return error.InvalidRecord; // before any work; checkBody has the exact limits
    var it = std.mem.splitScalar(u8, text, ' ');
    const kind = it.next().?;
    const body: Body = if (std.mem.eql(u8, kind, "post"))
        .{ .post = try L.parsePost(&it) }
    else if (std.mem.eql(u8, kind, "hide"))
        .{ .hide = try L.parseHide(gpa, &it) }
    else if (std.mem.eql(u8, kind, "mods"))
        .{ .mods = try L.parseMods(gpa, &it) }
    else
        return error.InvalidRecord;
    if (it.next() != null) return error.InvalidRecord;

    checkBody(body) catch return error.InvalidRecord;
    const again = try formatBody(gpa, body);
    defer gpa.free(again);
    if (!std.mem.eql(u8, again, text)) return error.InvalidRecord;
    return body;
}

pub fn checkBody(body: Body) error{InvalidRecord}!void {
    switch (body) {
        .post => |p| try L.checkPost(p),
        .hide => |h| try L.checkHide(h),
        .mods => |m| try L.checkMods(m),
    }
}

// ---- the contract functions --------------------------------------------------------------

const empty_state = header ++ "\n";

pub fn validateState(c: *freenet.Contract, state: []const u8, _: freenet.RelatedContracts) !freenet.ValidateResult {
    const params = try paramsOf(c);
    if (state.len > max_state + 1024) return .invalid;
    const recs = parseState(c.allocator, state) catch return .invalid;
    for (recs) |r| verify(c.allocator, params, c.parameters, r) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .invalid,
    };
    const normalized = normalize(c.allocator, params.buzz.owner, recs) catch |err| switch (err) {
        error.ThreadFull => return .invalid,
        else => |e| return e,
    };
    const canonical = try serialize(c.allocator, normalized);
    return if (std.mem.eql(u8, canonical, state)) .valid else .invalid;
}

pub fn updateState(c: *freenet.Contract, state: []const u8, updates: *freenet.Updates) !freenet.UpdateResult {
    const params = try paramsOf(c);
    const gpa = c.allocator;

    var all: std.ArrayList(Record) = .empty;
    try all.appendSlice(gpa, try parseState(gpa, if (state.len == 0) empty_state else state));
    var known: std.StringHashMapUnmanaged(void) = .empty;
    for (all.items) |r| try known.put(gpa, r.line, {});

    while (try updates.next()) |u| {
        const incoming = switch (u) {
            .state => |s| parseState(gpa, s) catch return error.InvalidUpdate,
            .delta => |d| parseLines(gpa, d) catch return error.InvalidDelta,
            .state_and_delta => |x| try std.mem.concat(gpa, Record, &.{
                parseState(gpa, x.state) catch return error.InvalidUpdate,
                parseLines(gpa, x.delta) catch return error.InvalidDelta,
            }),
            else => return c.fail("buzz-thread has no related contracts"),
        };
        for (incoming) |r| {
            if (known.contains(r.line)) continue;
            verify(gpa, params, c.parameters, r) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.BadSignature => return c.fail("bad signature"),
                error.NotEnoughWork => return c.fail("a post without enough proof of work"),
                error.WrongThread => return c.fail("a post of another thread, or an opening post that isn't this thread's"),
            };
            try known.put(gpa, r.line, {});
            try all.append(gpa, r);
        }
    }
    const normalized = normalize(gpa, params.buzz.owner, all.items) catch |err| switch (err) {
        error.ThreadFull => return c.fail("this part of the thread is full: continue in the next part"),
        else => |e| return e,
    };
    return .{ .new_state = try serialize(gpa, normalized) };
}

pub fn summarizeState(c: *freenet.Contract, state: []const u8) ![]const u8 {
    return L.summarize(c.allocator, try L.stateLines(c.allocator, if (state.len == 0) empty_state else state, header));
}

pub fn getStateDelta(c: *freenet.Contract, state: []const u8, summary: []const u8) ![]const u8 {
    if (summary.len % 8 != 0) return c.fail("a summary is a list of 8-byte hashes");
    return L.delta(c.allocator, try L.stateLines(c.allocator, if (state.len == 0) empty_state else state, header), summary);
}

fn paramsOf(c: *freenet.Contract) error{ContractFailed}!Params {
    return checkParams(c.parameters) catch c.fail("parameters must be a buzz's (a hive's owner key and name, a difficulty of 0 to 32, a series byte), a thread id (32 bytes) and a part byte");
}

// ---- state -----------------------------------------------------------------------------------

pub fn parseState(gpa: Allocator, state: []const u8) ![]Record {
    if (!std.mem.startsWith(u8, state, empty_state)) return error.InvalidState;
    return parseLines(gpa, state[empty_state.len..]) catch |err| switch (err) {
        error.InvalidRecord => error.InvalidState,
        else => |e| e,
    };
}

pub fn parseLines(gpa: Allocator, text: []const u8) ![]Record {
    const lines = try L.splitLines(gpa, text, 4 * (max_posts + max_hides));
    const out = try gpa.alloc(Record, lines.len);
    for (lines, out) |l, *r| r.* = try parseLine(gpa, l);
    return out;
}

pub fn serialize(gpa: Allocator, recs: []const Record) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    try out.writer.writeAll(empty_state);
    for (recs) |r| try out.writer.print("{s}\n", .{r.line});
    return out.toOwnedSlice();
}

fn lessLine(_: void, a: Record, b: Record) bool {
    return std.mem.order(u8, a.line, b.line) == .lt;
}

fn sameUnsigned(a: Record, b: Record) bool {
    return std.meta.activeTag(a.body) == std.meta.activeTag(b.body) and std.mem.eql(u8, a.unsigned(), b.unsigned());
}

const IdSet = std.AutoHashMapUnmanaged(Id, void);

/// Checked records (any order, duplicates allowed) -> the canonical record
/// list, sorted by line: the buzz's rules (buzz.zig normalize) with a
/// thread part's caps.
pub fn normalize(gpa: Allocator, owner: Key, recs: []const Record) ![]Record {
    const sorted = try gpa.dupe(Record, recs);
    std.mem.sort(Record, sorted, {}, lessLine);

    // 1. mods: the owner's record with the highest version (ties: the smaller line)
    var mods: ?Record = null;
    for (sorted) |r| if (r.body == .mods) {
        const m = r.body.mods;
        if (L.contains(m.mods, owner) or L.contains(m.banned, owner)) continue;
        if (mods == null or m.version > mods.?.body.mods.version) mods = r;
    };
    const mod_keys: []const Key = if (mods) |m| m.body.mods.mods else &.{};
    const banned: []const Key = if (mods) |m| m.body.mods.banned else &.{};

    var out: std.ArrayList(Record) = .empty;
    if (mods) |m| try out.append(gpa, m);

    // 2. hides by the owner or a mod, one per distinct unsigned part
    var hidden: IdSet = .empty;
    var hides: usize = 0;
    for (sorted, 0..) |r, j| {
        if (r.body != .hide or !L.isMod(owner, mod_keys, r.body.hide.signer)) continue;
        if (j > 0 and sameUnsigned(sorted[j - 1], r)) continue;
        for (r.body.hide.ids) |x| try hidden.put(gpa, x, {});
        hides += 1;
        try out.append(gpa, r);
    }
    if (hides > max_hides) return error.ThreadFull;

    // 3. posts not hidden, not in a hidden thread, not editing a hidden post, not banned
    const Kept = struct { rec: Record, author: Key, time: u64 };
    var posts: std.ArrayList(Kept) = .empty;
    for (sorted, 0..) |r, j| {
        if (r.body != .post) continue;
        const p = r.body.post;
        if (L.contains(banned, p.author)) continue;
        if (hidden.contains(r.id())) continue;
        if (p.thread) |x| if (hidden.contains(x)) continue;
        if (p.target) |x| if (hidden.contains(x)) continue;
        if (j > 0 and sameUnsigned(sorted[j - 1], r)) continue;
        try posts.append(gpa, .{ .rec = r, .author = p.author, .time = p.time });
    }

    // 4. per author: the earliest by (time, line)
    std.mem.sort(Kept, posts.items, {}, struct {
        fn lt(_: void, a: Kept, b: Kept) bool {
            switch (std.mem.order(u8, &a.author, &b.author)) {
                .lt => return true,
                .gt => return false,
                .eq => {},
            }
            if (a.time != b.time) return a.time < b.time;
            return std.mem.order(u8, a.rec.line, b.rec.line) == .lt;
        }
    }.lt);
    var count: usize = 0;
    var prev: ?Key = null;
    var kept: usize = 0;
    for (posts.items) |k| {
        if (prev == null or !std.mem.eql(u8, &prev.?, &k.author)) count = 0;
        prev = k.author;
        count += 1;
        if (count > max_author_posts and !L.isMod(owner, mod_keys, k.author)) continue;
        kept += 1;
        try out.append(gpa, k.rec);
    }
    if (kept > max_posts) return error.ThreadFull;

    var size: usize = empty_state.len;
    for (out.items) |r| size += r.line.len + 1;
    if (size > max_state) return error.ThreadFull;

    std.mem.sort(Record, out.items, {}, lessLine);
    return out.items;
}

// ---- tests ---------------------------------------------------------------------------------

const t = freenet.testing;
const testing = std.testing;
const repeat = records.repeat;
const Self = @This();

const b64_hello = "eyJib2R5IjoiaGVsbG8ifQ=="; // {"body":"hello"}
const b64_title = "eyJ0aXRsZSI6IkJ1Z3MifQ=="; // {"title":"Bugs"}

const Fixture = struct {
    arena: std.heap.ArenaAllocator,
    owner: Ed25519.KeyPair,
    theo: Ed25519.KeyPair, // becomes a mod
    juno: Ed25519.KeyPair, // anyone: opens the thread
    spam: Ed25519.KeyPair,
    buzz: []const u8,
    /// The thread's params (part 0), its opening post's line and id.
    params: []const u8,
    opening: []const u8,
    thread: Id,
    clock: u64 = 1_700_000_000,

    fn init(difficulty: u8) !*Fixture {
        const f = try testing.allocator.create(Fixture);
        f.* = .{
            .arena = .init(testing.allocator),
            .owner = records.testKeyPair(1),
            .theo = records.testKeyPair(2),
            .juno = records.testKeyPair(3),
            .spam = records.testKeyPair(4),
            .buzz = undefined,
            .params = undefined,
            .opening = undefined,
            .thread = undefined,
        };
        const a = f.arena.allocator();
        f.buzz = try L.buzzParams(a, try records.hiveParams(a, pk(f.owner), "hive"), difficulty, 0);
        // the opening post's id doesn't depend on the params, but its work
        // does: find a nonce that works for the params it names
        var p: Post = .{ .author = pk(f.juno), .time = f.clock, .kind = .issue, .text = b64_title };
        while (true) : (p.nonce += 1) {
            const unsigned_part = try formatBody(a, .{ .post = p });
            const id = postId(unsigned_part);
            const params = try threadParams(a, f.buzz, id, 0);
            if (L.work(L.workId(contract_type, params, unsigned_part)) < difficulty) continue;
            f.thread = id;
            f.params = params;
            f.opening = try std.fmt.allocPrint(a, "{s}\n", .{try sign(a, f.juno, params, .{ .post = p })});
            break;
        }
        return f;
    }

    fn deinit(f: *Fixture) void {
        f.arena.deinit();
        testing.allocator.destroy(f);
    }

    fn pk(kp: Ed25519.KeyPair) Key {
        return kp.public_key.toBytes();
    }

    fn partParams(f: *Fixture, part: u8) ![]const u8 {
        return threadParams(f.arena.allocator(), f.buzz, f.thread, part);
    }

    fn line(f: *Fixture, kp: Ed25519.KeyPair, body: Body) ![]const u8 {
        return f.lineFor(f.params, kp, body);
    }

    fn lineFor(f: *Fixture, params: []const u8, kp: Ed25519.KeyPair, body: Body) ![]const u8 {
        const a = f.arena.allocator();
        return std.fmt.allocPrint(a, "{s}\n", .{try sign(a, kp, params, body)});
    }

    const Posted = struct { line: []const u8, id: Id };

    /// A post in the thread (stamped for `params`) and its id.
    fn postIn(f: *Fixture, params: []const u8, kp: Ed25519.KeyPair, kind: Kind, target: ?Id, text: []const u8) !Posted {
        const a = f.arena.allocator();
        f.clock += 60;
        const p = try stamp(a, params, .{ .author = pk(kp), .time = f.clock, .kind = kind, .thread = f.thread, .target = target, .text = text });
        const l = try f.lineFor(params, kp, .{ .post = p });
        return .{ .line = l, .id = postId(l[0 .. l.len - 2 - sig_hex_len]) };
    }

    fn post(f: *Fixture, kp: Ed25519.KeyPair, kind: Kind, target: ?Id, text: []const u8) !Posted {
        return f.postIn(f.params, kp, kind, target, text);
    }

    fn hide(f: *Fixture, kp: Ed25519.KeyPair, ids: []const Id) ![]const u8 {
        const a = f.arena.allocator();
        const sorted = try a.dupe(Id, ids);
        std.mem.sort(Id, sorted, {}, struct {
            fn lt(_: void, x: Id, y: Id) bool {
                return records.lessKey(x, y);
            }
        }.lt);
        return f.line(kp, .{ .hide = .{ .signer = pk(kp), .reason = .spam, .ids = sorted } });
    }

    fn mods(f: *Fixture, version: u64, mod_keys: []const Key, banned: []const Key) ![]const u8 {
        return f.line(f.owner, .{ .mods = .{ .version = version, .mods = mod_keys, .banned = banned } });
    }

    fn applyTo(f: *Fixture, params: []const u8, state: []const u8, deltas: []const []const u8) ![]const u8 {
        _ = f;
        var cur = state;
        for (deltas) |d| {
            const res = try t.update(Self, params, cur, &.{.{ .delta = d }});
            switch (res) {
                .ok => |ok| cur = ok.new_state,
                .err => |e| {
                    std.debug.print("update failed: {any}\n", .{e});
                    return error.TestUnexpectedResult;
                },
            }
        }
        return cur;
    }

    fn apply(f: *Fixture, state: []const u8, deltas: []const []const u8) ![]const u8 {
        return f.applyTo(f.params, state, deltas);
    }

    fn refusedIn(f: *Fixture, params: []const u8, state: []const u8, delta: []const u8) ![]const u8 {
        _ = f;
        return (try t.update(Self, params, state, &.{.{ .delta = delta }})).err.invalid_update_with_info;
    }

    fn refused(f: *Fixture, state: []const u8, delta: []const u8) ![]const u8 {
        return f.refusedIn(f.params, state, delta);
    }

    /// The posts in a state, by kind and author byte: "issue3", "comment2", ...
    fn posts(f: *Fixture, state: []const u8) ![]const []const u8 {
        const a = f.arena.allocator();
        var out: std.ArrayList([]const u8) = .empty;
        for (try parseState(a, state)) |r| if (r.body == .post)
            try out.append(a, try std.fmt.allocPrint(a, "{t}{d}", .{ r.body.post.kind, keyByte(f, r.body.post.author) }));
        std.mem.sort([]const u8, out.items, {}, struct {
            fn lt(_: void, x: []const u8, y: []const u8) bool {
                return std.mem.order(u8, x, y) == .lt;
            }
        }.lt);
        return out.items;
    }

    fn keyByte(f: *Fixture, k: Key) u8 {
        for ([_]Ed25519.KeyPair{ f.owner, f.theo, f.juno, f.spam }, 1..) |kp, i| if (std.mem.eql(u8, &pk(kp), &k)) return @intCast(i);
        return 0;
    }
};

fn expectValid(params: []const u8, state: []const u8) !void {
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, params, state, .{})).ok);
}

fn expectInvalid(params: []const u8, state: []const u8) !void {
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, params, state, .{})).ok);
}

test "the buzz's records, byte for byte: same unsigned parts, same ids, its mods record as it is" {
    const buzz = @import("buzz.zig");
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    const thread: Id = @splat(0xab);
    const bodies = [_]Body{
        .{ .post = .{ .author = Fixture.pk(f.juno), .time = 5, .kind = .issue, .text = b64_title } },
        .{ .post = .{ .author = Fixture.pk(f.juno), .time = 6, .kind = .comment, .thread = thread, .nonce = 3, .text = b64_hello } },
        .{ .post = .{ .author = Fixture.pk(f.juno), .time = 6, .kind = .edit, .thread = thread, .target = @splat(0xcd), .nonce = 9, .text = b64_hello } },
        .{ .post = .{ .author = Fixture.pk(f.juno), .time = 7, .kind = .merge, .thread = thread } },
        .{ .hide = .{ .signer = Fixture.pk(f.theo), .reason = .@"off-topic", .ids = &.{ @splat(1), @splat(2) } } },
        .{ .mods = .{ .version = 2, .mods = &.{Fixture.pk(f.theo)}, .banned = &.{Fixture.pk(f.spam)} } },
    };
    for (bodies) |body| {
        const mine = try formatBody(a, body);
        const theirs = try buzz.formatBody(a, switch (body) {
            .post => |p| .{ .post = .{ .author = p.author, .time = p.time, .kind = @fromBackingInt(@intCast(@backingInt(p.kind))), .thread = p.thread, .target = p.target, .nonce = p.nonce, .text = p.text } },
            .hide => |h| .{ .hide = .{ .signer = h.signer, .reason = @fromBackingInt(@intCast(@backingInt(h.reason))), .ids = h.ids } },
            .mods => |m| .{ .mods = .{ .version = m.version, .mods = m.mods, .banned = m.banned } },
        });
        try testing.expectEqualStrings(theirs, mine);
        _ = try buzz.parseBody(a, mine);
        _ = try parseBody(a, theirs);
    }
    // the owner's mods record, signed for the buzz, is this contract's mods line
    const m: Mods = .{ .version = 4, .mods = &.{Fixture.pk(f.theo)} };
    const theirs = try buzz.sign(a, f.owner, f.buzz, .{ .mods = .{ .version = m.version, .mods = m.mods } });
    try testing.expectEqualStrings(theirs, try sign(a, f.owner, f.params, .{ .mods = m }));
    const s = try f.apply(empty_state, &.{try std.fmt.allocPrint(a, "{s}\n", .{theirs})});
    try expectValid(f.params, s);
    // and an opening post has the id the buzz gives it
    const opening = try parseLine(a, f.opening[0 .. f.opening.len - 1]);
    try testing.expectEqualSlices(u8, &buzz.postId(opening.unsigned()), &f.thread);
}

test "params: a buzz's, a thread id and a part" {
    const f = try Fixture.init(3);
    defer f.deinit();
    const p = try checkParams(f.params);
    try testing.expectEqual(Fixture.pk(f.owner), p.buzz.owner);
    try testing.expectEqualStrings("hive", p.buzz.hive[32..]);
    try testing.expectEqual(@as(u8, 3), p.buzz.difficulty);
    try testing.expectEqualSlices(u8, f.buzz, p.buzz_raw);
    try testing.expectEqualSlices(u8, &f.thread, &p.thread);
    try testing.expectEqual(@as(u8, 0), p.part);
    try testing.expectEqual(@as(u8, 7), (try checkParams(try f.partParams(7))).part);
    try testing.expectError(error.InvalidParams, checkParams(f.buzz)); // no thread
    try testing.expectError(error.InvalidParams, checkParams(f.params[0 .. f.params.len - 1]));
    try testing.expect((try t.validate(Self, f.buzz, empty_state, .{})) == .err);
}

test "a thread: its opening post, a comment, an edit, closed" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const comment = try f.post(f.theo, .comment, null, b64_hello);
    const s = try f.apply(empty_state, &.{
        f.opening,
        comment.line,
        (try f.post(f.theo, .edit, comment.id, b64_hello)).line,
        (try f.post(f.juno, .close, null, "")).line,
    });
    try expectValid(f.params, s);
    try testing.expectEqualDeep(@as([]const []const u8, &.{ "close3", "comment2", "edit2", "issue3" }), try f.posts(s));
    try expectInvalid(f.params, "hello");
}

test "the opening post's id is the params' thread id, in part 0 only; every other post names the thread" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    const wrong = "a post of another thread, or an opening post that isn't this thread's";
    // another opening post: its id isn't the thread's
    const other = try f.line(f.juno, .{ .post = .{ .author = Fixture.pk(f.juno), .time = 9, .kind = .issue, .text = b64_hello } });
    try testing.expectEqualStrings(wrong, try f.refused(empty_state, other));
    // the right opening post in part 1
    const part1 = try f.partParams(1);
    const op = (try parseLine(a, f.opening[0 .. f.opening.len - 1])).body;
    try testing.expectEqualStrings(wrong, try f.refusedIn(part1, empty_state, try f.lineFor(part1, f.juno, op)));
    // a comment in another thread
    const elsewhere = try f.line(f.juno, .{ .post = .{ .author = Fixture.pk(f.juno), .time = 9, .kind = .comment, .thread = @splat(7), .text = b64_hello } });
    try testing.expectEqualStrings(wrong, try f.refused(empty_state, elsewhere));
    // a valid-looking state holding one isn't valid
    try expectInvalid(f.params, try std.mem.concat(a, u8, &.{ empty_state, other }));
}

test "part 0 without its opening post continues an old buzz thread; part 1 continues a full part 0" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const s = try f.apply(empty_state, &.{ (try f.post(f.theo, .comment, null, b64_hello)).line, (try f.post(f.owner, .close, null, "")).line });
    try expectValid(f.params, s);
    try testing.expectEqualDeep(@as([]const []const u8, &.{ "close1", "comment2" }), try f.posts(s));
    const part1 = try f.partParams(1);
    const later = try f.postIn(part1, f.juno, .comment, null, b64_hello);
    const s1 = try f.applyTo(part1, empty_state, &.{later.line});
    try expectValid(part1, s1);
    // a post signed for part 0 isn't part 1's
    try testing.expectEqualStrings("bad signature", try f.refusedIn(part1, s1, (try f.post(f.juno, .comment, null, b64_hello)).line));
}

test "mods carry over: the buzz's owner-signed record, for this instance only" {
    const buzz = @import("buzz.zig");
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    const spam = try f.post(f.spam, .comment, null, b64_hello);
    var s = try f.apply(empty_state, &.{ f.opening, spam.line });
    // theo hides before he's a mod: dropped
    s = try f.apply(s, &.{try f.hide(f.theo, &.{spam.id})});
    try testing.expectEqual(@as(usize, 2), (try f.posts(s)).len);
    // the buzz's mods record (made by buzz.zig, as the page copies it) makes him one
    const buzz_mods = try std.fmt.allocPrint(a, "{s}\n", .{try buzz.sign(a, f.owner, f.buzz, .{ .mods = .{ .version = 1, .mods = &.{Fixture.pk(f.theo)} } })});
    s = try f.apply(s, &.{ buzz_mods, try f.hide(f.theo, &.{spam.id}) });
    try expectValid(f.params, s);
    try testing.expectEqualDeep(@as([]const []const u8, &.{"issue3"}), try f.posts(s));

    // refused: signed by someone else; signed for another instance (series 1)
    // or another hive; signed for this contract's own params
    const by_theo = try std.fmt.allocPrint(a, "{s}\n", .{try buzz.sign(a, f.theo, f.buzz, .{ .mods = .{ .version = 5, .mods = &.{Fixture.pk(f.theo)} } })});
    try testing.expectEqualStrings("bad signature", try f.refused(s, by_theo));
    const other_series = try L.buzzParams(a, try records.hiveParams(a, Fixture.pk(f.owner), "hive"), 0, 1);
    const wrong_params = try std.fmt.allocPrint(a, "{s}\n", .{try buzz.sign(a, f.owner, other_series, .{ .mods = .{ .version = 5 } })});
    try testing.expectEqualStrings("bad signature", try f.refused(s, wrong_params));
    const other_hive = try L.buzzParams(a, try records.hiveParams(a, Fixture.pk(f.owner), "other"), 0, 0);
    try testing.expectEqualStrings("bad signature", try f.refused(s, try std.fmt.allocPrint(a, "{s}\n", .{try buzz.sign(a, f.owner, other_hive, .{ .mods = .{ .version = 5 } })})));
    const unsigned_part = try formatBody(a, .{ .mods = .{ .version = 5 } });
    const own_domain = try f.owner.sign(try L.signedMessage(a, contract_type, f.params, unsigned_part), null);
    try testing.expectEqualStrings("bad signature", try f.refused(s, try std.fmt.allocPrint(a, "{s} {x}\n", .{ unsigned_part, &own_domain.toBytes() })));
}

test "hides: the owner's and mods' only; tombstones; a hidden opening takes the thread" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    const c = try f.post(f.spam, .comment, null, b64_hello);
    const e = try f.post(f.spam, .edit, c.id, b64_hello);
    var s = try f.apply(empty_state, &.{ f.opening, c.line, e.line, try f.hide(f.juno, &.{c.id}) });
    try testing.expectEqual(@as(usize, 3), (try f.posts(s)).len);
    try testing.expect(std.mem.indexOf(u8, s, "hide ") == null);
    s = try f.apply(s, &.{try f.hide(f.owner, &.{c.id})});
    try expectValid(f.params, s);
    try testing.expectEqualDeep(@as([]const []const u8, &.{"issue3"}), try f.posts(s)); // the edit of it goes too
    try testing.expectEqualStrings(s, try f.apply(s, &.{ c.line, e.line }));
    // a hide that arrives before its post
    const late = try f.post(f.spam, .comment, null, b64_hello);
    s = try f.apply(s, &.{ try f.hide(f.owner, &.{late.id}), late.line });
    try testing.expectEqualDeep(@as([]const []const u8, &.{"issue3"}), try f.posts(s));
    // hiding the thread (its opening's id) drops every post
    const fine = try f.post(f.theo, .comment, null, b64_hello);
    s = try f.apply(s, &.{ fine.line, try f.hide(f.owner, &.{f.thread}) });
    try testing.expectEqual(@as(usize, 0), (try f.posts(s)).len);
    _ = a;
}

test "bans drop a key's posts; the owner can't be banned" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const one = try f.post(f.spam, .comment, null, b64_hello);
    var s = try f.apply(empty_state, &.{ f.opening, one.line, try f.mods(1, &.{}, &.{Fixture.pk(f.spam)}) });
    try testing.expectEqualDeep(@as([]const []const u8, &.{"issue3"}), try f.posts(s));
    s = try f.apply(s, &.{ try f.mods(2, &.{}, &.{}), (try f.post(f.spam, .comment, null, b64_hello)).line });
    try testing.expectEqualDeep(@as([]const []const u8, &.{ "comment4", "issue3" }), try f.posts(s));
    try expectValid(f.params, s);
    const s2 = try f.apply(s, &.{try f.mods(3, &.{}, &.{Fixture.pk(f.owner)})});
    try testing.expect(std.mem.indexOf(u8, s2, "mods 3") == null);
}

test "at most 256 posts per author, the earliest; mods have no limit" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    var juno: std.ArrayList(u8) = .empty;
    var theo: std.ArrayList(u8) = .empty;
    for (0..max_author_posts + 3) |_| try juno.appendSlice(a, (try f.post(f.juno, .comment, null, b64_hello)).line);
    for (0..max_author_posts + 3) |_| try theo.appendSlice(a, (try f.post(f.theo, .comment, null, b64_hello)).line);
    const first_line = juno.items[0 .. std.mem.indexOfScalar(u8, juno.items, '\n').? + 1];
    const s = try f.apply(empty_state, &.{ try f.mods(1, &.{Fixture.pk(f.theo)}, &.{}), juno.items[first_line.len..], first_line, theo.items });
    try expectValid(f.params, s);
    var n_juno: usize = 0;
    var n_theo: usize = 0;
    for (try parseState(a, s)) |r| if (r.body == .post) {
        if (std.mem.eql(u8, &r.body.post.author, &Fixture.pk(f.juno))) n_juno += 1 else n_theo += 1;
    };
    try testing.expectEqual(@as(usize, max_author_posts), n_juno);
    try testing.expectEqual(@as(usize, max_author_posts + 3), n_theo);
    try testing.expect(std.mem.indexOf(u8, s, first_line) != null);
}

test "a full part refuses more: 768 posts, 64 hides, 2 MiB" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    const full_msg = "this part of the thread is full: continue in the next part";
    var lines: std.ArrayList(u8) = .empty;
    var ids: std.ArrayList(Id) = .empty;
    for (0..max_posts) |_| {
        const p = try f.post(f.owner, .comment, null, b64_hello);
        try lines.appendSlice(a, p.line);
        try ids.append(a, p.id);
    }
    const full = try f.apply(empty_state, &.{lines.items});
    try expectValid(f.params, full);
    const extra = try f.post(f.juno, .comment, null, b64_hello);
    try testing.expectEqualStrings(full_msg, try f.refused(full, extra.line));
    try expectValid(f.params, try f.apply(full, &.{ try f.hide(f.owner, ids.items[0..1]), extra.line }));

    var hides: std.ArrayList(u8) = .empty;
    for (0..max_hides) |i| try hides.appendSlice(a, try f.hide(f.owner, &.{@as(Id, @splat(@intCast(i)))}));
    const many = try f.apply(empty_state, &.{hides.items});
    try expectValid(f.params, many);
    try testing.expectEqualStrings(full_msg, try f.refused(many, try f.hide(f.owner, &.{ @splat(1), @splat(2) })));

    // 2 MiB: posts of 8 KiB text, by the owner (no per-author limit)
    const text = try a.alloc(u8, L.max_post);
    for (0..text.len / 4) |i| @memcpy(text[i * 4 ..][0..4], "QUFB");
    var big: std.ArrayList(u8) = .empty;
    var n: usize = 0;
    while (big.items.len + empty_state.len < max_state - 2 * L.max_post) : (n += 1) try big.appendSlice(a, (try f.post(f.owner, .comment, null, text)).line);
    const nearly = try f.apply(empty_state, &.{big.items});
    try expectValid(f.params, nearly);
    var cur = nearly;
    while (true) {
        const more = (try f.post(f.owner, .comment, null, text)).line;
        switch (try t.update(Self, f.params, cur, &.{.{ .delta = more }})) {
            .ok => |ok| cur = ok.new_state,
            .err => |e| {
                try testing.expectEqualStrings(full_msg, e.invalid_update_with_info);
                break;
            },
        }
    }
    try testing.expect(cur.len <= max_state and cur.len > max_state - L.max_post - 512);
}

test "sizes are the contract's to check: text over 8 KiB, a line over 16 KiB" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const sig = repeat("0", sig_hex_len);
    const k = repeat("11", 32);
    const id = repeat("ab", 32);
    _ = try parseLine(a, "post " ++ k ++ " 5 comment " ++ id ++ " - 0 " ++ b64_hello ++ " " ++ sig);
    const text = try a.alloc(u8, L.max_post + 4);
    @memset(text, 'Q');
    try testing.expectError(error.InvalidRecord, parseLine(a, try std.mem.concat(a, u8, &.{ "post " ++ k ++ " 5 comment " ++ id ++ " - 0 ", text, " " ++ sig })));
    const long = try a.alloc(u8, L.max_line + 1);
    @memset(long, 'Q');
    try testing.expectError(error.InvalidRecord, parseLine(a, try std.mem.concat(a, u8, &.{ "post " ++ k ++ " 5 comment " ++ id ++ " - 0 ", long, " " ++ sig })));
    const bad = [_][]const u8{
        "post " ++ k ++ " 05 comment " ++ id ++ " - 0 " ++ b64_hello ++ " " ++ sig, // leading zero
        "post " ++ k ++ " 5 issue " ++ id ++ " - 0 " ++ b64_title ++ " " ++ sig, // an issue in a thread
        "post " ++ k ++ " 5 comment - - 0 " ++ b64_hello ++ " " ++ sig, // a comment in no thread
        "hide " ++ k ++ " spam " ++ id ++ "," ++ id ++ " " ++ sig, // not strictly sorted
        "mods 0 - - " ++ sig,
        "open " ++ k ++ " 5 issue " ++ id ++ " 0 - " ++ b64_title ++ " " ++ sig, // an index record
    };
    for (bad) |l| try testing.expectError(error.InvalidRecord, parseLine(a, l));
}

test "proof of work over this contract's params: a buzz stamp doesn't count here" {
    const f = try Fixture.init(8);
    defer f.deinit();
    const a = f.arena.allocator();
    const good = try f.post(f.juno, .comment, null, b64_hello);
    const unsigned_part = good.line[0 .. good.line.len - 2 - sig_hex_len];
    try testing.expect(L.work(L.workId(contract_type, f.params, unsigned_part)) >= 8);
    const s = try f.apply(empty_state, &.{ f.opening, good.line });
    try expectValid(f.params, s);
    // the same post stamped for the buzz (its work hash, buzz.zig workId)
    const buzz = @import("buzz.zig");
    var p = (try parseLine(a, good.line[0 .. good.line.len - 1])).body.post;
    p.nonce = 0;
    while (true) : (p.nonce += 1) {
        const text = try formatBody(a, .{ .post = p });
        if (L.work(buzz.workId(f.buzz, text)) >= 8 and L.work(L.workId(contract_type, f.params, text)) < 8) break;
    }
    try testing.expectEqualStrings("a post without enough proof of work", try f.refused(s, try f.line(f.juno, .{ .post = p })));
    // and one stamped for part 1 doesn't count in part 0
    const part1 = try f.partParams(1);
    const for1 = try stamp(a, part1, p);
    if (L.work(L.workId(contract_type, f.params, try formatBody(a, .{ .post = for1 }))) < 8)
        try testing.expectEqualStrings("a post without enough proof of work", try f.refused(s, try f.line(f.juno, .{ .post = for1 })));
    // hides and mods need none
    _ = try f.apply(s, &.{ try f.hide(f.owner, &.{good.id}), try f.mods(1, &.{}, &.{}) });
}

test "the work hash: BLAKE3 of the signed message's prefix ‖ unsigned part" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const q = try threadParams(a, try L.buzzParams(a, try records.hiveParams(a, @as(Key, @splat(0xab)), "hive"), 4, 0), @splat(0xcd), 2);
    const unsigned_part = "post " ++ repeat("11", 32) ++ " 5 comment " ++ repeat("cd", 32) ++ " - 7 e30=";
    var want: Id = undefined;
    std.crypto.hash.Blake3.hash(try L.signedMessage(a, contract_type, q, unsigned_part), &want, .{});
    try testing.expectEqualSlices(u8, &want, &L.workId(contract_type, q, unsigned_part));
}

test "merging is commutative and idempotent" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const mods = try f.mods(1, &.{Fixture.pk(f.theo)}, &.{});
    const c1 = try f.post(f.theo, .comment, null, b64_hello);
    const c2 = try f.post(f.spam, .comment, null, b64_hello);
    const c3 = try f.post(f.juno, .comment, null, b64_hello);
    const items = [_][]const u8{
        f.opening,                                          c1.line,                                     c2.line,                       c3.line,
        (try f.post(f.juno, .edit, c3.id, b64_title)).line, (try f.post(f.theo, .close, null, "")).line, try f.hide(f.theo, &.{c2.id}), try f.hide(f.owner, &.{ c2.id, @splat(5) }),
        try f.hide(f.juno, &.{c1.id}), // not a mod: dropped
        mods, // again
    };
    var prng: std.Random.DefaultPrng = .init(0x7e4d);
    const rand = prng.random();
    var first: ?[]const u8 = null;
    var order = items;
    for (0..40) |_| {
        rand.shuffle([]const u8, &order);
        var s = try f.apply(empty_state, &.{mods});
        var i: usize = 0;
        while (i < order.len) {
            const n = rand.intRangeAtMost(usize, 1, 4);
            const batch = order[i..@min(order.len, i + n)];
            s = try f.apply(s, &.{try std.mem.concat(f.arena.allocator(), u8, batch)});
            if (rand.boolean()) s = try f.apply(s, &.{batch[0]});
            i += n;
        }
        if (first) |want| try testing.expectEqualStrings(want, s) else first = s;
    }
    try expectValid(f.params, first.?);
    try testing.expectEqualDeep(@as([]const []const u8, &.{ "close2", "comment2", "comment3", "edit3", "issue3" }), try f.posts(first.?));
}

test "peers catch up with summaries and deltas" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const peer_a = try f.apply(empty_state, &.{ try f.mods(1, &.{Fixture.pk(f.theo)}, &.{}), f.opening, try f.hide(f.theo, &.{@splat(9)}) });
    var peer_b = try f.apply(empty_state, &.{f.opening});
    const summary = (try t.summarize(Self, f.params, peer_b)).ok;
    const delta = (try t.delta(Self, f.params, peer_a, summary)).ok;
    peer_b = try f.apply(peer_b, &.{delta});
    try testing.expectEqualStrings(peer_a, peer_b);
}

test "states must be canonical" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const al = f.arena.allocator();
    const x = f.opening;
    const y = (try f.post(f.theo, .comment, null, b64_hello)).line;
    const good = try f.apply(empty_state, &.{ x, y });
    try expectValid(f.params, good);
    const lo, const hi = if (std.mem.order(u8, x, y) == .lt) .{ x, y } else .{ y, x };
    for ([_][]const u8{
        try std.mem.concat(al, u8, &.{ empty_state, hi, lo }), // unsorted
        try std.mem.concat(al, u8, &.{ empty_state, lo, lo, hi }), // duplicate
        try std.mem.concat(al, u8, &.{ empty_state, lo, hi, try f.hide(f.juno, &.{@splat(1)}) }), // a stranger's hide
        good[0 .. good.len - 1],
    }) |bad| try expectInvalid(f.params, bad);
}

test "numbers are at most 2^53 − 1" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    const max = records.max_int;
    const kept = try f.apply(empty_state, &.{try f.line(f.juno, .{ .post = .{ .author = Fixture.pk(f.juno), .time = max, .kind = .comment, .thread = f.thread, .nonce = max, .text = b64_hello } })});
    try expectValid(f.params, kept);
    const body: Body = .{ .post = .{ .author = Fixture.pk(f.juno), .time = max + 1, .kind = .comment, .thread = f.thread, .text = b64_hello } };
    try testing.expectError(error.InvalidRecord, sign(a, f.juno, f.params, body));
    const unsigned_part = try formatBody(a, body);
    const sig = try f.juno.sign(try L.signedMessage(a, contract_type, f.params, unsigned_part), null);
    try testing.expect((try t.update(Self, f.params, empty_state, &.{.{ .delta = try std.fmt.allocPrint(a, "{s} {x}\n", .{ unsigned_part, &sig.toBytes() }) }})) == .err);
}
