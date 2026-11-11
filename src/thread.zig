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
//! normalize keeps what the buzz's does (buzz.zig), with a part's caps, and
//! never refuses for being over one: past a cap it keeps a fixed choice, so
//! every peer holding the same records holds the same state (HV-73 step 3b;
//! a refusal at a cap split two peers that each took a different last post,
//! and then refused each other's bans and hides too):
//!
//! 1. hides by the owner or a mod: at most 64, the owner's first, then by line.
//! 2. per author at most 256 posts and 512 KiB (the owner and mods: no
//!    limit), the earliest by (time, line).
//! 3. at most 768 posts and 2 MiB in all, by rank: the opening post, then the
//!    owner's and mods' posts, then everyone else's, each by (time, line).
//!    `time` is the author's claim, so a spammer can date posts early; they
//!    never push out the opening or a keeper's post, and one ban per key
//!    takes theirs out. A post that fell out is re-posted by its author's
//!    page in part p + 1.
//!
//! At most 833 lines (signatures) in a state: validateState refuses more
//! before checking any signature, and an update past a state's size is
//! refused unread. A full part is continued in part p + 1, which the page
//! reads whenever part p is full. Measured on slow cores (HV-73, `zig build
//! mkthreads`): see DESIGN.md.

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
/// Bytes of an author's kept lines (the owner and mods: no limit): a part
/// takes four keys to fill by size, as three by count.
pub const max_author_bytes = 512 * 1024;
pub const max_state = 2 * 1024 * 1024;
/// The most lines a canonical state holds: mods, hides, posts.
pub const max_lines = 1 + max_hides + max_posts;
/// The most bytes one update (a state or a delta) may carry: a state's.
pub const max_update = max_state + 1024;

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
    if (state.len > max_update) return .invalid;
    // more lines than a canonical state holds: refused before any signature
    if (std.mem.count(u8, state, "\n") > max_lines + 1) return .invalid;
    const recs = parseState(c.allocator, state) catch return .invalid;
    for (recs) |r| verify(c.allocator, params, c.parameters, r) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .invalid,
    };
    const canonical = try serialize(c.allocator, try normalize(c.allocator, params.buzz.owner, recs));
    return if (std.mem.eql(u8, canonical, state)) .valid else .invalid;
}

/// What one updateState call may bring in all its parts together (a merge
/// sends one part; the HV-77 review found the guards were per part): at most
/// two parts' bytes (a state and a delta), and a full state's worth of records
/// not known yet, in count and in bytes, counted before each one's signature.
const CallBudget = struct {
    bytes: usize = 0,
    new_lines: usize = 0,
    new_bytes: usize = 0,

    /// A part of `n` bytes: false past two parts' worth in the call.
    fn part(b: *CallBudget, n: usize) bool {
        b.bytes += n;
        return b.bytes <= 2 * max_update;
    }

    /// A record not known yet: false past a full state's worth in the call.
    fn admit(b: *CallBudget, line: []const u8) bool {
        b.new_lines += 1;
        b.new_bytes += line.len;
        return b.new_lines <= max_lines and b.new_bytes <= max_update;
    }
};

pub fn updateState(c: *freenet.Contract, state: []const u8, updates: *freenet.Updates) !freenet.UpdateResult {
    const params = try paramsOf(c);
    const gpa = c.allocator;

    var all: std.ArrayList(Record) = .empty;
    try all.appendSlice(gpa, try parseState(gpa, if (state.len == 0) empty_state else state));
    var known: std.StringHashMapUnmanaged(void) = .empty;
    for (all.items) |r| try known.put(gpa, r.line, {});

    var call: CallBudget = .{};
    while (try updates.next()) |u| {
        const is_delta = u == .delta;
        const size: usize = switch (u) {
            .state => |s| s.len,
            .delta => |d| d.len,
            .state_and_delta => |x| x.state.len + x.delta.len,
            else => 0,
        };
        if (!call.part(size)) return if (is_delta) error.InvalidDelta else error.InvalidUpdate;
        // each part at most a full state's bytes and lines, before any signature
        const incoming = switch (u) {
            .state => |s| if (s.len > max_update) return error.InvalidUpdate else parseState(gpa, s) catch return error.InvalidUpdate,
            .delta => |d| if (d.len > max_update) return error.InvalidDelta else parseLines(gpa, d) catch return error.InvalidDelta,
            .state_and_delta => |x| if (x.state.len > max_update or x.delta.len > max_update) return error.InvalidUpdate else try std.mem.concat(gpa, Record, &.{
                parseState(gpa, x.state) catch return error.InvalidUpdate,
                parseLines(gpa, x.delta) catch return error.InvalidDelta,
            }),
            else => return c.fail("buzz-thread has no related contracts"),
        };
        for (incoming) |r| {
            if (known.contains(r.line)) continue;
            if (!call.admit(r.line)) return if (is_delta) error.InvalidDelta else error.InvalidUpdate;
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
    return .{ .new_state = try serialize(gpa, try normalize(gpa, params.buzz.owner, all.items)) };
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
    const lines = try L.splitLines(gpa, text, max_lines);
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

    // 2. hides by the owner or a mod, one per distinct unsigned part: at most
    //    64, the owner's first, then by line
    var hides: std.ArrayList(Record) = .empty;
    for (sorted, 0..) |r, j| {
        if (r.body != .hide or !L.isMod(owner, mod_keys, r.body.hide.signer)) continue;
        if (j > 0 and sameUnsigned(sorted[j - 1], r)) continue;
        try hides.append(gpa, r);
    }
    std.mem.sort(Record, hides.items, owner, ownerFirst);
    var hidden: IdSet = .empty;
    for (hides.items[0..@min(hides.items.len, max_hides)]) |r| {
        for (r.body.hide.ids) |x| try hidden.put(gpa, x, {});
        try out.append(gpa, r);
    }

    // 3. posts not hidden, not in a hidden thread, not editing a hidden post, not banned
    var posts: std.ArrayList(Kept) = .empty;
    for (sorted, 0..) |r, j| {
        if (r.body != .post) continue;
        const p = r.body.post;
        if (L.contains(banned, p.author)) continue;
        if (hidden.contains(r.id())) continue;
        if (p.thread) |x| if (hidden.contains(x)) continue;
        if (p.target) |x| if (hidden.contains(x)) continue;
        if (j > 0 and sameUnsigned(sorted[j - 1], r)) continue;
        const rank: u2 = if (p.kind.opens()) 0 else if (L.isMod(owner, mod_keys, p.author)) 1 else 2;
        try posts.append(gpa, .{ .rec = r, .author = p.author, .time = p.time, .rank = rank });
    }

    // 4. per author: the earliest by (time, line), at most 256 posts and 512 KiB
    std.mem.sort(Kept, posts.items, {}, Kept.byAuthor);
    var per_author: std.ArrayList(Kept) = .empty;
    var count: usize = 0;
    var bytes: usize = 0;
    var prev: ?Key = null;
    for (posts.items) |k| {
        if (prev == null or !std.mem.eql(u8, &prev.?, &k.author)) {
            count = 0;
            bytes = 0;
        }
        prev = k.author;
        count += 1;
        bytes += k.rec.line.len + 1;
        // the opening post counts toward its author's limits but always stays
        if (k.rank == 2 and (count > max_author_posts or bytes > max_author_bytes)) continue;
        try per_author.append(gpa, k);
    }

    // 5. at most 768 posts and 2 MiB, by rank: the opening post, the owner's
    //    and mods', everyone else's, each by (time, line); the first that
    //    doesn't fit ends the part
    var size: usize = empty_state.len;
    for (out.items) |r| size += r.line.len + 1;
    std.mem.sort(Kept, per_author.items, {}, Kept.byRank);
    for (per_author.items[0..@min(per_author.items.len, max_posts)]) |k| {
        if (size + k.rec.line.len + 1 > max_state) break;
        size += k.rec.line.len + 1;
        try out.append(gpa, k.rec);
    }

    std.mem.sort(Record, out.items, {}, lessLine);
    return out.items;
}

/// A post on its way into a part: its author, time and rank (0 the opening
/// post, 1 the owner's or a mod's, 2 anyone's).
const Kept = struct {
    rec: Record,
    author: Key,
    time: u64,
    rank: u2,

    fn earlier(a: Kept, b: Kept) bool {
        if (a.time != b.time) return a.time < b.time;
        return std.mem.order(u8, a.rec.line, b.rec.line) == .lt;
    }

    fn byAuthor(_: void, a: Kept, b: Kept) bool {
        return switch (std.mem.order(u8, &a.author, &b.author)) {
            .lt => true,
            .gt => false,
            .eq => earlier(a, b),
        };
    }

    fn byRank(_: void, a: Kept, b: Kept) bool {
        if (a.rank != b.rank) return a.rank < b.rank;
        return earlier(a, b);
    }
};

/// Hides: the owner's first, then by line.
fn ownerFirst(owner: Key, a: Record, b: Record) bool {
    const ao = std.mem.eql(u8, &a.body.hide.signer, &owner);
    const bo = std.mem.eql(u8, &b.body.hide.signer, &owner);
    if (ao != bo) return ao;
    return std.mem.order(u8, a.line, b.line) == .lt;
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

    /// A comment dated `time` (the author's claim).
    fn commentAt(f: *Fixture, kp: Ed25519.KeyPair, time: u64, text: []const u8) !Posted {
        const a = f.arena.allocator();
        const p = try stamp(a, f.params, .{ .author = pk(kp), .time = time, .kind = .comment, .thread = f.thread, .text = text });
        const l = try f.line(kp, .{ .post = p });
        return .{ .line = l, .id = postId(l[0 .. l.len - 2 - sig_hex_len]) };
    }

    fn has(f: *Fixture, state: []const u8, l: []const u8) bool {
        _ = f;
        return std.mem.indexOf(u8, state, l) != null;
    }

    fn count(f: *Fixture, state: []const u8, tag: std.meta.Tag(Body)) !usize {
        var n: usize = 0;
        for (try parseState(f.arena.allocator(), state)) |r| {
            if (r.body == tag) n += 1;
        }
        return n;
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

/// Mutated record lines (HV-73 step 3b, from the review's fuzz): the seeds
/// changed in 1 to 3 places by a deterministic PRNG.
fn mutatedLines(gpa: Allocator, seed: u64, n: usize) ![]const []const u8 {
    const k = repeat("11", 32);
    const k2 = repeat("22", 32);
    const id = repeat("ab", 32);
    const seeds = [_][]const u8{
        "post " ++ k ++ " 5 issue - - 0 eyJ0aXRsZSI6IkJ1Z3MifQ==",
        "post " ++ k ++ " 5 comment " ++ id ++ " - 12 eyJib2R5IjoiaGVsbG8ifQ==",
        "post " ++ k ++ " 5 edit " ++ id ++ " " ++ id ++ " 0 e30=",
        "post " ++ k ++ " 9007199254740991 close " ++ id ++ " - 9007199254740991 -",
        "post " ++ k ++ " 0 merge " ++ id ++ " - 0 -",
        "hide " ++ k ++ " spam " ++ id,
        "hide " ++ k ++ " off-topic " ++ k ++ "," ++ id,
        "mods 1 - -",
        "mods 7 " ++ k ++ " " ++ k2,
        "mods 3 " ++ k ++ "," ++ k2 ++ " -",
    };
    const alpha = " -,0123456789abcdefABCDEF=+/QxsZpmh";
    var prng: std.Random.DefaultPrng = .init(seed);
    const r = prng.random();
    const out = try gpa.alloc([]const u8, n);
    for (out) |*line| {
        var buf: std.ArrayList(u8) = .empty;
        try buf.appendSlice(gpa, seeds[r.uintLessThan(usize, seeds.len)]);
        for (0..r.intRangeAtMost(usize, 1, 3)) |_| {
            if (buf.items.len == 0) break;
            const pos = r.uintLessThan(usize, buf.items.len);
            switch (r.uintLessThan(u8, 4)) {
                0 => buf.items[pos] = alpha[r.uintLessThan(usize, alpha.len)],
                1 => _ = buf.orderedRemove(pos),
                2 => try buf.insert(gpa, pos, alpha[r.uintLessThan(usize, alpha.len)]),
                else => buf.items.len = pos,
            }
        }
        line.* = buf.items;
    }
    return out;
}

test "the buzz's records, differentially: 40,000 mutated lines parse alike, with the same ids" {
    const buzz = @import("buzz.zig");
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var valid: usize = 0;
    for (try mutatedLines(a, 0x5ea5, 40_000)) |x| {
        if (x.len == 0) continue;
        const theirs = if (buzz.parseBody(a, x)) |_| true else |_| false;
        const mine = if (parseBody(a, x)) |_| true else |_| false;
        if (theirs != mine) {
            std.debug.print("buzz {} buzz-thread {}: {s}\n", .{ theirs, mine, x });
            return error.TestUnexpectedResult;
        }
        if (mine) {
            valid += 1;
            try testing.expectEqualSlices(u8, &buzz.postId(x), &postId(x));
        }
    }
    try testing.expect(valid > 1000); // the mutations leave enough valid lines to compare ids
    // the signed message of a mods record: the buzz's, byte for byte
    var name: [64]u8 = @splat('z');
    const bp = try buzz.buzzParams(a, try records.hiveParams(a, @as(Key, @splat(0xab)), &name), 0, 0);
    try testing.expectEqualStrings(try buzz.signedMessage(a, bp, "mods 1 - -"), try L.signedMessage(a, L.buzz_type, bp, "mods 1 - -"));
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

test "a full part keeps the earliest 768 posts and never refuses: two last posts on two peers converge" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    // the opening post and 766 comments by four authors (192 each): one slot left
    var lines: std.ArrayList(u8) = .empty;
    try lines.appendSlice(a, f.opening);
    const authors = [_]Ed25519.KeyPair{ f.owner, f.theo, f.juno, f.spam };
    for (0..max_posts - 2) |i| try lines.appendSlice(a, (try f.post(authors[i % 4], .comment, null, b64_hello)).line);
    const nearly = try f.apply(empty_state, &.{lines.items});
    try testing.expectEqual(@as(usize, max_posts - 1), try f.count(nearly, .post));
    // peer A takes x, peer B takes y (later): each was the last post there
    const x = try f.post(f.juno, .comment, null, b64_hello);
    const y = try f.post(f.spam, .comment, null, b64_hello);
    const peer_a = try f.apply(nearly, &.{x.line});
    const peer_b = try f.apply(nearly, &.{y.line});
    try expectValid(f.params, peer_a);
    try expectValid(f.params, peer_b);
    // they merge each other's state, both ways, to the same state: x stays (earlier)
    const ab = (try t.update(Self, f.params, peer_a, &.{.{ .state = peer_b }})).ok.new_state;
    const ba = (try t.update(Self, f.params, peer_b, &.{.{ .state = peer_a }})).ok.new_state;
    try testing.expectEqualStrings(ab, ba);
    try testing.expect(f.has(ab, x.line) and !f.has(ab, y.line));
    try expectValid(f.params, ab);
    // and a ban that arrives with the later post still applies on both
    const ban = try f.mods(1, &.{}, &.{Fixture.pk(f.spam)});
    const a2 = try f.apply(peer_a, &.{try std.mem.concat(a, u8, &.{ y.line, ban })});
    const b2 = try f.apply(peer_b, &.{try std.mem.concat(a, u8, &.{ x.line, ban })});
    try testing.expectEqualStrings(a2, b2);
    try testing.expect(f.has(a2, x.line) and !f.has(a2, y.line)); // spam's posts gone, x kept
}

test "past 768 posts, the opening and the owner's and mods' posts stay; a post dated early pushes out only others'" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    const mods = try f.mods(1, &.{Fixture.pk(f.theo)}, &.{});
    var lines: std.ArrayList(u8) = .empty;
    try lines.appendSlice(a, mods);
    for (0..max_posts - 2) |i| try lines.appendSlice(a, (try f.post(if (i % 2 == 0) f.owner else f.theo, .comment, null, b64_hello)).line);
    const juno_late = try f.post(f.juno, .comment, null, b64_hello);
    try lines.appendSlice(a, juno_late.line);
    try lines.appendSlice(a, f.opening); // the opening, dated before them all, arrives last
    const full = try f.apply(empty_state, &.{lines.items});
    try testing.expectEqual(@as(usize, max_posts), try f.count(full, .post));
    try expectValid(f.params, full);
    // a spammer dates posts to 1970: they push out juno's (a stranger's), never a keeper's or the opening
    var spam: std.ArrayList(u8) = .empty;
    for (0..3) |i| try spam.appendSlice(a, (try f.commentAt(f.spam, i, b64_hello)).line);
    const s = try f.apply(full, &.{spam.items});
    try testing.expectEqual(@as(usize, max_posts), try f.count(s, .post));
    try testing.expect(!f.has(s, juno_late.line));
    try testing.expect(f.has(s, f.opening));
    var keepers: usize = 0;
    for (try parseState(a, s)) |r| if (r.body == .post and L.isMod(Fixture.pk(f.owner), &.{Fixture.pk(f.theo)}, r.body.post.author)) {
        keepers += 1;
    };
    try testing.expectEqual(@as(usize, max_posts - 2), keepers);
    try expectValid(f.params, s);
    // the same records in another order: the same state
    try testing.expectEqualStrings(s, try f.apply(empty_state, &.{ spam.items, lines.items }));
    // one ban takes the spam out, and juno's post comes back from a peer that kept it
    const back = try f.apply(s, &.{ try f.mods(2, &.{Fixture.pk(f.theo)}, &.{Fixture.pk(f.spam)}), juno_late.line });
    try testing.expect(f.has(back, juno_late.line));
}

test "past 64 hides: the owner's first, then the smallest lines; concurrent 64th hides converge" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    const mods = try f.mods(1, &.{Fixture.pk(f.theo)}, &.{});
    var hides: std.ArrayList(u8) = .empty;
    for (0..max_hides - 1) |i| try hides.appendSlice(a, try f.hide(f.theo, &.{@as(Id, @splat(@intCast(i)))}));
    const nearly = try f.apply(empty_state, &.{ mods, hides.items });
    try testing.expectEqual(@as(usize, max_hides - 1), try f.count(nearly, .hide));
    // two mods' 64th hides, on two peers
    const h1 = try f.hide(f.theo, &.{@as(Id, @splat(0xa1))});
    const h2 = try f.hide(f.owner, &.{@as(Id, @splat(0xa2))});
    const peer_a = try f.apply(nearly, &.{h1});
    const peer_b = try f.apply(nearly, &.{h2});
    const ab = (try t.update(Self, f.params, peer_a, &.{.{ .state = peer_b }})).ok.new_state;
    const ba = (try t.update(Self, f.params, peer_b, &.{.{ .state = peer_a }})).ok.new_state;
    try testing.expectEqualStrings(ab, ba);
    try testing.expectEqual(@as(usize, max_hides), try f.count(ab, .hide));
    try testing.expect(f.has(ab, h2)); // the owner's stays
    try expectValid(f.params, ab);
}

test "2 MiB: the part keeps the earliest that fit; one author at most 512 KiB" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    const text = try a.alloc(u8, L.max_post);
    for (0..text.len / 4) |i| @memcpy(text[i * 4 ..][0..4], "QUFB");
    // one stranger: their 8 KiB posts stop at 512 KiB
    var juno: std.ArrayList(u8) = .empty;
    for (0..80) |_| try juno.appendSlice(a, (try f.post(f.juno, .comment, null, text)).line);
    const one = try f.apply(empty_state, &.{juno.items});
    try testing.expect(one.len <= max_author_bytes + empty_state.len and one.len > max_author_bytes - L.max_line);
    try expectValid(f.params, one);
    // the owner (no per-author limit) past 2 MiB: the part ends at the first post that doesn't fit
    var big: std.ArrayList([]const u8) = .empty;
    for (0..300) |_| try big.append(a, (try f.post(f.owner, .comment, null, text)).line);
    // (an update carries at most a state's bytes: two halves)
    const full = try f.apply(empty_state, &.{ try std.mem.concat(a, u8, big.items[0..150]), try std.mem.concat(a, u8, big.items[150..]) });
    try testing.expect(full.len <= max_state and full.len > max_state - L.max_line);
    try expectValid(f.params, full);
    var rev: std.ArrayList([]const u8) = .empty;
    var i = big.items.len;
    while (i > 0) : (i -= 1) try rev.append(a, big.items[i - 1]);
    try testing.expectEqualStrings(full, try f.apply(empty_state, &.{ try std.mem.concat(a, u8, rev.items[0..150]), try std.mem.concat(a, u8, rev.items[150..]) }));
    try testing.expect(f.has(full, big.items[0]) and !f.has(full, big.items[big.items.len - 1]));
}

test "cost guards: more lines than a full state, or an update past a state's size, refused unread" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    var lines: std.ArrayList(u8) = .empty;
    try lines.appendSlice(a, empty_state);
    for (0..max_lines + 1) |_| try lines.appendSlice(a, (try f.post(f.owner, .comment, null, b64_hello)).line);
    try expectInvalid(f.params, lines.items);
    try testing.expect((try t.update(Self, f.params, empty_state, &.{.{ .delta = lines.items[empty_state.len..] }})) == .err);
    const huge = try a.alloc(u8, max_update + 1);
    @memset(huge, 'x');
    try testing.expect((try t.update(Self, f.params, empty_state, &.{.{ .delta = huge }})) == .err);
}

test "cost guards across a call: its parts together bring at most a full state's new records" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    var posts: std.ArrayList([]const u8) = .empty;
    for (0..1000) |_| try posts.append(a, (try f.post(f.owner, .comment, null, b64_hello)).line);
    const p = posts.items;
    // (a) one part of a full state's worth of new records: taken
    try testing.expect((try t.update(Self, f.params, empty_state, &.{.{ .delta = try std.mem.concat(a, u8, p[0..max_lines]) }})) == .ok);
    // (b) two parts, together past it: refused (each alone is taken)
    try testing.expect((try t.update(Self, f.params, empty_state, &.{ .{ .delta = try std.mem.concat(a, u8, p[0..500]) }, .{ .delta = try std.mem.concat(a, u8, p[500..1000]) } })) == .err);
    // (c) a state and a delta together past it: refused
    const half = try f.apply(empty_state, &.{try std.mem.concat(a, u8, p[0..500])});
    try testing.expect((try t.update(Self, f.params, empty_state, &.{.{ .state_and_delta = .{ .state = half, .delta = try std.mem.concat(a, u8, p[500..1000]) } }})) == .err);
    // (d) lines already known, or repeated within the call, don't count
    try testing.expect((try t.update(Self, f.params, half, &.{ .{ .state = half }, .{ .delta = try std.mem.concat(a, u8, p[0..800]) } })) == .ok);
    try testing.expect((try t.update(Self, f.params, empty_state, &.{ .{ .delta = try std.mem.concat(a, u8, p[0..600]) }, .{ .delta = try std.mem.concat(a, u8, p[0..600]) } })) == .ok);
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
    // the same value web/threads.js workId computes (tests/threads_test.js)
    try testing.expectEqualStrings("4e12b7291eee7f4b778c6c6ff6ef2cb2c98120b4a0364eaaff965f30505e6a29", &std.fmt.bytesToHex(L.workId(contract_type, q, unsigned_part), .lower));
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
