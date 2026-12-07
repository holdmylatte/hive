//! The hive contract: one repository's refs, combs and keepers.
//!
//! Parameters: owner public key (32 bytes) ‖ hive name (see records.zig).
//!
//! State: "hive-repo-v1\n" followed by record lines (records.zig), each
//! ending in '\n', sorted bytewise, after `normalize`:
//!
//! 1. meta: the owner's record with the highest version (ties: smallest line).
//!    No meta means the owner is the only keeper.
//! 2. Authorized signers: the owner and meta.keepers. Retired keepers keep
//!    their combs with n <= cap. Records from anyone else are dropped.
//! 3. refs (HV-185): a `ref` line moves one (name, signer) slot; a `refs`
//!    batch moves many, under one signature. Both are *ref records*, and a
//!    `ref` line reads as a batch of one with gen 0. Per slot the *winning*
//!    entry is the highest seq, ties to the higher gen (a batch's number, so
//!    a compaction that keeps every seq replaces the batches before it), then
//!    to the smaller line. A ref record is kept iff it holds at least one
//!    winning entry; the others drop out. Every keeper's slot is kept; the
//!    *effective* ref is the highest seq across the slots' winners
//!    (`effectiveRefs`), ties to the smaller signer key, so a slot that loses
//!    now can win later if the winner's signer is removed. It runs on a hash
//!    map of slots, one look-up per entry, never on pairs.
//! 4. combs: one line per distinct unsigned record. A comb `b` *covers* a
//!    comb `x` when b.covers[x.signer] >= x.n and b.covers >= x.covers for
//!    every key. Covered combs are dropped: the covering comb holds their
//!    objects (compaction). Only a comb whose covers keys are all *known*
//!    (the owner, a keeper or a retired keeper) covers anything; one that
//!    lists another key stays, and so does everything it would cover. This
//!    bounds the covered-comb pass, which compares every pair of combs, by
//!    the hive's keeper count (HV-06), and a mistake (a keeper removed
//!    instead of retired) only keeps extra combs, never drops one.
//! 5. snaps (quick-browse snapshots, HV-09): signed by the owner or a keeper
//!    (not a retired one), of a commit that is an effective ref's target
//!    now; one per target, the smallest line; at most `max_snaps`, the
//!    smallest lines (HV-185: snaps are signed too, and a hive may now have
//!    thousands of tips). A snap of a tip that moved on is dropped. Like a
//!    keeper's record before the meta that names them (below), a snap that
//!    reaches a peer before its ref is dropped there and comes back with the
//!    next sync; the page sends a snap and its ref in one update. A snap
//!    past the cap is dropped the same way, and may come back from a peer
//!    that kept it once a kept one's tip moves on: snaps are a cache.
//!
//! Why refs merge in any order (HV-185): entries are totally ordered within a
//! slot (seq, gen, line), so a slot's winner over a set of records is its
//! maximum. Let K(U) be the records of U that hold a maximum. Every slot's
//! maximum over U is in K(U), so for any later records V a slot's maximum over
//! K(U) ∪ V is its maximum over U ∪ V: the winners, and so K, come out the
//! same whether U's losers were dropped early or not. A record dropped once
//! never wins later, because maxima only grow.
//!
//! Why combs merge in any order: covering is a strict partial order (b's
//! covers vector is strictly above x's, because no comb covers its own n),
//! and it is transitive, so "x is covered by some comb in the set" doesn't
//! depend on which of them arrived first or was dropped already. (A coverer b
//! is dropped only when a coverer c covers it, and then c covers what b
//! covers.) Everything else is a max or a set union. The order-dependent
//! cases come from the meta: a record that arrives before the meta naming its
//! signer as keeper is dropped on that peer and arrives again with the next
//! sync (summary/delta below), and a comb dropped as covered before its
//! coverer's keys became unknown stays dropped on that peer unless another
//! peer still holds it.
//!
//! Signatures are checked once, when a record first enters a state: lines
//! already in the stored state are trusted (it passed validation before).

const std = @import("std");
const freenet = @import("freenet");
const records = @import("records");

const Allocator = std.mem.Allocator;
const Record = records.Record;
const Key = records.Key;

comptime {
    freenet.exportContract(@This());
}

/// Limits (HV-185, measured: DESIGN.md "Contract cost"). Every kept record is
/// a signature each call checks, so records are capped: ref records (`ref`
/// lines and `refs` batches together), combs and snaps. Entries are bytes,
/// capped on their own: the branches and tags a hive holds, deleted ones too
/// (a deletion stays as an entry that keeps the older moves out).
pub const max_ref_records = 512;
pub const max_ref_entries = records.max_batch_entries;
/// The most bytes the kept ref records take, lines and newlines: 8192
/// branches and tags with names like freenet-core's take about 0.75 MB in
/// 511 batches (0.64 MB in one); long names (up to 200 bytes) reach it with
/// fewer. Bytes cost parsing, hashing and sorting (HV-185's measurements).
pub const max_ref_bytes = 768 * 1024;
pub const max_comb_lines = 512;
pub const max_snaps = 32;
/// The most bytes a state holds: more than any state within the limits above
/// can take (`worst_state`, tested), so it only refuses junk before a
/// signature is checked.
pub const max_state = 3 * 1024 * 1024;
/// The most lines a state or an update part holds, checked as it is parsed.
pub const max_lines = 1 + max_ref_records + max_comb_lines + max_snaps + 1024;
/// The most bytes one update's parts carry in all: two full states (as ci's).
pub const max_call = 2 * max_state;
/// The most signatures one update checks: a full state's, twice.
pub const max_new = 2 * max_lines;

/// What each kind of full says (they start alike: the git helper and the page
/// recognize "the hive is full" and say what to do in their words, HV-185).
pub const full_ref_records = std.fmt.comptimePrint("the hive is full: its branches and tags are in more than {d} records. Compact them (git hive compact), then try again", .{max_ref_records});
pub const full_ref_entries = std.fmt.comptimePrint("the hive is full: it holds at most {d} branches and tags, and a deleted one still counts", .{max_ref_entries});
pub const full_ref_bytes = std.fmt.comptimePrint("the hive is full: its branches and tags take more than {d} KiB. Compacting them (git hive compact) may make room, and a deleted one still counts", .{max_ref_bytes / 1024});
pub const full_combs = std.fmt.comptimePrint("the hive is full: it lists at most {d} pushes. Compact them (git hive compact), then try again", .{max_comb_lines});
pub const full_bytes = std.fmt.comptimePrint("the hive is full: its records take more than {d} MiB", .{max_state / (1024 * 1024)});

pub const Full = error{ RefRecordsFull, RefEntriesFull, RefBytesFull, CombsFull };
const Error = error{ InvalidState, InvalidUpdate, InvalidDelta, OutOfMemory } || Full;

fn fullMessage(err: Full) []const u8 {
    return switch (err) {
        error.RefRecordsFull => full_ref_records,
        error.RefEntriesFull => full_ref_entries,
        error.RefBytesFull => full_ref_bytes,
        error.CombsFull => full_combs,
    };
}

// ---- the four contract functions ---------------------------------------------

pub fn validateState(c: *freenet.Contract, state: []const u8, _: freenet.RelatedContracts) !freenet.ValidateResult {
    const owner = try ownerOf(c);
    if (state.len > max_state) return .invalid;
    const recs = parseState(c.allocator, state) catch return .invalid;
    for (recs) |r| if (!try records.verify(c.allocator, c.parameters, r, owner)) return c.fail("bad signature");
    const normalized = normalize(c.allocator, owner, recs) catch |err| switch (err) {
        error.RefRecordsFull, error.RefEntriesFull, error.RefBytesFull, error.CombsFull => return .invalid,
        else => |e| return e,
    };
    const canonical = try serialize(c.allocator, normalized);
    return if (std.mem.eql(u8, canonical, state)) .valid else .invalid;
}

pub fn updateState(c: *freenet.Contract, state: []const u8, updates: *freenet.Updates) !freenet.UpdateResult {
    const owner = try ownerOf(c);
    const gpa = c.allocator;

    var all: std.ArrayList(Record) = .empty;
    try all.appendSlice(gpa, try parseState(gpa, if (state.len == 0) records.header ++ "\n" else state));
    var known: std.StringHashMapUnmanaged(void) = .empty;
    for (all.items) |r| try known.put(gpa, r.line, {});

    // Cost guards (HV-185, as ci's): a part over a full state, or parts over
    // two in all, are refused before they're parsed; one call checks at most
    // `max_new` signatures it hasn't seen.
    var bytes: usize = 0;
    var checked: usize = 0;
    while (try updates.next()) |u| {
        const part = switch (u) {
            .state => |x| x.len,
            .delta => |d| d.len,
            .state_and_delta => |x| @max(x.state.len, x.delta.len),
            else => 0,
        };
        if (part > max_state) return c.fail("an update is at most a full state");
        bytes += switch (u) {
            .state_and_delta => |x| x.state.len + x.delta.len,
            else => part,
        };
        if (bytes > max_call) return c.fail("an update's parts are at most two full states");
        const incoming = switch (u) {
            .state => |s| parseState(gpa, s) catch return error.InvalidUpdate,
            .delta => |d| parseLines(gpa, d) catch return error.InvalidDelta,
            .state_and_delta => |x| try std.mem.concat(gpa, Record, &.{
                parseState(gpa, x.state) catch return error.InvalidUpdate,
                parseLines(gpa, x.delta) catch return error.InvalidDelta,
            }),
            else => return c.fail("hives have no related contracts"),
        };
        for (incoming) |r| {
            if (known.contains(r.line)) continue;
            checked += 1;
            if (checked > max_new) return c.fail("too many new records in one update");
            if (!try records.verify(gpa, c.parameters, r, owner)) return c.fail("bad signature");
            try known.put(gpa, r.line, {});
            try all.append(gpa, r);
        }
    }
    const normalized = normalize(gpa, owner, all.items) catch |err| switch (err) {
        error.RefRecordsFull, error.RefEntriesFull, error.RefBytesFull, error.CombsFull => |e| return c.fail(fullMessage(e)),
        else => |e| return e,
    };
    const new_state = try serialize(gpa, normalized);
    if (new_state.len > max_state) return c.fail(full_bytes); // can't happen within the limits (worst_state)
    return .{ .new_state = new_state };
}

/// Sorted 8-byte prefixes of BLAKE3(line), one per record.
pub fn summarizeState(c: *freenet.Contract, state: []const u8) ![]const u8 {
    const recs = try parseState(c.allocator, if (state.len == 0) records.header ++ "\n" else state);
    const out = try c.allocator.alloc([8]u8, recs.len);
    for (recs, out) |r, *h| h.* = lineHash(r.line);
    std.mem.sort([8]u8, out, {}, lessHash);
    return std.mem.sliceAsBytes(out);
}

/// The records whose hash isn't in `summary`, as lines (a delta).
pub fn getStateDelta(c: *freenet.Contract, state: []const u8, summary: []const u8) ![]const u8 {
    if (summary.len % 8 != 0) return c.fail("a summary is a list of 8-byte hashes");
    const theirs = std.mem.bytesAsSlice([8]u8, summary);
    const recs = try parseState(c.allocator, if (state.len == 0) records.header ++ "\n" else state);
    var out: std.Io.Writer.Allocating = .init(c.allocator);
    for (recs) |r| {
        const h = lineHash(r.line);
        if (std.sort.binarySearch([8]u8, theirs, h, orderHash) == null) try out.writer.print("{s}\n", .{r.line});
    }
    return out.written();
}

fn ownerOf(c: *freenet.Contract) error{ContractFailed}!Key {
    return records.checkParams(c.parameters) catch c.fail("parameters must be the owner's 32-byte public key followed by the hive name");
}

fn lineHash(line: []const u8) [8]u8 {
    return freenet.types.blake3(&.{line})[0..8].*;
}

fn orderHash(key: [8]u8, item: [8]u8) std.math.Order {
    return std.mem.order(u8, &key, &item);
}

fn lessHash(_: void, a: [8]u8, b: [8]u8) bool {
    return std.mem.order(u8, &a, &b) == .lt;
}

// ---- state ----------------------------------------------------------------------

pub fn parseState(gpa: Allocator, state: []const u8) ![]Record {
    if (!std.mem.startsWith(u8, state, records.header ++ "\n")) return error.InvalidState;
    return parseLines(gpa, state[records.header.len + 1 ..]) catch |err| switch (err) {
        error.InvalidRecord => error.InvalidState,
        else => |e| e,
    };
}

/// Record lines, each ending in '\n'.
pub fn parseLines(gpa: Allocator, text: []const u8) ![]Record {
    if (text.len > max_state) return error.InvalidRecord;
    if (text.len > 0 and text[text.len - 1] != '\n') return error.InvalidRecord;
    var out: std.ArrayList(Record) = .empty;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        if (line.len == 0) {
            if (it.peek() == null) break; // the final '\n'
            return error.InvalidRecord;
        }
        if (out.items.len >= max_lines) return error.InvalidRecord;
        try out.append(gpa, try records.parseLine(gpa, line));
    }
    return out.items;
}

pub fn serialize(gpa: Allocator, recs: []const Record) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    try out.writer.writeAll(records.header ++ "\n");
    for (recs) |r| try out.writer.print("{s}\n", .{r.line});
    return out.toOwnedSlice();
}

fn lessLine(_: void, a: Record, b: Record) bool {
    return std.mem.order(u8, a.line, b.line) == .lt;
}

fn findKey(keys: []const Key, k: Key) bool {
    for (keys) |x| if (std.mem.eql(u8, &x, &k)) return true;
    return false;
}

/// Signature-checked records (any order, duplicates allowed) -> the canonical
/// record list, sorted by line. See the file comment for the rules.
pub fn normalize(gpa: Allocator, owner: Key, recs: []const Record) ![]Record {
    const sorted = try gpa.dupe(Record, recs);
    std.mem.sort(Record, sorted, {}, lessLine);

    // 1. meta
    var meta: ?Record = null;
    metas: for (sorted) |r| if (r.body == .meta) {
        const m = r.body.meta;
        if (findKey(m.keepers, owner)) continue; // the owner is always a keeper, never listed
        for (m.retired) |x| if (std.mem.eql(u8, &x.key, &owner)) continue :metas;
        if (meta == null or m.version > meta.?.body.meta.version) meta = r; // sorted: ties keep the smaller line
    };
    const keepers: []const Key = if (meta) |m| m.body.meta.keepers else &.{};
    const retired: []const records.Retired = if (meta) |m| m.body.meta.retired else &.{};
    const isKeeper = struct {
        fn f(o: Key, ks: []const Key, k: Key) bool {
            return std.mem.eql(u8, &o, &k) or findKey(ks, k);
        }
    }.f;

    var out: std.ArrayList(Record) = .empty;
    if (meta) |m| try out.append(gpa, m);

    // 2 + 3. ref records: authorized, distinct, holding a slot's winner
    var ref_recs: std.ArrayList(Record) = .empty;
    for (sorted, 0..) |r, j| {
        if (r.body != .ref and r.body != .refs) continue;
        if (!isKeeper(owner, keepers, r.signer(owner))) continue;
        if (j > 0 and std.mem.eql(u8, sorted[j - 1].line, r.line)) continue; // the same line twice
        try ref_recs.append(gpa, r);
    }
    var slots: SlotMap = .empty;
    const kept = try keptRefRecords(gpa, ref_recs.items, &slots);
    var n_ref_records: usize = 0;
    var n_entries: usize = 0;
    var n_bytes: usize = 0;
    for (ref_recs.items, kept) |r, keep| if (keep) {
        n_ref_records += 1;
        n_entries += entryCount(r);
        n_bytes += r.line.len + 1;
        try out.append(gpa, r);
    };
    if (n_ref_records > max_ref_records) return error.RefRecordsFull;
    if (n_entries > max_ref_entries) return error.RefEntriesFull;
    if (n_bytes > max_ref_bytes) return error.RefBytesFull;

    // 2 + 4. combs: authorized, distinct, not covered
    var combs: std.ArrayList(Record) = .empty;
    for (sorted, 0..) |r, j| {
        if (r.body != .comb) continue;
        const cb = r.body.comb;
        const allowed = isKeeper(owner, keepers, cb.signer) or for (retired) |x| {
            if (std.mem.eql(u8, &x.key, &cb.signer)) break cb.n <= x.cap;
        } else false;
        if (!allowed) continue;
        if (j > 0 and sorted[j - 1].body == .comb and std.mem.eql(u8, sorted[j - 1].unsigned(), r.unsigned())) continue; // same record, another signature
        try combs.append(gpa, r);
    }
    // Covered combs. This compares every pair of combs, so it works on small
    // numbers (HV-06): each known key (owner, keepers, retired) gets an index,
    // and each coverer a table of counts by index. It computes exactly
    // `covers(b, x)` for every coverer b (tested against it).
    var known: std.ArrayList(Key) = .empty;
    try known.append(gpa, owner);
    try known.appendSlice(gpa, keepers);
    for (retired) |x| try known.append(gpa, x.key);

    // coverers: combs with covers, all of known keys (see the file comment);
    // a comb without covers can't cover anything (coverOf is 0 < n)
    var tables: std.ArrayList([]const u64) = .empty;
    for (combs.items) |b| {
        const cb = b.body.comb;
        if (cb.covers.len == 0) continue;
        const table = try gpa.alloc(u64, known.items.len);
        @memset(table, 0);
        const all_known = for (cb.covers) |e| {
            table[keyIndex(known.items, e.key) orelse break false] = e.n;
        } else true;
        if (all_known) try tables.append(gpa, table);
    }

    // x is covered by a table when table[x.signer] >= x.n and table[k] >= n for every
    // k:n in x.covers. A key no coverer can list makes x uncoverable.
    const Need = struct { index: usize, n: u64 };
    var need: std.ArrayList(Need) = .empty;
    var n_combs: usize = 0;
    for (combs.items) |x| {
        const cx = x.body.comb;
        need.clearRetainingCapacity();
        const coverable = blk: {
            try need.append(gpa, .{ .index = keyIndex(known.items, cx.signer) orelse break :blk false, .n = cx.n });
            for (cx.covers) |e| try need.append(gpa, .{ .index = keyIndex(known.items, e.key) orelse break :blk false, .n = e.n });
            break :blk true;
        };
        const covered = coverable and for (tables.items) |table| {
            const holds_all = for (need.items) |q| {
                if (table[q.index] < q.n) break false;
            } else true;
            if (holds_all) break true;
        } else false;
        if (!covered) {
            n_combs += 1;
            try out.append(gpa, x);
        }
    }
    if (n_combs > max_comb_lines) return error.CombsFull;

    // 5. snaps: a keeper's snapshot of a current tip, one per tip (the first
    // line), at most max_snaps (the first lines). Tips (the kept records'
    // winners: every winner is in a kept record) are looked up in a set, and
    // so are taken ones: thousands of tips, no pairs.
    var tips: std.StringHashMapUnmanaged(void) = .empty;
    var tips_read = false;
    var snapped: std.StringHashMapUnmanaged(void) = .empty;
    for (sorted) |r| {
        if (snapped.count() == max_snaps) break;
        if (r.body != .snap) continue;
        const sp = r.body.snap;
        if (!isKeeper(owner, keepers, sp.signer)) continue;
        if (!tips_read) try tipsOf(gpa, &slots, &tips);
        tips_read = true;
        if (!tips.contains(sp.target)) continue;
        if (snapped.contains(sp.target)) continue;
        try snapped.put(gpa, sp.target, {});
        try out.append(gpa, r);
    }

    std.mem.sort(Record, out.items, {}, lessLine);
    return out.items;
}

fn keyIndex(keys: []const Key, k: Key) ?usize {
    for (keys, 0..) |x, i| if (std.mem.eql(u8, &x, &k)) return i;
    return null;
}

fn lessBytes(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

/// One entry of a ref record: a `ref` line's (gen 0) or a `refs` batch's.
/// `rec` is the record's index in the list it came from.
pub const Cand = struct { signer: Key, name: []const u8, seq: u64, gen: u64, target: []const u8, line: []const u8, rec: u32 };

/// By name, then slot (the signer), then the slot's winner first: the
/// highest seq, then the higher gen, then the smaller line. Name first, so
/// one sort gives both the slots' winners and the effective refs.
fn lessCand(_: void, a: Cand, b: Cand) bool {
    switch (std.mem.order(u8, a.name, b.name)) {
        .lt => return true,
        .gt => return false,
        .eq => {},
    }
    switch (std.mem.order(u8, &a.signer, &b.signer)) {
        .lt => return true,
        .gt => return false,
        .eq => {},
    }
    if (a.seq != b.seq) return a.seq > b.seq;
    if (a.gen != b.gen) return a.gen > b.gen;
    return std.mem.order(u8, a.line, b.line) == .lt;
}

fn sameCandSlot(a: Cand, b: Cand) bool {
    return std.mem.eql(u8, &a.signer, &b.signer) and std.mem.eql(u8, a.name, b.name);
}

/// Every entry of the ref records in `recs` (other records are skipped),
/// sorted by `lessCand`: by name, then slot, each slot's winner first.
pub fn refCandidates(gpa: Allocator, recs: []const Record) ![]Cand {
    const out = try candidatesOf(gpa, recs, 0);
    std.mem.sort(Cand, out, {}, lessCand);
    return out;
}

/// The entries of the ref records in `recs`, unsorted; `rec` counts from `first`.
fn candidatesOf(gpa: Allocator, recs: []const Record, first: u32) ![]Cand {
    var out: std.ArrayList(Cand) = .empty;
    for (recs, 0..) |r, i| {
        const rec = first + @as(u32, @intCast(i));
        switch (r.body) {
            .ref => |x| try out.append(gpa, .{ .signer = x.signer, .name = x.name, .seq = x.seq, .gen = 0, .target = x.target, .line = r.line, .rec = rec }),
            .refs => |x| for (x.entries) |e| try out.append(gpa, .{ .signer = x.signer, .name = e.name, .seq = e.seq, .gen = x.gen, .target = e.target, .line = r.line, .rec = rec }),
            else => {},
        }
    }
    return out.items;
}

/// Each slot's winner: the slots of a list of ref records.
const SlotMap = std.HashMapUnmanaged(Slot, Cand, SlotContext, std.hash_map.default_max_load_percentage);

/// Which of `ref_recs` (distinct ref records of authorized signers) are kept:
/// those holding a slot's winner (rule 3). Each slot's winner goes in
/// `slots`, a hash map (no sort: a sort compares long shared name prefixes
/// over and over, HV-185's measurements).
fn keptRefRecords(gpa: Allocator, ref_recs: []const Record, slots: *SlotMap) ![]bool {
    for (ref_recs, 0..) |r, i| {
        const recs_one: []const Record = &.{r};
        for (try candidatesOf(gpa, recs_one, @intCast(i))) |x| {
            const gop = try slots.getOrPut(gpa, .{ .signer = x.signer, .name = x.name });
            if (!gop.found_existing or lessCand({}, x, gop.value_ptr.*)) gop.value_ptr.* = x;
        }
    }
    const kept = try gpa.alloc(bool, ref_recs.len);
    @memset(kept, false);
    var winners = slots.valueIterator();
    while (winners.next()) |x| kept[x.rec] = true;
    return kept;
}

/// HV-185, for clients (the git helper; web/hive.js `refRoom` is the same):
/// what the ref records among `recs` take once kept by rule 3, against the
/// limits: kept records, the entries in them (losers and deletions too) and
/// their bytes, lines and newlines. `recs` are a normalized state's records
/// plus records its signers would add (authorized: no signer is checked
/// here); a line twice counts once, as normalize drops it.
pub const RefRoom = struct {
    records: usize = 0,
    entries: usize = 0,
    bytes: usize = 0,

    /// Which limit it is over, if any (normalize's order).
    pub fn over(r: RefRoom) ?Full {
        if (r.records > max_ref_records) return error.RefRecordsFull;
        if (r.entries > max_ref_entries) return error.RefEntriesFull;
        if (r.bytes > max_ref_bytes) return error.RefBytesFull;
        return null;
    }
};

pub fn refRoom(gpa: Allocator, recs: []const Record) !RefRoom {
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    var ref_recs: std.ArrayList(Record) = .empty;
    for (recs) |r| {
        if (r.body != .ref and r.body != .refs) continue;
        if ((try seen.getOrPut(gpa, r.line)).found_existing) continue;
        try ref_recs.append(gpa, r);
    }
    var slots: SlotMap = .empty;
    const kept = try keptRefRecords(gpa, ref_recs.items, &slots);
    var room: RefRoom = .{};
    for (ref_recs.items, kept) |r, keep| if (keep) {
        room.records += 1;
        room.entries += entryCount(r);
        room.bytes += r.line.len + 1;
    };
    return room;
}

/// A ref slot: (signer, name).
const Slot = struct { signer: Key, name: []const u8 };

const SlotContext = struct {
    pub fn hash(_: SlotContext, k: Slot) u64 {
        var h: std.hash.Wyhash = .init(0);
        h.update(&k.signer);
        h.update(k.name);
        return h.final();
    }
    pub fn eql(_: SlotContext, a: Slot, b: Slot) bool {
        return std.mem.eql(u8, &a.signer, &b.signer) and std.mem.eql(u8, a.name, b.name);
    }
};

/// The effective refs' targets (as `effectiveRefs`, unordered) from the
/// slots' winners: per name the highest seq, ties to the smaller key.
fn tipsOf(gpa: Allocator, slots: anytype, out: *std.StringHashMapUnmanaged(void)) !void {
    var best: std.StringHashMapUnmanaged(Cand) = .empty;
    var it = slots.valueIterator();
    while (it.next()) |w| {
        const gop = try best.getOrPut(gpa, w.name);
        if (!gop.found_existing or w.seq > gop.value_ptr.seq or (w.seq == gop.value_ptr.seq and records.lessKey(w.signer, gop.value_ptr.signer))) gop.value_ptr.* = w.*;
    }
    var b = best.valueIterator();
    while (b.next()) |x| if (!std.mem.allEqual(u8, x.target, '0')) try out.put(gpa, x.target, {});
}

/// How many branches and tags a ref record moves.
pub fn entryCount(r: Record) usize {
    return switch (r.body) {
        .ref => 1,
        .refs => |x| x.entries.len,
        else => 0,
    };
}

/// `b` holds everything `x` holds: x's own push and everything x covers.
pub fn covers(b: records.Comb, x: records.Comb) bool {
    if (b.coverOf(x.signer) < x.n) return false;
    for (x.covers) |e| if (b.coverOf(e.key) < e.n) return false;
    return true;
}

pub const Effective = struct { name: []const u8, target: []const u8, signer: Key, seq: u64 };

/// What each ref points to, sorted by name: the highest seq among the
/// (normalized) slots' winners; ties go to the smaller signer key. Deleted
/// refs are left out. Clients compute the same thing.
pub fn effectiveRefs(gpa: Allocator, normalized: []const Record) ![]Effective {
    return effectiveOf(gpa, try refCandidates(gpa, normalized));
}

/// `effectiveRefs` from `refCandidates`' sorted list: within a name, the
/// slots come by signer and each slot's winner first, so the first winner
/// with the highest seq is the one the smaller key holds.
fn effectiveOf(gpa: Allocator, cands: []const Cand) ![]Effective {
    var out: std.ArrayList(Effective) = .empty;
    for (cands, 0..) |x, k| {
        if (k > 0 and sameCandSlot(cands[k - 1], x)) continue; // a slot's loser
        const last = if (out.items.len > 0) &out.items[out.items.len - 1] else null;
        if (last != null and std.mem.eql(u8, last.?.name, x.name)) {
            if (x.seq > last.?.seq) last.?.* = .{ .name = x.name, .target = x.target, .signer = x.signer, .seq = x.seq };
        } else try out.append(gpa, .{ .name = x.name, .target = x.target, .signer = x.signer, .seq = x.seq });
    }
    var kept: std.ArrayList(Effective) = .empty;
    for (out.items) |e| if (!std.mem.allEqual(u8, e.target, '0')) try kept.append(gpa, e);
    return kept.items;
}

// ---- tests ------------------------------------------------------------------------

const t = freenet.testing;
const testing = std.testing;
const Ed25519 = std.crypto.sign.Ed25519;

const repeat = records.repeat;
const empty = records.header ++ "\n";
const sha_a = repeat("a", 40);
const sha_b = repeat("b", 40);
const sha_c = repeat("c", 40);

const Fixture = struct {
    arena: std.heap.ArenaAllocator,
    owner: Ed25519.KeyPair,
    theo: Ed25519.KeyPair,
    juno: Ed25519.KeyPair,
    params: []const u8,

    fn init() !*Fixture {
        const f = try testing.allocator.create(Fixture);
        f.* = .{
            .arena = .init(testing.allocator),
            .owner = records.testKeyPair(1),
            .theo = records.testKeyPair(2),
            .juno = records.testKeyPair(3),
            .params = undefined,
        };
        f.params = try records.hiveParams(f.arena.allocator(), f.pk(f.owner), "hive");
        return f;
    }

    fn deinit(f: *Fixture) void {
        f.arena.deinit();
        testing.allocator.destroy(f);
    }

    fn pk(_: *Fixture, kp: Ed25519.KeyPair) Key {
        return kp.public_key.toBytes();
    }

    fn line(f: *Fixture, kp: Ed25519.KeyPair, body: records.Body) ![]const u8 {
        const a = f.arena.allocator();
        return std.fmt.allocPrint(a, "{s}\n", .{try records.sign(a, kp, f.params, body)});
    }

    /// Signed without `records.sign`'s checks: for records the contract must refuse.
    fn rawLine(f: *Fixture, kp: Ed25519.KeyPair, body: records.Body) ![]const u8 {
        const a = f.arena.allocator();
        const unsigned_part = try records.formatBody(a, body);
        const sig = try kp.sign(try records.signedMessage(a, f.params, unsigned_part), null);
        return std.fmt.allocPrint(a, "{s} {x}\n", .{ unsigned_part, &sig.toBytes() });
    }

    fn meta(f: *Fixture, version: u64, keepers: []const Key, retired: []const records.Retired) ![]const u8 {
        const a = f.arena.allocator();
        const sorted = try a.dupe(Key, keepers);
        std.mem.sort(Key, sorted, {}, struct {
            fn lt(_: void, x: Key, y: Key) bool {
                return records.lessKey(x, y);
            }
        }.lt);
        return f.line(f.owner, .{ .meta = .{ .version = version, .keepers = sorted, .retired = retired } });
    }

    /// A `refs` batch; `entries` in any order (sorted here).
    fn batch(f: *Fixture, kp: Ed25519.KeyPair, gen: u64, entries: []const records.Entry) ![]const u8 {
        const a = f.arena.allocator();
        const sorted = try a.dupe(records.Entry, entries);
        std.mem.sort(records.Entry, sorted, {}, struct {
            fn lt(_: void, x: records.Entry, y: records.Entry) bool {
                return std.mem.order(u8, x.name, y.name) == .lt;
            }
        }.lt);
        return f.line(kp, .{ .refs = .{ .signer = f.pk(kp), .gen = gen, .entries = sorted } });
    }

    /// The effective refs as "<name>=<target's first char>", in order.
    fn tips(f: *Fixture, state: []const u8) ![]const []const u8 {
        const a = f.arena.allocator();
        var out: std.ArrayList([]const u8) = .empty;
        for (try f.effective(state)) |e| try out.append(a, try std.fmt.allocPrint(a, "{s}={c}", .{ e.name, e.target[0] }));
        return out.items;
    }

    /// How many ref records (`ref` lines, `refs` batches) a state keeps.
    fn refRecords(f: *Fixture, state: []const u8) !usize {
        var n: usize = 0;
        for (try parseState(f.arena.allocator(), state)) |r| n += @intFromBool(r.body == .ref or r.body == .refs);
        return n;
    }

    fn ref(f: *Fixture, kp: Ed25519.KeyPair, name: []const u8, seq: u64, target: []const u8) ![]const u8 {
        return f.line(kp, .{ .ref = .{ .name = name, .signer = f.pk(kp), .seq = seq, .target = target } });
    }

    fn comb(f: *Fixture, kp: Ed25519.KeyPair, n: u64, id_byte: u8, covers_: []const records.Cover) ![]const u8 {
        return f.line(kp, .{ .comb = .{ .signer = f.pk(kp), .n = n, .id = @splat(id_byte), .covers = covers_ } });
    }

    fn snap(f: *Fixture, kp: Ed25519.KeyPair, target: []const u8, id_byte: u8) ![]const u8 {
        return f.line(kp, .{ .snap = .{ .signer = f.pk(kp), .target = target, .id = @splat(id_byte) } });
    }

    /// The snaps in a state as "<target's first char><id byte>", sorted.
    fn snaps(f: *Fixture, state: []const u8) ![]const []const u8 {
        const a = f.arena.allocator();
        var out: std.ArrayList([]const u8) = .empty;
        for (try parseState(a, state)) |r| if (r.body == .snap) try out.append(a, try std.fmt.allocPrint(a, "{c}{x:0>2}", .{ r.body.snap.target[0], r.body.snap.id[0] }));
        std.mem.sort([]const u8, out.items, {}, struct {
            fn lt(_: void, x: []const u8, y: []const u8) bool {
                return std.mem.order(u8, x, y) == .lt;
            }
        }.lt);
        return out.items;
    }

    /// Merges `deltas` into `state`, one update each, and returns the new state.
    fn apply(f: *Fixture, state: []const u8, deltas: []const []const u8) ![]const u8 {
        var cur = state;
        for (deltas) |d| {
            const res = try t.update(Self, f.params, cur, &.{.{ .delta = d }});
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

    fn effective(f: *Fixture, state: []const u8) ![]Effective {
        const a = f.arena.allocator();
        return effectiveRefs(a, try parseState(a, state));
    }

    fn combIds(f: *Fixture, state: []const u8) ![]const u8 {
        const a = f.arena.allocator();
        var ids: std.ArrayList(u8) = .empty;
        for (try parseState(a, state)) |r| if (r.body == .comb) try ids.append(a, r.body.comb.id[0]);
        std.mem.sort(u8, ids.items, {}, std.sort.asc(u8));
        return ids.items;
    }
};

const Self = @This();

fn expectValid(params: []const u8, state: []const u8) !void {
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(@This(), params, state, .{})).ok);
}

test "an empty hive is valid; garbage isn't" {
    const f = try Fixture.init();
    defer f.deinit();
    try expectValid(f.params, empty);
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(@This(), f.params, "hello", .{})).ok);
    try testing.expectEqualStrings(
        "parameters must be the owner's 32-byte public key followed by the hive name",
        (try t.validate(@This(), "short", empty, .{})).err.other,
    );
}

test "the owner pushes; the branch moves with higher seqs only" {
    const f = try Fixture.init();
    defer f.deinit();
    const s = try f.apply("", &.{
        try f.comb(f.owner, 1, 0x01, &.{}),
        try f.ref(f.owner, "refs/heads/main", 1, sha_a),
        try f.ref(f.owner, "refs/heads/main", 3, sha_c),
        try f.ref(f.owner, "refs/heads/main", 2, sha_b), // late and lower: ignored
    });
    try expectValid(f.params, s);
    const refs = try f.effective(s);
    try testing.expectEqual(@as(usize, 1), refs.len);
    try testing.expectEqualStrings(sha_c, refs[0].target);
    try testing.expectEqualStrings(&.{0x01}, try f.combIds(s));
}

test "strangers can't push; keepers can, until they are removed" {
    const f = try Fixture.init();
    defer f.deinit();
    // theo isn't a keeper yet: his records are dropped
    var s = try f.apply(empty, &.{
        try f.ref(f.theo, "refs/heads/main", 9, sha_b),
        try f.comb(f.theo, 1, 0x02, &.{}),
    });
    try testing.expectEqualStrings(empty, s);

    // the owner adds him; now his higher seq wins
    s = try f.apply(s, &.{
        try f.meta(1, &.{f.pk(f.theo)}, &.{}),
        try f.ref(f.owner, "refs/heads/main", 4, sha_a),
        try f.ref(f.theo, "refs/heads/main", 5, sha_b),
        try f.comb(f.theo, 1, 0x02, &.{}),
    });
    try expectValid(f.params, s);
    try testing.expectEqualStrings(sha_b, (try f.effective(s))[0].target);

    // retired with cap 1: his comb stays, his ref slot goes, the owner's slot wins again
    s = try f.apply(s, &.{
        try f.meta(2, &.{}, &.{.{ .key = f.pk(f.theo), .cap = 1 }}),
        try f.comb(f.theo, 2, 0x03, &.{}), // after the cap: dropped
    });
    try expectValid(f.params, s);
    try testing.expectEqualStrings(sha_a, (try f.effective(s))[0].target);
    try testing.expectEqualStrings(&.{0x02}, try f.combIds(s));
}

test "a forged record is refused" {
    const f = try Fixture.init();
    defer f.deinit();
    // juno signs a meta that makes juno a keeper: it isn't the owner's signature
    const forged = try f.line(f.juno, .{ .meta = .{ .version = 1, .keepers = &.{f.pk(f.juno)} } });
    const res = try t.update(@This(), f.params, empty, &.{.{ .delta = forged }});
    try testing.expectEqualStrings("bad signature", res.err.invalid_update_with_info);

    // a record from another hive
    const other_params = try records.hiveParams(f.arena.allocator(), f.pk(f.owner), "other");
    const elsewhere = try std.fmt.allocPrint(f.arena.allocator(), "{s}\n", .{try records.sign(f.arena.allocator(), f.owner, other_params, .{ .meta = .{ .version = 1 } })});
    const res2 = try t.update(@This(), f.params, empty, &.{.{ .delta = elsewhere }});
    try testing.expectEqualStrings("bad signature", res2.err.invalid_update_with_info);
}

test "deleting a branch" {
    const f = try Fixture.init();
    defer f.deinit();
    const s = try f.apply(empty, &.{
        try f.ref(f.owner, "refs/heads/main", 1, sha_a),
        try f.ref(f.owner, "refs/heads/old", 1, sha_b),
        try f.ref(f.owner, "refs/heads/old", 2, repeat("0", 40)),
    });
    const refs = try f.effective(s);
    try testing.expectEqual(@as(usize, 1), refs.len);
    try testing.expectEqualStrings("refs/heads/main", refs[0].name);
}

test "snapshots: a keeper's, of a current tip, one per tip" {
    const f = try Fixture.init();
    defer f.deinit();
    var s = try f.apply(empty, &.{
        try f.meta(1, &.{f.pk(f.theo)}, &.{}),
        try f.ref(f.owner, "refs/heads/main", 1, sha_a),
        try f.ref(f.owner, "refs/heads/dev", 1, sha_c),
    });
    s = try f.apply(s, &.{
        try std.mem.concat(f.arena.allocator(), u8, &.{
            try f.snap(f.owner, sha_a, 0x01),
            try f.snap(f.theo, sha_a, 0x02), // the same tip: only the smaller line stays
            try f.snap(f.juno, sha_c, 0x03), // not a keeper
            try f.snap(f.owner, sha_b, 0x04), // not a tip
        }),
    });
    try expectValid(f.params, s);
    const first_a: []const u8 = if (records.lessKey(f.pk(f.owner), f.pk(f.theo))) "a01" else "a02";
    try testing.expectEqualDeep(@as([]const []const u8, &.{first_a}), try f.snaps(s));

    // main moves on: its old snap goes, the new one stays; dev's tip gets one too
    s = try f.apply(s, &.{
        try f.ref(f.owner, "refs/heads/main", 2, sha_b),
        try f.snap(f.owner, sha_b, 0x05),
        try f.snap(f.theo, sha_c, 0x06),
    });
    try expectValid(f.params, s);
    try testing.expectEqualDeep(@as([]const []const u8, &.{ "b05", "c06" }), try f.snaps(s));

    // a retired keeper's snaps go (they may keep combs, not move or describe branches)
    s = try f.apply(s, &.{try f.meta(2, &.{}, &.{.{ .key = f.pk(f.theo), .cap = 9 }})});
    try expectValid(f.params, s);
    try testing.expectEqualDeep(@as([]const []const u8, &.{"b05"}), try f.snaps(s));
}

test "snapshots merge in any order once their refs are there" {
    const f = try Fixture.init();
    defer f.deinit();
    const base = try f.apply(empty, &.{
        try f.meta(1, &.{f.pk(f.theo)}, &.{}),
        try f.ref(f.owner, "refs/heads/main", 1, sha_a),
        try f.ref(f.theo, "refs/heads/dev", 1, sha_b),
    });
    const items = [_][]const u8{
        try f.snap(f.owner, sha_a, 0x01), try f.snap(f.theo, sha_a, 0x02), try f.snap(f.theo, sha_b, 0x03),
        try f.snap(f.owner, sha_c, 0x04), try f.snap(f.juno, sha_b, 0x05), try f.snap(f.owner, sha_b, 0x06),
    };
    var prng: std.Random.DefaultPrng = .init(0x5a9);
    const rand = prng.random();
    var first: ?[]const u8 = null;
    var order = items;
    for (0..30) |_| {
        rand.shuffle([]const u8, &order);
        var s = base;
        for (order) |x| s = try f.apply(s, &.{x});
        if (first) |want| try testing.expectEqualStrings(want, s) else first = s;
    }
    try expectValid(f.params, first.?);
    try testing.expectEqual(@as(usize, 2), (try f.snaps(first.?)).len);
}

test "compaction drops covered combs and keeps concurrent pushes" {
    const f = try Fixture.init();
    defer f.deinit();
    const theo = f.pk(f.theo);
    const owner = f.pk(f.owner);
    var s = try f.apply(empty, &.{
        try f.meta(1, &.{theo}, &.{}),
        try f.comb(f.owner, 1, 0x01, &.{}),
        try f.comb(f.owner, 2, 0x02, &.{}),
        try f.comb(f.theo, 1, 0x03, &.{}),
    });
    try testing.expectEqualStrings(&.{ 0x01, 0x02, 0x03 }, try f.combIds(s));

    // the owner compacts everything seen so far into 0x10; meanwhile theo pushes 0x04
    const owner_cover: records.Cover = .{ .key = owner, .n = 2 };
    const theo_cover: records.Cover = .{ .key = theo, .n = 1 };
    const sorted_covers = if (records.lessKey(owner, theo)) &[_]records.Cover{ owner_cover, theo_cover } else &[_]records.Cover{ theo_cover, owner_cover };
    s = try f.apply(s, &.{
        try f.comb(f.theo, 2, 0x04, &.{}),
        try f.comb(f.owner, 3, 0x10, sorted_covers),
    });
    try expectValid(f.params, s);
    try testing.expectEqualStrings(&.{ 0x04, 0x10 }, try f.combIds(s));

    // a later compaction covers the earlier one (and theo's push)
    const theo_cover2: records.Cover = .{ .key = theo, .n = 2 };
    const owner_cover2: records.Cover = .{ .key = owner, .n = 3 };
    const covers2 = if (records.lessKey(owner, theo)) &[_]records.Cover{ owner_cover2, theo_cover2 } else &[_]records.Cover{ theo_cover2, owner_cover2 };
    s = try f.apply(s, &.{try f.comb(f.theo, 3, 0x20, covers2)});
    try testing.expectEqualStrings(&.{0x20}, try f.combIds(s));

    // a stale comb arriving afterwards stays covered
    s = try f.apply(s, &.{try f.comb(f.owner, 1, 0x01, &.{})});
    try testing.expectEqualStrings(&.{0x20}, try f.combIds(s));
}

test "a compaction that misses another's covers doesn't drop it" {
    const f = try Fixture.init();
    defer f.deinit();
    const theo = f.pk(f.theo);
    const owner = f.pk(f.owner);
    // b1 covers owner:1; b2 covers theo:1 only, so b2 doesn't cover b1 (b1 needs owner >= 2 and owner >= 1)
    const s = try f.apply(empty, &.{
        try f.meta(1, &.{theo}, &.{}),
        try f.comb(f.owner, 2, 0x11, &.{.{ .key = owner, .n = 1 }}),
        try f.comb(f.theo, 2, 0x12, &.{.{ .key = theo, .n = 1 }}),
    });
    try testing.expectEqualStrings(&.{ 0x11, 0x12 }, try f.combIds(s));
}

test "a comb that lists an unknown key covers nothing, and stays" {
    const f = try Fixture.init();
    defer f.deinit();
    const theo = f.pk(f.theo);
    const owner = f.pk(f.owner);
    const juno = f.pk(f.juno); // never a keeper
    const sortCovers = struct {
        fn sort(a: records.Cover, b: records.Cover) [2]records.Cover {
            return if (records.lessKey(a.key, b.key)) .{ a, b } else .{ b, a };
        }
    }.sort;
    const with_juno = sortCovers(.{ .key = owner, .n = 1 }, .{ .key = juno, .n = 1 });
    var s = try f.apply(empty, &.{
        try f.meta(1, &.{theo}, &.{}),
        try f.comb(f.owner, 1, 0x01, &.{}),
        try f.comb(f.theo, 1, 0x03, &.{}),
        try f.comb(f.owner, 2, 0x10, &with_juno),
    });
    try expectValid(f.params, s);
    try testing.expectEqualStrings(&.{ 0x01, 0x03, 0x10 }, try f.combIds(s));

    // a proper compaction drops 0x01 and 0x03, but not 0x10: it lacks juno's entry
    const proper = sortCovers(.{ .key = owner, .n = 2 }, .{ .key = theo, .n = 1 });
    s = try f.apply(s, &.{try f.comb(f.owner, 3, 0x20, &proper)});
    try expectValid(f.params, s);
    try testing.expectEqualStrings(&.{ 0x10, 0x20 }, try f.combIds(s));
}

test "removing a keeper keeps compactions that cover them; retiring keeps them covering" {
    const f = try Fixture.init();
    defer f.deinit();
    const theo = f.pk(f.theo);
    const owner = f.pk(f.owner);
    const oc: records.Cover = .{ .key = owner, .n = 1 };
    const tc: records.Cover = .{ .key = theo, .n = 1 };
    const both = if (records.lessKey(owner, theo)) &[_]records.Cover{ oc, tc } else &[_]records.Cover{ tc, oc };
    const early = try f.comb(f.owner, 1, 0x01, &.{});
    const base = try f.apply(empty, &.{
        try f.meta(1, &.{theo}, &.{}),
        early,
        try f.comb(f.theo, 1, 0x03, &.{}),
        try f.comb(f.owner, 2, 0x10, both),
    });
    try testing.expectEqualStrings(&.{0x10}, try f.combIds(base));

    // retired: theo's key is still known, so 0x10 still covers 0x01 when it comes again
    const retired = try f.apply(base, &.{ try f.meta(2, &.{}, &.{.{ .key = theo, .cap = 1 }}), early });
    try expectValid(f.params, retired);
    try testing.expectEqualStrings(&.{0x10}, try f.combIds(retired));

    // removed outright: 0x10 stays but covers nothing, so 0x01 is kept when it comes again
    const removed = try f.apply(base, &.{ try f.meta(2, &.{}, &.{}), early });
    try expectValid(f.params, removed);
    try testing.expectEqualStrings(&.{ 0x01, 0x10 }, try f.combIds(removed));
}

test "normalize drops exactly the combs a coverer covers (by the definition)" {
    // Signatures aren't checked in normalize, so records get a dummy one.
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const owner: Key = @splat(0x10);
    const k1: Key = @splat(0x20);
    const k2: Key = @splat(0x30);
    const ret: Key = @splat(0x40);
    const stranger: Key = @splat(0x50);
    const all = [_]Key{ owner, k1, k2, ret, stranger }; // sorted
    const signers = [_]Key{ owner, k1, k2, ret };
    const dummy_sig = " " ++ repeat("0", records.sig_hex_len);
    const meta = try records.parseLine(a, try std.mem.concat(a, u8, &.{
        try records.formatBody(a, .{ .meta = .{ .version = 1, .keepers = &.{ k1, k2 }, .retired = &.{.{ .key = ret, .cap = 1000 }} } }),
        dummy_sig,
    }));

    var prng: std.Random.DefaultPrng = .init(0xc0e5);
    const rand = prng.random();
    for (0..300) |_| {
        var recs: std.ArrayList(Record) = .empty;
        try recs.append(a, meta);
        for (0..rand.intRangeAtMost(usize, 1, 12)) |_| {
            const signer = signers[rand.uintLessThan(usize, signers.len)];
            const n = rand.intRangeAtMost(u64, 1, 4);
            var covers_: std.ArrayList(records.Cover) = .empty;
            for (all) |k| if (rand.uintLessThan(u8, 3) == 0) {
                const max = if (std.mem.eql(u8, &k, &signer)) n - 1 else 4;
                if (max > 0) try covers_.append(a, .{ .key = k, .n = rand.intRangeAtMost(u64, 1, max) });
            };
            const body: records.Body = .{ .comb = .{ .signer = signer, .n = n, .id = @splat(rand.int(u2)), .covers = covers_.items } };
            try recs.append(a, try records.parseLine(a, try std.mem.concat(a, u8, &.{ try records.formatBody(a, body), dummy_sig })));
        }

        const got = try normalize(a, owner, recs.items);

        // by the definition: distinct combs, minus those some coverer covers
        var distinct: std.ArrayList(Record) = .empty;
        for (recs.items) |r| if (r.body == .comb) {
            const seen = for (distinct.items) |d| {
                if (std.mem.eql(u8, d.line, r.line)) break true;
            } else false;
            if (!seen) try distinct.append(a, r);
        };
        var want: usize = 0;
        for (distinct.items) |x| {
            const covered = for (distinct.items) |b| {
                const cb = b.body.comb;
                const coverer = cb.covers.len > 0 and for (cb.covers) |e| {
                    if (std.mem.eql(u8, &e.key, &stranger)) break false;
                } else true;
                if (coverer and covers(cb, x.body.comb)) break true;
            } else false;
            const kept = for (got) |g| {
                if (std.mem.eql(u8, g.line, x.line)) break true;
            } else false;
            try testing.expectEqual(!covered, kept);
            if (!covered) want += 1;
        }
        try testing.expectEqual(want + 1, got.len); // + the meta
    }
}

test "merging is commutative and idempotent" {
    const f = try Fixture.init();
    defer f.deinit();
    const theo = f.pk(f.theo);
    const owner = f.pk(f.owner);
    const oc: records.Cover = .{ .key = owner, .n = 2 };
    const tc: records.Cover = .{ .key = theo, .n = 1 };
    const both = if (records.lessKey(owner, theo)) &[_]records.Cover{ oc, tc } else &[_]records.Cover{ tc, oc };

    // the meta goes first (see the file comment: records from keepers the
    // peer doesn't know yet wait for the next sync)
    const meta = try f.meta(1, &.{theo}, &.{});
    const items = [_][]const u8{
        try f.comb(f.owner, 1, 0x01, &.{}),
        try f.comb(f.owner, 2, 0x02, &.{}),
        try f.comb(f.theo, 1, 0x03, &.{}),
        try f.comb(f.theo, 2, 0x04, &.{}),
        try f.comb(f.owner, 3, 0x10, both),
        try f.ref(f.owner, "refs/heads/main", 1, sha_a),
        try f.ref(f.owner, "refs/heads/main", 2, sha_b),
        try f.ref(f.theo, "refs/heads/main", 2, sha_c),
        try f.ref(f.theo, "refs/heads/hex", 1, sha_a),
        try f.ref(f.juno, "refs/heads/main", 99, sha_a), // not a keeper
        try f.meta(1, &.{theo}, &.{}), // again
    };

    var prng: std.Random.DefaultPrng = .init(0xbee);
    const rand = prng.random();
    var first: ?[]const u8 = null;
    var order = items;
    for (0..40) |_| {
        rand.shuffle([]const u8, &order);
        // random batch sizes: several records per update, sometimes repeated
        var s = try f.apply(empty, &.{meta});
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
    try testing.expectEqualStrings(&.{ 0x04, 0x10 }, try f.combIds(first.?));
    const refs = try f.effective(first.?);
    try testing.expectEqual(@as(usize, 2), refs.len);
    try testing.expectEqualStrings("refs/heads/hex", refs[0].name);
    // main: owner and theo both at seq 2; the smaller key wins
    try testing.expectEqualStrings(if (records.lessKey(owner, theo)) sha_b else sha_c, refs[1].target);
}

test "a keeper's records that arrive before the meta catch up on the next sync" {
    const f = try Fixture.init();
    defer f.deinit();
    const meta = try f.meta(1, &.{f.pk(f.theo)}, &.{});
    const push = try f.ref(f.theo, "refs/heads/main", 1, sha_a);

    const peer_a = try f.apply(empty, &.{ meta, push }); // in order
    var peer_b = try f.apply(empty, &.{ push, meta }); // push dropped
    try testing.expect(!std.mem.eql(u8, peer_a, peer_b));

    // sync: b sends its summary, a answers with what b lacks
    const summary = (try t.summarize(@This(), f.params, peer_b)).ok;
    const delta = (try t.delta(@This(), f.params, peer_a, summary)).ok;
    try testing.expectEqualStrings(push, delta);
    peer_b = try f.apply(peer_b, &.{delta});
    try testing.expectEqualStrings(peer_a, peer_b);

    // in sync: nothing to send
    const summary2 = (try t.summarize(@This(), f.params, peer_b)).ok;
    try testing.expectEqual(@as(usize, 0), (try t.delta(@This(), f.params, peer_a, summary2)).ok.len);
}

test "states must be canonical" {
    const f = try Fixture.init();
    defer f.deinit();
    const a = try f.ref(f.owner, "refs/heads/a", 1, sha_a);
    const b = try f.ref(f.owner, "refs/heads/b", 1, sha_b);
    const good = try f.apply(empty, &.{ a, b });
    try expectValid(f.params, good);
    const al = f.arena.allocator();
    for ([_][]const u8{
        try std.mem.concat(al, u8, &.{ empty, b, a }), // unsorted
        try std.mem.concat(al, u8, &.{ empty, a, a, b }), // duplicate
        try std.mem.concat(al, u8, &.{ empty, a, b, try f.ref(f.owner, "refs/heads/a", 2, sha_c) }), // two seqs in one slot
        try std.mem.concat(al, u8, &.{ empty, a, b, try f.ref(f.juno, "refs/heads/z", 1, sha_c) }), // a stranger's record
        good[0 .. good.len - 1], // no final newline
    }) |bad| try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(@This(), f.params, bad, .{})).ok);
}

test "a full hive refuses more" {
    const f = try Fixture.init();
    defer f.deinit();
    const al = f.arena.allocator();
    var lines: std.ArrayList(u8) = .empty;
    for (1..max_comb_lines + 1) |n| try lines.appendSlice(al, try f.comb(f.owner, n, @truncate(n), &.{}));
    const full = try f.apply(empty, &.{lines.items});
    try expectValid(f.params, full);
    const res = try t.update(@This(), f.params, full, &.{.{ .delta = try f.comb(f.owner, max_comb_lines + 1, 0, &.{}) }});
    try testing.expectEqualStrings(full_combs, res.err.invalid_update_with_info);
    try testing.expectEqualStrings("the hive is full: it lists at most 512 pushes. Compact them (git hive compact), then try again", full_combs);
    // compacting makes room
    const compacted = try f.apply(full, &.{try f.comb(f.owner, max_comb_lines + 1, 0xff, &.{.{ .key = f.pk(f.owner), .n = max_comb_lines }})});
    try testing.expectEqual(@as(usize, 1), (try f.combIds(compacted)).len);
}

// ---- ref batches (HV-185) --------------------------------------------------------

test "a batch is kept while one of its entries wins its slot" {
    const f = try Fixture.init();
    defer f.deinit();
    const b1 = try f.batch(f.owner, 1, &.{ .{ .name = "refs/heads/a", .seq = 1, .target = sha_a }, .{ .name = "refs/heads/b", .seq = 1, .target = sha_a } });
    var s = try f.apply(empty, &.{b1});
    try expectValid(f.params, s);
    try testing.expectEqualDeep(@as([]const []const u8, &.{ "refs/heads/a=a", "refs/heads/b=a" }), try f.tips(s));
    // a moves on in another batch: b1 still holds b's winner, so both stay
    s = try f.apply(s, &.{try f.batch(f.owner, 2, &.{.{ .name = "refs/heads/a", .seq = 2, .target = sha_b }})});
    try expectValid(f.params, s);
    try testing.expectEqual(@as(usize, 2), try f.refRecords(s));
    try testing.expectEqualDeep(@as([]const []const u8, &.{ "refs/heads/a=b", "refs/heads/b=a" }), try f.tips(s));
    // b moves on too, as a single ref line: b1 holds no winner and drops out
    s = try f.apply(s, &.{try f.ref(f.owner, "refs/heads/b", 2, sha_c)});
    try expectValid(f.params, s);
    try testing.expectEqual(@as(usize, 2), try f.refRecords(s));
    try testing.expect(std.mem.indexOf(u8, s, b1) == null);
    try testing.expectEqualDeep(@as([]const []const u8, &.{ "refs/heads/a=b", "refs/heads/b=c" }), try f.tips(s));
    // b1 again (a peer that still has it): it wins nothing, so it isn't kept
    try testing.expectEqualStrings(s, try f.apply(s, &.{b1}));
    // a deletion is an entry: it wins its slot, and the branch is gone
    s = try f.apply(s, &.{try f.batch(f.owner, 3, &.{.{ .name = "refs/heads/a", .seq = 3, .target = records.repeat("0", 40) }})});
    try expectValid(f.params, s);
    try testing.expectEqualDeep(@as([]const []const u8, &.{"refs/heads/b=c"}), try f.tips(s));
}

test "a compaction keeps seqs and replaces the records before it; another keeper's newer move still wins" {
    const f = try Fixture.init();
    defer f.deinit();
    var s = try f.apply(empty, &.{
        try f.meta(1, &.{f.pk(f.theo)}, &.{}),
        try f.ref(f.owner, "refs/heads/main", 4, sha_a),
        try f.ref(f.owner, "refs/tags/v1", 1, sha_a),
        try f.batch(f.owner, 1, &.{ .{ .name = "refs/tags/v2", .seq = 1, .target = sha_b }, .{ .name = "refs/tags/v3", .seq = 1, .target = sha_b } }),
        try f.batch(f.owner, 2, &.{.{ .name = "refs/tags/v3", .seq = 2, .target = sha_c }}),
        try f.ref(f.theo, "refs/heads/main", 5, sha_c), // theo moved main after the owner
    });
    try expectValid(f.params, s);
    try testing.expectEqual(@as(usize, 5), try f.refRecords(s));
    const before = try f.tips(s);
    try testing.expectEqualDeep(@as([]const []const u8, &.{ "refs/heads/main=c", "refs/tags/v1=a", "refs/tags/v2=b", "refs/tags/v3=c" }), before);

    // the owner compacts: one batch of their slots' winners, the same seqs, a higher gen
    const compaction = try f.batch(f.owner, 3, &.{
        .{ .name = "refs/heads/main", .seq = 4, .target = sha_a },
        .{ .name = "refs/tags/v1", .seq = 1, .target = sha_a },
        .{ .name = "refs/tags/v2", .seq = 1, .target = sha_b },
        .{ .name = "refs/tags/v3", .seq = 2, .target = sha_c },
    });
    s = try f.apply(s, &.{compaction});
    try expectValid(f.params, s);
    try testing.expectEqual(@as(usize, 2), try f.refRecords(s)); // the compaction and theo's line
    try testing.expectEqualDeep(before, try f.tips(s)); // nothing moved: theo's main still wins
    // the records it replaced, sent again, stay out
    try testing.expectEqualStrings(s, try f.apply(s, &.{try f.ref(f.owner, "refs/tags/v1", 1, sha_a)}));

    // an equal seq with a lower gen loses: an old line can't take a slot back
    const old_gen = try f.batch(f.owner, 2, &.{.{ .name = "refs/tags/v1", .seq = 1, .target = sha_c }});
    try testing.expectEqualStrings(s, try f.apply(s, &.{old_gen}));
    // and with the same gen, the smaller line wins (two devices, one key): deterministic either way
    const twin = try f.batch(f.owner, 3, &.{.{ .name = "refs/tags/v1", .seq = 1, .target = sha_c }});
    const s2 = try f.apply(s, &.{twin});
    try expectValid(f.params, s2);
    try testing.expectEqualStrings(s2, try f.apply(try f.apply(empty, &.{ try f.meta(1, &.{f.pk(f.theo)}, &.{}), twin }), &.{s[records.header.len + 1 ..]}));
}

test "strangers' and retired keepers' batches don't count" {
    const f = try Fixture.init();
    defer f.deinit();
    var s = try f.apply(empty, &.{
        try f.meta(1, &.{f.pk(f.theo)}, &.{}),
        try f.batch(f.theo, 1, &.{.{ .name = "refs/heads/dev", .seq = 1, .target = sha_b }}),
        try f.batch(f.juno, 1, &.{.{ .name = "refs/heads/main", .seq = 9, .target = sha_c }}),
    });
    try testing.expectEqualDeep(@as([]const []const u8, &.{"refs/heads/dev=b"}), try f.tips(s));
    s = try f.apply(s, &.{try f.meta(2, &.{}, &.{.{ .key = f.pk(f.theo), .cap = 9 }})});
    try expectValid(f.params, s);
    try testing.expectEqual(@as(usize, 0), (try f.tips(s)).len);
}

/// What the rule says, by its definition, over every record at once: a ref
/// record is kept iff some entry of it is its slot's maximum (seq, gen, then
/// the smaller line) among all authorized entries.
fn keptByDefinition(gpa: Allocator, owner: Key, keepers: []const Key, recs: []const Record) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    for (recs) |r| {
        if (r.body != .ref and r.body != .refs) continue;
        if (!std.mem.eql(u8, &r.signer(owner), &owner) and !findKey(keepers, r.signer(owner))) continue;
        var wins = false;
        for (try refCandidates(gpa, &.{r})) |e| {
            var beaten = false;
            for (recs) |o| {
                if (o.body != .ref and o.body != .refs) continue;
                if (!std.mem.eql(u8, &o.signer(owner), &e.signer)) continue;
                for (try refCandidates(gpa, &.{o})) |x| {
                    if (std.mem.eql(u8, x.name, e.name) and lessCand({}, x, e)) beaten = true;
                }
            }
            if (!beaten) wins = true;
        }
        const seen = for (out.items) |l| {
            if (std.mem.eql(u8, l, r.line)) break true;
        } else false;
        if (wins and !seen) try out.append(gpa, r.line);
    }
    std.mem.sort([]const u8, out.items, {}, lessBytes);
    return out.items;
}

test "batches merge in any order, in any parts, to what the rule's definition keeps" {
    const f = try Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    const names = [_][]const u8{ "refs/heads/main", "refs/heads/dev", "refs/tags/v1", "refs/tags/v2", "refs/tags/archive/x", "refs/heads/z" };
    const targets = [_][]const u8{ sha_a, sha_b, sha_c, records.repeat("0", 40) };
    const signers = [_]Ed25519.KeyPair{ f.owner, f.theo, f.juno };
    const meta = try f.meta(1, &.{f.pk(f.theo)}, &.{});
    var prng: std.Random.DefaultPrng = .init(0x185);
    const rand = prng.random();
    for (0..12) |round| {
        // 10–20 records: batches of 1–5 entries and single lines, from three signers (juno a stranger)
        var items: std.ArrayList([]const u8) = .empty;
        const n = rand.intRangeAtMost(usize, 10, 20);
        for (0..n) |_| {
            const kp = signers[rand.uintLessThan(usize, signers.len)];
            const seq = rand.intRangeAtMost(u64, 1, 4); // small: many ties
            if (rand.uintLessThan(u8, 4) == 0) {
                try items.append(a, try f.ref(kp, names[rand.uintLessThan(usize, names.len)], seq, targets[rand.uintLessThan(usize, targets.len)]));
                continue;
            }
            var es: std.ArrayList(records.Entry) = .empty;
            var shuffled = names;
            rand.shuffle([]const u8, &shuffled);
            for (shuffled[0..rand.intRangeAtMost(usize, 1, 5)]) |nm| try es.append(a, .{ .name = nm, .seq = rand.intRangeAtMost(u64, 1, 4), .target = targets[rand.uintLessThan(usize, targets.len)] });
            try items.append(a, try f.batch(kp, rand.intRangeAtMost(u64, 1, 3), es.items));
        }
        // all at once
        const all_text = try std.mem.concat(a, u8, items.items);
        const want = try f.apply(try f.apply(empty, &.{meta}), &.{all_text});
        try expectValid(f.params, want);
        // = the definition, over every record
        var recs: std.ArrayList(Record) = .empty;
        for (items.items) |l| try recs.append(a, try records.parseLine(a, l[0 .. l.len - 1]));
        var got: std.ArrayList([]const u8) = .empty;
        for (try parseState(a, want)) |r| if (r.body == .ref or r.body == .refs) try got.append(a, r.line);
        try testing.expectEqualDeep(try keptByDefinition(a, f.pk(f.owner), &.{f.pk(f.theo)}, recs.items), @as([]const []const u8, got.items));
        // in any order and parts, with repeats
        for (0..25) |_| {
            var order = try a.dupe([]const u8, items.items);
            rand.shuffle([]const u8, order);
            var st = try f.apply(empty, &.{meta});
            var i: usize = 0;
            while (i < order.len) {
                const k = rand.intRangeAtMost(usize, 1, 4);
                const part = order[i..@min(order.len, i + k)];
                st = try f.apply(st, &.{try std.mem.concat(a, u8, part)});
                if (rand.boolean()) st = try f.apply(st, &.{part[0]});
                i += k;
            }
            if (!std.mem.eql(u8, want, st)) {
                std.debug.print("round {d}: merged in another order gives another state\n", .{round});
                return error.TestUnexpectedResult;
            }
        }
    }
}

test "a ref line and a batch entry at the same seq: the batch's gen wins" {
    const f = try Fixture.init();
    defer f.deinit();
    const line = try f.ref(f.owner, "refs/heads/main", 3, sha_a);
    const b = try f.batch(f.owner, 1, &.{.{ .name = "refs/heads/main", .seq = 3, .target = sha_b }});
    const s = try f.apply(empty, &.{ line, b });
    try testing.expectEqual(@as(usize, 1), try f.refRecords(s));
    try testing.expectEqualDeep(@as([]const []const u8, &.{"refs/heads/main=b"}), try f.tips(s));
}

test "limits: ref records, branches and tags, each with its own message" {
    const f = try Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    // 512 ref lines fit, the 513th is one record too many
    var lines: std.ArrayList(u8) = .empty;
    for (0..max_ref_records) |i| try lines.appendSlice(a, try f.ref(f.owner, try std.fmt.allocPrint(a, "refs/tags/t{d}", .{i}), 1, sha_a));
    const full = try f.apply(empty, &.{lines.items});
    try expectValid(f.params, full);
    const more = try t.update(@This(), f.params, full, &.{.{ .delta = try f.ref(f.owner, "refs/tags/one-more", 1, sha_a) }});
    try testing.expectEqualStrings(full_ref_records, more.err.invalid_update_with_info);
    // one batch of them all, the same seqs: one record, and room again
    var es: std.ArrayList(records.Entry) = .empty;
    for (0..max_ref_records) |i| try es.append(a, .{ .name = try std.fmt.allocPrint(a, "refs/tags/t{d}", .{i}), .seq = 1, .target = sha_a });
    const compacted = try f.apply(full, &.{try f.batch(f.owner, 1, es.items)});
    try testing.expectEqual(@as(usize, 1), try f.refRecords(compacted));
    _ = try f.apply(compacted, &.{try f.ref(f.owner, "refs/tags/one-more", 1, sha_a)});

    // 8192 branches and tags in two batches fit; one more doesn't, in any record
    var e1: std.ArrayList(records.Entry) = .empty;
    var e2: std.ArrayList(records.Entry) = .empty;
    for (0..max_ref_entries) |i| try (if (i % 2 == 0) &e1 else &e2).append(a, .{ .name = try std.fmt.allocPrint(a, "refs/tags/v{d:0>5}", .{i}), .seq = 1, .target = sha_b });
    const big = try f.apply(empty, &.{ try f.batch(f.owner, 1, e1.items), try f.batch(f.owner, 2, e2.items) });
    try expectValid(f.params, big);
    const over = try t.update(@This(), f.params, big, &.{.{ .delta = try f.ref(f.owner, "refs/heads/main", 1, sha_a) }});
    try testing.expectEqualStrings(full_ref_entries, over.err.invalid_update_with_info);
    // at the cap, even a move is refused: the batch it moves out of still holds the others, so its
    // entry still counts (entries are bytes). A compaction with the move in it fits.
    const move = try t.update(@This(), f.params, big, &.{.{ .delta = try f.ref(f.owner, "refs/tags/v00000", 2, sha_a) }});
    try testing.expectEqualStrings(full_ref_entries, move.err.invalid_update_with_info);
    const all_es = try std.mem.concat(a, records.Entry, &.{ e1.items, e2.items });
    for (all_es) |*e| if (std.mem.eql(u8, e.name, "refs/tags/v00000")) {
        e.seq = 2;
        e.target = sha_a;
    };
    const moved = try f.apply(big, &.{try f.batch(f.owner, 3, all_es)});
    try testing.expectEqual(@as(usize, 1), try f.refRecords(moved));
    try testing.expectEqualStrings("refs/tags/v00000=a", (try f.tips(moved))[0]);
    // long names reach max_ref_bytes before 8192: 3300 of 200 bytes don't fit
    var long: std.ArrayList(records.Entry) = .empty;
    for (0..3300) |i| try long.append(a, .{ .name = try std.fmt.allocPrint(a, "refs/tags/{s}{d:0>5}", .{ records.repeat("y", 185), i }), .seq = 1, .target = sha_a });
    const too_long = try t.update(@This(), f.params, empty, &.{.{ .delta = try f.batch(f.owner, 1, long.items) }});
    try testing.expectEqualStrings(full_ref_bytes, too_long.err.invalid_update_with_info);
    _ = try f.apply(empty, &.{try f.batch(f.owner, 1, long.items[0..3000])});
    // the messages start alike (the helper and the page match on it)
    for ([_][]const u8{ full_ref_records, full_ref_entries, full_ref_bytes, full_combs, full_bytes }) |m| try testing.expect(std.mem.startsWith(u8, m, "the hive is full: "));
}

test "snaps: at most max_snaps, the smallest lines, found among thousands of tips" {
    const f = try Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    var es: std.ArrayList(records.Entry) = .empty;
    var snaps_text: std.ArrayList(u8) = .empty;
    var targets: std.ArrayList([]const u8) = .empty;
    for (0..4000) |i| {
        const target = try std.fmt.allocPrint(a, "{x:0>40}", .{i + 1});
        try targets.append(a, target);
        try es.append(a, .{ .name = try std.fmt.allocPrint(a, "refs/heads/b{d}", .{i}), .seq = 1, .target = target });
    }
    for (targets.items[0 .. max_snaps + 10], 0..) |target, i| try snaps_text.appendSlice(a, try f.snap(f.owner, target, @truncate(i)));
    const s = try f.apply(empty, &.{ try f.batch(f.owner, 1, es.items), snaps_text.items });
    try expectValid(f.params, s);
    var kept: std.ArrayList([]const u8) = .empty;
    for (try parseState(a, s)) |r| if (r.body == .snap) try kept.append(a, r.line);
    try testing.expectEqual(@as(usize, max_snaps), kept.items.len);
    // the smallest lines (one signer: by target)
    var all_snaps: std.ArrayList([]const u8) = .empty;
    var it = std.mem.splitScalar(u8, snaps_text.items, '\n');
    while (it.next()) |l| if (l.len > 0) try all_snaps.append(a, l);
    std.mem.sort([]const u8, all_snaps.items, {}, lessBytes);
    try testing.expectEqualDeep(all_snaps.items[0..max_snaps], kept.items);
}

/// The longest a canonical state within every limit can be: each kind's
/// longest line times how many there can be. `max_state` must hold it.
const worst_state = blk: {
    const sig = 1 + records.sig_hex_len;
    const num = 16; // max_int's digits
    const key = 64;
    const target = 64;
    const meta = "meta ".len + num + 1 + (records.max_keepers * (key + 1) - 1) + 1 + (records.max_retired * (key + 1 + num + 1) - 1) + 1 + records.max_about + sig;
    const entry = records.max_ref_name + 1 + num + 1 + target + 1; // with its comma
    const batch = "refs ".len + key + 1 + num + 1 + sig; // without entries
    const ref_line = "ref ".len + records.max_ref_name + 1 + key + 1 + num + 1 + target + sig;
    const refs = @min(max_ref_bytes, @max(max_ref_records * batch + max_ref_entries * entry, max_ref_records * ref_line));
    const comb = "comb ".len + key + 1 + num + 1 + key + 1 + (records.max_covers * (key + 1 + num + 1) - 1) + sig;
    const snap = "snap ".len + key + 1 + target + 1 + key + sig;
    const lines = 1 + max_ref_records + max_comb_lines + max_snaps;
    break :blk records.header.len + 1 + meta + refs + max_comb_lines * comb + max_snaps * snap + lines;
};

test "byte guards: a state within the limits fits max_state; more is refused before any signature" {
    try testing.expect(worst_state <= max_state);
    const f = try Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    // a part over a full state, and a state over max_state
    const filler = try a.alloc(u8, max_state + 1);
    @memset(filler, 'x');
    filler[filler.len - 1] = '\n';
    const res = try t.update(@This(), f.params, empty, &.{.{ .delta = filler }});
    try testing.expectEqualStrings("an update is at most a full state", res.err.invalid_update_with_info);
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(@This(), f.params, try std.mem.concat(a, u8, &.{ empty, filler }), .{})).ok);
    // parts over two full states in all, each within one: a long batch and half of it, three times
    var es: std.ArrayList(records.Entry) = .empty;
    for (0..records.max_batch_entries) |i| try es.append(a, .{ .name = try std.fmt.allocPrint(a, "refs/tags/{s}{d:0>5}", .{ records.repeat("x", 185), i }), .seq = 1, .target = sha_a });
    const part = try std.mem.concat(a, u8, &.{ try f.batch(f.owner, 1, es.items), try f.batch(f.owner, 2, es.items[0 .. es.items.len / 2]) });
    try testing.expect(part.len <= max_state and 3 * part.len > max_call);
    const res2 = try t.update(@This(), f.params, empty, &.{ .{ .delta = part }, .{ .delta = part }, .{ .delta = part } });
    try testing.expectEqualStrings("an update's parts are at most two full states", res2.err.invalid_update_with_info);
}

test "numbers are at most 2^53 − 1: the page reads them exactly (HV-43)" {
    const f = try Fixture.init();
    defer f.deinit();
    const a = f.arena.allocator();
    const max = records.max_int;
    try testing.expectEqual(@as(u64, 9007199254740991), max);
    // 2^53 − 1 is kept, in every number field
    const kept = try f.apply(empty, &.{
        try f.line(f.owner, .{ .meta = .{ .version = max, .keepers = &.{f.pk(f.theo)}, .retired = &.{.{ .key = f.pk(f.juno), .cap = max }} } }),
        try f.ref(f.owner, "refs/heads/main", max, sha_a),
        try f.comb(f.owner, max, 0x01, &.{.{ .key = f.pk(f.theo), .n = max }}),
    });
    try expectValid(f.params, kept);
    try testing.expectEqual(max, (try f.effective(kept))[0].seq);
    // 2^53 isn't: records.sign won't sign it, and the contract refuses it signed by hand
    const too_big = [_]records.Body{
        .{ .meta = .{ .version = max + 1 } },
        .{ .meta = .{ .version = 2, .retired = &.{.{ .key = f.pk(f.juno), .cap = max + 1 }} } },
        .{ .ref = .{ .name = "refs/heads/main", .signer = f.pk(f.owner), .seq = max + 1, .target = sha_b } },
        .{ .ref = .{ .name = "refs/heads/main", .signer = f.pk(f.owner), .seq = std.math.maxInt(u64), .target = sha_b } },
        .{ .comb = .{ .signer = f.pk(f.owner), .n = max + 1, .id = @splat(0x02) } },
        .{ .comb = .{ .signer = f.pk(f.owner), .n = 2, .id = @splat(0x02), .covers = &.{.{ .key = f.pk(f.theo), .n = max + 1 }} } },
    };
    for (too_big) |body| {
        try testing.expectError(error.InvalidRecord, records.sign(a, f.owner, f.params, body));
        const res = try t.update(@This(), f.params, empty, &.{.{ .delta = try f.rawLine(f.owner, body) }});
        try testing.expect(res == .err);
        // nor does a state holding it validate
        const state = try std.mem.concat(a, u8, &.{ empty, try f.rawLine(f.owner, body) });
        try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(@This(), f.params, state, .{})).ok);
    }
}
