//! Posting to a hive's issues and pull requests as the page does (HV-78 step
//! 2, `git hive mcp`'s write tools): the pure parts, ported from web/buzz.js,
//! web/threads.js and web/model.js, byte for byte where it shows (a post's
//! text, its record, its proof of work, a part's canonical state). The node
//! I/O and the keeper are src/helper/mcp.zig's.
//!
//! - A post's text is base64 of UTF-8 JSON, the page's `JSON.stringify` of
//!   an object with keys in its order: title, body, from {owner, name, ref,
//!   target} (or, for a refs/for push, HV-91, {combs, tip, topic}), into, labels, decision
//!   {options, recommended, impact} (HV-192) (B.encodeText, app.js's callers). At most 8 KiB of
//!   base64 (B.room, HV-58), refused with the page's words.
//! - Proof of work: the old buzz's on params ‖ the unsigned part (B.stamp,
//!   HV-45); a buzz-thread's and buzz-index's on the message it's signed as
//!   (T.workId), an opening post's on its own thread's part 0 (T.stampOpening).
//! - Times (HV-59): a post in a thread at least a second after the thread's
//!   newest post, leaving out times more than THREAD_SKEW ahead
//!   (model.js threadNewest, postAll).
//! - A part's put is its canonical state (T.canonical): the contract's own
//!   normalize, here the contracts' Zig (thread.zig, index.zig).

const std = @import("std");
const records = @import("records");
const buzz = @import("buzz");
const thread_c = @import("thread");
const index_c = @import("index");
const L = @import("buzzlines");
const views = @import("views");

const Allocator = std.mem.Allocator;
pub const Key = records.Key;
pub const Id = [32]u8;

/// web/model.js THREAD_SKEW: a thread time this far ahead of the clock is left out of the next stamp.
pub const thread_skew = 600;
/// B.MAX_TEXT (src/contracts/buzz.zig max_post): a post's text field, base64.
pub const max_text = 8 * 1024;

// ---- text ------------------------------------------------------------------------------

/// A post's text, as the page builds it (fields absent when null).
pub const Text = struct {
    title: ?[]const u8 = null,
    body: ?[]const u8 = null,
    from: ?views.From = null,
    /// HV-91: a refs/for push's pushes and tip, written as `from` (never with `from`).
    pushed: ?views.Pushed = null,
    into: ?[]const u8 = null,
    /// A merge's commit (an imported pull request merged there, HV-101).
    commit: ?[]const u8 = null,
    labels: ?[]const u16 = null,
    /// HV-192: an issue that asks a decision: its options, recommended one and impact, after labels.
    decision: ?views.Asked = null,
    /// HV-101: where `git hive import` brought it from (views.Imported), written last.
    imported: ?views.Imported = null,
    /// HV-123/HV-124: a maintainer's go-ahead for CI runners to run a pull
    /// request at this commit (a comment's), written after the body.
    approve: ?[]const u8 = null,
};

/// `JSON.stringify` of a string: `"`, `\`, \b \f \n \r \t escaped, other
/// control characters as \u00xx (lowercase), everything else as it is.
fn jsString(w: *std.Io.Writer, s: []const u8) !void {
    try w.writeByte('"');
    for (s) |c| switch (c) {
        '"' => try w.writeAll("\\\""),
        '\\' => try w.writeAll("\\\\"),
        0x08 => try w.writeAll("\\b"),
        0x0c => try w.writeAll("\\f"),
        '\n' => try w.writeAll("\\n"),
        '\r' => try w.writeAll("\\r"),
        '\t' => try w.writeAll("\\t"),
        0...0x07, 0x0b, 0x0e...0x1f => try w.print("\\u{x:0>4}", .{c}),
        else => try w.writeByte(c),
    };
    try w.writeByte('"');
}

/// The text's JSON, as the page's `JSON.stringify` writes it.
pub fn textJson(gpa: Allocator, t: Text) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    const w = &out.writer;
    var first = true;
    const field = struct {
        fn f(ww: *std.Io.Writer, is_first: *bool, name: []const u8) !void {
            if (!is_first.*) try ww.writeByte(',');
            is_first.* = false;
            try jsString(ww, name);
            try ww.writeByte(':');
        }
    }.f;
    (blk: {
        w.writeByte('{') catch |e| break :blk e;
        if (t.title) |x| {
            field(w, &first, "title") catch |e| break :blk e;
            jsString(w, x) catch |e| break :blk e;
        }
        if (t.body) |x| {
            field(w, &first, "body") catch |e| break :blk e;
            jsString(w, x) catch |e| break :blk e;
        }
        if (t.approve) |x| {
            field(w, &first, "approve") catch |e| break :blk e;
            jsString(w, x) catch |e| break :blk e;
        }
        if (t.from) |f| {
            field(w, &first, "from") catch |e| break :blk e;
            w.writeAll("{\"owner\":") catch |e| break :blk e;
            jsString(w, f.owner) catch |e| break :blk e;
            w.writeAll(",\"name\":") catch |e| break :blk e;
            jsString(w, f.name) catch |e| break :blk e;
            w.writeAll(",\"ref\":") catch |e| break :blk e;
            jsString(w, f.ref) catch |e| break :blk e;
            w.writeAll(",\"target\":") catch |e| break :blk e;
            jsString(w, f.target) catch |e| break :blk e;
            w.writeByte('}') catch |e| break :blk e;
        } else if (t.pushed) |p| {
            field(w, &first, "from") catch |e| break :blk e;
            w.writeAll("{\"combs\":[") catch |e| break :blk e;
            for (p.combs, 0..) |c, i| {
                if (i > 0) w.writeByte(',') catch |e| break :blk e;
                jsString(w, c) catch |e| break :blk e;
            }
            w.writeAll("],\"tip\":") catch |e| break :blk e;
            jsString(w, p.tip) catch |e| break :blk e;
            w.writeAll(",\"topic\":") catch |e| break :blk e;
            jsString(w, p.topic) catch |e| break :blk e;
            w.writeByte('}') catch |e| break :blk e;
        }
        if (t.into) |x| {
            field(w, &first, "into") catch |e| break :blk e;
            jsString(w, x) catch |e| break :blk e;
        }
        if (t.commit) |x| {
            field(w, &first, "commit") catch |e| break :blk e;
            jsString(w, x) catch |e| break :blk e;
        }
        if (t.labels) |ls| {
            field(w, &first, "labels") catch |e| break :blk e;
            w.writeByte('[') catch |e| break :blk e;
            for (ls, 0..) |x, i| w.print("{s}{d}", .{ if (i > 0) "," else "", x }) catch |e| break :blk e;
            w.writeByte(']') catch |e| break :blk e;
        }
        if (t.decision) |d| {
            field(w, &first, "decision") catch |e| break :blk e;
            decisionJson(w, d) catch |e| break :blk e;
        }
        if (t.imported) |im| {
            field(w, &first, "imported") catch |e| break :blk e;
            importedJson(w, im) catch |e| break :blk e;
        }
        w.writeByte('}') catch |e| break :blk e;
    }) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

/// HV-192: `decision` as the page writes it: options, then recommended when there's one, then impact.
fn decisionJson(w: *std.Io.Writer, d: views.Asked) !void {
    try w.writeAll("{\"options\":[");
    for (d.options, 0..) |o, i| {
        if (i > 0) try w.writeByte(',');
        try jsString(w, o);
    }
    try w.writeByte(']');
    if (d.recommended) |r| try w.print(",\"recommended\":{d}", .{r});
    try w.writeAll(",\"impact\":");
    try jsString(w, @tagName(d.impact));
    try w.writeByte('}');
}

/// HV-101: `imported` as web/buzz.js importedFrom reads it: from, url, then
/// what's known (login, number, time, pull {state, base, head, commit}).
fn importedJson(w: *std.Io.Writer, im: views.Imported) !void {
    try w.writeAll("{\"from\":");
    try jsString(w, im.from);
    try w.writeAll(",\"url\":");
    try jsString(w, im.url);
    if (im.login.len > 0) {
        try w.writeAll(",\"login\":");
        try jsString(w, im.login);
    }
    if (im.number) |n| try w.print(",\"number\":{d}", .{n});
    if (im.time) |t| try w.print(",\"time\":{d}", .{t});
    if (im.pull) |p| {
        try w.writeAll(",\"pull\":{\"state\":");
        try jsString(w, p.state);
        if (p.base.len > 0) {
            try w.writeAll(",\"base\":");
            try jsString(w, p.base);
        }
        if (p.head.len > 0) {
            try w.writeAll(",\"head\":");
            try jsString(w, p.head);
        }
        if (p.commit.len > 0) {
            try w.writeAll(",\"commit\":");
            try jsString(w, p.commit);
        }
        try w.writeByte('}');
    }
    try w.writeByte('}');
}

/// B.room: the base64 field's size, and about how many more characters fit (negative: over).
pub fn room(json_len: usize) struct { size: usize, left: i64 } {
    const size = 4 * ((json_len + 2) / 3);
    return .{ .size = size, .left = @divFloor((@as(i64, max_text) - @as(i64, @intCast(size))) * 3, 4) };
}

/// The page's words for a text over 8 KiB (B.encodeText), or null when it fits.
pub fn tooLong(gpa: Allocator, json_len: usize) !?[]const u8 {
    const r = room(json_len);
    if (r.size <= max_text) return null;
    return try std.fmt.allocPrint(gpa, "That's too long: a post holds about {f} characters of text. Remove about {f}.", .{ grouped(@divFloor(max_text * 3, 4) / 100 * 100), grouped(@intCast(-r.left)) });
}

/// A number as `toLocaleString("en")` writes it: 6,100.
fn grouped(n: u64) Grouped {
    return .{ .n = n };
}
const Grouped = struct {
    n: u64,
    pub fn format(g: Grouped, w: *std.Io.Writer) std.Io.Writer.Error!void {
        var buf: [32]u8 = undefined;
        const digits = std.fmt.bufPrint(&buf, "{d}", .{g.n}) catch unreachable;
        for (digits, 0..) |d, i| {
            if (i > 0 and (digits.len - i) % 3 == 0) try w.writeByte(',');
            try w.writeByte(d);
        }
    }
};

pub const EncodeError = error{ TooLong, OutOfMemory };

/// B.encodeText: the text field, base64 (standard, padded) of the JSON.
pub fn encodeText(gpa: Allocator, t: Text) EncodeError![]const u8 {
    const json = try textJson(gpa, t);
    if (room(json.len).size > max_text) return error.TooLong;
    const out = try gpa.alloc(u8, std.base64.standard.Encoder.calcSize(json.len));
    return std.base64.standard.Encoder.encode(out, json);
}

/// T.encodeTitle: a title for the index, base64 of 1 to 256 bytes of UTF-8,
/// cut at a character; "(untitled)" for none.
pub fn encodeTitle(gpa: Allocator, title: []const u8) ![]const u8 {
    var s = std.mem.trim(u8, title, " \t\r\n\x0b\x0c");
    if (s.len == 0) s = "(untitled)";
    if (s.len > index_c.max_title) {
        var n: usize = index_c.max_title;
        while (n > 0 and (s[n] & 0xc0) == 0x80) n -= 1;
        s = s[0..n];
    }
    const out = try gpa.alloc(u8, std.base64.standard.Encoder.calcSize(s.len));
    return std.base64.standard.Encoder.encode(out, s);
}

/// T.tagsFor: tag ids as the index keeps them: 1 to 9999, distinct, ascending, at most 24.
pub fn tagsFor(gpa: Allocator, ids: []const u16) ![]const u16 {
    var out: std.ArrayList(u16) = .empty;
    for (ids) |x| if (x >= 1 and x <= index_c.max_tag_id and std.mem.indexOfScalar(u16, out.items, x) == null) try out.append(gpa, x);
    std.mem.sort(u16, out.items, {}, std.sort.asc(u16));
    return out.items[0..@min(out.items.len, index_c.max_tags)];
}

// ---- records and proof of work ------------------------------------------------------------

/// An old buzz post stamped (B.stamp): its unsigned part and id.
pub fn buzzPost(gpa: Allocator, buzz_params: []const u8, post: buzz.Post) !struct { unsigned: []const u8, id: Id } {
    const p = try buzz.stamp(gpa, buzz_params, post);
    const unsigned = try buzz.formatBody(gpa, .{ .post = p });
    return .{ .unsigned = unsigned, .id = buzz.postId(unsigned) };
}

/// A post in a thread's part (T.stamp of THREAD_TYPE): its unsigned part and id.
pub fn threadPost(gpa: Allocator, part_params: []const u8, post: L.Post) !struct { unsigned: []const u8, id: Id } {
    const p = try thread_c.stamp(gpa, part_params, post);
    const unsigned = try thread_c.formatBody(gpa, .{ .post = p });
    return .{ .unsigned = unsigned, .id = L.recordId(unsigned) };
}

/// T.stampOpening: an opening post stamped for its own thread, whose params
/// name it by its id (which changes with the nonce). Its unsigned part and id.
pub fn openingPost(gpa: Allocator, buzz_params: []const u8, post: L.Post) !struct { unsigned: []const u8, id: Id } {
    const difficulty = buzz_params[buzz_params.len - 2];
    var p = post;
    p.thread = null;
    p.target = null;
    p.nonce = 0;
    while (true) : (p.nonce += 1) {
        const unsigned = try thread_c.formatBody(gpa, .{ .post = p });
        const id = L.recordId(unsigned);
        if (difficulty == 0) return .{ .unsigned = unsigned, .id = id };
        const params = try thread_c.threadParams(gpa, buzz_params, id, 0);
        defer gpa.free(params);
        if (L.work(L.workId(thread_c.contract_type, params, unsigned)) >= difficulty) return .{ .unsigned = unsigned, .id = id };
        gpa.free(unsigned);
    }
}

/// An open for the index (T.stamp of INDEX_TYPE): its unsigned part.
pub fn indexOpen(gpa: Allocator, part_params: []const u8, open: index_c.Open) ![]const u8 {
    return index_c.formatBody(gpa, .{ .open = try index_c.stamp(gpa, part_params, open) });
}

/// HV-167: a link for the index, stamped as an open is: its unsigned part.
pub fn indexLink(gpa: Allocator, part_params: []const u8, link: index_c.Link) ![]const u8 {
    return index_c.formatBody(gpa, .{ .link = try index_c.stampLink(gpa, part_params, link) });
}

/// A head for the index: its unsigned part (no work).
pub fn indexHead(gpa: Allocator, head: index_c.Head) ![]const u8 {
    return index_c.formatBody(gpa, .{ .head = head });
}

// ---- canonical states (T.canonical) ---------------------------------------------------------

fn dedupe(gpa: Allocator, lines: []const []const u8, header: []const u8) ![]const []const u8 {
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    var out: std.ArrayList([]const u8) = .empty;
    for (lines) |l| {
        if (l.len == 0 or std.mem.eql(u8, l, header)) continue;
        if ((try seen.getOrPut(gpa, l)).found_existing) continue;
        try out.append(gpa, l);
    }
    return out.items;
}

/// A thread part's canonical state with `lines` (any order, duplicates
/// allowed): what a put must be, since a node that doesn't have the part
/// checks the put as it is.
pub fn canonicalThread(gpa: Allocator, owner: Key, lines: []const []const u8) ![]const u8 {
    var recs: std.ArrayList(thread_c.Record) = .empty;
    for (try dedupe(gpa, lines, thread_c.header)) |l| try recs.append(gpa, try thread_c.parseLine(gpa, l));
    return thread_c.serialize(gpa, try thread_c.normalize(gpa, owner, recs.items));
}

/// An index part's canonical state with `lines`.
pub fn canonicalIndex(gpa: Allocator, owner: Key, lines: []const []const u8) ![]const u8 {
    var recs: std.ArrayList(index_c.Record) = .empty;
    for (try dedupe(gpa, lines, index_c.header)) |l| try recs.append(gpa, try index_c.parseLine(gpa, l));
    return index_c.serialize(gpa, try index_c.normalize(gpa, owner, recs.items));
}

/// The lines of a part's state (after its header), or none.
pub fn stateLines(gpa: Allocator, text: ?[]const u8) ![]const []const u8 {
    const t = text orelse return &.{};
    const nl = std.mem.indexOfScalar(u8, t, '\n') orelse return &.{};
    var out: std.ArrayList([]const u8) = .empty;
    var it = std.mem.splitScalar(u8, t[nl + 1 ..], '\n');
    while (it.next()) |l| if (l.len > 0) try out.append(gpa, l);
    return out.items;
}

/// model.js modsLineFor: the newest mods record's line, if `part_mods` (the
/// part's own) is missing or older; null otherwise.
pub fn modsLineFor(newest: views.Mods, part_mods: ?views.Mods) ?[]const u8 {
    const line = newest.line orelse return null;
    if (part_mods) |m| if (m.version >= newest.version) return null;
    return line;
}

// ---- times (HV-59) ------------------------------------------------------------------------------

/// model.js threadNewest: the newest time among a thread's posts (its
/// opening post, comments, edits, closes…, anyone's) at most THREAD_SKEW
/// ahead of `now`, or null.
pub fn threadNewest(parts: []const []const views.Post, thread: Id, now: u64) ?u64 {
    var newest: ?u64 = null;
    for (parts) |posts| for (posts) |p| {
        const in = std.mem.eql(u8, &p.id, &thread) or (p.thread != null and std.mem.eql(u8, &p.thread.?, &thread));
        if (!in or p.time > now + thread_skew) continue;
        if (newest == null or p.time > newest.?) newest = p.time;
    };
    return newest;
}

/// A post's time in a thread (postAll): now, or a second after the thread's newest post.
pub fn postTime(now: u64, newest: ?u64) u64 {
    return if (newest) |n| @max(now, n + 1) else now;
}

// ---- who may do what (web/buzz.js threads, the page's buttons) ----------------------------------

fn eqlKey(a: Key, b: Key) bool {
    return std.mem.eql(u8, &a, &b);
}

fn hasKey(keys: []const Key, k: Key) bool {
    for (keys) |x| if (eqlKey(x, k)) return true;
    return false;
}

/// Close and reopen count from the thread's author, the owner, a mod or a hive keeper.
pub fn mayChangeStatus(owner: Key, mods: []const Key, keepers: []const Key, thread_author: Key, me: Key) bool {
    return eqlKey(me, thread_author) or eqlKey(me, owner) or hasKey(mods, me) or hasKey(keepers, me);
}

/// The owner or a mod: no per-key caps in the parts (T.MAX_AUTHOR_*).
pub fn isMod(owner: Key, mods: []const Key, me: Key) bool {
    return eqlKey(me, owner) or hasKey(mods, me);
}

/// T.usedBy: how much of a thread part `author` uses.
pub fn usedBy(posts: []const views.Post, author: Key) struct { posts: usize, bytes: usize } {
    var n: usize = 0;
    var bytes: usize = 0;
    for (posts) |p| if (eqlKey(p.author, author)) {
        n += 1;
        bytes += p.line.len + 1;
    };
    return .{ .posts = n, .bytes = bytes };
}

/// T.topSeq: the newest seq any head of `thread` has in the index parts read.
pub fn topSeq(parts: []const views.IndexPart, thread: Id) u64 {
    var n: u64 = 0;
    for (parts) |p| for (p.heads) |h| if (std.mem.eql(u8, &h.thread, &thread) and h.seq > n) {
        n = h.seq;
    };
    return n;
}

// ---- tests ----------------------------------------------------------------------------------------

const testing = std.testing;

test "text: the page's JSON, key order and escapes" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("{\"title\":\"Hi \\\"x\\\"\",\"body\":\"a\\nb\\t\\u0001\\\\ é 😀 /\",\"labels\":[1,3]}", try textJson(a, .{ .title = "Hi \"x\"", .body = "a\nb\t\x01\\ é 😀 /", .labels = &.{ 1, 3 } }));
    try testing.expectEqualStrings("{\"body\":\"\"}", try textJson(a, .{ .body = "" }));
    try testing.expectEqualStrings("{}", try textJson(a, .{}));
    const from: views.From = .{ .owner = "ab", .name = "n", .ref = "refs/heads/f", .target = "cd" };
    try testing.expectEqualStrings("{\"title\":\"t\",\"body\":\"b\",\"from\":{\"owner\":\"ab\",\"name\":\"n\",\"ref\":\"refs/heads/f\",\"target\":\"cd\"},\"into\":\"refs/heads/main\"}", try textJson(a, .{ .title = "t", .body = "b", .from = from, .into = "refs/heads/main" }));
    try testing.expectEqualStrings("eyJib2R5IjoiaGkifQ==", try encodeText(a, .{ .body = "hi" }));
}

test "text: a refs/for pull request's pushes, as written and read back (HV-91)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c1 = records.repeat("ab", 32);
    const c2 = records.repeat("cd", 32);
    const tip = records.repeat("e", 40);
    const pushed: views.Pushed = .{ .combs = &.{ c1, c2 }, .tip = tip, .topic = "fix-typo" };
    const json = try textJson(a, .{ .title = "t", .body = "b", .pushed = pushed, .into = "refs/heads/main" });
    try testing.expectEqualStrings("{\"title\":\"t\",\"body\":\"b\",\"from\":{\"combs\":[\"" ++ c1 ++ "\",\"" ++ c2 ++ "\"],\"tip\":\"" ++ tip ++ "\",\"topic\":\"fix-typo\"},\"into\":\"refs/heads/main\"}", json);
    const back = try views.decodeText(a, try encodeText(a, .{ .title = "t", .body = "b", .pushed = pushed, .into = "refs/heads/main" }));
    try testing.expect(back.from == null);
    try testing.expectEqual(@as(usize, 2), back.pushed.?.combs.len);
    try testing.expectEqualStrings(c2, back.pushed.?.combs[1]);
    try testing.expectEqualStrings(tip, back.pushed.?.tip);
    try testing.expectEqualStrings("fix-typo", back.pushed.?.topic);
    try testing.expectEqualStrings("refs/heads/main", back.into.?);
    // no pushes at all (the tip was already in the hive), and no topic
    const none = try views.decodeText(a, try encodeText(a, .{ .pushed = .{ .combs = &.{}, .tip = tip }, .into = "refs/heads/main" }));
    try testing.expectEqual(@as(usize, 0), none.pushed.?.combs.len);
    try testing.expectEqualStrings("", none.pushed.?.topic);
    // all of it as written, or nothing: a bad id, a repeat, a bad tip, a bad topic
    const b64 = std.base64.standard.Encoder;
    for ([_][]const u8{
        "{\"from\":{\"combs\":[\"AB" ++ records.repeat("ab", 31) ++ "\"],\"tip\":\"" ++ tip ++ "\"}}",
        "{\"from\":{\"combs\":[\"" ++ c1 ++ "\",\"" ++ c1 ++ "\"],\"tip\":\"" ++ tip ++ "\"}}",
        "{\"from\":{\"combs\":[\"" ++ c1 ++ "\"],\"tip\":\"short\"}}",
        "{\"from\":{\"combs\":[\"" ++ c1 ++ "\"],\"tip\":\"" ++ tip ++ "\",\"topic\":\"-x\"}}",
        "{\"from\":{\"combs\":[\"" ++ c1 ++ "\"],\"tip\":\"" ++ tip ++ "\",\"topic\":null}}",
        "{\"from\":{\"combs\":[1],\"tip\":\"" ++ tip ++ "\"}}",
    }) |bad| {
        const enc = try a.alloc(u8, b64.calcSize(bad.len));
        const t = try views.decodeText(a, b64.encode(enc, bad));
        try testing.expect(t.pushed == null and t.from == null);
    }
}

test "text: 8 KiB of base64 at most, refused with the page's words (HV-58)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // {"body":"…"} is 11 bytes around the body: 6144 bytes of JSON make exactly 8192 of base64
    const fits = try a.alloc(u8, 6144 - 11);
    @memset(fits, 'x');
    try testing.expect((try tooLong(a, (try textJson(a, .{ .body = fits })).len)) == null);
    _ = try encodeText(a, .{ .body = fits });
    const over = try a.alloc(u8, 6144 - 11 + 1000);
    @memset(over, 'x');
    try testing.expectError(error.TooLong, encodeText(a, .{ .body = over }));
    try testing.expectEqualStrings("That's too long: a post holds about 6,100 characters of text. Remove about 1,002.", (try tooLong(a, (try textJson(a, .{ .body = over })).len)).?);
}

test "titles for the index: trimmed, cut at a character, (untitled)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("KHVudGl0bGVkKQ==", try encodeTitle(a, "  "));
    const long = try a.alloc(u8, 300);
    @memset(long, 'a');
    @memcpy(long[255..257], "é");
    const enc = try encodeTitle(a, long);
    const dec = try a.alloc(u8, try std.base64.standard.Decoder.calcSizeForSlice(enc));
    try std.base64.standard.Decoder.decode(dec, enc);
    try testing.expectEqual(@as(usize, 255), dec.len); // "é" at 255–256 would cross 256: cut before it
}

test "times: a second after the thread's newest, far-off times left out (HV-59)" {
    const t: Id = @splat(1);
    const other: Id = @splat(2);
    const k: Key = @splat(3);
    const posts = [_]views.Post{
        .{ .id = t, .author = k, .time = 100, .kind = .issue, .line = "" },
        .{ .id = @splat(4), .author = k, .time = 150, .kind = .comment, .thread = t, .line = "" },
        .{ .id = @splat(5), .author = k, .time = 99_999, .kind = .comment, .thread = t, .line = "" }, // far ahead
        .{ .id = @splat(6), .author = k, .time = 500, .kind = .comment, .thread = other, .line = "" },
    };
    const parts = [_][]const views.Post{&posts};
    try testing.expectEqual(@as(?u64, 150), threadNewest(&parts, t, 140));
    try testing.expectEqual(@as(u64, 151), postTime(140, threadNewest(&parts, t, 140)));
    try testing.expectEqual(@as(u64, 200), postTime(200, threadNewest(&parts, t, 200)));
    try testing.expectEqual(@as(u64, 7), postTime(7, threadNewest(&parts, @splat(9), 7)));
}

test "who may close and reopen; tags as the index keeps them" {
    const owner: Key = @splat(1);
    const mod: Key = @splat(2);
    const keeper: Key = @splat(3);
    const author: Key = @splat(4);
    const other: Key = @splat(5);
    for ([_]Key{ owner, mod, keeper, author }) |k| try testing.expect(mayChangeStatus(owner, &.{mod}, &.{keeper}, author, k));
    try testing.expect(!mayChangeStatus(owner, &.{mod}, &.{keeper}, author, other));
    try testing.expect(isMod(owner, &.{mod}, mod) and !isMod(owner, &.{mod}, keeper));
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    try testing.expectEqualSlices(u16, &.{ 1, 3, 9999 }, try tagsFor(arena.allocator(), &.{ 3, 0, 1, 3, 10000, 9999 }));
}

test "proof of work: the stamped records carry it where they're checked" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const owner: Key = @splat(7);
    const bp = try buzz.buzzParams(a, try records.hiveParams(a, owner, "hive"), 6, 0);
    const me: Key = @splat(8);
    // old buzz: params ‖ unsigned
    const b = try buzzPost(a, bp, .{ .author = me, .time = 5, .kind = .issue, .text = "eyJ0aXRsZSI6InQifQ==" });
    try testing.expect(buzz.work(buzz.workId(bp, b.unsigned)) >= 6);
    // opening post: its own thread's part 0
    const o = try openingPost(a, bp, .{ .author = me, .time = 5, .kind = .issue, .text = "eyJ0aXRsZSI6InQifQ==" });
    try testing.expect(L.work(L.workId(thread_c.contract_type, try thread_c.threadParams(a, bp, o.id, 0), o.unsigned)) >= 6);
    // a comment in a part
    const pp = try thread_c.threadParams(a, bp, o.id, 0);
    const c = try threadPost(a, pp, .{ .author = me, .time = 6, .kind = .comment, .thread = o.id, .text = "eyJib2R5IjoiaGkifQ==" });
    try testing.expect(L.work(L.workId(thread_c.contract_type, pp, c.unsigned)) >= 6);
    // an open in the index
    const ip = try index_c.indexParams(a, bp, 0);
    const open = try indexOpen(a, ip, .{ .author = me, .time = 5, .kind = .issue, .thread = o.id, .tags = &.{2}, .title = try encodeTitle(a, "t") });
    try testing.expect(L.work(L.workId(index_c.contract_type, ip, open)) >= 6);
}

test "a part's put: the contract's canonical state, the newest mods only when the part's is older" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const owner_kp = std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(1)) catch unreachable;
    const owner = owner_kp.public_key.toBytes();
    const bp = try buzz.buzzParams(a, try records.hiveParams(a, owner, "hive"), 0, 0);
    const o = try openingPost(a, bp, .{ .author = owner, .time = 5, .kind = .issue, .text = "eyJ0aXRsZSI6InQifQ==" });
    const pp = try thread_c.threadParams(a, bp, o.id, 0);
    const opening = try thread_c.sign(a, owner_kp, pp, .{ .post = (try thread_c.parseBody(a, o.unsigned)).post });
    const c = try threadPost(a, pp, .{ .author = owner, .time = 6, .kind = .comment, .thread = o.id, .text = "eyJib2R5IjoiaGkifQ==" });
    const comment = try thread_c.sign(a, owner_kp, pp, .{ .post = (try thread_c.parseBody(a, c.unsigned)).post });
    const state = try canonicalThread(a, owner, &.{ comment, opening, comment, thread_c.header });
    // sorted by line, each once, under the header
    const lo, const hi = if (std.mem.order(u8, comment, opening) == .lt) .{ comment, opening } else .{ opening, comment };
    try testing.expectEqualStrings(try std.fmt.allocPrint(a, "{s}\n{s}\n{s}\n", .{ thread_c.header, lo, hi }), state);
    try testing.expectEqual(@as(usize, 2), (try stateLines(a, state)).len);

    const newest: views.Mods = .{ .version = 3, .line = "mods 3 - -" };
    try testing.expectEqualStrings("mods 3 - -", modsLineFor(newest, null).?);
    try testing.expectEqualStrings("mods 3 - -", modsLineFor(newest, .{ .version = 2 }).?);
    try testing.expect(modsLineFor(newest, .{ .version = 3 }) == null);
    try testing.expect(modsLineFor(.{}, null) == null);
}
