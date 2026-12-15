//! What Hive's page reads out of a hive's contracts, in Zig, for `git hive mcp`
//! (HV-78): a hive's about, a post's text, an issue thread as the page shows
//! it, the list of issues and pull requests, a meadow listing, a person's
//! name, and Explore's search. Each function is a port of the page's own
//! (named in its comment), and must give the same answer: `zig build
//! mcp-check` runs these on fixtures that tests/mcp_threads_test.js wrote
//! with the page's functions (tests/run-jsc.sh, `zig build test-web`).
//!
//! Reading only: records are parsed as the contracts write them, without
//! checking signatures (the node checked them), and a line this can't read
//! is skipped, as the page's `readLines` does (HV-42).
//!
//! Where JavaScript and Zig differ, this follows JavaScript as far as it
//! matters: strings are cut at UTF-16 lengths (`jsCut`), bytes that aren't
//! UTF-8 read as U+FFFD (as the page's decoder), JSON's duplicate keys keep
//! the last. Two things are approximations: lowercasing for search and tag
//! names is ASCII only, and a name's "other" characters (\p{C}) are the
//! common invisible and control ones, not Unicode's whole category.

const std = @import("std");
const records = @import("records");
const buzz = @import("buzz");
const thread_c = @import("thread");
const index_c = @import("index");
const shard_c = @import("meadow_shard");
const profile_c = @import("profile");
const honey_c = @import("honey");

const Allocator = std.mem.Allocator;
pub const Key = records.Key;
pub const Id = [32]u8;

// ---- text: base64, UTF-8, JavaScript's string lengths ---------------------------------

/// Base64 as `atob` reads it: padded, or without padding; null if it isn't.
pub fn decodeBase64(gpa: Allocator, s: []const u8) !?[]u8 {
    inline for (.{ std.base64.standard.Decoder, std.base64.standard_no_pad.Decoder }) |d| {
        if (d.calcSizeForSlice(s)) |n| {
            const out = try gpa.alloc(u8, n);
            if (d.decode(out, s)) |_| return out else |_| gpa.free(out);
        } else |_| {}
    }
    return null;
}

/// `bytes` as valid UTF-8: a byte that doesn't start a whole, shortest
/// sequence becomes U+FFFD and the next byte is read, as the page's decoder
/// (tests/polyfill.js, and a browser's for the cases that matter).
pub fn cleanUtf8(gpa: Allocator, bytes: []const u8) ![]const u8 {
    if (std.unicode.utf8ValidateSlice(bytes)) return bytes;
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (i < bytes.len) {
        const n = std.unicode.utf8ByteSequenceLength(bytes[i]) catch 0;
        if (n > 0 and i + n <= bytes.len) {
            if (std.unicode.utf8Decode(bytes[i .. i + n])) |_| {
                try out.appendSlice(gpa, bytes[i .. i + n]);
                i += n;
                continue;
            } else |_| {}
        }
        try out.appendSlice(gpa, "\u{FFFD}");
        i += 1;
    }
    return out.items;
}

/// `s` (valid UTF-8) cut to at most `max` UTF-16 code units, as JavaScript's
/// `slice(0, max)`; a character that would be cut in half is left out.
pub fn jsCut(s: []const u8, max: usize) []const u8 {
    var units: usize = 0;
    var i: usize = 0;
    while (i < s.len) {
        const n = std.unicode.utf8ByteSequenceLength(s[i]) catch 1;
        const u: usize = if (n == 4) 2 else 1;
        if (units + u > max) return s[0..i];
        units += u;
        i += n;
    }
    return s;
}

/// UTF-16 length of valid UTF-8 (JavaScript's `length`).
pub fn jsLength(s: []const u8) usize {
    var units: usize = 0;
    var i: usize = 0;
    while (i < s.len) {
        const n = std.unicode.utf8ByteSequenceLength(s[i]) catch 1;
        units += if (n == 4) 2 else 1;
        i += n;
    }
    return units;
}

/// Base64 of UTF-8 JSON -> the JSON value; null when `atob` or `JSON.parse` would throw.
fn jsonOf(gpa: Allocator, b64: []const u8) !?std.json.Value {
    const raw = try decodeBase64(gpa, b64) orelse return null;
    const text = try cleanUtf8(gpa, raw);
    return std.json.parseFromSliceLeaky(std.json.Value, gpa, text, .{ .duplicate_field_behavior = .use_last }) catch return null;
}

/// A string field, or "" (`typeof v === "string" ? v : ""`).
fn strField(o: std.json.ObjectMap, name: []const u8) []const u8 {
    const v = o.get(name) orelse return "";
    return if (v == .string) v.string else "";
}

/// `Number.isInteger(v) && v >= lo && v <= hi`: the integer, or null.
fn intIn(v: std.json.Value, lo: i64, hi: i64) ?i64 {
    const n: i64 = switch (v) {
        .integer => |i| i,
        .float => |f| blk: {
            if (!std.math.isFinite(f) or @floor(f) != f or f < @as(f64, @floatFromInt(lo)) or f > @as(f64, @floatFromInt(hi))) return null;
            break :blk @intFromFloat(f);
        },
        else => return null,
    };
    return if (n >= lo and n <= hi) n else null;
}

fn isHex(s: []const u8, n: usize) bool {
    if (s.len != n) return false;
    for (s) |ch| switch (ch) {
        '0'...'9', 'a'...'f' => {},
        else => return false,
    };
    return true;
}

// ---- tags (HV-72; web/hive.js) ---------------------------------------------------------

pub const Label = struct { id: u16, name: []const u8, hue: u16 };

pub const max_labels = 24;
pub const max_label_id = 9999;

/// web/hive.js STARTER_LABELS: a hive's tags until its owner saves some.
pub const starter_labels = [_]Label{
    .{ .id = 1, .name = "bug", .hue = 0 },
    .{ .id = 2, .name = "idea", .hue = 270 },
    .{ .id = 3, .name = "question", .hue = 210 },
    .{ .id = 4, .name = "docs", .hue = 180 },
    .{ .id = 5, .name = "good first issue", .hue = 120 },
};

/// web/hive.js validLabelName: 1 to 24 letters, digits, spaces, dots, dashes or
/// underscores, starting and ending with a letter or digit, no two spaces in a
/// row. Any character outside ASCII counts as a letter here (an approximation
/// of \p{L}\p{N}).
fn validLabelName(s: []const u8) bool {
    if (s.len == 0 or jsLength(s) > 24 or std.mem.indexOf(u8, s, "  ") != null) return false;
    const letter = struct {
        fn f(ch: u8) bool {
            return std.ascii.isAlphanumeric(ch) or ch >= 0x80;
        }
    }.f;
    if (!letter(s[0])) return false;
    // the last character: the start of the last code point
    var last = s.len - 1;
    while (last > 0 and s[last] & 0xc0 == 0x80) last -= 1;
    if (!letter(s[last])) return false;
    for (s) |ch| if (!(letter(ch) or ch == ' ' or ch == '.' or ch == '_' or ch == '-')) return false;
    return true;
}

/// web/hive.js cleanLabels: well-formed tags only, ids and names (case-blind) once each, at most 24.
fn cleanLabels(gpa: Allocator, items: []const std.json.Value) ![]const Label {
    var out: std.ArrayList(Label) = .empty;
    for (items) |x| {
        if (out.items.len >= max_labels) break;
        if (x != .object) continue;
        const id = intIn(x.object.get("id") orelse continue, 1, max_label_id) orelse continue;
        const name = strField(x.object, "name");
        if (x.object.get("name") == null or x.object.get("name").? != .string or !validLabelName(name)) continue;
        const taken = for (out.items) |l| {
            if (l.id == id or std.ascii.eqlIgnoreCase(l.name, name)) break true;
        } else false;
        if (taken) continue;
        const hue: u16 = if (x.object.get("hue")) |h| (if (intIn(h, 0, 359)) |v| @intCast(v) else 30) else 30;
        try out.append(gpa, .{ .id = @intCast(id), .name = name, .hue = hue });
    }
    return out.items;
}

/// B.knownLabels: the ids among `ids` that are the hive's tags, in the hive's order.
pub fn knownLabels(gpa: Allocator, defs: []const Label, ids: []const u16) ![]const u16 {
    var out: std.ArrayList(u16) = .empty;
    for (defs) |d| if (std.mem.indexOfScalar(u16, ids, d.id) != null) try out.append(gpa, d.id);
    return out.items;
}

pub fn labelName(defs: []const Label, id: u16) ?[]const u8 {
    for (defs) |d| if (d.id == id) return d.name;
    return null;
}

// ---- a hive's about (web/hive.js decodeAbout) ----------------------------------------

pub const Where = struct { owner: Key, name: []const u8 };

pub const About = struct {
    description: []const u8 = "",
    /// A branch name ("" for none: the page uses main).
    default_branch: []const u8 = "",
    topics: []const []const u8 = &.{},
    /// The buzz instance (HV-08): proof of work and series.
    buzz: ?struct { difficulty: u8, series: u8 } = null,
    moved_to: ?Where = null,
    /// HV-171: the repository this one was forked from (the owner's own word), for commit emails.
    swarm_of: ?Where = null,
    archived: bool = false,
    /// Null when the owner never saved tags: the starter set shows (`labelsOf`).
    labels: ?[]const Label = null,
    /// A meadow listing's (HV-77): the owner's name as they listed it.
    owner_name: []const u8 = "",

    pub fn labelsOf(a: About) []const Label {
        return a.labels orelse &starter_labels;
    }
};

/// Never fails on what the owner signed: the defaults when it doesn't read.
pub fn decodeAbout(gpa: Allocator, b64: []const u8) !About {
    const v = try jsonOf(gpa, b64) orelse return .{};
    if (v != .object) return .{};
    const o = v.object;
    var a: About = .{ .description = jsCut(strField(o, "description"), 500) };
    const db = strField(o, "default_branch");
    if (db.len > 0) {
        const ref = try std.fmt.allocPrint(gpa, "refs/heads/{s}", .{db});
        if (records.validRefName(ref)) a.default_branch = db;
    }
    if (o.get("topics")) |t| if (t == .array) {
        var topics: std.ArrayList([]const u8) = .empty;
        for (t.array.items) |x| {
            if (x != .string) continue;
            if (topics.items.len == 10) break;
            try topics.append(gpa, jsCut(x.string, 30));
        }
        a.topics = topics.items;
    };
    if (o.get("buzz")) |b| if (b == .object or b == .array) {
        const get = struct {
            fn f(x: std.json.Value, name: []const u8, max: i64) u8 {
                if (x != .object) return 0;
                return @intCast(intIn(x.object.get(name) orelse return 0, 0, max) orelse 0);
            }
        }.f;
        a.buzz = .{ .difficulty = get(b, "difficulty", 32), .series = get(b, "series", 255) };
    };
    a.moved_to = whereField(o, "moved_to");
    a.swarm_of = whereField(o, "swarm_of");
    if (o.get("archived")) |x| a.archived = x == .bool and x.bool;
    if (o.get("labels")) |l| if (l == .array) {
        a.labels = try cleanLabels(gpa, l.array.items);
    };
    a.owner_name = jsCut(strField(o, "owner_name"), 64);
    return a;
}

/// An about's `{ owner, name }` field (moved_to, swarm_of), or null when it doesn't read.
fn whereField(o: std.json.ObjectMap, field: []const u8) ?Where {
    const m = o.get(field) orelse return null;
    if (m != .object) return null;
    const owner = strField(m.object, "owner");
    const name = strField(m.object, "name");
    if (!isHex(owner, 64) or !records.validName(name)) return null;
    var key: Key = undefined;
    _ = std.fmt.hexToBytes(&key, owner) catch unreachable;
    return .{ .owner = key, .name = name };
}

/// A meadow listing's fields (web/shards.js decodeListing): the about's, shorter.
pub fn decodeListing(gpa: Allocator, b64: []const u8) !About {
    var a = try decodeAbout(gpa, b64);
    a.description = jsCut(a.description, 200);
    if (a.topics.len > 5) a.topics = a.topics[0..5];
    return a;
}

// ---- a post's text (web/buzz.js decodeText) --------------------------------------------

pub const From = struct { owner: []const u8, name: []const u8, ref: []const u8, target: []const u8 };

/// HV-91: a pull request pushed with `git push … HEAD:refs/for/<branch>`:
/// the pushes it stored (comb ids, hex, in order; unlisted until a keeper
/// merges), its tip commit and the push's topic ("" for none). Written as
/// `from: { combs, tip, topic }` (web/buzz.js pushedFrom).
pub const Pushed = struct { combs: []const []const u8, tip: []const u8, topic: []const u8 = "" };

/// web/buzz.js MAX_PUSHED_COMBS.
pub const max_pushed_combs = 32;

pub const Text = struct {
    title: []const u8 = "",
    body: []const u8 = "",
    /// A pull request's branch: { owner (hex), name, ref, target }.
    from: ?From = null,
    /// Or what a refs/for push stored (HV-91), in `from`'s place.
    pushed: ?Pushed = null,
    /// A pull request's target ref.
    into: ?[]const u8 = null,
    /// A merge's commit.
    commit: ?[]const u8 = null,
    /// Tag ids (HV-72): an opening post's first set, a keeper's comment's new set.
    labels: ?[]const u16 = null,
    /// HV-92: a pull request opened as a draft, or a comment that marks it one (true) or ready (false).
    draft: ?bool = null,
    /// HV-92: the commit a comment is about, and the revision it records (with `tip` only).
    tip: ?[]const u8 = null,
    revision: ?u32 = null,
    /// HV-101: a post `git hive import` brought from another forge.
    imported: ?Imported = null,
    /// HV-123: a comment's go-ahead for CI to run this commit (counts from a maintainer, on a pull request).
    approve: ?[]const u8 = null,
    /// HV-192: an issue's opening post asks a decision: its options (the question is the title).
    decision: ?Asked = null,
    /// HV-192: a comment's answer to a decision: an option's index, or `other` (counts from a maintainer).
    decide: ?Choice = null,
    /// HV-192: a comment that takes up a decision someone else proposed (counts from a maintainer).
    accept_decision: bool = false,
};

/// HV-192 (web/buzz.js decisionFrom): a decision's options, 2 to 4, each 1 to 200 characters
/// (JS length) with something but spaces; the recommended one; its impact.
pub const min_options = 2;
pub const max_options = 4;
pub const max_option = 200;

pub const Impact = enum { major, normal, minor };

pub const Asked = struct {
    options: []const []const u8,
    recommended: ?u8 = null,
    impact: Impact = .normal,
};

/// An answer: an option's index, or `other` (the comment's text says what).
pub const Choice = union(enum) { option: u8, other };

/// web/buzz.js decisionFrom: all of it as written, or null.
pub fn decisionFrom(gpa: Allocator, o: std.json.ObjectMap) !?Asked {
    const ov = o.get("options") orelse return null;
    if (ov != .array) return null;
    const items = ov.array.items;
    if (items.len < min_options or items.len > max_options) return null;
    const options = try gpa.alloc([]const u8, items.len);
    for (items, options) |x, *out| {
        if (x != .string) return null;
        const n = jsLength(x.string);
        if (n < 1 or n > max_option) return null;
        const blank = for (x.string) |ch| {
            if (!(ch == ' ' or ch == '\t' or ch == '\r' or ch == '\n')) break false;
        } else true;
        if (blank) return null;
        out.* = x.string;
    }
    var asked: Asked = .{ .options = options };
    if (o.get("recommended")) |r| if (r != .null) {
        asked.recommended = @intCast(intIn(r, 0, @intCast(items.len - 1)) orelse return null);
    };
    if (o.get("impact")) |v| {
        if (v != .string) return null;
        asked.impact = std.meta.stringToEnum(Impact, v.string) orelse return null;
    }
    return asked;
}

/// HV-101 (web/buzz.js importedFrom): where an imported post comes from.
/// Posted by the repository's owner or a moderator, who signs it; `login`
/// and `time` are what the forge said. All of it as written, or none.
pub const Imported = struct {
    /// "github", "forgejo" or "gitea".
    from: []const u8,
    /// The post on the forge: https:// only.
    url: []const u8,
    /// Its author there ("" when unknown).
    login: []const u8 = "",
    /// An opening post's issue or pull request number there.
    number: ?u32 = null,
    /// When it was posted there (Unix seconds).
    time: ?u64 = null,
    /// An imported pull request's state there.
    pull: ?ImportedPull = null,
};

pub const ImportedPull = struct {
    /// "open", "closed" or "merged".
    state: []const u8,
    base: []const u8 = "",
    head: []const u8 = "",
    /// The merge's commit there, hex.
    commit: []const u8 = "",
};

pub const import_forges = [_][]const u8{ "github", "forgejo", "gitea" };
pub const max_import_url = 512;

/// A forge login as the page shows it: 1 to 64 of letters, digits, . _ - [ ] (`dependabot[bot]`).
pub fn validLogin(s: []const u8) bool {
    if (s.len == 0 or s.len > 64) return false;
    for (s) |ch| if (!(std.ascii.isAlphanumeric(ch) or ch == '.' or ch == '_' or ch == '-' or ch == '[' or ch == ']')) return false;
    return true;
}

/// An imported post's link: https://, at most 512 characters of printable ASCII but " < > \\ (web/buzz.js IMPORT_URL).
pub fn validImportUrl(s: []const u8) bool {
    if (s.len > max_import_url or !std.mem.startsWith(u8, s, "https://") or s.len == "https://".len) return false;
    for (s) |ch| if (ch <= ' ' or ch >= 0x7f or ch == '"' or ch == '<' or ch == '>' or ch == '\\') return false;
    return true;
}

/// web/buzz.js importedFrom: the `imported` field, all of it as written, or null.
pub fn importedFrom(o: std.json.ObjectMap) ?Imported {
    const from = o.get("from") orelse return null;
    if (from != .string) return null;
    const known = for (import_forges) |f| {
        if (std.mem.eql(u8, f, from.string)) break true;
    } else false;
    if (!known) return null;
    const url = o.get("url") orelse return null;
    if (url != .string or !validImportUrl(url.string)) return null;
    var out: Imported = .{ .from = from.string, .url = url.string };
    if (o.get("login")) |v| {
        if (v != .string or !validLogin(v.string)) return null;
        out.login = v.string;
    }
    if (o.get("number")) |v| out.number = @intCast(intIn(v, 1, 1_000_000_000) orelse return null);
    if (o.get("time")) |v| out.time = @intCast(intIn(v, 0, @intCast(records.max_int)) orelse return null);
    if (o.get("pull")) |v| {
        if (v != .object) return null;
        const st = strField(v.object, "state");
        if (!(std.mem.eql(u8, st, "open") or std.mem.eql(u8, st, "closed") or std.mem.eql(u8, st, "merged"))) return null;
        var p: ImportedPull = .{ .state = st };
        inline for (.{ "base", "head" }) |name| if (v.object.get(name)) |x| {
            if (x != .string or x.string.len > 200) return null;
            @field(p, name) = x.string;
        };
        if (v.object.get("commit")) |x| {
            if (x != .string or !(isHex(x.string, 40) or isHex(x.string, 64))) return null;
            p.commit = x.string;
        }
        out.pull = p;
    }
    return out;
}

pub const max_text = 8 * 1024;

/// Never fails: a text is whatever its author signed.
pub fn decodeText(gpa: Allocator, b64: []const u8) !Text {
    if (b64.len == 0) return .{};
    const v = try jsonOf(gpa, b64) orelse return .{};
    if (v != .object) return .{};
    const o = v.object;
    var t: Text = .{ .title = jsCut(strField(o, "title"), 200), .body = jsCut(strField(o, "body"), max_text) };
    if (o.get("from")) |f| if (f == .object) blk: {
        if (f.object.get("combs")) |cv| if (cv == .array) {
            t.pushed = try pushedFrom(gpa, cv.array.items, f.object);
            break :blk;
        };
        const from: From = .{
            .owner = jsCut(strField(f.object, "owner"), 64),
            .name = jsCut(strField(f.object, "name"), 64),
            .ref = jsCut(strField(f.object, "ref"), 200),
            .target = jsCut(strField(f.object, "target"), 64),
        };
        if (isHex(from.owner, 64) and records.validName(from.name) and records.validRefName(from.ref)) t.from = from;
    };
    if (o.get("into")) |x| if (x == .string and records.validRefName(x.string)) {
        t.into = x.string;
    };
    if (o.get("commit")) |x| if (x == .string and (isHex(x.string, 40) or isHex(x.string, 64))) {
        t.commit = x.string;
    };
    if (o.get("labels")) |l| if (l == .array) {
        var ids: std.ArrayList(u16) = .empty;
        for (l.array.items) |x| {
            const id: u16 = @intCast(intIn(x, 1, max_label_id) orelse continue);
            if (std.mem.indexOfScalar(u16, ids.items, id) == null) try ids.append(gpa, id);
        }
        t.labels = ids.items[0..@min(ids.items.len, max_labels)];
    };
    if (o.get("draft")) |x| if (x == .bool) {
        t.draft = x.bool;
    };
    if (o.get("tip")) |x| if (x == .string and (isHex(x.string, 40) or isHex(x.string, 64))) {
        t.tip = x.string;
    };
    if (t.tip != null) if (o.get("revision")) |x| if (intIn(x, 1, 100_000)) |n| {
        t.revision = @intCast(n);
    };
    if (o.get("imported")) |x| if (x == .object) {
        t.imported = importedFrom(x.object);
    };
    if (o.get("approve")) |x| if (x == .string and (isHex(x.string, 40) or isHex(x.string, 64))) {
        t.approve = x.string;
    };
    // HV-192: who may ask, answer or take up a decision is read in threads
    if (o.get("decision")) |x| if (x == .object) {
        t.decision = try decisionFrom(gpa, x.object);
    };
    if (o.get("decide")) |x| {
        if (x == .string and std.mem.eql(u8, x.string, "other")) {
            t.decide = .other;
        } else if (intIn(x, 0, max_options - 1)) |n| t.decide = .{ .option = @intCast(n) }; // Number.isInteger: 1.0 is 1
    }
    if (o.get("accept_decision")) |x| if (x == .bool and x.bool) {
        t.accept_decision = true;
    };
    return t;
}

/// web/buzz.js pushedFrom: all of it as written, or null.
fn pushedFrom(gpa: Allocator, items: []const std.json.Value, f: std.json.ObjectMap) !?Pushed {
    if (items.len > max_pushed_combs) return null;
    const combs = try gpa.alloc([]const u8, items.len);
    for (items, combs, 0..) |x, *c, i| {
        if (x != .string or !isHex(x.string, 64)) return null;
        for (combs[0..i]) |prev| if (std.mem.eql(u8, prev, x.string)) return null;
        c.* = x.string;
    }
    const tip = f.get("tip") orelse return null;
    if (tip != .string or !(isHex(tip.string, 40) or isHex(tip.string, 64))) return null;
    var topic: []const u8 = "";
    if (f.get("topic")) |x| {
        if (x != .string) return null;
        topic = x.string;
    }
    if (topic.len > 64) return null;
    if (topic.len > 0 and !records.validRefName(try std.fmt.allocPrint(gpa, "refs/heads/{s}", .{topic}))) return null;
    return .{ .combs = combs, .tip = tip.string, .topic = topic };
}

/// An index open's title (web/threads.js decodeTitle): base64 of UTF-8, at most 256 characters.
pub fn decodeTitle(gpa: Allocator, b64: []const u8) ![]const u8 {
    const raw = try decodeBase64(gpa, b64) orelse return "";
    return jsCut(try cleanUtf8(gpa, raw), 256);
}

// ---- records, as read from states -----------------------------------------------------

pub const Kind = enum { issue, pollen, comment, edit, close, reopen, merge };
pub const Status = enum { open, closed, merged };

pub const Post = struct {
    id: Id,
    author: Key,
    time: u64,
    kind: Kind,
    thread: ?Id = null,
    target: ?Id = null,
    /// Base64 of UTF-8 JSON (`decodeText`).
    text: []const u8 = "",
    line: []const u8,
};

pub const Mods = struct {
    version: u64 = 0,
    mods: []const Key = &.{},
    banned: []const Key = &.{},
    /// Null for the default (no mods record).
    line: ?[]const u8 = null,

    fn has(m: Mods, k: Key) bool {
        for (m.mods) |x| if (std.mem.eql(u8, &x, &k)) return true;
        return false;
    }
    fn bans(m: Mods, k: Key) bool {
        for (m.banned) |x| if (std.mem.eql(u8, &x, &k)) return true;
        return false;
    }
};

pub const Open = struct { author: Key, time: u64, kind: Kind, thread: Id, tags: []const u16, title: []const u8, line: []const u8, part: u16 = 0 };
pub const Head = struct { signer: Key, thread: Id, seq: u64, status: Status, tags: []const u16, line: []const u8 };
/// HV-160: a thread's edited title in the index (base64, as an open's).
pub const TitleRec = struct { signer: Key, thread: Id, seq: u64, title: []const u8, line: []const u8 };
/// HV-167: thread `thread` of repository `from` (null: this one) mentions this repository's thread `to`.
pub const LinkRec = struct { signer: Key, time: u64, from: ?index_c.From, thread: Id, to: Id, rel: []const u8, line: []const u8 };

/// The old buzz, or one part of a thread (HV-73): its posts and mods record.
pub const PostPart = struct { posts: []const Post = &.{}, mods: ?Mods = null, full: bool = false };
/// One part of the index (HV-73).
/// `full`: full of opens or of links (HV-174), so readers read the next part too;
/// `opens_full` / `links_full`: no room for a new open / link (web/threads.js opensFull, linksFull).
pub const IndexPart = struct { part: u16, opens: []const Open = &.{}, heads: []const Head = &.{}, titles: []const TitleRec = &.{}, links: []const LinkRec = &.{}, mods: ?Mods = null, full: bool = false, opens_full: bool = false, links_full: bool = false };

/// T.openPart (HV-174): the part a new open goes into: the first part read with room for one,
/// else the one after the last read (opens fill parts in order, as 1.1.0–1.3.2 read them).
pub fn openPart(parts: []const IndexPart) u16 {
    for (parts) |p| if (!p.opens_full) return p.part;
    return if (parts.len > 0) parts[parts.len - 1].part +% 1 else 0;
}

/// T.linkPart (HV-174): the part a new link goes into: the newest part read, or the next one when
/// it's full of links.
pub fn linkPart(parts: []const IndexPart) u16 {
    if (parts.len == 0) return 0;
    const last = parts[parts.len - 1];
    return if (last.links_full) last.part +% 1 else last.part;
}

/// web/threads.js MAX_LINE: what "no room for one more" leaves in every buzz contract.
const max_line = 16 * 1024;

fn kindOf(tag: anytype) Kind {
    return std.meta.stringToEnum(Kind, @tagName(tag)).?;
}

fn modsOf(m: anytype, line: []const u8) Mods {
    return .{ .version = m.version, .mods = m.mods, .banned = m.banned, .line = line };
}

/// The lines after `header`, skipping the empty ones (the page's `split("\n").filter(Boolean)`).
fn linesAfter(text: []const u8, header: []const u8) !std.mem.SplitIterator(u8, .scalar) {
    if (!std.mem.startsWith(u8, text, header) or text.len == header.len or text[header.len] != '\n') return error.InvalidState;
    return std.mem.splitScalar(u8, text[header.len + 1 ..], '\n');
}

/// A buzz state (web/buzz.js parseState); full as web/threads.js buzzFull.
pub fn readBuzz(gpa: Allocator, text: []const u8) !PostPart {
    return readPosts(gpa, text, buzz.header, buzz.parseLine, buzz.max_posts, buzz.max_state);
}

/// A buzz-thread part (web/threads.js parseThreadState); full as threadFull.
pub fn readThreadPart(gpa: Allocator, text: []const u8) !PostPart {
    return readPosts(gpa, text, thread_c.header, thread_c.parseLine, thread_c.max_posts, thread_c.max_state);
}

fn readPosts(gpa: Allocator, text: []const u8, header: []const u8, comptime parse: anytype, max_posts: usize, max_state: usize) !PostPart {
    var lines = try linesAfter(text, header);
    var posts: std.ArrayList(Post) = .empty;
    var mods: ?Mods = null;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const r = parse(gpa, line) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => continue,
        };
        switch (r.body) {
            .post => |p| try posts.append(gpa, .{ .id = r.id(), .author = p.author, .time = p.time, .kind = kindOf(p.kind), .thread = p.thread, .target = p.target, .text = p.text, .line = line }),
            .mods => |m| if (mods == null) {
                mods = modsOf(m, line);
            },
            .hide => {},
        }
    }
    return .{ .posts = posts.items, .mods = mods, .full = posts.items.len >= max_posts or text.len + max_line > max_state };
}

/// A buzz-index part (web/threads.js parseIndexState); full at 448 opens or 128 links (indexFull).
pub fn readIndexPart(gpa: Allocator, text: []const u8, part: u16) !IndexPart {
    var lines = try linesAfter(text, index_c.header);
    var opens: std.ArrayList(Open) = .empty;
    var heads: std.ArrayList(Head) = .empty;
    var titles: std.ArrayList(TitleRec) = .empty;
    var links: std.ArrayList(LinkRec) = .empty;
    var mods: ?Mods = null;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const r = index_c.parseLine(gpa, line) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => continue,
        };
        switch (r.body) {
            .open => |o| try opens.append(gpa, .{ .author = o.author, .time = o.time, .kind = kindOf(o.kind), .thread = o.thread, .tags = o.tags, .title = o.title, .line = line, .part = part }),
            .head => |h| try heads.append(gpa, .{ .signer = h.signer, .thread = h.thread, .seq = h.seq, .status = std.meta.stringToEnum(Status, @tagName(h.status)).?, .tags = h.tags, .line = line }),
            .title => |x| try titles.append(gpa, .{ .signer = x.signer, .thread = x.thread, .seq = x.seq, .title = x.title, .line = line }),
            .link => |x| try links.append(gpa, .{ .signer = x.signer, .time = x.time, .from = x.from, .thread = x.thread, .to = x.to, .rel = x.rel, .line = line }),
            .mods => |m| if (mods == null or m.version > mods.?.version) {
                mods = modsOf(m, line);
            },
            .hide, .other => {},
        }
    }
    const opens_full = opens.items.len >= index_c.max_opens;
    const links_full = links.items.len >= index_c.max_links;
    return .{ .part = part, .opens = opens.items, .heads = heads.items, .titles = titles.items, .links = links.items, .mods = mods, .full = opens_full or links_full, .opens_full = opens_full, .links_full = links_full };
}

/// HV-160 (web/threads.js mergeIndexTexts): an index part's states from its instances as one
/// text: each line once, sorted (the contract's order). Not normalized: readers pick the winners.
pub fn mergeIndexTexts(gpa: Allocator, texts: []const []const u8) ![]u8 {
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    var lines: std.ArrayList([]const u8) = .empty;
    for (texts) |text| {
        var it = linesAfter(text, index_c.header) catch continue;
        while (it.next()) |line| {
            if (line.len == 0 or seen.contains(line)) continue;
            try seen.put(gpa, line, {});
            try lines.append(gpa, line);
        }
    }
    std.mem.sort([]const u8, lines.items, {}, struct {
        fn lt(_: void, x: []const u8, y: []const u8) bool {
            return std.mem.order(u8, x, y) == .lt;
        }
    }.lt);
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(gpa, index_c.header ++ "\n");
    for (lines.items) |l| {
        try out.appendSlice(gpa, l);
        try out.append(gpa, '\n');
    }
    return out.items;
}

/// HV-160 (web/threads.js forV1): a canonical state as 1.1.0–1.3.2's contract takes it: only the
/// kinds it reads (its normalize is today's without titles and other kinds: canonical there too).
pub fn forV1(gpa: Allocator, text: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(gpa, index_c.header ++ "\n");
    var it = linesAfter(text, index_c.header) catch return out.items;
    while (it.next()) |line| {
        if (line.len == 0) continue;
        const kind = line[0 .. std.mem.indexOfScalar(u8, line, ' ') orelse line.len];
        for ([_][]const u8{ "open", "head", "hide", "mods" }) |k| if (std.mem.eql(u8, k, kind)) {
            try out.appendSlice(gpa, line);
            try out.append(gpa, '\n');
        };
    }
    return out.items;
}

/// HV-160: one index part's states from every instance that answered (the current
/// code's and 1.1.0–1.3.2's, which 1.3.x pages and helpers still write), as one
/// part: each record once, by line; full when any of them is.
pub fn readIndexStates(gpa: Allocator, texts: []const []const u8, part: u16) !IndexPart {
    var merged: std.ArrayList(u8) = .empty;
    try merged.appendSlice(gpa, index_c.header ++ "\n");
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    var full = false;
    for (texts) |text| {
        const one = readIndexPart(gpa, text, part) catch continue;
        full = full or one.full;
        var lines = linesAfter(text, index_c.header) catch continue;
        while (lines.next()) |line| {
            if (line.len == 0 or seen.contains(line)) continue;
            try seen.put(gpa, line, {});
            try merged.appendSlice(gpa, line);
            try merged.append(gpa, '\n');
        }
    }
    var out = try readIndexPart(gpa, merged.items, part);
    out.full = full or out.full;
    return out;
}

// ---- HV-167: thread references and links (web/markdown.js refs, web/threads.js linksOf) ----

/// A thread a text names (HV-99): "#<id start>" (owner and name null), "owner/name#<id start>",
/// or a link to a thread's page on a Freenet node (its owner and name as written).
pub const Ref = struct { owner: ?[]const u8 = null, name: ?[]const u8 = null, id: []const u8 };

fn refBoundary(ch: u8) bool {
    return !(std.ascii.isAlphanumeric(ch) or ch == '_' or ch == '/' or ch == '#' or ch == '&' or ch == '.' or ch == '-');
}

/// HV-175 (web/threads.js POST_LINKS, POST_LINK_REPOS, OTHER_LINK_BITS): the links one post
/// writes: at most `post_links` (one key's room in a part), into at most `post_link_repos`
/// repositories (this one counted), and into another repository only while its proof of work is
/// at most `other_link_bits`. Not a contract rule: the page's and the MCP's.
pub const post_links = 32;
pub const post_link_repos = 8;
pub const other_link_bits = 20;

/// HV-175 (HiveMarkdown's QUOTED): a quoted line, as the page draws a blockquote: up to 3
/// spaces or tabs, then ">".
pub fn quotedLine(line: []const u8) bool {
    var i: usize = 0;
    while (i < line.len and i < 3 and (line[i] == ' ' or line[i] == '\t')) i += 1;
    return i < line.len and line[i] == '>';
}

/// HiveMarkdown.refs, for the threads a post names: outside code blocks and spans, links and
/// bare addresses taken out first (a link to a thread's page counts, `urlRef`), then
/// "#<id start>" and "owner/name#<id start>" (7 to 64 lowercase hex, not after a word
/// character, "/", ".", "-", "&" or "#", not before a word character). Linear.
pub fn threadRefs(gpa: Allocator, md: []const u8) ![]Ref {
    return threadRefsOf(gpa, md, true);
}

/// threadRefs without quoted lines (HV-175: `refs(md, { quotes: false })`), for the links a post
/// writes: a quote-reply's words are someone else's.
pub fn unquotedRefs(gpa: Allocator, md: []const u8) ![]Ref {
    return threadRefsOf(gpa, md, false);
}

fn threadRefsOf(gpa: Allocator, md: []const u8, quotes: bool) ![]Ref {
    var out: std.ArrayList(Ref) = .empty;
    var text: std.ArrayList(u8) = .empty;
    // code blocks: lines between ``` fences
    var fence = false;
    var lines = std.mem.splitScalar(u8, md, '\n');
    while (lines.next()) |line0| {
        const line = std.mem.trimEnd(u8, line0, "\r");
        if (!quotes and quotedLine(line)) continue;
        const lead = line.len - std.mem.trimStart(u8, line, " ").len;
        if (lead <= 3 and std.mem.startsWith(u8, line[lead..], "```")) {
            fence = !fence;
            continue;
        }
        if (fence) continue;
        if (text.items.len > 0) try text.append(gpa, '\n');
        try text.appendSlice(gpa, line);
    }
    const s = text.items;
    // code spans
    var i: usize = 0;
    while (std.mem.indexOfScalarPos(u8, s, i, '`')) |at| {
        const end = std.mem.indexOfScalarPos(u8, s, at + 1, '`') orelse break;
        if (end > at + 1) @memset(s[at .. end + 1], ' ');
        i = end + 1;
    }
    // [label](url), pictures first (their address isn't a reference), then links
    for ([_]bool{ true, false }) |bang| {
        i = 0;
        while (std.mem.indexOfScalarPos(u8, s, i, '[')) |at| {
            i = at + 1;
            if (bang and (at == 0 or s[at - 1] != '!')) continue;
            const close = std.mem.indexOfScalarPos(u8, s, at + 1, ']') orelse break;
            if ((close == at + 1 and !bang) or close + 1 >= s.len or s[close + 1] != '(') continue;
            const u = close + 2;
            var end = u;
            while (end < s.len and s[end] != ')' and !std.ascii.isWhitespace(s[end])) end += 1;
            if (end == u or end >= s.len or s[end] != ')') continue;
            if (!bang) if (urlRef(s[u..end])) |r| try out.append(gpa, try copyRef(gpa, r));
            @memset(s[if (bang) at - 1 else at .. end + 1], ' ');
            i = end + 1;
        }
    }
    // bare addresses
    i = 0;
    while (i < s.len) : (i += 1) {
        const rest = s[i..];
        const scheme: usize = if (std.ascii.startsWithIgnoreCase(rest, "https://")) 8 else if (std.ascii.startsWithIgnoreCase(rest, "http://")) 7 else continue;
        if (i > 0 and (std.ascii.isAlphanumeric(s[i - 1]) or s[i - 1] == '_')) continue;
        var end = i + scheme;
        while (end < s.len and !std.ascii.isWhitespace(s[end]) and std.mem.indexOfScalar(u8, "<>\"'`", s[end]) == null) end += 1;
        if (end == i + scheme) continue;
        if (urlRef(s[i..end])) |r| try out.append(gpa, try copyRef(gpa, r));
        @memset(s[i..end], ' ');
        i = end;
    }
    // "#<id>" and "owner/name#<id>"
    i = 0;
    while (std.mem.indexOfScalarPos(u8, s, i, '#')) |at| {
        i = at + 1;
        var end = at + 1;
        while (end < s.len and std.ascii.isHex(s[end]) and !std.ascii.isUpper(s[end])) end += 1;
        const id = s[at + 1 .. end];
        if (id.len < 7 or id.len > 64) continue;
        if (end < s.len and (std.ascii.isAlphanumeric(s[end]) or s[end] == '_')) continue;
        if (at == 0 or refBoundary(s[at - 1])) {
            try out.append(gpa, .{ .id = id });
            continue;
        }
        // owner/name: the name back to a "/", the owner back to a boundary
        var n = at;
        while (n > 0 and at - n < 64 and (std.ascii.isLower(s[n - 1]) or std.ascii.isDigit(s[n - 1]) or s[n - 1] == '.' or s[n - 1] == '_' or s[n - 1] == '-')) n -= 1;
        if (n == at or n == 0 or s[n - 1] != '/' or !(std.ascii.isLower(s[n]) or std.ascii.isDigit(s[n]))) continue;
        var o = n - 1;
        while (o > 0 and n - 1 - o < 64 and std.ascii.isAlphanumeric(s[o - 1])) o -= 1;
        if (o == n - 1 or (o > 0 and !refBoundary(s[o - 1]))) continue;
        try out.append(gpa, .{ .owner = s[o .. n - 1], .name = s[n..at], .id = id });
    }
    return out.items;
}

/// A reference copied out of the text it was read from (which is blanked after).
fn copyRef(gpa: Allocator, r: Ref) !Ref {
    return .{ .owner = try gpa.dupe(u8, r.owner.?), .name = try gpa.dupe(u8, r.name.?), .id = try gpa.dupe(u8, r.id) };
}

/// A link to a thread's page (web/lines.js parseLink, as far as references go): a Freenet web
/// app's address (…/v1/contract/web/<key>/) or an in-page one, with "#/h/<owner>/<name>/buzz|pollen/<id>".
fn urlRef(url: []const u8) ?Ref {
    const hash = std.mem.indexOf(u8, url, "#/h/") orelse return null;
    if (hash > 0 and std.mem.indexOf(u8, url[0..hash], "/v1/contract/web/") == null) return null;
    var route = url[hash + 4 ..];
    if (std.mem.indexOfScalar(u8, route, '?')) |q| route = route[0..q];
    var it = std.mem.splitScalar(u8, route, '/');
    const owner = it.next() orelse return null;
    const name = it.next() orelse return null;
    const tab = it.next() orelse return null;
    const id = it.next() orelse return null;
    if (!(std.mem.eql(u8, tab, "buzz") or std.mem.eql(u8, tab, "pollen"))) return null;
    if (owner.len == 0 or !records.validName(name) or id.len < 7 or id.len > 64) return null;
    for (id) |ch| if (!(std.ascii.isDigit(ch) or (ch >= 'a' and ch <= 'f'))) return null;
    return .{ .owner = owner, .name = name, .id = id };
}

pub const Links = struct { from: []const LinkRec, to: []const LinkRec };

fn linkEarlier(a: LinkRec, b: LinkRec) bool {
    if (a.time != b.time) return a.time < b.time;
    return std.mem.order(u8, a.line, b.line) == .lt;
}

fn sameFrom(a: ?index_c.From, b: ?index_c.From) bool {
    if ((a == null) != (b == null)) return false;
    const x = a orelse return true;
    return std.mem.eql(u8, &x.owner, &b.?.owner) and std.mem.eql(u8, x.name, b.?.name);
}

/// T.linksOf: over every part read, the threads that mention `id` (each once, the earliest) and
/// this repository's threads it mentions, each by (time, line).
pub fn linksOf(gpa: Allocator, parts: []const IndexPart, id: Id) !Links {
    var from: std.ArrayList(LinkRec) = .empty;
    var to: std.ArrayList(LinkRec) = .empty;
    for (parts) |p| for (p.links) |r| {
        if (std.mem.eql(u8, &r.to, &id)) {
            const same = for (from.items) |*x| {
                if (sameFrom(x.from, r.from) and std.mem.eql(u8, &x.thread, &r.thread) and std.mem.eql(u8, x.rel, r.rel)) break x;
            } else null;
            if (same) |x| {
                if (linkEarlier(r, x.*)) x.* = r;
            } else try from.append(gpa, r);
        }
        if (r.from == null and std.mem.eql(u8, &r.thread, &id)) {
            const dup = for (to.items) |x| {
                if (std.mem.eql(u8, &x.to, &r.to) and std.mem.eql(u8, x.rel, r.rel)) break true;
            } else false;
            if (!dup) try to.append(gpa, r);
        }
    };
    const lt = struct {
        fn f(_: void, a: LinkRec, b: LinkRec) bool {
            return linkEarlier(a, b);
        }
    }.f;
    std.sort.heap(LinkRec, from.items, {}, lt);
    std.sort.heap(LinkRec, to.items, {}, lt);
    return .{ .from = from.items, .to = to.items };
}

// ---- threads (web/buzz.js threads) ----------------------------------------------------

/// B.order (HV-59): time, then author key, then id.
pub fn before(a: anytype, b: anytype) bool {
    if (a.time != b.time) return a.time < b.time;
    switch (std.mem.order(u8, &a.author, &b.author)) {
        .lt => return true,
        .gt => return false,
        .eq => return std.mem.order(u8, &a.id, &b.id) == .lt,
    }
}

fn sortByOrder(comptime T: type, items: []T) void {
    std.mem.sort(T, items, {}, struct {
        fn less(_: void, a: T, b: T) bool {
            return before(a, b);
        }
    }.less);
}

/// Newest first, ties kept in their order (`out.sort((a, b) => order(b, a))`).
fn sortNewestFirst(comptime T: type, items: []T) void {
    std.mem.sort(T, items, {}, struct {
        fn less(_: void, a: T, b: T) bool {
            return before(b, a);
        }
    }.less);
}

/// A post as a thread shows it: the opening post or a comment.
pub const Item = struct {
    id: Id,
    kind: Kind,
    author: Key,
    time: u64,
    thread: ?Id,
    text: Text,
    edited: bool = false,
};

/// HV-92: draft and ready, a pull request marked a draft or ready for review.
/// HV-192: `accepted` (a maintainer took up a proposed decision) and `decided` (answered it).
pub const EventKind = enum { close, reopen, merge, labels, draft, ready, accepted, decided };

pub const Event = struct {
    id: Id,
    kind: EventKind,
    author: Key,
    time: u64,
    body: []const u8 = "",
    commit: ?[]const u8 = null,
    /// HV-101: a close, reopen or merge `git hive import` brought.
    imported: ?Imported = null,
    /// Tag changes (HV-72).
    added: []const u16 = &.{},
    removed: []const u16 = &.{},
    /// HV-192: a `decided`'s answer, and whether it replaced an earlier one.
    choice: ?Choice = null,
    replaced: bool = false,
};

pub const Thread = struct {
    id: Id,
    /// issue or pollen (a pull request).
    kind: Kind,
    author: Key,
    time: u64,
    /// The opening post's text (title, body, from, into), edits applied.
    text: Text,
    edited: bool = false,
    status: Status = .open,
    status_by: ?Key = null,
    labels: []const u16 = &.{},
    /// Comments, oldest first.
    posts: []const Item = &.{},
    /// Close, reopen, merge and tag changes, as the page reads them.
    events: []const Event = &.{},
    /// Opened in the old buzz.
    old: bool = false,
    /// Known only from the index: its parts weren't read.
    index_only: bool = false,
    /// Its parts were read and aren't there (yet).
    missing: bool = false,
    /// Two keys' opens name it.
    claimed: bool = false,
    /// HV-180: the title the owner or a mod gave another's thread, which lists and the thread show
    /// over the author's own (`text.title`, kept for the author's edits); null if none stands.
    list_title: ?[]const u8 = null,
    /// HV-180: who gave it (also for a thread known only from the index, whose `text.title` it is).
    retitled_by: ?Key = null,
    /// HV-92: a pull request that isn't ready for review.
    draft: bool = false,
    /// HV-92 (web/buzz.js threads): a pull request's revisions, oldest first:
    /// the tip it opened with, then each new tip a refs/for push edited in or
    /// its author or a maintainer recorded for a branch.
    revisions: []const Revision = &.{},
    /// HV-123 (web/buzz.js threads): CI approvals, in order: comments with
    /// `approve` from the owner or a keeper, on a pull request.
    approvals: []const Approval = &.{},
    /// HV-192 (web/buzz.js threads): an issue that asks a decision.
    decision: ?Decision = null,
};

/// HV-192: a decision as readers show it: the opening post's options, whether the owner or a
/// keeper stands behind it (theirs, or taken up), and the answer that counts (the newest).
pub const Decision = struct {
    asked: Asked,
    accepted: bool = false,
    accepted_by: ?Key = null,
    answer: ?Answer = null,
};

pub const Answer = struct {
    choice: Choice,
    author: Key,
    time: u64,
    /// The comment's id; its body says it in words (and what "other" is).
    id: Id,
    body: []const u8,
};

/// HV-123: a maintainer's go-ahead for runners to run a pull request's commit (HV-118 step 5).
pub const Approval = struct {
    commit: []const u8,
    author: Key,
    time: u64,
    /// The comment's id.
    id: Id,
};

pub const Revision = struct {
    n: u32,
    tip: []const u8,
    /// A refs/for pull request's pushes for this revision (HV-91); null for a branch's.
    pushed: ?Pushed = null,
    author: Key,
    time: u64,
};

/// Whose say counts: the owner and the hive's keepers; its tags.
pub const Ctx = struct {
    owner: Key,
    /// The hive's keepers (the owner first, as H.keepers has them).
    keepers: []const Key,
    labels: []const Label,

    fn keeper(c: Ctx, k: Key) bool {
        if (std.mem.eql(u8, &c.owner, &k)) return true;
        for (c.keepers) |x| if (std.mem.eql(u8, &x, &k)) return true;
        return false;
    }
};

fn eqlKey(a: Key, b: Key) bool {
    return std.mem.eql(u8, &a, &b);
}

fn isEvent(k: Kind) bool {
    return k == .close or k == .reopen or k == .merge;
}

/// HV-144 (web/buzz.js threads): a post's `imported` counts only from the
/// owner, a mod or a keeper (`git hive import` posts as the owner or a mod);
/// anyone else's is a plain post under their own name.
fn importsCount(mods: Mods, ctx: Ctx, k: Key) bool {
    return ctx.keeper(k) or mods.has(k);
}

/// B.threads: the threads of a state's posts, newest first. `mods` is the
/// mods record the page passes (B.modsOf of its records).
pub fn threads(gpa: Allocator, mods: Mods, posts: []const Post, ctx: Ctx) ![]Thread {
    const TagPost = struct { id: Id, author: Key, time: u64, thread: Id, labels: []const u16 };
    var items: std.ArrayList(Item) = .empty;
    var at: std.AutoHashMapUnmanaged(Id, usize) = .empty;
    var revs: std.AutoHashMapUnmanaged(usize, std.ArrayList(Revision)) = .empty; // item -> its revisions (HV-92)
    var tag_posts: std.ArrayList(TagPost) = .empty;
    for (posts) |p| {
        if (p.kind == .edit or isEvent(p.kind)) continue;
        var t = try decodeText(gpa, p.text);
        if (!importsCount(mods, ctx, p.author)) t.imported = null; // HV-144
        if (p.kind == .comment and t.labels != null and ctx.keeper(p.author)) {
            try tag_posts.append(gpa, .{ .id = p.id, .author = p.author, .time = p.time, .thread = p.thread.?, .labels = t.labels.? });
            continue;
        }
        if (p.kind == .comment) t.labels = null;
        if (p.kind == .issue) t.draft = null; // HV-92: drafts are pull requests'
        if (p.kind != .comment) {
            t.tip = null;
            t.revision = null;
            t.approve = null;
            t.decide = null;
            t.accept_decision = false;
        }
        if (p.kind != .issue) t.decision = null; // HV-192: a decision is an issue's
        const item: Item = .{ .id = p.id, .kind = p.kind, .author = p.author, .time = p.time, .thread = p.thread, .text = t };
        const i = if (at.get(p.id)) |i| blk: {
            items.items[i] = item;
            break :blk i;
        } else blk: {
            try at.put(gpa, p.id, items.items.len);
            try items.append(gpa, item);
            break :blk items.items.len - 1;
        };
        // HV-92: a pull request's first revision, the tip it opened with
        if (p.kind == .pollen) {
            const tip: ?[]const u8 = if (t.pushed) |pu| pu.tip else if (t.from) |f| (if (isHex(f.target, 40) or isHex(f.target, 64)) f.target else null) else null;
            var first: std.ArrayList(Revision) = .empty;
            if (tip) |x| try first.append(gpa, .{ .n = 1, .tip = x, .pushed = t.pushed, .author = p.author, .time = p.time });
            try revs.put(gpa, i, first);
        }
    }
    // an edit counts from its post's author (the latest wins)
    var edits: std.ArrayList(Post) = .empty;
    for (posts) |p| if (p.kind == .edit) try edits.append(gpa, p);
    sortByOrder(Post, edits.items);
    for (edits.items) |e| {
        const i = at.get(e.target orelse continue) orelse continue;
        const x = &items.items[i];
        if (!eqlKey(x.author, e.author)) continue;
        if (!std.mem.eql(u8, &(x.thread orelse x.id), &(e.thread orelse continue))) continue;
        const t = try decodeText(gpa, e.text);
        x.text.body = t.body;
        x.edited = true;
        if (x.thread == null and t.title.len > 0) x.text.title = t.title;
        // HV-91: pushing again to refs/for edits the opening post with its new pushes and tip;
        // HV-92: each new tip is the pull request's next revision
        if (x.thread == null and x.text.pushed != null and t.pushed != null) {
            x.text.pushed = t.pushed;
            if (revs.getPtr(i)) |rs| {
                const last = if (rs.items.len > 0) rs.items[rs.items.len - 1].tip else "";
                if (!std.mem.eql(u8, last, t.pushed.?.tip)) try rs.append(gpa, .{ .n = @intCast(rs.items.len + 1), .tip = t.pushed.?.tip, .pushed = t.pushed, .author = e.author, .time = e.time });
            }
        }
    }

    var out: std.ArrayList(Thread) = .empty;
    for (items.items, 0..) |x, xi| {
        if (x.thread != null) continue;
        var th: Thread = .{
            .id = x.id,
            .kind = x.kind,
            .author = x.author,
            .time = x.time,
            .text = x.text,
            .edited = x.edited,
            .labels = try knownLabels(gpa, ctx.labels, x.text.labels orelse &.{}),
        };
        var comments: std.ArrayList(Item) = .empty;
        for (items.items) |c| if (c.thread) |t| if (std.mem.eql(u8, &t, &th.id)) try comments.append(gpa, c);
        sortByOrder(Item, comments.items);
        // HV-92 (web/buzz.js threads): the author, the owner or a keeper marks a pull request a
        // draft or ready: an event when it changes it, never a comment
        var draft_events: std.ArrayList(Event) = .empty;
        if (th.kind == .pollen) {
            th.draft = x.text.draft orelse false;
            var rs = revs.get(xi) orelse std.ArrayList(Revision).empty;
            const branch = x.text.from != null;
            var kept: std.ArrayList(Item) = .empty;
            var approvals: std.ArrayList(Approval) = .empty;
            for (comments.items) |c| {
                // HV-123: a maintainer's CI approval (the comment stays, unless it's a draft mark below)
                if (c.text.approve) |commit| if (ctx.keeper(c.author)) try approvals.append(gpa, .{ .commit = commit, .author = c.author, .time = c.time, .id = c.id });
                const counts = eqlKey(c.author, th.author) or ctx.keeper(c.author);
                if (c.text.draft) |d| if (counts) {
                    if (d != th.draft) try draft_events.append(gpa, .{ .id = c.id, .kind = if (d) .draft else .ready, .author = c.author, .time = c.time, .body = c.text.body });
                    th.draft = d;
                    continue;
                };
                // a branch's new tip, recorded by its author or a maintainer
                if (branch and counts and c.text.revision != null) {
                    const last = if (rs.items.len > 0) rs.items[rs.items.len - 1].tip else "";
                    if (!std.mem.eql(u8, last, c.text.tip.?)) try rs.append(gpa, .{ .n = @intCast(rs.items.len + 1), .tip = c.text.tip.?, .author = c.author, .time = c.time });
                }
                try kept.append(gpa, c);
            }
            comments = kept;
            th.revisions = rs.items;
            th.approvals = approvals.items;
        }
        // HV-192 (web/buzz.js threads): a decision, standing at once when it's the owner's or a
        // keeper's, else once one takes it up (`accept_decision`); their `decide` answers it (the
        // newest counts). Events both, never comments; anyone else's say is a plain comment.
        var decision_events: std.ArrayList(Event) = .empty;
        if (th.kind == .issue and x.text.decision != null) {
            const own = ctx.keeper(th.author);
            var d: Decision = .{ .asked = x.text.decision.?, .accepted = own, .accepted_by = if (own) th.author else null };
            var kept: std.ArrayList(Item) = .empty;
            for (comments.items) |c0| {
                var c = c0;
                const counts = ctx.keeper(c.author);
                if (counts) if (c.text.decide) |ch| if (ch == .other or ch.option < d.asked.options.len) {
                    try decision_events.append(gpa, .{ .id = c.id, .kind = .decided, .author = c.author, .time = c.time, .body = c.text.body, .choice = ch, .replaced = d.answer != null });
                    d.answer = .{ .choice = ch, .author = c.author, .time = c.time, .id = c.id, .body = c.text.body };
                    if (!d.accepted) {
                        d.accepted = true;
                        d.accepted_by = c.author;
                    }
                    continue;
                };
                if (counts and c.text.accept_decision) {
                    if (!d.accepted) {
                        d.accepted = true;
                        d.accepted_by = c.author;
                        try decision_events.append(gpa, .{ .id = c.id, .kind = .accepted, .author = c.author, .time = c.time, .body = c.text.body });
                    }
                    continue;
                }
                c.text.decide = null;
                c.text.accept_decision = false;
                try kept.append(gpa, c);
            }
            comments = kept;
            th.decision = d;
        } else {
            th.text.decision = null;
            for (comments.items) |*c| {
                c.text.decide = null;
                c.text.accept_decision = false;
            }
        }
        th.posts = comments.items;

        var events: std.ArrayList(Event) = .empty;
        var evs: std.ArrayList(Post) = .empty;
        for (posts) |p| if (isEvent(p.kind)) if (p.thread) |t| if (std.mem.eql(u8, &t, &th.id)) try evs.append(gpa, p);
        sortByOrder(Post, evs.items);
        for (evs.items) |ev| {
            const may = if (ev.kind == .merge)
                th.kind == .pollen and ctx.keeper(ev.author)
            else
                eqlKey(ev.author, th.author) or eqlKey(ev.author, ctx.owner) or mods.has(ev.author) or ctx.keeper(ev.author);
            if (!may) continue;
            const t = try decodeText(gpa, ev.text);
            try events.append(gpa, .{ .id = ev.id, .kind = std.meta.stringToEnum(EventKind, @tagName(ev.kind)).?, .author = ev.author, .time = ev.time, .body = t.body, .commit = t.commit, .imported = if (importsCount(mods, ctx, ev.author)) t.imported else null });
            th.status = switch (ev.kind) {
                .close => .closed,
                .merge => .merged,
                else => .open,
            };
            th.status_by = ev.author;
        }
        var tps: std.ArrayList(TagPost) = .empty;
        for (tag_posts.items) |tp| if (std.mem.eql(u8, &tp.thread, &th.id)) try tps.append(gpa, tp);
        sortByOrder(TagPost, tps.items);
        for (tps.items) |tp| {
            const next = try knownLabels(gpa, ctx.labels, tp.labels);
            var added: std.ArrayList(u16) = .empty;
            var removed: std.ArrayList(u16) = .empty;
            for (next) |id| if (std.mem.indexOfScalar(u16, th.labels, id) == null) try added.append(gpa, id);
            for (th.labels) |id| if (std.mem.indexOfScalar(u16, next, id) == null) try removed.append(gpa, id);
            th.labels = next;
            if (added.items.len > 0 or removed.items.len > 0)
                try events.append(gpa, .{ .id = tp.id, .kind = .labels, .author = tp.author, .time = tp.time, .added = added.items, .removed = removed.items });
        }
        try events.appendSlice(gpa, draft_events.items);
        try events.appendSlice(gpa, decision_events.items);
        th.events = events.items;
        try out.append(gpa, th);
    }
    sortNewestFirst(Thread, out.items);
    return out.items;
}

// ---- the list of issues and pull requests (web/model.js setThreads, HV-73) ----------------

/// What the page has read of a hive's issues: the old buzz, the index's
/// parts, and the parts of the threads it opened (in the order read).
pub const Issues = struct {
    ctx: Ctx,
    buzz: PostPart = .{},
    index: []const IndexPart = &.{},
    thread_parts: []const ThreadParts = &.{},
    /// Threads whose parts were read and not found.
    missing: []const Id = &.{},
};

pub const ThreadParts = struct { id: Id, parts: []const PostPart };

/// web/model.js newestMods: the buzz's mods record, or a newer one in a part read
/// (one that names the owner neither as a mod nor banned).
pub fn newestMods(h: Issues) Mods {
    var best: Mods = h.buzz.mods orelse .{};
    const consider = struct {
        fn f(b: *Mods, m: ?Mods, owner: Key) void {
            const x = m orelse return;
            if (x.version > b.version and !x.has(owner) and !x.bans(owner)) b.* = x;
        }
    }.f;
    for (h.index) |p| consider(&best, p.mods, h.ctx.owner);
    for (h.thread_parts) |tp| for (tp.parts) |p| consider(&best, p.mods, h.ctx.owner);
    return best;
}

fn readParts(h: Issues, id: Id) []const PostPart {
    for (h.thread_parts) |tp| if (std.mem.eql(u8, &tp.id, &id)) return tp.parts;
    return &.{};
}

/// T.headsOf: one head per thread over the index parts: the owner's and mods'
/// beat the author's (whatever the seq), then the highest seq, then the smaller line.
pub fn headsOf(gpa: Allocator, parts: []const IndexPart, ctx_mods: Mods, owner: Key, authors: *const std.AutoHashMapUnmanaged(Id, ?Key)) !std.AutoHashMapUnmanaged(Id, Head) {
    var out: std.AutoHashMapUnmanaged(Id, Head) = .empty;
    const rank = struct {
        fn f(r: Head, m: Mods, o: Key, a: *const std.AutoHashMapUnmanaged(Id, ?Key)) u2 {
            if (eqlKey(r.signer, o) or m.has(r.signer)) return 0;
            const author = (a.get(r.thread) orelse null) orelse return 2;
            return if (eqlKey(r.signer, author)) 1 else 2;
        }
    }.f;
    for (parts) |p| for (p.heads) |r| {
        const rr = rank(r, ctx_mods, owner, authors);
        if (rr == 2) continue;
        if (out.get(r.thread)) |old| {
            const ro = rank(old, ctx_mods, owner, authors);
            const wins = rr < ro or (rr == ro and (r.seq > old.seq or (r.seq == old.seq and std.mem.order(u8, r.line, old.line) == .lt)));
            if (!wins) continue;
        }
        try out.put(gpa, r.thread, r);
    };
    return out;
}

/// The owner or one of `m`'s mods.
fn isKeeper(owner: Key, m: Mods, k: Key) bool {
    return eqlKey(k, owner) or m.has(k);
}

/// HV-180: the title lists show: a keeper's retitle, else the thread's own.
pub fn shownTitle(t: Thread) []const u8 {
    return t.list_title orelse t.text.title;
}

/// HV-160 (T.titlesOf): one edited title per thread over the index parts, as heads:
/// the owner's and mods' beat the author's, then the highest seq, then the smaller line.
pub fn titlesOf(gpa: Allocator, parts: []const IndexPart, ctx_mods: Mods, owner: Key, authors: *const std.AutoHashMapUnmanaged(Id, ?Key)) !std.AutoHashMapUnmanaged(Id, TitleRec) {
    var out: std.AutoHashMapUnmanaged(Id, TitleRec) = .empty;
    const rank = struct {
        fn f(r: TitleRec, m: Mods, o: Key, a: *const std.AutoHashMapUnmanaged(Id, ?Key)) u2 {
            if (eqlKey(r.signer, o) or m.has(r.signer)) return 0;
            const author = (a.get(r.thread) orelse null) orelse return 2;
            return if (eqlKey(r.signer, author)) 1 else 2;
        }
    }.f;
    for (parts) |p| for (p.titles) |r| {
        if (ctx_mods.bans(r.signer)) continue;
        const rr = rank(r, ctx_mods, owner, authors);
        if (rr == 2) continue;
        if (out.get(r.thread)) |old| {
            const ro = rank(old, ctx_mods, owner, authors);
            const wins = rr < ro or (rr == ro and (r.seq > old.seq or (r.seq == old.seq and std.mem.order(u8, r.line, old.line) == .lt)));
            if (!wins) continue;
        }
        try out.put(gpa, r.thread, r);
    };
    return out;
}

/// web/model.js setThreads: every issue and pull request, newest first: the
/// old buzz's threads and those of the thread parts read (posts and all),
/// then the index's opens not read (title, and status and tags from heads).
pub fn list(gpa: Allocator, h: Issues) ![]Thread {
    const mods = newestMods(h);
    const owner = h.ctx.owner;
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    var posts: std.ArrayList(Post) = .empty;
    const add = struct {
        fn f(g: Allocator, s: *std.StringHashMapUnmanaged(void), out: *std.ArrayList(Post), m: Mods, ps: []const Post) !void {
            for (ps) |p| {
                if (s.contains(p.line) or m.bans(p.author)) continue;
                try s.put(g, p.line, {});
                try out.append(g, p);
            }
        }
    }.f;
    try add(gpa, &seen, &posts, mods, h.buzz.posts);
    for (h.thread_parts) |tp| for (tp.parts) |p| try add(gpa, &seen, &posts, mods, p.posts);
    const ths = try threads(gpa, if (mods.line != null) mods else @as(Mods, .{}), posts.items, h.ctx);

    // thread -> its opens (anyone may sign one naming a public thread id), in the order met
    var open_ids: std.ArrayList(Id) = .empty;
    var opens: std.AutoHashMapUnmanaged(Id, std.ArrayList(Open)) = .empty;
    for (h.index) |p| for (p.opens) |o| {
        if (mods.bans(o.author)) continue;
        const gop = try opens.getOrPut(gpa, o.thread);
        if (!gop.found_existing) {
            gop.value_ptr.* = .empty;
            try open_ids.append(gpa, o.thread);
        }
        try gop.value_ptr.append(gpa, o);
    };
    var loaded: std.AutoHashMapUnmanaged(Id, usize) = .empty;
    for (ths, 0..) |t, i| try loaded.put(gpa, t.id, i);
    // who wrote a thread: its opening post when read; else its opens' one author
    var authors: std.AutoHashMapUnmanaged(Id, ?Key) = .empty;
    for (ths) |t| try authors.put(gpa, t.id, t.author);
    for (open_ids.items) |id| {
        if (loaded.contains(id)) continue;
        const os = opens.get(id).?.items;
        const one = for (os) |o| {
            if (!eqlKey(o.author, os[0].author)) break false;
        } else true;
        try authors.put(gpa, id, if (one) os[0].author else null);
    }
    const heads = try headsOf(gpa, h.index, mods, owner, &authors);
    const titles = try titlesOf(gpa, h.index, mods, owner, &authors);
    const labels = h.ctx.labels;

    var out: std.ArrayList(Thread) = .empty;
    for (ths) |t0| {
        var t = t0;
        t.old = for (h.buzz.posts) |p| {
            if (p.thread == null and std.mem.eql(u8, &p.id, &t.id)) break true;
        } else false;
        const read = readParts(h, t.id).len > 0;
        if (t.old and !read) if (heads.get(t.id)) |hd| {
            t.status = hd.status;
            t.status_by = hd.signer;
            t.labels = try knownLabels(gpa, labels, hd.tags);
        };
        // HV-180 (model.js setThreads): a keeper's title on another's thread stands over the author's
        if (!t.old) if (titles.get(t.id)) |kt| if (isKeeper(owner, mods, kt.signer) and !eqlKey(kt.signer, t.author)) {
            const shown = try decodeTitle(gpa, kt.title);
            if (shown.len > 0 and !std.mem.eql(u8, shown, t.text.title)) {
                t.list_title = shown;
                t.retitled_by = kt.signer;
            }
        };
        try out.append(gpa, t);
    }
    for (open_ids.items) |id| {
        if (loaded.contains(id)) continue;
        const os = opens.get(id).?.items;
        var o = os[0];
        for (os[1..]) |x| if (x.time < o.time or (x.time == o.time and std.mem.order(u8, x.line, o.line) == .lt)) {
            o = x;
        };
        var t: Thread = .{
            .id = id,
            .kind = o.kind,
            .author = o.author,
            .time = o.time,
            // HV-160: an edited title, else the earliest open's
            .text = .{ .title = try decodeTitle(gpa, if (titles.get(id)) |x| x.title else o.title) },
            .labels = try knownLabels(gpa, labels, o.tags),
            .index_only = true,
            .missing = for (h.missing) |m| {
                if (std.mem.eql(u8, &m, &id)) break true;
            } else false,
            .claimed = for (os) |x| {
                if (!eqlKey(x.author, os[0].author)) break true;
            } else false,
            .retitled_by = if (titles.get(id)) |kt| (if (isKeeper(owner, mods, kt.signer) and !eqlKey(kt.signer, o.author)) kt.signer else null) else null, // HV-180
        };
        if (heads.get(id)) |hd| {
            t.status = hd.status;
            t.status_by = hd.signer;
            t.labels = try knownLabels(gpa, labels, hd.tags);
        }
        try out.append(gpa, t);
    }
    sortNewestFirst(Thread, out.items);
    return out.items;
}

// ---- the public meadow (web/shards.js, HV-77) ----------------------------------------------

/// A shard's generation the page reads (web/shards.js GENERATIONS).
pub const generations = [_]u16{16};

pub const Listing = struct {
    owner: Key,
    name: []const u8,
    about: About,
};

/// One series of a shard: its listings and unlistings (the winners the
/// contract kept), and the series it moved to (0: none).
pub const ShardPart = struct { records: []const shard_c.Record = &.{}, moved: u8 = 0 };

pub fn readShard(gpa: Allocator, text: []const u8) !ShardPart {
    var lines = try linesAfter(if (text.len == 0) shard_c.header ++ "\n" else text, shard_c.header);
    var out: std.ArrayList(shard_c.Record) = .empty;
    var moved: u8 = 0;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const r = shard_c.parseLine(gpa, line) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => continue,
        };
        if (r.body.kind == .moved) {
            moved = @intCast(r.body.seq);
        } else if (r.body.isListing()) try out.append(gpa, r);
    }
    return .{ .records = out.items, .moved = moved };
}

/// web/model.js shardItems: the listings a shard shows, its newest series'
/// record of each hive first.
pub fn shardListings(gpa: Allocator, parts: []const ShardPart) ![]Listing {
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    var out: std.ArrayList(Listing) = .empty;
    var i = parts.len;
    while (i > 0) {
        i -= 1;
        for (parts[i].records) |r| {
            if (seen.contains(r.body.hive)) continue;
            try seen.put(gpa, r.body.hive, {});
            if (r.body.kind != .list) continue;
            try out.append(gpa, .{ .owner = r.body.owner(), .name = r.body.hive[32..], .about = try decodeListing(gpa, r.body.about) });
        }
    }
    return out.items;
}

/// web/shards.js parseQuery: words, `topic:` and `owner:` filters (lowercase).
pub const Query = struct { words: []const []const u8 = &.{}, topics: []const []const u8 = &.{}, owners: []const []const u8 = &.{} };

pub fn parseQuery(gpa: Allocator, query: []const u8) !Query {
    var words: std.ArrayList([]const u8) = .empty;
    var topics: std.ArrayList([]const u8) = .empty;
    var owners: std.ArrayList([]const u8) = .empty;
    var it = std.mem.tokenizeAny(u8, query, " \t\r\n");
    while (it.next()) |w0| {
        const w = try std.ascii.allocLowerString(gpa, w0);
        if (std.mem.startsWith(u8, w, "topic:") and w.len > 6) {
            try topics.append(gpa, w[6..]);
        } else if (std.mem.startsWith(u8, w, "owner:") and w.len > 6) {
            try owners.append(gpa, w[6..]);
        } else try words.append(gpa, w);
    }
    return .{ .words = words.items, .topics = topics.items, .owners = owners.items };
}

/// web/shards.js search: every word somewhere, every filter met; ranked exact
/// name, name prefix, name contains, topic, owner name, description; ties in
/// `items`' order. `owner_ids[i]` is item i's owner key in base58 (an `owner:`
/// filter matches its start, or the hex key's).
pub fn search(gpa: Allocator, items: []const Listing, owner_ids: []const []const u8, query: []const u8) ![]usize {
    const q = try parseQuery(gpa, query);
    var out: std.ArrayList(usize) = .empty;
    if (q.words.len == 0 and q.topics.len == 0 and q.owners.len == 0) {
        for (items, 0..) |_, i| try out.append(gpa, i);
        return out.items;
    }
    const phrase = try std.mem.join(gpa, " ", q.words);
    const Scored = struct { i: usize, tier: u8 };
    var scored: std.ArrayList(Scored) = .empty;
    for (items, 0..) |x, i| {
        const name = try std.ascii.allocLowerString(gpa, x.name);
        var topics: std.ArrayList([]const u8) = .empty;
        for (x.about.topics) |t| try topics.append(gpa, try std.ascii.allocLowerString(gpa, t));
        const owner_name = try std.ascii.allocLowerString(gpa, x.about.owner_name);
        const desc = try std.ascii.allocLowerString(gpa, x.about.description);
        const id_lower = try std.ascii.allocLowerString(gpa, owner_ids[i]);
        const hex = std.fmt.bytesToHex(x.owner, .lower);
        if (for (q.topics) |t| {
            if (!anyEql(topics.items, t)) break true;
        } else false) continue;
        if (for (q.owners) |o| {
            const by_name = std.mem.indexOf(u8, owner_name, o) != null;
            const by_id = std.mem.startsWith(u8, id_lower, o) or std.mem.startsWith(u8, &hex, o);
            if (!by_name and !by_id) break true;
        } else false) continue;
        var hay: std.ArrayList(u8) = .empty;
        try hay.print(gpa, "{s} {s} {s}", .{ name, owner_name, desc });
        for (topics.items) |t| try hay.print(gpa, " {s}", .{t});
        if (for (q.words) |w| {
            if (std.mem.indexOf(u8, hay.items, w) == null) break true;
        } else false) continue;
        const all_in_name = for (q.words) |w| {
            if (std.mem.indexOf(u8, name, w) == null) break false;
        } else true;
        const in_topic = for (q.words) |w| {
            if (anyContains(topics.items, w)) break true;
        } else false;
        const in_owner = for (q.words) |w| {
            if (std.mem.indexOf(u8, owner_name, w) != null) break true;
        } else false;
        const tier: u8 = if (phrase.len == 0) 0 else if (std.mem.eql(u8, name, phrase)) 0 else if (std.mem.startsWith(u8, name, phrase)) 1 else if (all_in_name) 2 else if (in_topic) 3 else if (in_owner) 4 else 5;
        try scored.append(gpa, .{ .i = i, .tier = tier });
    }
    std.mem.sort(Scored, scored.items, {}, struct {
        fn less(_: void, a: Scored, b: Scored) bool {
            return a.tier < b.tier or (a.tier == b.tier and a.i < b.i);
        }
    }.less);
    for (scored.items) |s| try out.append(gpa, s.i);
    return out.items;
}

fn anyEql(items: []const []const u8, s: []const u8) bool {
    for (items) |t| if (std.mem.eql(u8, t, s)) return true;
    return false;
}

fn anyContains(items: []const []const u8, s: []const u8) bool {
    for (items) |t| if (std.mem.indexOf(u8, t, s) != null) return true;
    return false;
}

// ---- people (web/profile.js decode, HV-52) ---------------------------------------------

/// The name a profile state gives its key ("" for none), cleaned as the page
/// cleans it: no invisible or control characters, none of what the page puts
/// next to names ("·", "…", "(you)"), at most 50 characters.
pub fn profileName(gpa: Allocator, state: []const u8) ![]const u8 {
    const rec = (profile_c.parseState(gpa, state) catch return "") orelse return "";
    const v = try jsonOf(gpa, rec.profile.about) orelse return "";
    if (v != .object) return "";
    return cleanName(gpa, strField(v.object, "name"));
}

/// HV-165: an email's hash as a profile lists it (web/profile.js emailKey, byte for byte): the
/// address trimmed of ASCII spaces (space, tab, CR, LF) and its ASCII letters lowercased,
/// BLAKE3 of "hive-v1 commit-email\n" and it, the first 16 bytes in hex. Null for an empty
/// address or one over 254 bytes.
pub fn emailKey(email: []const u8) ?[32]u8 {
    const e = std.mem.trim(u8, email, " \t\r\n");
    if (e.len == 0 or e.len > 254) return null;
    var h = std.crypto.hash.Blake3.init(.{});
    h.update("hive-v1 commit-email\n");
    var buf: [254]u8 = undefined;
    for (e, 0..) |ch, i| buf[i] = std.ascii.toLower(ch);
    h.update(buf[0..e.len]);
    var d: [32]u8 = undefined;
    h.final(&d);
    return std.fmt.bytesToHex(d[0..16].*, .lower);
}

/// HV-165: the email hashes a profile state lists (`emails`), cleaned as the page cleans them:
/// 32 lowercase hex each, no repeats, at most 8.
pub fn profileEmails(gpa: Allocator, state: []const u8) ![]const [32]u8 {
    const rec = (profile_c.parseState(gpa, state) catch return &.{}) orelse return &.{};
    return emailsOfAbout(gpa, rec.profile.about);
}

/// profileEmails of a profile's `about` (base64 JSON).
pub fn emailsOfAbout(gpa: Allocator, about: []const u8) ![]const [32]u8 {
    const v = try jsonOf(gpa, about) orelse return &.{};
    if (v != .object) return &.{};
    const arr = v.object.get("emails") orelse return &.{};
    if (arr != .array) return &.{};
    var out: std.ArrayList([32]u8) = .empty;
    for (arr.array.items) |x| {
        if (out.items.len == 8) break;
        if (x != .string or x.string.len != 32) continue;
        var ok = true;
        for (x.string) |ch| ok = ok and (std.ascii.isDigit(ch) or (ch >= 'a' and ch <= 'f'));
        if (!ok) continue;
        var seen = false;
        for (out.items) |y| seen = seen or std.mem.eql(u8, &y, x.string);
        if (!seen) try out.append(gpa, x.string[0..32].*);
    }
    return out.items;
}

fn isOther(cp: u21) bool {
    return cp < 0x20 or (cp >= 0x7f and cp <= 0x9f) or cp == 0xad or cp == 0x61c or cp == 0x180e or
        (cp >= 0x200b and cp <= 0x200f) or (cp >= 0x202a and cp <= 0x202e) or (cp >= 0x2060 and cp <= 0x206f) or
        cp == 0xfeff or (cp >= 0xfff9 and cp <= 0xfffb) or (cp >= 0xe000 and cp <= 0xf8ff) or cp >= 0xf0000 or (cp >= 0xe0000 and cp <= 0xe007f);
}

fn isSpace(cp: u21) bool {
    return cp == ' ' or (cp >= 0x09 and cp <= 0x0d) or cp == 0xa0 or cp == 0x1680 or (cp >= 0x2000 and cp <= 0x200a) or
        cp == 0x2028 or cp == 0x2029 or cp == 0x202f or cp == 0x205f or cp == 0x3000;
}

fn isSeparator(cp: u21) bool {
    return switch (cp) {
        0xb7, 0x387, 0x16eb, 0x2022, 0x2027, 0x2219, 0x22c5, 0x2e31, 0x30fb, 0xff65, 0x2026, 0x22ef => true,
        else => false,
    };
}

/// web/profile.js cleanName (approximately: see the file's comment).
pub fn cleanName(gpa: Allocator, raw: []const u8) ![]const u8 {
    const s = try cleanUtf8(gpa, raw);
    // separators and "(you)" become spaces; runs of spaces and others one space
    var mid: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (i < s.len) {
        const n = std.unicode.utf8ByteSequenceLength(s[i]) catch 1;
        const cp = std.unicode.utf8Decode(s[i .. i + n]) catch 0xfffd;
        if (cp == '(' or cp == 0xff08) {
            // "(you)" or "（you）", spaces allowed inside, any case
            var j = i + n;
            while (j < s.len and s[j] == ' ') j += 1;
            if (j + 3 <= s.len and std.ascii.eqlIgnoreCase(s[j .. j + 3], "you")) {
                var k = j + 3;
                while (k < s.len and s[k] == ' ') k += 1;
                if (k < s.len and s[k] == ')') {
                    try mid.append(gpa, ' ');
                    i = k + 1;
                    continue;
                }
                if (k + 3 <= s.len and std.mem.eql(u8, s[k .. k + 3], "\u{FF09}")) {
                    try mid.append(gpa, ' ');
                    i = k + 3;
                    continue;
                }
            }
        }
        if (isSeparator(cp) or isOther(cp) or isSpace(cp)) {
            try mid.append(gpa, ' ');
        } else try mid.appendSlice(gpa, s[i .. i + n]);
        i += n;
    }
    var out: std.ArrayList(u8) = .empty;
    var it = std.mem.tokenizeScalar(u8, mid.items, ' ');
    var chars: usize = 0;
    while (it.next()) |w| {
        if (out.items.len > 0) {
            if (chars >= 50) break;
            try out.append(gpa, ' ');
            chars += 1;
        }
        var j: usize = 0;
        while (j < w.len and chars < 50) {
            const n = std.unicode.utf8ByteSequenceLength(w[j]) catch 1;
            try out.appendSlice(gpa, w[j .. j + n]);
            j += n;
            chars += 1;
        }
    }
    const name = std.mem.trim(u8, out.items, " ");
    return if (std.ascii.eqlIgnoreCase(name, "you")) "" else name;
}

/// A honey state's count: the keys that gave honey (web/honey.js).
pub fn honeyCount(gpa: Allocator, state: []const u8) !usize {
    const recs = honey_c.parseState(gpa, state) catch return 0;
    return honey_c.count(recs);
}

// ---- tests ---------------------------------------------------------------------------

const testing = std.testing;

fn enc64(gpa: Allocator, s: []const u8) ![]const u8 {
    const out = try gpa.alloc(u8, std.base64.standard.Encoder.calcSize(s.len));
    return std.base64.standard.Encoder.encode(out, s);
}

test "decodeText: fields, cuts, tags as the page reads them" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const t = try decodeText(a, try enc64(a, "{\"title\":\"Hi\",\"body\":\"x\",\"labels\":[3,1,3,1.0,0,10000,\"2\",2e0],\"into\":\"refs/heads/main\",\"commit\":\"ABC\"}"));
    try testing.expectEqualStrings("Hi", t.title);
    try testing.expectEqualSlices(u16, &.{ 3, 1, 2 }, t.labels.?);
    try testing.expectEqualStrings("refs/heads/main", t.into.?);
    try testing.expect(t.commit == null);
    // not JSON, not an object, not base64: empty
    try testing.expectEqualStrings("", (try decodeText(a, try enc64(a, "nope"))).title);
    try testing.expectEqualStrings("", (try decodeText(a, try enc64(a, "[1]"))).title);
    try testing.expectEqualStrings("", (try decodeText(a, "!!!!")).body);
    // duplicate keys: the last
    try testing.expectEqualStrings("b", (try decodeText(a, try enc64(a, "{\"title\":\"a\",\"title\":\"b\"}"))).title);
    // a title is 200 UTF-16 units: an emoji counts two
    var bees: std.ArrayList(u8) = .empty;
    for (0..101) |_| try bees.appendSlice(a, "\u{1F41D}");
    const long = try std.fmt.allocPrint(a, "{{\"title\":\"{s}\"}}", .{bees.items});
    try testing.expectEqual(@as(usize, 200), jsLength((try decodeText(a, try enc64(a, long))).title));
}

test "emailKey: the page's hash (web/profile.js emailKey); profileEmails cleans as the page does" {
    // the vector tests/web_test.js checks too
    try testing.expectEqualStrings("80755a0c06bbb323431212333bb3b689", &(emailKey(" Bee@Example.invalid\n").?));
    try testing.expectEqualStrings(&(emailKey("bee@example.invalid").?), &(emailKey("\tBEE@EXAMPLE.INVALID ").?));
    try testing.expect(emailKey("  ") == null);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const k = "80755a0c06bbb323431212333bb3b689";
    const json = "{\"name\":\"Bee\",\"emails\":[\"" ++ k ++ "\",\"" ++ k ++ "\",\"NOTHEX0c06bbb323431212333bb3b689\",7,\"00\",\"00000000000000000000000000000001\",\"00000000000000000000000000000002\",\"00000000000000000000000000000003\",\"00000000000000000000000000000004\",\"00000000000000000000000000000005\",\"00000000000000000000000000000006\",\"00000000000000000000000000000007\",\"00000000000000000000000000000008\"]}";
    const es = try emailsOfAbout(a, try enc64(a, json));
    try testing.expectEqual(@as(usize, 8), es.len); // repeats and bad items dropped, at most 8
    try testing.expectEqualStrings(k, &es[0]);
    try testing.expectEqualStrings("00000000000000000000000000000007", &es[7]);
    try testing.expectEqual(@as(usize, 0), (try emailsOfAbout(a, try enc64(a, "{\"emails\":\"x\"}"))).len);
}

test "decodeAbout: tags, branch, buzz settings, moved" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ab = try decodeAbout(a, try enc64(a, "{\"description\":\"d\",\"default_branch\":\"-x\",\"buzz\":{\"difficulty\":40,\"series\":3},\"labels\":[{\"id\":7,\"name\":\"Bug\",\"hue\":400},{\"id\":8,\"name\":\"bug\"},{\"id\":7,\"name\":\"other\"},{\"id\":9,\"name\":\" x\"}],\"archived\":true}"));
    try testing.expectEqualStrings("", ab.default_branch);
    try testing.expectEqual(@as(u8, 0), ab.buzz.?.difficulty);
    try testing.expectEqual(@as(u8, 3), ab.buzz.?.series);
    try testing.expectEqual(@as(usize, 1), ab.labels.?.len);
    try testing.expectEqual(@as(u16, 30), ab.labels.?[0].hue);
    try testing.expect(ab.archived);
    try testing.expectEqual(@as(usize, 5), (try decodeAbout(a, "")).labelsOf().len);
}

test "cleanName: what the page puts next to names goes" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("mira 7Hq3vX", try cleanName(a, "mira · 7Hq3vX…"));
    try testing.expectEqualStrings("Ana", try cleanName(a, "Ana (You)"));
    try testing.expectEqualStrings("", try cleanName(a, " you "));
    try testing.expectEqualStrings("a b", try cleanName(a, "a\u{202E}\u{200B}b"));
}

test "search: tiers and filters as Explore's" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const k: Key = @splat(1);
    const items = [_]Listing{
        .{ .owner = k, .name = "x-bees", .about = .{ .description = "about bees" } },
        .{ .owner = k, .name = "bees", .about = .{ .topics = &.{"zig"} } },
        .{ .owner = k, .name = "other", .about = .{ .topics = &.{"bees"}, .owner_name = "Ana" } },
    };
    const ids = [_][]const u8{ "Abc", "Abc", "Abc" };
    try testing.expectEqualSlices(usize, &.{ 1, 0, 2 }, try search(a, &items, &ids, "bees"));
    try testing.expectEqualSlices(usize, &.{1}, try search(a, &items, &ids, "topic:zig"));
    try testing.expectEqualSlices(usize, &.{2}, try search(a, &items, &ids, "owner:ana"));
    try testing.expectEqualSlices(usize, &.{ 0, 1, 2 }, try search(a, &items, &ids, "owner:abc"));
}

test "HV-167: threadRefs as HiveMarkdown.refs takes them" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const node = "http://127.0.0.1:7509/v1/contract/web/AqiX61ZEVgTVWudkbTqDv8w57vsQ24ZhjytEGVwzas7A/#/h/7J1f/hive/pollen/abcdef12";
    const got = try threadRefs(a, "see #f882559 and mira/hive#abc1234, `#1234567`, ![p](a.png) [a](" ++ node ++ ") https://y.z.\n```\n#7654321\n```\n#7654321 after [x](https://x/#/h/m/h/buzz/abc1234)");
    try testing.expectEqual(@as(usize, 4), got.len);
    try testing.expectEqualStrings("7J1f", got[0].owner.?);
    try testing.expectEqualStrings("abcdef12", got[0].id);
    try testing.expect(got[1].owner == null);
    try testing.expectEqualStrings("f882559", got[1].id);
    try testing.expectEqualStrings("mira", got[2].owner.?);
    try testing.expectEqualStrings("hive", got[2].name.?);
    try testing.expectEqualStrings("7654321", got[3].id);
    try testing.expectEqual(@as(usize, 0), (try threadRefs(a, "")).len);
    try testing.expectEqual(@as(usize, 0), (try threadRefs(a, "C# foo#f882559 #F882559 #f882559x a.b/c#f882559")).len);
}

test "HV-175: unquotedRefs leaves out quoted lines; threadRefs keeps them" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const md = "> Ana wrote: see #f882559\n>> and o/n#abc1234\n   > three spaces #1111111\n    > code-ish #2222222\nmine: #3333333\n> ```\n#4444444";
    try testing.expectEqual(@as(usize, 6), (try threadRefs(a, md)).len);
    const got = try unquotedRefs(a, md);
    try testing.expectEqual(@as(usize, 3), got.len);
    try testing.expectEqualStrings("2222222", got[0].id);
    try testing.expectEqualStrings("3333333", got[1].id);
    try testing.expectEqualStrings("4444444", got[2].id);
    try testing.expect(quotedLine("\t>x") and !quotedLine("    >x") and !quotedLine("a > b"));
}

test "HV-174: openPart and linkPart: opens fill parts in order, links go to the newest part (the next when it's full of links)" {
    const parts = [_]IndexPart{
        .{ .part = 0, .opens_full = true, .links_full = false, .full = true },
        .{ .part = 1, .opens_full = false, .links_full = true, .full = true },
        .{ .part = 2, .opens_full = false, .links_full = false },
    };
    try std.testing.expectEqual(@as(u16, 1), openPart(&parts));
    try std.testing.expectEqual(@as(u16, 2), linkPart(&parts));
    try std.testing.expectEqual(@as(u16, 2), linkPart(parts[0..2]));
    try std.testing.expectEqual(@as(u16, 0), linkPart(parts[0..1]));
    try std.testing.expectEqual(@as(u16, 1), openPart(parts[0..1]));
    try std.testing.expectEqual(@as(u16, 0), openPart(&.{}));
}

test "HV-192: decisions: options from the opening post only, answers and taking up from the owner or a keeper" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const owner: Key = @splat(0x0a);
    const keeper: Key = @splat(0x1b);
    const mod: Key = @splat(0x2c);
    const ana: Key = @splat(0x3d);
    const ctx: Ctx = .{ .owner = owner, .keepers = &.{ owner, keeper }, .labels = &.{} };
    const mods: Mods = .{ .mods = &.{mod} };
    const open_id: Id = @splat(0x01);
    const P = struct {
        fn at(al: Allocator, n: u8, who: Key, time: u64, kind: Kind, json: []const u8) !Post {
            return .{ .id = @splat(n), .author = who, .time = time, .kind = kind, .thread = if (kind == .issue or kind == .pollen) null else @as(Id, @splat(0x01)), .target = if (kind == .edit) @as(Id, @splat(0x01)) else null, .text = try enc64(al, json), .line = "" };
        }
    };
    const asked = "{\"title\":\"Which?\",\"body\":\"ctx\",\"decision\":{\"options\":[\"Keep\",\"Drop\",\"Wait\"],\"recommended\":1,\"impact\":\"major\"}}";

    // parsing: all of it or nothing
    const d = (try decodeText(a, try enc64(a, asked))).decision.?;
    try testing.expectEqual(@as(usize, 3), d.options.len);
    try testing.expectEqual(@as(?u8, 1), d.recommended);
    try testing.expectEqual(Impact.major, d.impact);
    try testing.expectEqual(Impact.normal, (try decodeText(a, try enc64(a, "{\"decision\":{\"options\":[\"a\",\"b\"]}}"))).decision.?.impact);
    for ([_][]const u8{
        "{\"decision\":{\"options\":[\"a\"]}}",
        "{\"decision\":{\"options\":[\"a\",\"b\",\"c\",\"d\",\"e\"]}}",
        "{\"decision\":{\"options\":[\"a\",\"  \"]}}",
        "{\"decision\":{\"options\":[\"a\",\"b\"],\"recommended\":2}}",
        "{\"decision\":{\"options\":[\"a\",\"b\"],\"impact\":\"huge\"}}",
        "{\"decision\":[\"a\",\"b\"]}",
    }) |bad| try testing.expect((try decodeText(a, try enc64(a, bad))).decision == null);
    try testing.expectEqual(Choice{ .option = 1 }, (try decodeText(a, try enc64(a, "{\"decide\":1.0}"))).decide.?);
    try testing.expectEqual(Choice.other, (try decodeText(a, try enc64(a, "{\"decide\":\"other\"}"))).decide.?);
    try testing.expect((try decodeText(a, try enc64(a, "{\"decide\":4}"))).decide == null);

    // a stranger's decision is proposed; a mod's say, a stranger's answer and an edit change nothing
    var posts = [_]Post{
        try P.at(a, 0x01, ana, 100, .issue, asked),
        try P.at(a, 0x02, mod, 110, .comment, "{\"body\":\"take\",\"accept_decision\":true}"),
        try P.at(a, 0x03, ana, 120, .comment, "{\"body\":\"mine\",\"decide\":0}"),
        try P.at(a, 0x04, ana, 130, .edit, "{\"title\":\"Which?\",\"body\":\"new\",\"decision\":{\"options\":[\"X\",\"Y\"]}}"),
    };
    var th = (try threads(a, mods, &posts, ctx))[0];
    try testing.expect(std.mem.eql(u8, &th.id, &open_id));
    try testing.expect(!th.decision.?.accepted);
    try testing.expectEqualStrings("Keep", th.decision.?.asked.options[0]);
    try testing.expectEqual(@as(usize, 3), th.decision.?.asked.options.len);
    try testing.expectEqualStrings("new", th.text.body);
    try testing.expectEqual(@as(usize, 2), th.posts.len); // both plain comments
    try testing.expect(th.posts[0].text.accept_decision == false and th.posts[1].text.decide == null);
    try testing.expect(th.decision.?.answer == null);

    // a keeper takes it up (an event, once), the owner answers, a keeper changes the answer
    const more = [_]Post{
        try P.at(a, 0x05, keeper, 140, .comment, "{\"body\":\"Accepted\",\"accept_decision\":true}"),
        try P.at(a, 0x06, owner, 141, .comment, "{\"body\":\"again\",\"accept_decision\":true}"),
        try P.at(a, 0x07, owner, 150, .comment, "{\"body\":\"Decided: Drop\",\"decide\":1}"),
        try P.at(a, 0x08, keeper, 160, .comment, "{\"body\":\"Decided: not yet\",\"decide\":\"other\"}"),
        try P.at(a, 0x09, keeper, 170, .comment, "{\"body\":\"past the options\",\"decide\":3}"),
    };
    const all = try std.mem.concat(a, Post, &.{ &posts, &more });
    th = (try threads(a, mods, all, ctx))[0];
    const dd = th.decision.?;
    try testing.expect(dd.accepted and std.mem.eql(u8, &dd.accepted_by.?, &keeper));
    try testing.expectEqual(Choice.other, dd.answer.?.choice);
    try testing.expectEqualStrings("Decided: not yet", dd.answer.?.body);
    var kinds: std.ArrayList(EventKind) = .empty;
    for (th.events) |e| try kinds.append(a, e.kind);
    try testing.expectEqualSlices(EventKind, &.{ .accepted, .decided, .decided }, kinds.items);
    try testing.expect(!th.events[1].replaced and th.events[2].replaced);
    try testing.expectEqual(@as(usize, 3), th.posts.len); // the stranger's two, and the answer past the options
    try testing.expect(th.status == .open); // an answer does nothing more

    // the owner's own decision stands at once; on a pull request it's nothing
    posts[0] = try P.at(a, 0x01, owner, 100, .issue, asked);
    th = (try threads(a, mods, posts[0..1], ctx))[0];
    try testing.expect(th.decision.?.accepted and std.mem.eql(u8, &th.decision.?.accepted_by.?, &owner));
    posts[0] = try P.at(a, 0x01, owner, 100, .pollen, asked);
    th = (try threads(a, mods, posts[0..1], ctx))[0];
    try testing.expect(th.decision == null and th.text.decision == null);
}
