//! A runner's card (HV-130 step 4): the runner's own `profile` contract (no
//! new contract) holds, as its about JSON,
//!
//!     {"runner":{"owner":"<person key hex>","label":"<text>","platforms":[…],"open":false,"served":["<owner base58>/<name>",…]}}
//!
//! signed with the runner's key. `owner` and `label` are left out when unset.
//! An open runner (`serve --open`, HV-130 step 7) says `"open":true` and its
//! owner's limits after it, `"limits":{"repos":4,"minutes":600,"timeout":60}`:
//! open repositories at a time, vCPU-minutes a day, a job's longest timeout.
//! The person's own profile lists the runner back (`runners`, web/profile.js);
//! a runner is a person's only when both say so. `served` (≤ 20, as many as
//! fit in the record's 2048 base64 characters) is where the trust score's
//! neighbourhood starts. web/profile.js reads it (`cleanCard`, `encode({ runner })`);
//! both agree on src/runner/testdata/runner_card_vectors.json.
//!
//! The runner keeps the card it last wrote next to its key
//! (`runner.card.json` beside `runner.key`: {"version":N,"runner":{…}}), so what it writes never
//! depends on a read that came late: `serve` rewrites the card only when its
//! platforms or repositories changed, and only once the runner has a card
//! (`hive-runner init --owner`, `hive-runner profile`).

const std = @import("std");
const records = @import("records");
const profile = @import("profile");

const Allocator = std.mem.Allocator;
const Key = records.Key;

pub const max_served = 20;
pub const max_platforms = 8;
pub const max_label = 60;

/// An open runner's limits (`serve --open`'s `--open-repos`, `--open-minutes`, `--open-max-timeout`).
pub const Limits = struct {
    /// open repositories served at a time, 1 to 64
    repos: u32 = 4,
    /// vCPU-minutes of open jobs a day, 1 to 100,000
    minutes: u32 = 600,
    /// a job's longest `timeout:` it takes, in minutes, 1 to 1440
    timeout: u32 = 60,

    pub fn valid(l: Limits) bool {
        return l.repos >= 1 and l.repos <= 64 and l.minutes >= 1 and l.minutes <= 100_000 and l.timeout >= 1 and l.timeout <= 1440;
    }
};

pub const Card = struct {
    owner: ?Key = null,
    label: []const u8 = "",
    platforms: []const []const u8 = &.{},
    open: bool = false,
    /// Written only when open.
    limits: ?Limits = null,
    /// "<owner key, base58>/<name>" each.
    served: []const []const u8 = &.{},
};

/// Printable ASCII without `"` and `\`, 1 to 60 characters (so the JSON needs no escapes).
pub fn validLabel(s: []const u8) bool {
    if (s.len == 0 or s.len > max_label) return false;
    for (s) |ch| if (ch < 0x20 or ch > 0x7e or ch == '"' or ch == '\\') return false;
    return true;
}

pub fn validPlatform(s: []const u8) bool {
    if (s.len == 0 or s.len > 32 or !std.ascii.isLower(s[0])) return false;
    for (s[1..]) |ch| if (!(std.ascii.isLower(ch) or std.ascii.isDigit(ch) or ch == '_' or ch == '-')) return false;
    return true;
}

fn lessThan(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.lessThan(u8, a, b);
}

/// The card's platforms sorted, without repeats or names that aren't platforms, at most 8.
pub fn tidyPlatforms(gpa: Allocator, ps: []const []const u8) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    for (ps) |p| {
        if (!validPlatform(p)) continue;
        for (out.items) |q| {
            if (std.mem.eql(u8, p, q)) break;
        } else try out.append(gpa, p);
    }
    std.mem.sort([]const u8, out.items, {}, lessThan);
    if (out.items.len > max_platforms) out.shrinkRetainingCapacity(max_platforms);
    return out.items;
}

/// The card's JSON with its first `n_served` repositories.
pub fn json(gpa: Allocator, c: Card, n_served: usize) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(gpa, "{\"runner\":{");
    if (c.owner) |o| try out.print(gpa, "\"owner\":\"{x}\",", .{&o});
    if (c.label.len > 0) try out.print(gpa, "\"label\":\"{s}\",", .{c.label});
    try out.appendSlice(gpa, "\"platforms\":[");
    for (c.platforms, 0..) |p, i| try out.print(gpa, "{s}\"{s}\"", .{ if (i == 0) "" else ",", p });
    try out.print(gpa, "],\"open\":{s},", .{if (c.open) "true" else "false"});
    if (c.open) if (c.limits) |l| try out.print(gpa, "\"limits\":{{\"repos\":{d},\"minutes\":{d},\"timeout\":{d}}},", .{ l.repos, l.minutes, l.timeout });
    try out.appendSlice(gpa, "\"served\":[");
    for (c.served[0..@min(n_served, c.served.len, max_served)], 0..) |s, i| try out.print(gpa, "{s}\"{s}\"", .{ if (i == 0) "" else ",", s });
    try out.appendSlice(gpa, "]}}");
    return out.items;
}

fn base64(gpa: Allocator, bytes: []const u8) ![]u8 {
    const out = try gpa.alloc(u8, std.base64.standard.Encoder.calcSize(bytes.len));
    _ = std.base64.standard.Encoder.encode(out, bytes);
    return out;
}

pub const About = struct { about: []u8, served: usize };

/// The profile's about field: base64 of the card's JSON, with as many of its
/// repositories as fit in the record (`profile.max_about`), in their order.
pub fn about(gpa: Allocator, c: Card) !About {
    var n = @min(c.served.len, max_served);
    while (true) : (n -= 1) {
        const b = try base64(gpa, try json(gpa, c, n));
        if (b.len <= profile.max_about) return .{ .about = b, .served = n };
        if (n == 0) return error.CardTooLong; // a label of 60 and 8 platforms can't get here
    }
}

/// "<owner base58>/<name>", as the card's `served` holds a repository.
pub fn servedName(gpa: Allocator, owner_b58: []const u8, name: []const u8) ![]u8 {
    return std.fmt.allocPrint(gpa, "{s}/{s}", .{ owner_b58, name });
}

// ---- what the runner keeps next to its key ---------------------------------------------------

pub const Stored = struct {
    version: u64 = 0,
    card: Card = .{},
};

/// {"version":N,"runner":{…}}: the card last written, as `json` writes it.
pub fn storedText(gpa: Allocator, s: Stored) ![]u8 {
    const j = try json(gpa, s.card, s.card.served.len);
    return std.fmt.allocPrint(gpa, "{{\"version\":{d},{s}\n", .{ s.version, j[1..] });
}

const StoredJson = struct {
    version: u64 = 0,
    runner: struct {
        owner: ?[]const u8 = null,
        label: ?[]const u8 = null,
        platforms: []const []const u8 = &.{},
        open: bool = false,
        limits: ?Limits = null,
        served: []const []const u8 = &.{},
    } = .{},
};

pub fn parseStored(gpa: Allocator, text: []const u8) !Stored {
    const v = std.json.parseFromSliceLeaky(StoredJson, gpa, text, .{ .ignore_unknown_fields = true }) catch return error.BadCard;
    var c: Card = .{ .open = v.runner.open, .limits = v.runner.limits };
    if (c.limits) |l| if (!l.valid()) return error.BadCard;
    if (v.runner.owner) |o| {
        if (o.len != 64) return error.BadCard;
        var k: Key = undefined;
        _ = std.fmt.hexToBytes(&k, o) catch return error.BadCard;
        c.owner = k;
    }
    if (v.runner.label) |l| {
        if (!validLabel(l)) return error.BadCard;
        c.label = l;
    }
    c.platforms = try tidyPlatforms(gpa, v.runner.platforms);
    c.served = v.runner.served[0..@min(v.runner.served.len, max_served)];
    return .{ .version = v.version, .card = c };
}

/// Whether two cards would be written the same.
pub fn same(gpa: Allocator, a: Card, b: Card) !bool {
    return std.mem.eql(u8, try json(gpa, a, a.served.len), try json(gpa, b, b.served.len));
}

// ---- tests -----------------------------------------------------------------------------------

const testing = std.testing;

test "a card's JSON and about field match the shared vectors" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const text = @embedFile("testdata/runner_card_vectors.json");
    const V = struct {
        name: []const u8,
        owner: ?[]const u8 = null,
        label: []const u8 = "",
        platforms: []const []const u8 = &.{},
        open: bool = false,
        limits: ?Limits = null,
        served: []const []const u8 = &.{},
        json: []const u8,
        about: []const u8,
        served_kept: usize,
    };
    const vs = try std.json.parseFromSliceLeaky([]const V, a, text, .{ .ignore_unknown_fields = true });
    try testing.expect(vs.len >= 4);
    for (vs) |v| {
        var c: Card = .{ .label = v.label, .platforms = try tidyPlatforms(a, v.platforms), .open = v.open, .limits = v.limits, .served = v.served };
        if (v.owner) |o| {
            var k: Key = undefined;
            _ = try std.fmt.hexToBytes(&k, o);
            c.owner = k;
        }
        const got = try about(a, c);
        testing.expectEqualStrings(v.about, got.about) catch |e| {
            std.debug.print("vector {s}\n", .{v.name});
            return e;
        };
        try testing.expectEqual(v.served_kept, got.served);
        try testing.expectEqualStrings(v.json, try json(a, c, got.served));
    }
}

test "what the runner keeps comes back as it was" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c: Card = .{ .owner = @splat(0xab), .label = "mac mini", .platforms = &.{ "linux-arm64", "linux-x86_64" }, .served = &.{"7J1fJevnSjgovwroYUD2HVz132QHJ3UfyC7fm2nQRd2v/freenet-zig"} };
    const text = try storedText(a, .{ .version = 1795000000, .card = c });
    try testing.expect(std.mem.startsWith(u8, text, "{\"version\":1795000000,\"runner\":{\"owner\":\"abab"));
    const back = try parseStored(a, text);
    try testing.expectEqual(@as(u64, 1795000000), back.version);
    try testing.expect(try same(a, c, back.card));
    try testing.expectError(error.BadCard, parseStored(a, "{\"version\":1,\"runner\":{\"label\":\"a \\\"quote\\\"\"}}"));
    try testing.expectError(error.BadCard, parseStored(a, "not json"));
    // HV-130 step 7: an open runner's limits come back too; limits out of range aren't a card
    const o: Card = .{ .platforms = &.{"linux-arm64"}, .open = true, .limits = .{ .repos = 2, .minutes = 90, .timeout = 30 } };
    const ot = try storedText(a, .{ .version = 2, .card = o });
    try testing.expect(std.mem.indexOf(u8, ot, "\"open\":true,\"limits\":{\"repos\":2,\"minutes\":90,\"timeout\":30},\"served\":[]") != null);
    try testing.expect(try same(a, o, (try parseStored(a, ot)).card));
    try testing.expectError(error.BadCard, parseStored(a, "{\"version\":1,\"runner\":{\"open\":true,\"limits\":{\"repos\":0,\"minutes\":1,\"timeout\":1}}}"));
    // a runner that isn't open writes no limits, even if it has them
    try testing.expect(std.mem.indexOf(u8, try json(a, .{ .limits = .{} }, 0), "limits") == null);
}

test "labels and platforms" {
    try testing.expect(validLabel("mac mini, office"));
    try testing.expect(!validLabel(""));
    try testing.expect(!validLabel("a\"b"));
    try testing.expect(!validLabel("a\\b"));
    try testing.expect(!validLabel("é"));
    try testing.expect(!validLabel(&@as([61]u8, @splat('x'))));
    try testing.expect(validLabel(&@as([60]u8, @splat('x'))));
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const ps = try tidyPlatforms(arena.allocator(), &.{ "linux-x86_64", "linux-arm64", "linux-x86_64", "Bad" });
    try testing.expectEqual(@as(usize, 2), ps.len);
    try testing.expectEqualStrings("linux-arm64", ps[0]);
}
