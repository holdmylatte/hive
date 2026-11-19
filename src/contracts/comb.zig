//! The comb contract: one push, stored as a git bundle. Immutable. (The
//! page calls combs "pushes"; "comb" is the name in code and docs.)
//!
//! Parameters: BLAKE3(state), so a comb's id commits to its exact bytes
//! (content-addressed, like Pixie's images). Anyone can create a comb; it
//! belongs to a hive only when a keeper lists it there (hive.zig).
//!
//! State: freenet-zig's web-app layout, so the node's gateway serves the
//! bundle at a plain URL that `curl` and `git fetch` can use:
//!
//!     [u64 BE 0: no metadata][u64 BE archive length][archive]
//!     archive = stored .xz around a strict ustar tar (archive.zig) of exactly
//!               index.html  a pinned page (no scripts): `comb.html`, or the
//!                           one every comb before HV-133 holds, `comb-v1.html`
//!               push.bundle a git bundle, checked below
//!               push.idx    git's pack index for the bundle's pack (packindex.zig)
//!
//!     http://127.0.0.1:7509/v1/contract/web/<comb key>/push.bundle
//!
//! The page is pinned so a comb can't carry a web app of its own. New combs
//! get `comb.html`. The old page stays accepted byte for byte (HV-133): a comb's
//! id is BLAKE3 of its state, so a comb made by the earlier contract keeps its
//! id, its signed `comb` lines and its place in pull requests when the page
//! moves it into this one ("Move it"), and an old git helper's pushes still
//! move. The index
//! lets the page read one object without inflating the pack (HV-05); its
//! structure is checked here, its ids by the page as it reads objects.
//!
//! Bundle checks (https://git-scm.com/docs/gitformat-bundle): v2, or v3 with
//! only the `object-format` capability; prerequisites and refs with object ids
//! of the bundle's hash; at least one ref; then a packfile (version 2 or 3)
//! whose trailing checksum matches. Objects are not inflated or hashed here:
//! git checks every object when it fetches the bundle, and so does the page.

const std = @import("std");
const freenet = @import("freenet");
const archive = @import("archive");
const packindex = @import("packindex");

const Allocator = std.mem.Allocator;

comptime {
    freenet.exportContract(@This());
}

pub const page = @embedFile("comb.html");
/// Every page a comb may hold: today's, and every earlier one byte for byte
/// (HV-133; never remove one, or the combs holding it can't move here).
pub const pages = [_][]const u8{ page, @embedFile("comb-v1.html") };
pub const max_bundle = 20 * 1024 * 1024; // HV-06: a full comb validates well within the node's 5 s on slow cores; web/model.js MAX_COMB matches
const max_header = 1024 * 1024;
const max_refs = 4096;

// ---- the four contract functions ---------------------------------------------

pub fn validateState(c: *freenet.Contract, state: []const u8, _: freenet.RelatedContracts) !freenet.ValidateResult {
    if (!hashMatches(c.parameters, state)) return .invalid;
    _ = check(c.allocator, state, max_bundle) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => return .invalid,
    };
    return .valid;
}

/// Only the one state the parameters hash to. A delta is empty ("nothing
/// new") or the whole state.
pub fn updateState(c: *freenet.Contract, state: []const u8, updates: *freenet.Updates) !freenet.UpdateResult {
    var new_state = state;
    while (try updates.next()) |u| {
        const candidate = switch (u) {
            .state => |s| s,
            .delta => |d| if (d.len == 0) continue else d,
            .state_and_delta => |x| x.state,
            else => return c.fail("combs have no related contracts"),
        };
        if (!hashMatches(c.parameters, candidate)) return c.fail("a comb never changes: this isn't its state");
        new_state = candidate;
    }
    return .{ .new_state = new_state };
}

pub fn summarizeState(c: *freenet.Contract, state: []const u8) ![]const u8 {
    return c.allocator.dupe(u8, &freenet.types.blake3(&.{state}));
}

pub fn getStateDelta(_: *freenet.Contract, state: []const u8, summary: []const u8) ![]const u8 {
    return if (std.mem.eql(u8, summary, &freenet.types.blake3(&.{state}))) "" else state;
}

fn hashMatches(params: []const u8, state: []const u8) bool {
    return params.len == 32 and std.mem.eql(u8, params, &freenet.types.blake3(&.{state}));
}

// ---- state ----------------------------------------------------------------------

pub const Error = error{ InvalidState, InvalidArchive, InvalidBundle, InvalidIndex, OutOfMemory };

/// The checked bundle inside a comb state. `max` bounds the bundle, and the
/// index separately, with room for its fixed 1 KiB fanout (a real index is a
/// fraction of its pack: 28 or 40 bytes per object).
pub fn check(gpa: Allocator, state: []const u8, max: usize) Error!Bundle {
    const parsed = freenet.webapp.parseState(state) catch return error.InvalidState;
    if (parsed.metadata.len != 0) return error.InvalidState;
    const max_idx = max + 64 * 1024;
    const files = try archive.unpack(gpa, parsed.archive, max + max_idx + 64 * 1024);
    if (files.len != 3) return error.InvalidArchive;
    const index = archive.find(files, "index.html") orelse return error.InvalidArchive;
    if (!pinned(index.data)) return error.InvalidArchive;
    const bundle = archive.find(files, "push.bundle") orelse return error.InvalidArchive;
    const idx = archive.find(files, "push.idx") orelse return error.InvalidArchive;
    if (bundle.data.len > max) return error.InvalidBundle;
    if (idx.data.len > max_idx) return error.InvalidIndex;
    const b = try parseBundle(gpa, bundle.data);
    try packindex.check(idx.data, b.pack, b.objects, b.format);
    return b;
}

fn pinned(html: []const u8) bool {
    for (pages) |p| if (std.mem.eql(u8, html, p)) return true;
    return false;
}

/// The state for `bundle` and its pack index, with today's page (the page
/// builds the same bytes in JS). Its comb id is BLAKE3 of the result.
pub fn buildState(gpa: Allocator, bundle: []const u8, idx: []const u8) ![]u8 {
    return buildStateWith(gpa, page, bundle, idx);
}

fn buildStateWith(gpa: Allocator, html: []const u8, bundle: []const u8, idx: []const u8) ![]u8 {
    const xz = try archive.pack(gpa, &.{
        .{ .name = "index.html", .data = html },
        .{ .name = "push.bundle", .data = bundle },
        .{ .name = "push.idx", .data = idx },
    });
    return freenet.webapp.buildState(gpa, "", xz);
}

// ---- git bundles ----------------------------------------------------------------

pub const ObjectFormat = packindex.ObjectFormat;

pub const BundleRef = struct { name: []const u8, target: []const u8 };

pub const Bundle = struct {
    version: u8,
    format: ObjectFormat,
    /// Object ids (hex) the receiving repository must already have.
    prerequisites: []const []const u8,
    refs: []const BundleRef,
    pack: []const u8,
    objects: u32,
};

pub fn parseBundle(gpa: Allocator, bytes: []const u8) Error!Bundle {
    const header_end = std.mem.indexOf(u8, bytes[0..@min(bytes.len, max_header)], "\n\n") orelse return error.InvalidBundle;
    var lines = std.mem.splitScalar(u8, bytes[0..header_end], '\n');

    const version: u8 = blk: {
        const first = lines.next().?;
        if (std.mem.eql(u8, first, "# v2 git bundle")) break :blk 2;
        if (std.mem.eql(u8, first, "# v3 git bundle")) break :blk 3;
        return error.InvalidBundle;
    };

    var format: ObjectFormat = .sha1;
    var prerequisites: std.ArrayList([]const u8) = .empty;
    var refs: std.ArrayList(BundleRef) = .empty;
    var seen_format = false;
    while (lines.next()) |line| {
        if (line.len == 0) return error.InvalidBundle;
        if (line[0] == '@') {
            // capabilities come first, v3 only, and only object-format is understood
            if (version != 3 or seen_format or prerequisites.items.len + refs.items.len > 0) return error.InvalidBundle;
            if (std.mem.eql(u8, line, "@object-format=sha1")) {
                format = .sha1;
            } else if (std.mem.eql(u8, line, "@object-format=sha256")) {
                format = .sha256;
            } else return error.InvalidBundle;
            seen_format = true;
        } else if (line[0] == '-') {
            if (refs.items.len > 0) return error.InvalidBundle; // prerequisites before refs
            const id = line[1..@min(line.len, 1 + format.hexLen())];
            try checkObjectId(id, format);
            if (line.len > 1 + id.len and line[1 + id.len] != ' ') return error.InvalidBundle;
            try prerequisites.append(gpa, id);
        } else {
            const n = format.hexLen();
            if (line.len < n + 2 or line[n] != ' ') return error.InvalidBundle;
            try checkObjectId(line[0..n], format);
            const name = line[n + 1 ..];
            for (name) |ch| if (ch <= ' ' or ch == 0x7f) return error.InvalidBundle;
            if (refs.items.len == max_refs) return error.InvalidBundle;
            try refs.append(gpa, .{ .name = name, .target = line[0..n] });
        }
        if (prerequisites.items.len > max_refs) return error.InvalidBundle;
    }
    if (refs.items.len == 0) return error.InvalidBundle;

    const pack = bytes[header_end + 2 ..];
    return .{
        .version = version,
        .format = format,
        .prerequisites = prerequisites.items,
        .refs = refs.items,
        .pack = pack,
        .objects = try checkPack(pack, format),
    };
}

fn checkObjectId(id: []const u8, format: ObjectFormat) error{InvalidBundle}!void {
    if (id.len != format.hexLen()) return error.InvalidBundle;
    for (id) |ch| if (!std.ascii.isDigit(ch) and !(ch >= 'a' and ch <= 'f')) return error.InvalidBundle;
}

/// "PACK", version 2 or 3, object count, objects, then the hash of
/// everything before it. Returns the object count.
fn checkPack(pack: []const u8, format: ObjectFormat) error{InvalidBundle}!u32 {
    const trailer_len = format.hashLen();
    if (pack.len < 12 + trailer_len or !std.mem.eql(u8, pack[0..4], "PACK")) return error.InvalidBundle;
    const pack_version = std.mem.readInt(u32, pack[4..8], .big);
    if (pack_version != 2 and pack_version != 3) return error.InvalidBundle;
    const sum = format.hash(&.{pack[0 .. pack.len - trailer_len]});
    if (!std.mem.eql(u8, sum[0..trailer_len], pack[pack.len - trailer_len ..])) return error.InvalidBundle;
    return std.mem.readInt(u32, pack[8..12], .big);
}

// ---- tests ------------------------------------------------------------------------

const t = freenet.testing;
const testing = std.testing;
const testdata = @import("testdata"); // src/shared/testdata

// Made with git 2.x: two commits on main; the second alone (needs the first);
// one commit in a SHA-256 repository (a v3 bundle).
const sha1_bundle = testdata.sha1_bundle;
const sha1_inc_bundle = testdata.sha1_inc_bundle;
const sha256_bundle = testdata.sha256_bundle;
// their pack indexes, made by `git index-pack`
const sha1_idx = testdata.sha1_idx;
const sha1_inc_idx = testdata.sha1_inc_idx;
const sha256_idx = testdata.sha256_idx;

fn validate(state: []const u8) !freenet.ValidateResult {
    const id = freenet.types.blake3(&.{state});
    return (try t.validate(@This(), &id, state, .{})).ok;
}

test "bundles from git parse" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const full = try parseBundle(a, sha1_bundle);
    try testing.expectEqual(@as(u8, 2), full.version);
    try testing.expectEqual(ObjectFormat.sha1, full.format);
    try testing.expectEqual(@as(usize, 0), full.prerequisites.len);
    try testing.expectEqualStrings("refs/heads/main", full.refs[0].name);
    try testing.expectEqualStrings("563842c21154856dbef8b0b1f08f5c4dbc168695", full.refs[0].target);
    try testing.expectEqual(@as(u32, 6), full.objects); // 2 commits, 2 trees, 2 blobs

    const inc = try parseBundle(a, sha1_inc_bundle);
    try testing.expectEqualStrings("8fcd742f2ef96c4ebc389edbdc3b47fe43abfa60", inc.prerequisites[0]);

    const s256 = try parseBundle(a, sha256_bundle);
    try testing.expectEqual(@as(u8, 3), s256.version);
    try testing.expectEqual(ObjectFormat.sha256, s256.format);
    try testing.expectEqualStrings("8137d2c1ea2e7d70ce5da3a2f5625b98f9e3cedb4afd350a511f64e29f1b9d8f", s256.refs[0].target);
}

test "a comb state is valid for its own hash only" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_][2][]const u8{ .{ sha1_bundle, sha1_idx }, .{ sha1_inc_bundle, sha1_inc_idx }, .{ sha256_bundle, sha256_idx } }) |b| {
        const state = try buildState(a, b[0], b[1]);
        try testing.expectEqual(freenet.ValidateResult.valid, try validate(state));
        const other: [32]u8 = @splat(1);
        try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(@This(), &other, state, .{})).ok);
    }
}

test "broken bundles and archives are invalid" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var flipped = try a.dupe(u8, sha1_bundle);
    flipped[flipped.len - 30] ^= 1; // inside the pack: the trailer no longer matches
    const header_v2 = "# v2 git bundle\n";
    const rest = sha1_bundle[header_v2.len..];
    const bad_bundles = [_][]const u8{
        flipped,
        sha1_bundle[0 .. sha1_bundle.len - 1], // truncated
        "# v2 git bundle\n\nPACK", // no refs
        try std.mem.concat(a, u8, &.{ "# v4 git bundle\n", rest }),
        try std.mem.concat(a, u8, &.{ "# v2 git bundle\n@object-format=sha1\n", rest }), // capability in v2
        try std.mem.concat(a, u8, &.{ "# v3 git bundle\n@filter=blob:none\n", rest }), // partial bundle
        try std.mem.concat(a, u8, &.{ "# v2 git bundle\n563842C21154856DBEF8B0B1F08F5C4DBC168695 refs/heads/main\n", sha1_bundle[std.mem.indexOf(u8, sha1_bundle, "\n\n").? + 1 ..] }), // uppercase id
        "not a bundle",
    };
    for (bad_bundles) |b| {
        try testing.expectError(error.InvalidBundle, parseBundle(a, b));
        try testing.expectEqual(freenet.ValidateResult.invalid, try validate(try buildState(a, b, sha1_idx)));
    }

    // a different page, an extra file, a missing index, metadata
    const pg: archive.File = .{ .name = "index.html", .data = page };
    const bu: archive.File = .{ .name = "push.bundle", .data = sha1_bundle };
    const ix: archive.File = .{ .name = "push.idx", .data = sha1_idx };
    const xz_other_page = try archive.pack(a, &.{ .{ .name = "index.html", .data = "<script>evil()</script>" }, bu, ix });
    const xz_extra = try archive.pack(a, &.{ pg, bu, ix, .{ .name = "x.js", .data = "1" } });
    const xz_no_idx = try archive.pack(a, &.{ pg, bu });
    const xz_good = try archive.pack(a, &.{ pg, bu, ix });
    for ([_][]const u8{
        try freenet.webapp.buildState(a, "", xz_other_page),
        try freenet.webapp.buildState(a, "", xz_extra),
        try freenet.webapp.buildState(a, "", xz_no_idx),
        try freenet.webapp.buildState(a, "meta", xz_good),
        "garbage",
    }) |state| try testing.expectEqual(freenet.ValidateResult.invalid, try validate(state));
}

test "the pack index must be the bundle's" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqual(freenet.ValidateResult.valid, try validate(try buildState(a, sha1_bundle, sha1_idx)));
    // another pack's index, a truncated one, a flipped bit (packindex.zig tests each rule)
    var flipped = try a.dupe(u8, sha1_idx);
    flipped[8 + 1024 + 3] ^= 1;
    for ([_][]const u8{ sha1_inc_idx, sha256_idx, sha1_idx[0 .. sha1_idx.len - 1], flipped, "" }) |idx| {
        const state = try buildState(a, sha1_bundle, idx);
        try testing.expectError(error.InvalidIndex, check(a, state, max_bundle));
        try testing.expectEqual(freenet.ValidateResult.invalid, try validate(state));
    }
}

test "the size limit" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const state = try buildState(a, sha1_bundle, sha1_idx);
    _ = try check(a, state, sha1_bundle.len);
    try testing.expectError(error.InvalidBundle, check(a, state, sha1_bundle.len - 1));
}

test "both pages: the old one keeps a comb's id, any other page is refused" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // the old page, byte for byte as released (sha256 2224b28f…, 4,623 bytes)
    var sum: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(pages[1], &sum, .{});
    try testing.expectEqualStrings("2224b28f2b51945242411b93cf357e1bc81b47ac099b90b89b54615333ec60a5", &std.fmt.bytesToHex(sum, .lower));
    // a state with the old page: valid, and the id the released contract's
    // `zig build mkcomb` gives this bundle (built from ef73181)
    const old = try buildStateWith(a, pages[1], sha1_bundle, sha1_idx);
    try testing.expectEqual(freenet.ValidateResult.valid, try validate(old));
    _ = try check(a, old, max_bundle);
    const old_id = freenet.types.blake3(&.{old});
    try testing.expectEqualStrings("6b7dc42f9c8eb86c2b9eecf2611cb16ab161e4d4c925fac3376fe2c0c8240d9a", &std.fmt.bytesToHex(old_id, .lower));
    // a new state holds today's page, under another id
    const new = try buildState(a, sha1_bundle, sha1_idx);
    try testing.expectEqual(freenet.ValidateResult.valid, try validate(new));
    try testing.expect(!std.mem.eql(u8, &old_id, &freenet.types.blake3(&.{new})));
    const files = try archive.unpack(a, (try freenet.webapp.parseState(new)).archive, 1 << 24);
    try testing.expectEqualSlices(u8, page, archive.find(files, "index.html").?.data);
    // any other page: one byte off either, or both run together
    for ([_][]const u8{ page[0 .. page.len - 1], pages[1][1..], try std.mem.concat(a, u8, &.{ page, pages[1] }), "" }) |html| {
        const state = try buildStateWith(a, html, sha1_bundle, sha1_idx);
        try testing.expectError(error.InvalidArchive, check(a, state, max_bundle));
        try testing.expectEqual(freenet.ValidateResult.invalid, try validate(state));
    }
}

test "a comb never changes" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const state = try buildState(a, sha1_bundle, sha1_idx);
    const id = freenet.types.blake3(&.{state});
    try testing.expectEqualSlices(u8, state, (try t.update(@This(), &id, state, &.{.{ .state = state }})).ok.new_state);
    try testing.expectEqualSlices(u8, state, (try t.update(@This(), &id, state, &.{.{ .delta = "" }})).ok.new_state);
    const other = try buildState(a, sha256_bundle, sha256_idx);
    try testing.expectEqualStrings("a comb never changes: this isn't its state", (try t.update(@This(), &id, state, &.{.{ .state = other }})).err.invalid_update_with_info);
    // sync
    const sum = (try t.summarize(@This(), &id, state)).ok;
    try testing.expectEqual(@as(usize, 0), (try t.delta(@This(), &id, state, sum)).ok.len);
    try testing.expectEqualSlices(u8, state, (try t.delta(@This(), &id, state, "stale")).ok);
}
