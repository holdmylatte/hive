//! The chunk contract (HV-112): one piece of a push too big for a comb.
//! Immutable and content-addressed like a comb: the parameters are
//! BLAKE3(state), so the same bytes always have the same address, and anyone
//! whose node has a chunk can put it again. A chunk belongs to a push only
//! when a manifest comb names it, and that comb to a hive only when a keeper
//! lists it (hive.zig): no hive record names a chunk, and the hive and comb
//! contracts don't change.
//!
//!     http://127.0.0.1:7509/v1/contract/web/<chunk key>/chunk
//!
//! The state and its checks: src/shared/chunks.zig (`checkState`): the
//! web-app layout around an archive of exactly the pinned page and `chunk`,
//! 1 byte to 20 MiB. The bytes themselves aren't looked at: a chunk is a
//! stretch of a git bundle or of its pack index, cut anywhere, and git (or
//! the page) checks every object once the push is whole.
//! A new contract rather than a wider comb: changing comb.zig would move every push.

const std = @import("std");
const freenet = @import("freenet");
const chunks = @import("chunks");

comptime {
    freenet.exportContract(@This());
}

pub fn validateState(c: *freenet.Contract, state: []const u8, _: freenet.RelatedContracts) !freenet.ValidateResult {
    if (!hashMatches(c.parameters, state)) return .invalid;
    _ = chunks.checkState(c.allocator, state) catch |err| switch (err) {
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
            else => return c.fail("chunks have no related contracts"),
        };
        if (!hashMatches(c.parameters, candidate)) return c.fail("a chunk never changes: this isn't its state");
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

// ---- tests ------------------------------------------------------------------------

const t = freenet.testing;
const testing = std.testing;

test "a chunk state is valid for its own hash only" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const state = try chunks.buildState(a, "PACK\x00\x00\x00\x02 a stretch of a pack");
    const id = freenet.types.blake3(&.{state});
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(@This(), &id, state, .{})).ok);
    const other: [32]u8 = @splat(1);
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(@This(), &other, state, .{})).ok);
    // not a chunk's layout, under its own hash
    for ([_][]const u8{ "garbage", "", state[0 .. state.len - 1] }) |bad| {
        const bad_id = freenet.types.blake3(&.{bad});
        try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(@This(), &bad_id, bad, .{})).ok);
    }
}

test "a chunk never changes" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const state = try chunks.buildState(a, "one chunk");
    const id = freenet.types.blake3(&.{state});
    try testing.expectEqualSlices(u8, state, (try t.update(@This(), &id, state, &.{.{ .state = state }})).ok.new_state);
    try testing.expectEqualSlices(u8, state, (try t.update(@This(), &id, state, &.{.{ .delta = "" }})).ok.new_state);
    const other = try chunks.buildState(a, "another chunk");
    try testing.expectEqualStrings("a chunk never changes: this isn't its state", (try t.update(@This(), &id, state, &.{.{ .state = other }})).err.invalid_update_with_info);
    // sync
    const sum = (try t.summarize(@This(), &id, state)).ok;
    try testing.expectEqual(@as(usize, 0), (try t.delta(@This(), &id, state, sum)).ok.len);
    try testing.expectEqualSlices(u8, state, (try t.delta(@This(), &id, state, "stale")).ok);
}

test {
    _ = chunks;
}
