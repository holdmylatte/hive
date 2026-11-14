//! The source contract (HV-104): one tag's source as a `.tar.xz` at a plain
//! URL, for `zig fetch` and anything else that downloads an archive.
//! Immutable and content-addressed like a comb: the parameters are
//! BLAKE3(state), so the same tag tree always has the same address, and
//! anyone (the page, `git hive source`, someone who isn't a maintainer) can
//! put it again. No hive record names it: the hive contract doesn't change.
//!
//!     http://127.0.0.1:7509/v1/contract/web/<source key>/<name>-<tag>.tar.xz
//!
//! The state and its checks: src/shared/source.zig (`check`): the web-app
//! layout around an archive of exactly the download page for that file name
//! and the `.tar.xz`, a stored .xz around a tar of the tree under one folder.
//! A new contract rather than a wider comb: changing comb.zig would move every push.

const std = @import("std");
const freenet = @import("freenet");
const source = @import("source");

comptime {
    freenet.exportContract(@This());
}

pub fn validateState(c: *freenet.Contract, state: []const u8, _: freenet.RelatedContracts) !freenet.ValidateResult {
    if (!hashMatches(c.parameters, state)) return .invalid;
    _ = source.check(c.allocator, state) catch |err| switch (err) {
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
            else => return c.fail("source archives have no related contracts"),
        };
        if (!hashMatches(c.parameters, candidate)) return c.fail("a source archive never changes: this isn't its state");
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

test {
    _ = source;
}
