//! The tools contract (HV-30): Hive's git helper for each platform, a
//! script that installs it and a page to download it from. Immutable.
//!
//! Parameters: BLAKE3(state), as for combs (comb.zig): the address commits to
//! the exact bytes, so the page, which knows the address from its build
//! (toolsinfo.js), can't be handed other binaries.
//!
//! State: freenet-zig's web-app layout, so the node's gateway serves each file
//! at a plain URL (`curl`):
//!
//!     http://127.0.0.1:7509/v1/contract/web/<tools key>/install.sh
//!
//! The archive (archive.zig) holds `index.html`, without scripts (a download
//! page, not an app), `install.sh`, `install.ps1` (Windows, HV-40; may be
//! missing) and `git-remote-hive-<os>-<arch>` files; nothing else. The
//! Windows binaries too are stored without `.exe`: install.ps1 and the
//! download page name them git-remote-hive.exe.

const std = @import("std");
const freenet = @import("freenet");
const archive = @import("archive.zig");

comptime {
    freenet.exportContract(@This());
}

pub const max_state = 32 * 1024 * 1024;
/// index.html, install.sh, install.ps1 and a binary per platform (six), with room for more.
pub const max_files = 16;

pub fn validateState(c: *freenet.Contract, state: []const u8, _: freenet.RelatedContracts) !freenet.ValidateResult {
    if (!hashMatches(c.parameters, state)) return .invalid;
    check(c.allocator, state) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => return .invalid,
    };
    return .valid;
}

/// Only the one state the parameters hash to.
pub fn updateState(c: *freenet.Contract, state: []const u8, updates: *freenet.Updates) !freenet.UpdateResult {
    var new_state = state;
    while (try updates.next()) |u| {
        const candidate = switch (u) {
            .state => |s| s,
            .delta => |d| if (d.len == 0) continue else d,
            .state_and_delta => |x| x.state,
            else => return c.fail("the tools contract has no related contracts"),
        };
        if (!hashMatches(c.parameters, candidate)) return c.fail("the tools never change: this isn't their state");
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

pub const Error = error{ InvalidState, InvalidArchive, InvalidFile, OutOfMemory };

pub fn check(gpa: std.mem.Allocator, state: []const u8) Error!void {
    if (state.len > max_state) return error.InvalidState;
    const parsed = freenet.webapp.parseState(state) catch return error.InvalidState;
    if (parsed.metadata.len != 0) return error.InvalidState;
    const files = try archive.unpackUpTo(gpa, parsed.archive, max_state, max_files);
    const index = archive.find(files, "index.html") orelse return error.InvalidFile;
    if (std.ascii.findIgnoreCase(index.data, "<script") != null) return error.InvalidFile;
    if (archive.find(files, "install.sh") == null) return error.InvalidFile;
    for (files) |f| {
        if (std.mem.eql(u8, f.name, "index.html") or std.mem.eql(u8, f.name, "install.sh") or std.mem.eql(u8, f.name, "install.ps1")) continue;
        if (!std.mem.startsWith(u8, f.name, "git-remote-hive-")) return error.InvalidFile;
        for (f.name["git-remote-hive-".len..]) |ch| if (!(std.ascii.isLower(ch) or std.ascii.isDigit(ch) or ch == '-' or ch == '_')) return error.InvalidFile;
    }
}

// ---- tests ------------------------------------------------------------------------

const testing = std.testing;
const t = freenet.testing;

fn stateOf(a: std.mem.Allocator, files: []const archive.File) ![]u8 {
    return freenet.webapp.buildState(a, "", try archive.pack(a, files));
}

test "the tools: a page, the scripts, binaries; only its own state" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const good = try stateOf(a, &.{
        .{ .name = "index.html", .data = "<h1>Downloads</h1>" },
        .{ .name = "install.sh", .data = "#!/bin/sh\n" },
        .{ .name = "git-remote-hive-macos-arm64", .data = "\x7fELF..." },
        .{ .name = "install.ps1", .data = "param([string]$Base)\n" },
        .{ .name = "git-remote-hive-windows-x86_64", .data = "MZ..." },
    });
    const params = freenet.types.blake3(&.{good});
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, &params, good, .{})).ok);
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, &@as([32]u8, @splat(0)), good, .{})).ok);

    for ([_][]const archive.File{
        &.{ .{ .name = "index.html", .data = "<SCRIPT>alert(1)</script>" }, .{ .name = "install.sh", .data = "" } }, // an app
        &.{.{ .name = "index.html", .data = "hi" }}, // no install.sh
        &.{ .{ .name = "index.html", .data = "hi" }, .{ .name = "install.sh", .data = "" }, .{ .name = "other.js", .data = "" } },
        &.{ .{ .name = "index.html", .data = "hi" }, .{ .name = "install.sh", .data = "" }, .{ .name = "git-remote-hive-../x", .data = "" } },
        &.{ .{ .name = "index.html", .data = "hi" }, .{ .name = "install.ps1", .data = "" } }, // install.ps1 but no install.sh
        &.{ .{ .name = "index.html", .data = "hi" }, .{ .name = "install.sh", .data = "" }, .{ .name = "git-remote-hive-windows-x86_64.exe", .data = "" } }, // names stay [a-z0-9_-]
        &.{ .{ .name = "index.html", .data = "hi" }, .{ .name = "install.sh", .data = "" }, .{ .name = "install.bat", .data = "" } },
    }) |files| {
        const bad = try stateOf(a, files);
        const p = freenet.types.blake3(&.{bad});
        try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, &p, bad, .{})).ok);
    }
}

const Self = @This();
