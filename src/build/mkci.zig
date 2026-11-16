//! mkci (test-only, HV-123): signed CI results for the node test
//! (tests/node/test_ci.py), since only a runner's key signs them and
//! `hive-runner` (HV-124) doesn't exist yet. A test runner key (seed 0x77 ×
//! 32), a stranger's (0x78 × 32), the hive `ci-test` of the key 0x01 × 32.
//!
//!     zig build mkci -- <out dir>
//!
//! Writes: params.bin (the ci contract's), queued.txt (a state: one run
//! queued), passed.txt (a delta: the same run passed, with its log),
//! forged.txt (a delta signed by the stranger), log.state and log.params (the
//! log as a chunk), log.txt (its text).

const std = @import("std");
const freenet = @import("freenet");
const runs = @import("runs");
const chunks = @import("chunks");
const records = @import("records");

const Io = std.Io;

pub fn main(init: std.process.Init) !void {
    const a = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(a);
    if (args.len != 2) {
        std.debug.print("usage: zig build mkci -- <out dir>\n", .{});
        std.process.exit(2);
    }
    const runner = records.testKeyPair(0x77);
    const stranger = records.testKeyPair(0x78);
    const hive = try records.hiveParams(a, records.testKeyPair(0x01).public_key.toBytes(), "ci-test");
    const p = try runs.params(a, hive, runner.public_key.toBytes());

    const log_text = "$ zig build test\nAll 3 tests passed.\n";
    const log_state = try chunks.buildState(a, log_text);
    const log_id = freenet.types.blake3(&.{log_state});
    const commit = "c0ffee" ++ records.repeat("0", 34);

    const queued = try runs.sign(a, runner, p, .{ .commit = commit, .job = "test", .platform = "linux-x86_64", .seq = 1, .status = .queued });
    const passed = try runs.sign(a, runner, p, .{ .commit = commit, .job = "test", .platform = "linux-x86_64", .seq = 2, .status = .passed, .started = 1700000000, .ended = 1700000060, .log = log_id });
    const forged = try runs.sign(a, stranger, p, .{ .commit = commit, .job = "test", .platform = "linux-x86_64", .seq = 3, .status = .failed, .started = 1700000000, .ended = 1700000061 });

    const cwd = Io.Dir.cwd();
    try cwd.createDirPath(io, args[1]);
    var dir = try cwd.openDir(io, args[1], .{});
    defer dir.close(io);
    try dir.writeFile(io, .{ .sub_path = "params.bin", .data = p });
    try dir.writeFile(io, .{ .sub_path = "queued.txt", .data = try std.fmt.allocPrint(a, "{s}{s}\n", .{ runs.empty_state, queued }) });
    try dir.writeFile(io, .{ .sub_path = "passed.txt", .data = try std.fmt.allocPrint(a, "{s}\n", .{passed}) });
    try dir.writeFile(io, .{ .sub_path = "forged.txt", .data = try std.fmt.allocPrint(a, "{s}\n", .{forged}) });
    try dir.writeFile(io, .{ .sub_path = "log.state", .data = log_state });
    try dir.writeFile(io, .{ .sub_path = "log.params", .data = &log_id });
    try dir.writeFile(io, .{ .sub_path = "log.txt", .data = log_text });
}
