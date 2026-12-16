//! hive-runner (HV-124; HV-118 phase 1, step 4): runs the CI jobs of the
//! repositories it serves, each in a throwaway microVM (sandbox.zig), and
//! signs the results with its own key into the repository's `ci` contract
//! for this runner (HV-123, src/shared/runs.zig).
//!
//!     hive-runner init [--owner <key>] [--label <text>]
//!                                      makes the runner's key (once), prints it and the .hive/ci lines;
//!                                      with --owner, writes its card too (HV-130 step 4, card.zig)
//!     hive-runner key                  prints the runner's key
//!     hive-runner profile [--owner <key> | --no-owner] [--label <text> | --no-label]
//!                                      writes the runner's card (its own profile contract), or prints it
//!     hive-runner setup [options]      checks this machine for serve, says what's missing (HV-127, setup.zig)
//!     hive-runner serve <hive>… [options]
//!     hive-runner guest-init           prints /sbin/hive-init, for a Firecracker root file system
//!
//! A program of its own, not part of the git helper (the owner's call): it's
//! a long-running service that runs other people's code, and only the few
//! maintainers who run CI need it. It's built from the same tree and links
//! the helper's code as a module (`helper`: mcp.Runner's reads and writes on
//! the node, pr.Git); clones and fetches go through git and the installed
//! helper (`git clone hive://…`, `git hive pr`), so the helper must be on
//! PATH (install.sh --runner installs both). It ships in the same tools
//! contract for macOS and Linux; `git hive update` updates it when it's
//! installed next to the helper.
//!
//! **The key** is the runner's own, never a person's (the owner's call):
//! HIVE_RUNNER_KEY, else $XDG_CONFIG_HOME/hive/runner.key
//! (~/.config/hive/runner.key), 64 hex of the seed, readable by its owner
//! only. A repository trusts it by listing it under `runners:` in `.hive/ci`
//! on its default branch (HV-122); a runner a repository doesn't list runs
//! nothing there and says so. Losing the machine: remove its line.
//!
//! **Serving** (`serve`): every `--every` seconds (default 60), for each
//! repository: read its hive (a get: no subscription, HV-107), `git fetch` its
//! branches into the runner's own clone (`--dir`, default the cache folder's
//! `runner/`), check the default branch's `.hive/ci` lists this runner, read
//! this runner's `ci` contract for what it already ran, then run:
//!
//! - every branch's tip, at once (only maintainers move branches);
//! - every open pull request's tip (`git hive pr`'s fetch): at once when its
//!   author is a maintainer; a stranger's only once a maintainer approved
//!   that commit (a comment with `approve`, HV-123), and until then it says
//!   it's waiting. A new push needs a new approval.
//!
//! What runs is the commit's own `.hive/ci` (a pull request's file says what
//! to run for it; only the default branch's says who may run): each job on
//! each of its platforms this runner's sandbox serves, one at a time. Each
//! run is posted as `queued`, `running`, then `passed`, `failed` or `error`,
//! with its log as a chunk contract (the last 1 MiB). A run already posted as
//! done isn't run again. `--once` serves one round and stops (tests, cron).
//!
//! Before serving, `serve` runs setup's checks (setup.zig) without doing
//! anything: quiet when they pass, a warning when this user also holds a
//! Hive device key or SSH keys (a runner wants a user of its own), and
//! stopped with the fixes when something's missing.
//!
//! **Open serving** (`--open`, HV-130 step 7, open.zig): it also serves
//! repositories that don't list it, found on the CI wanted board, within its
//! owner's limits (`--open-repos`, `--open-minutes`, `--open-max-timeout`;
//! `--open-favor`, `--open-skip`), signing into each one's `ci-board` before
//! its first result and leaving it when `open:` goes (or `--no-open`). The
//! repository's default-branch `.hive/ci` must have `open:` naming a platform
//! it serves; strangers' pull requests wait for a maintainer's approval as
//! here. Its card says `open` and its limits; its results say `ext.cpus`.
//!
//! Options: `--sandbox container|firecracker` (default: container on macOS,
//! firecracker on Linux), `--image <platform>=<image>` (container: at least
//! one; firecracker: the image setup built the root file system from),
//! `--kernel <file> --rootfs <file>` (firecracker: overrides for what setup
//! keeps in `<dir>/firecracker/`), `--cpus <n>` (default 2), `--memory <MiB>`
//! (default 4096), `--disk <MiB>` (default 4096: the job's disk, the checkout
//! and all it writes; a job starts only with that and 2 GiB more free where
//! the runner keeps its jobs), `--every <seconds>`, `--once`, `--dir <folder>`,
//! `--deps zig` (HV-184, deps.zig: the kinds of `deps:` this runner fetches
//! for a job, in a VM of their own with the network, before the job runs
//! without it; container sandbox only for now; a job naming a kind it doesn't
//! fetch isn't run here, and says so once); setup
//! takes the sandbox's options and `--yes` (do what it offers without
//! asking).

const std = @import("std");
const builtin = @import("builtin");
const freenet = @import("freenet");
const records = @import("records");
const views = @import("views");
const ci = @import("ci");
const runs = @import("runs");
const chunks = @import("chunks");
const helper = @import("helper"); // src/helper/remote.zig's module
const programs = helper.programs; // HV-173: programs started by absolute path
const remote = helper;
const mcp = helper.mcp;
const pr = helper.pr;
const cache = helper.chunk_cache;
const sandbox = @import("sandbox.zig");
const deps = @import("deps.zig");
const setup = @import("setup.zig");
const card = @import("card.zig");
const open = @import("open.zig");
const profile = @import("profile");
const ciboard = @import("ciboard");
const ciwanted = @import("ciwanted");
const exchange = @import("exchange");
const meadow_shard = @import("meadow_shard");
const codes = mcp.codes;
const options = @import("build_options");
const wasmxz = @import("wasmxz");
const attest = @import("attest");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
const Key = records.Key;

// HV-170: its own contracts' code, embedded xz-compressed and unpacked when used (src/shared/wasmxz.zig)
var ci_code: wasmxz.Lazy = .{ .xz = @embedFile("ci.wasm.xz") };
var profile_code: wasmxz.Lazy = .{ .xz = @embedFile("profile.wasm.xz") };
var board_code: wasmxz.Lazy = .{ .xz = @embedFile("ci-board.wasm.xz") };

pub const usage =
    \\usage: hive-runner init [--owner <key>] [--label <text>]
    \\       hive-runner key
    \\       hive-runner profile [--owner <key> | --no-owner] [--label <text> | --no-label]
    \\       hive-runner setup [--sandbox container|firecracker] [--image <platform>=<image>]… [--build <platform>=<Dockerfile>]…
    \\             [--kernel <file>] [--rootfs <file>] [--dir <folder>] [--yes]
    \\       hive-runner serve <hive>… [--sandbox container|firecracker] [--image <platform>=<image>]…
    \\             [--kernel <file> --rootfs <file>] [--cpus <n>] [--memory <MiB>] [--disk <MiB>] [--every <seconds>] [--once] [--dir <folder>]
    \\             [--deps zig]
    \\             [--open [--open-repos <n>] [--open-minutes <n>] [--open-max-timeout <min>] [--open-favor <hive>]… [--open-skip <hive>]…]
    \\             [--no-open]
    \\       hive-runner guest-init
    \\       hive-runner version
;

const fatal = remote.fatal;
const warn = remote.warn;

fn say(comptime fmt: []const u8, args: anytype) void {
    std.debug.print("hive-runner: " ++ fmt ++ "\n", args);
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.arena.allocator();
    programs.init(init.environ_map);
    const args = try init.minimal.args.toSlice(gpa);
    return command(gpa, init.io, init.environ_map, args[1..]);
}

pub fn command(gpa: Allocator, io: Io, env: *std.process.Environ.Map, args: []const []const u8) !void {
    if (args.len == 0 or std.mem.eql(u8, args[0], "-h") or std.mem.eql(u8, args[0], "--help") or std.mem.eql(u8, args[0], "help")) {
        std.debug.print("{s}\n", .{usage});
        if (args.len == 0) std.process.exit(2);
        return;
    }
    const sub = args[0];
    if (std.mem.eql(u8, sub, "version") or std.mem.eql(u8, sub, "--version")) {
        var buf: [256]u8 = undefined;
        var w = Io.File.stdout().writerStreaming(io, &buf);
        try w.interface.print("hive-runner {s}\n", .{options.version});
        try w.interface.flush();
        return;
    }
    if (std.mem.eql(u8, sub, "init")) {
        const edit = parseCardEdit(args[1..], .init) catch |e| fatal("{s}\n{s}", .{ cardEditMessage(e), usage });
        try initCommand(gpa, io, env, true, edit);
        if (edit.owner != .keep or edit.label != .keep) return profileCommand(gpa, io, env, edit);
        return;
    }
    if (std.mem.eql(u8, sub, "key")) return initCommand(gpa, io, env, false, .{});
    if (std.mem.eql(u8, sub, "profile")) {
        const edit = parseCardEdit(args[1..], .profile) catch |e| fatal("{s}\n{s}", .{ cardEditMessage(e), usage });
        return profileCommand(gpa, io, env, edit);
    }
    if (std.mem.eql(u8, sub, "guest-init")) {
        var buf: [4096]u8 = undefined;
        var w = Io.File.stdout().writerStreaming(io, &buf);
        try w.interface.writeAll(sandbox.guest_init);
        try w.interface.flush();
        return;
    }
    if (std.mem.eql(u8, sub, "setup")) {
        const opts = parseSetup(gpa, env, args[1..]) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => |e| fatal("{s}\n{s}", .{ serveMessage(e), usage }),
        };
        return setupCommand(gpa, io, env, opts);
    }
    if (std.mem.eql(u8, sub, "serve")) {
        const opts = parseServe(gpa, env, args[1..]) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => |e| fatal("{s}\n{s}", .{ serveMessage(e), usage }),
        };
        return serve(gpa, io, env, opts);
    }
    fatal("{s}", .{usage});
}

// ---- the key -------------------------------------------------------------------------------

/// HIVE_RUNNER_KEY, else $XDG_CONFIG_HOME/hive/runner.key, else
/// %APPDATA%\hive\runner.key (Windows) or ~/.config/hive/runner.key.
pub fn keyPathFor(gpa: Allocator, env: *const std.process.Environ.Map, windows: bool) error{ NoHome, OutOfMemory }![]const u8 {
    if (env.get("HIVE_RUNNER_KEY")) |p| if (p.len > 0) return p;
    if (env.get("XDG_CONFIG_HOME")) |x| if (x.len > 0) return std.fmt.allocPrint(gpa, "{s}/hive/runner.key", .{x});
    if (windows) {
        const appdata = env.get("APPDATA") orelse return error.NoHome;
        if (appdata.len == 0) return error.NoHome;
        return std.fmt.allocPrint(gpa, "{s}\\hive\\runner.key", .{appdata});
    }
    const home = env.get("HOME") orelse return error.NoHome;
    return std.fmt.allocPrint(gpa, "{s}/.config/hive/runner.key", .{home});
}

fn keyPath(gpa: Allocator, env: *const std.process.Environ.Map) ![]const u8 {
    return keyPathFor(gpa, env, builtin.os.tag == .windows) catch |err| switch (err) {
        error.NoHome => fatal("{s} isn't set: set HIVE_RUNNER_KEY to where the runner's key lives", .{if (builtin.os.tag == .windows) "APPDATA" else "HOME"}),
        else => |e| return e,
    };
}

/// The runner's key, or null if there's none yet.
pub fn readKey(gpa: Allocator, io: Io, path: []const u8) !?Ed25519.KeyPair {
    const text = Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(1024)) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => |e| return e,
    };
    const hex = std.mem.trim(u8, text, " \r\n");
    var seed: [32]u8 = undefined;
    if (hex.len != 64) return error.BadKey;
    _ = std.fmt.hexToBytes(&seed, hex) catch return error.BadKey;
    return Ed25519.KeyPair.generateDeterministic(seed) catch unreachable;
}

fn loadKey(gpa: Allocator, io: Io, path: []const u8) !?Ed25519.KeyPair {
    return readKey(gpa, io, path) catch |err| switch (err) {
        error.BadKey => fatal("{s} isn't a runner key (64 hex characters)", .{path}),
        else => |e| return e,
    };
}

fn initCommand(gpa: Allocator, io: Io, env: *std.process.Environ.Map, make: bool, edit: CardEdit) !void {
    const path = try keyPath(gpa, env);
    var kp = try loadKey(gpa, io, path);
    var made = false;
    if (kp == null) {
        if (!make) fatal("this machine has no runner key yet: hive-runner init makes one", .{});
        var seed: [32]u8 = undefined;
        io.random(&seed);
        const cwd = Io.Dir.cwd();
        if (std.fs.path.dirname(path)) |dir| try cwd.createDirPath(io, dir);
        const f = try cwd.createFile(io, path, .{ .exclusive = true, .permissions = if (builtin.os.tag == .windows) .default_file else @fromBackingInt(@intCast(0o600)) });
        defer f.close(io);
        try f.writeStreamingAll(io, &(std.fmt.bytesToHex(seed, .lower) ++ "\n".*));
        kp = Ed25519.KeyPair.generateDeterministic(seed) catch unreachable;
        made = true;
    }
    var b58: [64]u8 = undefined;
    const key = freenet.types.encodeBase58(&b58, &kp.?.public_key.toBytes());
    var buf: [256]u8 = undefined;
    var w = Io.File.stdout().writerStreaming(io, &buf);
    try w.interface.print("{s}\n", .{key});
    try w.interface.flush();
    if (!make) return;
    if (made) std.debug.print("Made this runner's key in {s}: keep it private; it signs this runner's results.\n", .{path}) else std.debug.print("This runner's key is in {s}.\n", .{path});
    // HV-189: the whole first job file and the serve line, with what setup used
    const dir = try runnerDir(gpa, env, .{ .hives = &.{}, .kind = .container });
    const saved = Io.Dir.cwd().readFileAlloc(io, try std.fs.path.join(gpa, &.{ dir, "setup.txt" }), gpa, .limited(16 << 10)) catch "";
    const r = try parseRemembered(gpa, saved);
    const kind: sandbox.Kind = r.kind orelse if (builtin.os.tag == .linux) .firecracker else .container;
    const platform = if (r.images.len > 0) r.images[0].platform else if (builtin.cpu.arch == .x86_64) "linux-x86_64" else "linux-arm64";
    const label = switch (edit.label) {
        .set => |l| l,
        else => "this runner",
    };
    var owner_b58: [64]u8 = undefined;
    const owner: ?[]const u8 = switch (edit.owner) {
        .set => |k| freenet.types.encodeBase58(&owner_b58, &k),
        else => null,
    };
    std.debug.print(
        \\
        \\Commit this as .hive/ci on the repository's default branch, with your tests' command as the run line, and push it:
        \\
        \\{s}
        \\Then start the runner (the repository's name in place of <name>):
        \\
        \\  {s}
        \\
        \\{s}
    , .{ try firstJobFile(gpa, key, label, platform), try serveLine(gpa, owner, kind, r.images), if (r.images.len == 0 and kind == .container) "(hive-runner setup --image or --build first: it names the image serve uses)\n" else "" });
}

// ---- the runner's card (HV-130 step 4, card.zig) ----------------------------------------------

pub const CardEdit = struct {
    owner: union(enum) { keep, clear, set: Key } = .keep,
    label: union(enum) { keep, clear, set: []const u8 } = .keep,
};

const CardEditError = error{ BadOwner, BadLabel, MissingValue, Unknown, Twice };

fn cardEditMessage(err: CardEditError) []const u8 {
    return switch (err) {
        error.BadOwner => "--owner takes a person's Hive key: base58, as Hive shows it (Copy your key), or 64 hex",
        error.BadLabel => "--label takes 1 to 60 printable ASCII characters, without \" or \\",
        error.MissingValue => "an option needs a value",
        error.Unknown => "unknown option",
        error.Twice => "an option is given twice, or with its --no- form",
    };
}

pub fn parseKeyText(text: []const u8) ?Key {
    var k: Key = undefined;
    if (text.len == 64) {
        _ = std.fmt.hexToBytes(&k, text) catch return null;
        return k;
    }
    return remote.base58Key(text) catch null;
}

pub fn parseCardEdit(args: []const []const u8, mode: enum { init, profile }) CardEditError!CardEdit {
    var out: CardEdit = .{};
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        const eq = std.mem.indexOfScalar(u8, arg, '=');
        const name = arg[0 .. eq orelse arg.len];
        if (std.mem.eql(u8, name, "--no-owner") and mode == .profile and eq == null) {
            if (out.owner != .keep) return error.Twice;
            out.owner = .clear;
            continue;
        }
        if (std.mem.eql(u8, name, "--no-label") and mode == .profile and eq == null) {
            if (out.label != .keep) return error.Twice;
            out.label = .clear;
            continue;
        }
        if (!std.mem.eql(u8, name, "--owner") and !std.mem.eql(u8, name, "--label")) return error.Unknown;
        const value = if (eq) |e| arg[e + 1 ..] else blk: {
            i += 1;
            if (i >= args.len) return error.MissingValue;
            break :blk args[i];
        };
        if (std.mem.eql(u8, name, "--owner")) {
            if (out.owner != .keep) return error.Twice;
            out.owner = .{ .set = parseKeyText(std.mem.trim(u8, value, " ")) orelse return error.BadOwner };
        } else {
            if (out.label != .keep) return error.Twice;
            if (!card.validLabel(value)) return error.BadLabel;
            out.label = .{ .set = value };
        }
    }
    return out;
}

/// Where the runner keeps the card it last wrote: next to its key, named after it
/// (runner.key: runner.card.json), so two keys in one folder keep two cards.
pub fn cardPath(gpa: Allocator, key_path: []const u8) ![]const u8 {
    const stem = if (std.mem.endsWith(u8, key_path, ".key")) key_path[0 .. key_path.len - 4] else key_path;
    return std.fmt.allocPrint(gpa, "{s}.card.json", .{stem});
}

/// The card last written, or null if this runner has none yet.
fn loadStored(gpa: Allocator, io: Io, path: []const u8) !?card.Stored {
    const text = Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(16 * 1024)) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => |e| return e,
    };
    return card.parseStored(gpa, text) catch fatal("{s} isn't a runner's card: remove it and run hive-runner profile again", .{path});
}

fn saveStored(gpa: Allocator, io: Io, path: []const u8, s: card.Stored) !void {
    const cwd = Io.Dir.cwd();
    const tmp = try std.fmt.allocPrint(gpa, "{s}.tmp", .{path});
    {
        const f = try cwd.createFile(io, tmp, .{ .permissions = if (builtin.os.tag == .windows) .default_file else @fromBackingInt(@intCast(0o600)) });
        defer f.close(io);
        try f.writeStreamingAll(io, try card.storedText(gpa, s));
    }
    try cwd.rename(tmp, cwd, path, io);
}

/// A version every later write beats: the seconds since 1970, or one more than the last.
pub fn cardVersion(last: u64, now_s: u64) u64 {
    return @max(last + 1, now_s);
}

pub const Written = struct { version: u64, served: usize, kept: bool };

/// Signs the card with the runner's key and puts it in its profile contract;
/// `kept` is whether the node then has that very line (a newer one wins).
fn writeCard(gpa: Allocator, io: Io, node: *mcp.Runner, kp: Ed25519.KeyPair, c: card.Card, version: u64) !Written {
    const ab = try card.about(gpa, c);
    const line = try profile.sign(gpa, kp, .{ .version = version, .about = ab.about });
    const pk = kp.public_key.toBytes();
    const state = try std.mem.concat(gpa, u8, &.{ profile.header, "\n", line, "\n" });
    try node.put(gpa, profile_code.get(), &pk, state);
    _ = io;
    const back = node.get(gpa, freenet.types.blake3(&.{ &freenet.types.codeHash(profile_code.get()), &pk })) catch null;
    const kept = if (back) |b| blk: {
        const rec = (profile.parseState(gpa, b) catch break :blk false) orelse break :blk false;
        break :blk std.mem.eql(u8, rec.line, line);
    } else false;
    return .{ .version = version, .served = ab.served, .kept = kept };
}

fn profileCommand(gpa: Allocator, io: Io, env: *std.process.Environ.Map, edit: CardEdit) !void {
    const path = try keyPath(gpa, env);
    const kp = try loadKey(gpa, io, path) orelse fatal("this machine has no runner key yet: hive-runner init makes one", .{});
    const cpath = try cardPath(gpa, path);
    const had = try loadStored(gpa, io, cpath);
    var b58: [64]u8 = undefined;
    const key = try gpa.dupe(u8, freenet.types.encodeBase58(&b58, &kp.public_key.toBytes()));
    var c: card.Card = if (had) |h| h.card else .{};
    if (edit.owner == .keep and edit.label == .keep) { // show it
        if (had == null) {
            std.debug.print("This runner has no card yet. hive-runner profile --owner <your Hive key> writes one, naming you as the person who runs it.\n", .{});
            return;
        }
        var w58: [64]u8 = undefined;
        std.debug.print("This runner's card (version {d}):\n  owner: {s}\n  label: {s}\n  platforms: {s}\n  open: {s}\n  served: {d} repositor{s}\n", .{
            had.?.version,
            if (c.owner) |o| freenet.types.encodeBase58(&w58, &o) else "nobody yet (--owner <key>)",
            if (c.label.len > 0) c.label else "none",
            if (c.platforms.len > 0) try std.mem.join(gpa, ", ", c.platforms) else "none yet (serve fills them in)",
            if (c.open) "yes" else "no",
            c.served.len,
            if (c.served.len == 1) "y" else "ies",
        });
        return;
    }
    switch (edit.owner) {
        .keep => {},
        .clear => c.owner = null,
        .set => |k| {
            if (std.mem.eql(u8, &k, &kp.public_key.toBytes())) fatal("that's this runner's own key: --owner takes the Hive key of the person who runs it", .{});
            c.owner = k;
        },
    }
    switch (edit.label) {
        .keep => {},
        .clear => c.label = "",
        .set => |l| c.label = l,
    }
    var node = mcp.Runner.init(gpa, io, env) catch |err| fatal("couldn't reach your Freenet node ({t}): the card wasn't written", .{err});
    defer node.deinit();
    const version = cardVersion(if (had) |h| h.version else 0, nowS(io));
    const w = writeCard(gpa, io, &node, kp, c, version) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ToolFailed => fatal("the card wasn't written: {s}", .{node.message}),
        else => |e| return e,
    };
    c.served = c.served[0..w.served];
    try saveStored(gpa, io, cpath, .{ .version = version, .card = c });
    if (!w.kept) warn("the node didn't give the card back as written: a newer one may be there (another machine with this key?)", .{});
    var o58: [64]u8 = undefined;
    if (c.owner) |o| std.debug.print(
        \\This runner's card names {s} as the person who runs it.
        \\To finish the link, that person adds this runner in Hive: Home, Runners tab, under My runners: paste {s} and choose Add.
        \\
    , .{ freenet.types.encodeBase58(&o58, &o), key }) else std.debug.print("This runner's card names nobody: it is nobody's runner.\n", .{});
}

/// serve, at its start (and when its open repositories change): the card's
/// platforms, repositories, `open` and limits as this serve has them, written
/// only when the runner has a card and they changed.
fn refreshCard(c: *Ctx, key_path: []const u8, platforms: []const []const u8, served: []const []const u8) void {
    var arena: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cpath = cardPath(a, key_path) catch return;
    const had = (loadStored(a, c.io, cpath) catch return) orelse return;
    var now = had.card;
    now.platforms = card.tidyPlatforms(a, platforms) catch return;
    now.served = served[0..@min(served.len, card.max_served)];
    // HV-130 step 7: open says so, with its limits; --no-open (or a plain serve) isn't
    now.open = c.opts.open;
    now.limits = if (c.opts.open) c.opts.limits else null;
    if (card.same(a, now, had.card) catch return) return;
    const version = cardVersion(had.version, nowS(c.io));
    const w = writeCard(a, c.io, &c.node, c.kp, now, version) catch |err| {
        warn("couldn't refresh this runner's card ({t}): {s}", .{ err, c.node.message });
        return;
    };
    now.served = now.served[0..w.served];
    saveStored(a, c.io, cpath, .{ .version = version, .card = now }) catch |err| warn("couldn't keep this runner's card in {s}: {t}", .{ cpath, err });
    say("card refreshed: {d} platform{s}, {d} repositor{s}", .{ now.platforms.len, if (now.platforms.len == 1) "" else "s", now.served.len, if (now.served.len == 1) "y" else "ies" });
}

// ---- serve's options -----------------------------------------------------------------------

pub const Serve = struct {
    hives: []const views.Where,
    kind: sandbox.Kind,
    images: []const sandbox.Image = &.{},
    /// setup (HV-189): images to build from a Dockerfile the owner names here.
    builds: []const setup.Build = &.{},
    kernel: ?[]const u8 = null,
    rootfs: ?[]const u8 = null,
    /// The fake sandbox's platforms (tests).
    platforms: []const []const u8 = &.{},
    cpus: u8 = 2,
    memory_mib: u32 = 4096,
    /// HV-143: the job's disk (MiB): the checkout and all the job writes.
    disk_mib: u32 = 4096,
    every_s: u32 = 60,
    once: bool = false,
    dir: ?[]const u8 = null,
    /// setup: what it offers is done without asking.
    yes: bool = false,
    /// HV-130 step 7: serve repositories that don't list it, from CI wanted.
    open: bool = false,
    /// Leave every board it signed into, and say on its card it's not open.
    no_open: bool = false,
    limits: card.Limits = .{},
    favor: []const views.Where = &.{},
    skip: []const views.Where = &.{},
    /// HV-184: the kinds of `deps:` it fetches (ci.dep_kinds); none unless asked.
    deps: []const []const u8 = &.{},
    /// HV-184: the fake sandbox's PATH (HIVE_RUNNER_FAKE_PATH, tests that fetch with zig).
    fake_path: ?[]const u8 = null,
};

const ServeError = error{ BadBuild, PlatformTwice, NoHive, BadHive, BadSandbox, BadImage, BadPlatform, BadNumber, MissingValue, Unknown, NeedsImage, SetupHive, OpenBoth, NeedsOpen, BadOpenNumber, BadDeps, DepsSandbox };

fn serveMessage(err: ServeError) []const u8 {
    return switch (err) {
        error.NoHive => "name at least one repository to serve: hive://<owner>/<name>",
        error.BadHive => "that isn't a repository: hive://<owner>/<name> (owner in base58 or 64 hex)",
        error.BadSandbox => "--sandbox is container (macOS) or firecracker (Linux)",
        error.BadImage => "--image is <platform>=<image>, a platform the job file names (linux-arm64, linux-x86_64)",
        error.BadBuild => "--build is <platform>=<Dockerfile>: linux-arm64 or linux-x86_64, and the path of a Dockerfile on this machine",
        error.PlatformTwice => "a platform has one image: name it once, with --image or --build",
        error.BadPlatform => "--platform names a platform the job file names (linux-x86_64, …)",
        error.BadNumber => "--cpus (1–64), --memory (MiB, 256–1048576), --disk (MiB, 64–1048576) and --every (seconds, 5–86400) take numbers",
        error.MissingValue => "an option is missing its value",
        error.NeedsImage => "--sandbox container needs at least one --image <platform>=<image> (an OCI image with what your jobs need)",
        error.SetupHive => "setup checks this machine, not a repository: hive-runner setup [--sandbox …] [--image …]",
        error.Unknown => "unknown option",
        error.OpenBoth => "--open and --no-open can't go together",
        error.NeedsOpen => "--open-repos, --open-minutes, --open-max-timeout, --open-favor and --open-skip go with --open",
        error.BadOpenNumber => "--open-repos (1–64), --open-minutes (vCPU-minutes a day, 1–100000) and --open-max-timeout (minutes, 1–1440) take numbers",
        error.BadDeps => "--deps names the kinds of dependencies this runner fetches for jobs, separated by commas: zig",
        error.DepsSandbox => "--deps needs --sandbox container for now: the firecracker sandbox has no network to fetch with",
    };
}

fn knownPlatform(p: []const u8) bool {
    for (ci.platform_names) |n| if (std.mem.eql(u8, n, p)) return true;
    return false;
}

pub fn parseServe(gpa: Allocator, env: *const std.process.Environ.Map, args: []const []const u8) (ServeError || Allocator.Error)!Serve {
    return parseArgs(gpa, env, args, .serve);
}

/// setup's: the sandbox's options and --yes; no repositories, nothing required
/// (what's missing is what setup reports).
pub fn parseSetup(gpa: Allocator, env: *const std.process.Environ.Map, args: []const []const u8) (ServeError || Allocator.Error)!Serve {
    return parseArgs(gpa, env, args, .setup);
}

fn parseArgs(gpa: Allocator, env: *const std.process.Environ.Map, args: []const []const u8, mode: enum { serve, setup }) (ServeError || Allocator.Error)!Serve {
    var dep_list: std.ArrayList([]const u8) = .empty;
    var hives: std.ArrayList(views.Where) = .empty;
    var images: std.ArrayList(sandbox.Image) = .empty;
    var builds: std.ArrayList(setup.Build) = .empty;
    var platforms: std.ArrayList([]const u8) = .empty;
    var favor: std.ArrayList(views.Where) = .empty;
    var skip: std.ArrayList(views.Where) = .empty;
    var open_used = false;
    var out: Serve = .{ .hives = &.{}, .kind = if (builtin.os.tag == .linux) .firecracker else .container, .fake_path = env.get("HIVE_RUNNER_FAKE_PATH") };
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (arg.len > 2 and std.mem.startsWith(u8, arg, "--")) {
            const eq = std.mem.indexOfScalar(u8, arg, '=');
            const name = arg[0 .. eq orelse arg.len];
            if (std.mem.eql(u8, name, "--once") and mode == .serve) {
                out.once = true;
                continue;
            }
            if (std.mem.eql(u8, name, "--yes") and mode == .setup) {
                out.yes = true;
                continue;
            }
            if (std.mem.eql(u8, name, "--open") and mode == .serve and eq == null) {
                out.open = true;
                continue;
            }
            if (std.mem.eql(u8, name, "--no-open") and mode == .serve and eq == null) {
                out.no_open = true;
                continue;
            }
            if (std.mem.eql(u8, name, "--once") or std.mem.eql(u8, name, "--yes") or std.mem.eql(u8, name, "--open") or std.mem.eql(u8, name, "--no-open")) return error.Unknown;
            const value = if (eq) |e| arg[e + 1 ..] else blk: {
                i += 1;
                if (i == args.len) return error.MissingValue;
                break :blk args[i];
            };
            if (std.mem.eql(u8, name, "--sandbox")) {
                out.kind = std.meta.stringToEnum(sandbox.Kind, value) orelse return error.BadSandbox;
            } else if (std.mem.eql(u8, name, "--image")) {
                const at = std.mem.indexOfScalar(u8, value, '=') orelse return error.BadImage;
                const p = value[0..at];
                if (!knownPlatform(p) or at + 1 == value.len) return error.BadImage;
                try images.append(gpa, .{ .platform = p, .image = value[at + 1 ..] });
            } else if (std.mem.eql(u8, name, "--build") and mode == .setup) {
                // HV-189: a Dockerfile the runner's owner names on this machine, never a repository's
                const at = std.mem.indexOfScalar(u8, value, '=') orelse return error.BadBuild;
                const p = value[0..at];
                if (setup.ociArch(p) == null or at + 1 == value.len) return error.BadBuild;
                try builds.append(gpa, .{ .platform = p, .dockerfile = value[at + 1 ..] });
            } else if (std.mem.eql(u8, name, "--platform")) {
                if (!knownPlatform(value)) return error.BadPlatform;
                try platforms.append(gpa, value);
            } else if (std.mem.eql(u8, name, "--kernel")) {
                out.kernel = value;
            } else if (std.mem.eql(u8, name, "--rootfs")) {
                out.rootfs = value;
            } else if (std.mem.eql(u8, name, "--dir")) {
                out.dir = value;
            } else if (std.mem.eql(u8, name, "--deps") and mode == .serve) {
                var it = std.mem.splitScalar(u8, value, ',');
                while (it.next()) |raw| {
                    const kind = std.mem.trim(u8, raw, " ");
                    const known = for (ci.dep_kinds) |k| {
                        if (std.mem.eql(u8, k, kind)) break k;
                    } else return error.BadDeps;
                    const twice = for (dep_list.items) |d| {
                        if (std.mem.eql(u8, d, known)) break true;
                    } else false;
                    if (!twice) try dep_list.append(gpa, known);
                }
            } else if (std.mem.eql(u8, name, "--cpus")) {
                out.cpus = std.fmt.parseInt(u8, value, 10) catch return error.BadNumber;
                if (out.cpus == 0 or out.cpus > 64) return error.BadNumber;
            } else if (std.mem.eql(u8, name, "--memory")) {
                out.memory_mib = std.fmt.parseInt(u32, value, 10) catch return error.BadNumber;
                if (out.memory_mib < 256 or out.memory_mib > 1 << 20) return error.BadNumber;
            } else if (std.mem.eql(u8, name, "--disk")) {
                out.disk_mib = std.fmt.parseInt(u32, value, 10) catch return error.BadNumber;
                if (out.disk_mib < 64 or out.disk_mib > 1 << 20) return error.BadNumber;
            } else if (std.mem.eql(u8, name, "--every")) {
                out.every_s = std.fmt.parseInt(u32, value, 10) catch return error.BadNumber;
                if (out.every_s < 5 or out.every_s > 86400) return error.BadNumber;
            } else if (mode == .serve and std.mem.startsWith(u8, name, "--open-")) {
                open_used = true;
                if (std.mem.eql(u8, name, "--open-repos")) {
                    out.limits.repos = std.fmt.parseInt(u32, value, 10) catch return error.BadOpenNumber;
                } else if (std.mem.eql(u8, name, "--open-minutes")) {
                    out.limits.minutes = std.fmt.parseInt(u32, value, 10) catch return error.BadOpenNumber;
                } else if (std.mem.eql(u8, name, "--open-max-timeout")) {
                    out.limits.timeout = std.fmt.parseInt(u32, value, 10) catch return error.BadOpenNumber;
                } else if (std.mem.eql(u8, name, "--open-favor")) {
                    try favor.append(gpa, mcp.parseWhere(value) catch return error.BadHive);
                } else if (std.mem.eql(u8, name, "--open-skip")) {
                    try skip.append(gpa, mcp.parseWhere(value) catch return error.BadHive);
                } else return error.Unknown;
                if (!out.limits.valid()) return error.BadOpenNumber;
            } else return error.Unknown;
        } else {
            if (mode == .setup) return error.SetupHive;
            try hives.append(gpa, mcp.parseWhere(arg) catch return error.BadHive);
        }
    }
    out.hives = hives.items;
    out.images = images.items;
    out.builds = builds.items;
    for (builds.items, 0..) |b, n| {
        for (builds.items[0..n]) |o| if (std.mem.eql(u8, o.platform, b.platform)) return error.PlatformTwice;
        for (images.items) |im| if (std.mem.eql(u8, im.platform, b.platform)) return error.PlatformTwice;
    }
    out.platforms = platforms.items;
    out.favor = favor.items;
    out.skip = skip.items;
    out.deps = dep_list.items;
    if (mode == .setup) return out;
    if (out.open and out.no_open) return error.OpenBoth;
    if (open_used and !out.open) return error.NeedsOpen;
    // an open runner may serve only what it finds; --no-open alone leaves its boards and stops
    if (hives.items.len == 0 and !out.open and !out.no_open) return error.NoHive;
    if (out.no_open and hives.items.len == 0) return out; // it only leaves: no sandbox needed
    switch (out.kind) {
        .container => if (out.images.len == 0) return error.NeedsImage,
        // HV-127: the kernel and root file system setup keeps, unless given
        .firecracker => {},
        .fake => if (out.platforms.len == 0) return error.BadPlatform,
    }
    if (out.deps.len > 0 and out.kind == .firecracker) return error.DepsSandbox;
    return out;
}

/// The backend `opts` describe; a Firecracker one's kernel and root file
/// system as setup's checks found them (`vm`).
pub fn backendOf(gpa: Allocator, opts: Serve, vm: struct { kernel: ?[]const u8 = null, rootfs: ?[]const u8 = null, firecracker: ?[]const u8 = null }) !sandbox.Backend {
    return switch (opts.kind) {
        .container => blk: {
            var names: std.ArrayList([]const u8) = .empty;
            for (opts.images) |im| try names.append(gpa, im.platform);
            break :blk .{ .container = .{ .images = opts.images, .platform_names = names.items } };
        },
        .firecracker => .{ .firecracker = .{
            .platform = if (builtin.cpu.arch == .aarch64) "linux-arm64" else "linux-x86_64",
            .kernel = vm.kernel orelse opts.kernel.?,
            .rootfs = vm.rootfs orelse opts.rootfs.?,
            .exe = vm.firecracker orelse "firecracker",
        } },
        .fake => .{ .fake = if (opts.fake_path) |p| .{ .platform_names = opts.platforms, .path = p } else .{ .platform_names = opts.platforms } },
    };
}

// ---- planning (pure) -----------------------------------------------------------------------

pub const Planned = struct { job: ci.Job, platform: []const u8 };

/// "<commit> <job> <platform>": what makes a run (runs.zig).
/// A job's name on this machine: its folder and its sandbox's (a container's
/// name is at most 63 characters, so a long job name is cut; the random
/// part keeps it unique).
pub fn jobName(gpa: Allocator, commit: []const u8, job: []const u8, platform: []const u8, rnd: [4]u8) ![]u8 {
    return std.fmt.allocPrint(gpa, "hive-job-{s}-{s}-{s}-{x}", .{ commit[0..7], job[0..@min(job.len, 22)], platform, &rnd });
}

pub fn runKey(gpa: Allocator, commit: []const u8, job: []const u8, platform: []const u8) ![]u8 {
    return std.fmt.allocPrint(gpa, "{s} {s} {s}", .{ commit, job, platform });
}

/// HV-184: whether this runner fetches every kind of dependency `job` names.
pub fn depsServed(job: ci.Job, served: []const []const u8) bool {
    for (job.deps) |d| {
        const ok = for (served) |s| {
            if (std.mem.eql(u8, s, d)) break true;
        } else false;
        if (!ok) return false;
    }
    return true;
}

/// The runs of `commit` to do: each job on each of its platforms this
/// runner serves, whose `deps:` it fetches (HV-184), minus those `done` has
/// (keys from `runKey`).
pub fn plan(gpa: Allocator, file: ci.File, commit: []const u8, served: []const []const u8, deps_served: []const []const u8, done: *const std.StringHashMapUnmanaged(void)) ![]Planned {
    var out: std.ArrayList(Planned) = .empty;
    if (!file.valid()) return out.items;
    for (file.jobs) |job| if (depsServed(job, deps_served)) for (job.platforms) |p| {
        const ok = for (served) |s| {
            if (std.mem.eql(u8, s, p)) break true;
        } else false;
        if (!ok) continue;
        if (done.contains(try runKey(gpa, commit, job.name, p))) continue;
        try out.append(gpa, .{ .job = job, .platform = p });
    };
    return out.items;
}

pub const Gate = enum { run, wait };

/// A pull request's commit runs at once when its author is a maintainer,
/// else once a maintainer approved that very commit (views keeps only
/// maintainers' approvals).
pub fn gate(author_is_maintainer: bool, approvals: []const views.Approval, commit: []const u8) Gate {
    if (author_is_maintainer) return .run;
    for (approvals) |a| if (std.mem.eql(u8, a.commit, commit)) return .run;
    return .wait;
}

/// A line's `ext`: canonical base64 of {"att", "cpus", "note", "ref"|"pr"}
/// (runs.zig); `cpus` is the VM's (HV-130: the minutes a run is worth), 0
/// for none; `att` (HV-190) the run's attestation chunk (attest.zig), null
/// for none. HV-196: always at most `runs.max_ext`, and it always ends: over
/// it, the note goes first, then the longer of ref and pr, then the other,
/// then `att`; `cpus` (what minutes need) is kept to the last, and "" (no
/// ext) closes the list. `att` and `cpus` always fit together (about 90 of
/// the 384 bytes), so in practice only a ref or pr gives way to them.
pub fn extOf(gpa: Allocator, ref: []const u8, pull: []const u8, note: []const u8, cpus: u8, att: ?[32]u8) ![]const u8 {
    const ref_first = ref.len >= pull.len; // the longer one goes first
    const tries = [_]struct { ref: []const u8, pull: []const u8, note: []const u8, att: ?[32]u8 }{
        .{ .ref = ref, .pull = pull, .note = note, .att = att },
        .{ .ref = ref, .pull = pull, .note = "", .att = att },
        if (ref_first) .{ .ref = "", .pull = pull, .note = "", .att = att } else .{ .ref = ref, .pull = "", .note = "", .att = att },
        .{ .ref = "", .pull = "", .note = "", .att = att },
        .{ .ref = "", .pull = "", .note = "", .att = null },
    };
    for (tries) |t| if (try encodeExt(gpa, t.ref, t.pull, t.note, cpus, t.att)) |e| return e;
    return "";
}

/// One try of `extOf`: the base64, "" for an empty object, null when over `runs.max_ext`.
fn encodeExt(gpa: Allocator, ref: []const u8, pull: []const u8, note: []const u8, cpus: u8, att: ?[32]u8) !?[]const u8 {
    var j: Io.Writer.Allocating = .init(gpa);
    var s: std.json.Stringify = .{ .writer = &j.writer };
    try s.beginObject();
    if (att) |id| {
        const hex = std.fmt.bytesToHex(id, .lower);
        try s.objectField("att");
        try s.write(@as([]const u8, &hex));
    }
    if (cpus > 0) {
        try s.objectField("cpus");
        try s.write(cpus);
    }
    if (note.len > 0) {
        try s.objectField("note");
        try s.write(clip(note, 160));
    }
    if (pull.len > 0) {
        try s.objectField("pr");
        try s.write(pull);
    }
    if (ref.len > 0) {
        try s.objectField("ref");
        try s.write(ref);
    }
    try s.endObject();
    const json = j.written();
    if (json.len <= 2) return "";
    const size = std.base64.standard.Encoder.calcSize(json.len);
    if (size > runs.max_ext) return null;
    const b64 = try gpa.alloc(u8, size);
    _ = std.base64.standard.Encoder.encode(b64, json);
    return b64;
}

/// At most `n` bytes of `s`, cut on a UTF-8 boundary.
fn clip(s: []const u8, n: usize) []const u8 {
    if (s.len <= n) return s;
    var end = n;
    while (end > 0 and (s[end] & 0xC0) == 0x80) end -= 1;
    return s[0..end];
}

/// The seq of a new line: Unix milliseconds, rising past `last`.
pub fn nextSeq(last: *u64, now_ms: u64) u64 {
    const s = @max(now_ms, last.* + 1);
    last.* = s;
    return s;
}

/// The log as kept: a header, a note of what was cut, the output's tail,
/// the result; at most runs.max_log bytes in all (the output gives way).
pub fn logText(gpa: Allocator, header: []const u8, o: sandbox.Outcome, footer: []const u8) ![]u8 {
    const room = runs.max_log -| (header.len + footer.len + 128);
    const out = if (o.output.len > room) o.output[o.output.len - room ..] else o.output;
    const cut = o.cut + (o.output.len - out.len);
    var text: std.ArrayList(u8) = .empty;
    try text.appendSlice(gpa, header);
    if (cut > 0) try text.print(gpa, "… {d} bytes of output before this were cut: a log keeps its last {d} KiB …\n", .{ cut, runs.max_log / 1024 });
    try text.appendSlice(gpa, out);
    if (out.len > 0 and out[out.len - 1] != '\n') try text.append(gpa, '\n');
    try text.appendSlice(gpa, footer);
    return text.items;
}

// ---- serving -------------------------------------------------------------------------------

const Repo = struct {
    where: views.Where,
    url: []const u8,
    label: []const u8,
    /// The runner's clone of it.
    clone: []const u8,
    /// This runner's ci contract's params.
    params: []const u8 = "",
    exists: bool = false,
    /// Runs posted as done ("commit job platform").
    done: std.StringHashMapUnmanaged(void) = .empty,
    /// Commits handled this session.
    handled: std.StringHashMapUnmanaged(void) = .empty,
    /// Things said once (not trusted, waiting for approval of a tip).
    said: std.StringHashMapUnmanaged(void) = .empty,
    /// HV-130 step 7: found on CI wanted, served because its `open:` says so (not listed).
    open: bool = false,
    /// open: no longer served (`open:` gone, its post gone); left out from the next round
    dropped: bool = false,
    /// The platforms this round may run: the sandbox's, or (open) those its `open:` names too.
    platforms: []const []const u8 = &.{},
    /// open: what the default branch's file says, as last read
    listed: []const Key = &.{},
    open_file: ?ci.Open = null,
    maintainers: []const Key = &.{},
    /// open: what every runner on its board (and the listed ones) said, read every `others_every` s
    others: []const open.Said = &.{},
    others_at: u64 = 0,
    others_arena: ?*std.heap.ArenaAllocator = null,
    /// "<owner base58>/<name>", as cards and the exchange name it
    name: []const u8 = "",

    fn hiveParams(r: *const Repo, a: Allocator) ![]const u8 {
        return std.mem.concat(a, u8, &.{ &r.where.owner, r.where.name });
    }
};

/// What another runner's results are read again after, for an open repository.
const others_every = 600;

const Ctx = struct {
    gpa: Allocator,
    io: Io,
    env: *std.process.Environ.Map,
    node: mcp.Runner,
    kp: Ed25519.KeyPair,
    key: Key,
    backend: sandbox.Backend,
    opts: Serve,
    dir: []const u8,
    git: pr.Git,
    /// HV-143: job copies' git environment (jobGitEnv).
    job_env: std.process.Environ.Map,
    last_seq: u64 = 0,
    ci_code: [32]u8,
    /// counts, for --once's summary and the tests
    posted: usize = 0,
    /// HV-130 step 7: open serving's state
    o: OpenState = .{},
    profile_code: [32]u8 = @splat(0),
    meadow_owner: ?Key = null,

    fn once(c: *Ctx, r: *Repo, what: []const u8) !bool {
        if (r.said.contains(what)) return false;
        try r.said.put(c.gpa, try c.gpa.dupe(u8, what), {});
        return true;
    }
};

fn nowMs(io: Io) u64 {
    const ns = Io.Timestamp.now(io, .real).nanoseconds;
    return @intCast(@max(0, @divFloor(ns, std.time.ns_per_ms)));
}

fn nowS(io: Io) u64 {
    return nowMs(io) / 1000;
}

fn serve(gpa: Allocator, io: Io, env: *std.process.Environ.Map, opts: Serve) !void {
    const path = try keyPath(gpa, env);
    const kp = try loadKey(gpa, io, path) orelse fatal("this machine has no runner key yet: hive-runner init makes one (and prints the line for .hive/ci)", .{});
    const dir = try runnerDir(gpa, env, opts);
    // HV-130 step 7: --no-open alone leaves its boards and says on its card it's not open: no sandbox needed
    if (opts.no_open and opts.hives.len == 0) {
        try Io.Dir.cwd().createDirPath(io, dir);
        var c: Ctx = .{
            .gpa = gpa,
            .io = io,
            .env = env,
            .node = try mcp.Runner.init(gpa, io, env),
            .kp = kp,
            .key = kp.public_key.toBytes(),
            .backend = .{ .fake = .{ .platform_names = &.{} } },
            .opts = opts,
            .dir = dir,
            .git = .{ .gpa = gpa, .io = io, .env = try pr.childEnv(gpa, io, env) },
            .job_env = .init(gpa),
            .ci_code = freenet.types.codeHash(ci_code.get()),
        };
        defer c.node.deinit();
        c.o.path = try std.fs.path.join(gpa, &.{ dir, "open.json" });
        c.o.kept = loadKept(gpa, io, c.o.path);
        leaveAll(&c);
        if (loadStored(gpa, io, try cardPath(gpa, path)) catch null) |had| refreshCard(&c, path, had.card.platforms, had.card.served);
        say("done: {d} line{s} posted", .{ c.posted, if (c.posted == 1) "" else "s" });
        return;
    }
    // HV-127: setup's checks first, doing nothing: quiet when they pass
    var sys: setup.System = .{ .io = io, .gpa = gpa };
    const report = try setup.check(gpa, sys.host(env), setupOptions(gpa, opts, dir, false));
    const said = try setup.format(gpa, report, true);
    if (!report.ready()) fatal("the {t} sandbox can't run jobs here yet:\n{s}hive-runner setup checks it all and offers what it can do", .{ opts.kind, said });
    if (said.len > 0) std.debug.print("hive-runner: serving, but:\n{s}", .{said});
    const backend = try backendOf(gpa, opts, .{ .kernel = report.kernel, .rootfs = report.rootfs, .firecracker = report.firecracker });

    try Io.Dir.cwd().createDirPath(io, dir);
    const abs_dir = try Io.Dir.cwd().realPathFileAlloc(io, dir, gpa);

    var c: Ctx = .{
        .gpa = gpa,
        .io = io,
        .env = env,
        .node = try mcp.Runner.init(gpa, io, env),
        .kp = kp,
        .key = kp.public_key.toBytes(),
        .backend = backend,
        .opts = opts,
        .dir = abs_dir,
        .git = .{ .gpa = gpa, .io = io, .env = try pr.childEnv(gpa, io, env) },
        .job_env = .init(gpa),
        .ci_code = freenet.types.codeHash(ci_code.get()),
        .profile_code = freenet.types.codeHash(profile_code.get()),
        .meadow_owner = parseKeyText(std.mem.trim(u8, options.meadow_owner, " ")),
    };
    defer c.node.deinit();
    try c.git.env.put("GIT_TERMINAL_PROMPT", "0");
    c.job_env = try jobGitEnv(gpa, &c.git.env);
    c.o.path = try std.fs.path.join(gpa, &.{ abs_dir, "open.json" });
    c.o.kept = loadKept(gpa, io, c.o.path);

    var b58: [64]u8 = undefined;
    var repos: std.ArrayList(Repo) = .empty;
    for (opts.hives) |w| try repos.append(gpa, try repoOf(gpa, abs_dir, w, false));
    if (opts.no_open) leaveAll(&c);
    // an open runner serves again the open repositories whose boards it's on (open.json), within its limit
    if (opts.open) for (c.o.kept.boards) |b| {
        if (b.platforms.len == 0 or b.hive.len < 66) continue;
        const hive = try gpa.alloc(u8, b.hive.len / 2);
        _ = std.fmt.hexToBytes(hive, b.hive) catch continue;
        const w = whereOf(hive);
        const listed = for (opts.hives) |x| {
            if (std.mem.eql(u8, &x.owner, &w.owner) and std.mem.eql(u8, x.name, w.name)) break true;
        } else false;
        var open_now: usize = 0;
        for (repos.items) |r| if (r.open) {
            open_now += 1;
        };
        if (listed) continue;
        if (open_now >= opts.limits.repos) { // --open-repos went down: its boards past the limit are left
            leaveBoard(&c, gpa, b.hive, try std.fmt.allocPrint(gpa, "{s}…/{s}", .{ b.hive[0..6], w.name })) catch {};
            continue;
        }
        try repos.append(gpa, try repoOf(gpa, abs_dir, w, true));
    };
    var served = try servedNames(gpa, repos.items);
    refreshCard(&c, path, backend.platforms(), served);
    say("key {s}; {t} sandbox for {s}; node {s}; {d} repositor{s}{s}{s}{s}", .{ freenet.types.encodeBase58(&b58, &c.key), opts.kind, try std.mem.join(gpa, ", ", backend.platforms()), c.node.node(), repos.items.len, if (repos.items.len == 1) "y" else "ies", if (opts.open) "; open to others' (CI wanted)" else "", if (opts.deps.len > 0) "; fetches deps: " else "", try std.mem.join(gpa, " ", opts.deps) });
    if (opts.open) {
        if (c.meadow_owner == null) warn("this build doesn't know the public meadow's owner: CI wanted can't be read", .{});
        const had = loadStored(gpa, io, try cardPath(gpa, path)) catch null;
        if (had == null) say("this runner has no card: hive-runner profile --owner <your Hive key> writes one, so its open runs can earn minutes for you", .{});
        say("open: up to {d} repositor{s} at a time, {d} vCPU-minutes a day, jobs of {d} minutes at most", .{ opts.limits.repos, if (opts.limits.repos == 1) "y" else "ies", opts.limits.minutes, opts.limits.timeout });
    }
    if (opts.no_open and repos.items.len == 0) {
        say("done: {d} line{s} posted", .{ c.posted, if (c.posted == 1) "" else "s" });
        return;
    }

    while (true) {
        if (opts.open) try openRound(&c, &repos, abs_dir);
        for (repos.items) |*r| {
            if (r.dropped) continue;
            var arena: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
            defer arena.deinit();
            pollRepo(&c, r, arena.allocator()) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => warn("{s}: {t}", .{ r.label, err }),
            };
        }
        // HV-130 step 9: each person's balance, once a day, from the open repositories' results read
        // this round (computed before any was read, it was empty and kept a day: no order at all)
        if (opts.open and (c.o.balances_at == 0 or c.o.balances_at + open.day <= nowS(c.io)) and othersRead(repos.items))
            computeBalances(&c, repos.items) catch |err| warn("couldn't work out the minutes balances: {t}", .{err});
        // the open repositories it stopped serving go; its card says what it serves now
        var i: usize = repos.items.len;
        while (i > 0) {
            i -= 1;
            if (repos.items[i].dropped) _ = repos.orderedRemove(i);
        }
        const now_served = try servedNames(gpa, repos.items);
        if (!sameNames(now_served, served)) {
            refreshCard(&c, path, backend.platforms(), now_served);
            served = now_served;
        }
        if (opts.once) break;
        io.sleep(.fromSeconds(opts.every_s), .awake) catch {};
    }
    say("done: {d} line{s} posted", .{ c.posted, if (c.posted == 1) "" else "s" });
}

fn repoOf(gpa: Allocator, abs_dir: []const u8, w: views.Where, is_open: bool) !Repo {
    var b58: [64]u8 = undefined;
    const owner = freenet.types.encodeBase58(&b58, &w.owner);
    const owner_hex = std.fmt.bytesToHex(w.owner, .lower);
    return .{
        .where = .{ .owner = w.owner, .name = try gpa.dupe(u8, w.name) },
        .url = try std.fmt.allocPrint(gpa, "hive://{s}/{s}", .{ owner, w.name }),
        .label = try std.fmt.allocPrint(gpa, "{s}…/{s}", .{ owner[0..@min(6, owner.len)], w.name }),
        .clone = try std.fs.path.join(gpa, &.{ abs_dir, "repos", &owner_hex, w.name }),
        .open = is_open,
        .name = try card.servedName(gpa, owner, w.name),
    };
}

/// The card's `served`: the listed repositories, then the open ones.
fn servedNames(gpa: Allocator, repos: []const Repo) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    for (repos) |r| if (!r.open and !r.dropped) try out.append(gpa, r.name);
    for (repos) |r| if (r.open and !r.dropped) try out.append(gpa, r.name);
    return out.items;
}

fn sameNames(a: []const []const u8, b: []const []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |x, y| if (!std.mem.eql(u8, x, y)) return false;
    return true;
}

/// `--dir`, else the cache folder's `runner/`.
fn runnerDir(gpa: Allocator, env: *const std.process.Environ.Map, opts: Serve) ![]const u8 {
    return opts.dir orelse blk: {
        const root = (try cache.root(gpa, env)) orelse fatal("no home folder for the runner's files: give --dir <folder>", .{});
        break :blk try std.fs.path.join(gpa, &.{ root, "runner" });
    };
}

fn setupOptions(gpa: Allocator, opts: Serve, dir: []const u8, act: bool) setup.Options {
    return .{
        .kind = opts.kind,
        .images = opts.images,
        .builds = opts.builds,
        .kernel = opts.kernel,
        .rootfs = opts.rootfs,
        .vm_dir = std.fs.path.join(gpa, &.{ dir, "firecracker" }) catch null,
        .act = act,
    };
}

/// `hive-runner setup`: every check, what's missing with its fix, offers;
/// exit 0 only when serve would run.
fn setupCommand(gpa: Allocator, io: Io, env: *std.process.Environ.Map, opts: Serve) !void {
    const dir = try runnerDir(gpa, env, opts);
    var sys: setup.System = .{ .io = io, .gpa = gpa, .yes = opts.yes };
    std.debug.print("hive-runner setup: the {t} sandbox ({s})\n", .{ opts.kind, switch (opts.kind) {
        .container => "Apple's container: a Linux VM per job",
        .firecracker => "Firecracker: a microVM per job",
        .fake => "Hive's tests only",
    } });
    const report = try setup.check(gpa, sys.host(env), setupOptions(gpa, opts, dir, true));
    std.debug.print("{s}", .{try setup.format(gpa, report, false)});
    const key = try keyPath(gpa, env);
    const has_key = (loadKey(gpa, io, key) catch null) != null;
    if (!report.ready()) {
        std.debug.print("Not ready: fix the FIX lines above (in order) and run hive-runner setup again.\n", .{});
        std.process.exit(1);
    }
    // HV-189: init prints the serve line with what setup used
    const remembered = try rememberText(gpa, opts.kind, report.images);
    Io.Dir.cwd().createDirPath(io, dir) catch {};
    const path = try std.fs.path.join(gpa, &.{ dir, "setup.txt" });
    Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = remembered }) catch {};
    std.debug.print("Ready: {s}{s}\n", .{ try serveLine(gpa, null, opts.kind, report.images), if (has_key) "" else "\n(next: hive-runner init makes the runner's key and prints the job file)" });
}

/// HV-189: what setup used, for init's serve line: `sandbox <kind>`, then
/// `image <platform>=<image>` a line.
pub fn rememberText(gpa: Allocator, kind: sandbox.Kind, images: []const sandbox.Image) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.print(gpa, "sandbox {t}\n", .{kind});
    for (images) |im| try out.print(gpa, "image {s}={s}\n", .{ im.platform, im.image });
    return out.items;
}

pub const Remembered = struct { kind: ?sandbox.Kind = null, images: []const sandbox.Image = &.{} };

pub fn parseRemembered(gpa: Allocator, text: []const u8) !Remembered {
    var out: Remembered = .{};
    var images: std.ArrayList(sandbox.Image) = .empty;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \r");
        if (std.mem.startsWith(u8, line, "sandbox ")) {
            out.kind = std.meta.stringToEnum(sandbox.Kind, line["sandbox ".len..]);
        } else if (std.mem.startsWith(u8, line, "image ")) {
            const v = line["image ".len..];
            const at = std.mem.indexOfScalar(u8, v, '=') orelse continue;
            if (!knownPlatform(v[0..at]) or at + 1 == v.len) continue;
            try images.append(gpa, .{ .platform = v[0..at], .image = v[at + 1 ..] });
        }
    }
    out.images = images.items;
    return out;
}

/// `hive-runner serve hive://<owner>/<name> --sandbox … --image …`: the
/// owner's key when known, the repository's name always to fill in.
pub fn serveLine(gpa: Allocator, owner: ?[]const u8, kind: sandbox.Kind, images: []const sandbox.Image) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.print(gpa, "hive-runner serve hive://{s}/<name> --sandbox {t}", .{ owner orelse "<owner>", kind });
    // Firecracker serves the root file system setup built, not an image
    if (kind != .firecracker) for (images) |im| try out.print(gpa, " --image {s}={s}", .{ im.platform, im.image });
    return out.items;
}

/// HV-189: the first `.hive/ci` init prints: this runner's key with its
/// label, a `test` job for `platform` with a run line to change.
pub fn firstJobFile(gpa: Allocator, key: []const u8, label: []const u8, platform: []const u8) ![]const u8 {
    return std.fmt.allocPrint(gpa,
        \\runners:
        \\  {s}  # {s}
        \\
        \\job test
        \\  platforms: {s}
        \\  run: make test
        \\
    , .{ key, label, platform });
}

fn exists(io: Io, path: []const u8) bool {
    Io.Dir.cwd().access(io, path, .{}) catch return false;
    return true;
}

/// git in `dir` (a path), its output; null on an error exit (stderr kept in `why`).
/// HV-191 step 4: in a repository that uses a merge policy (a `hive/next/*` slot is its mark),
/// each branch is what the git helper's fetch took: a guarded one at its accepted tip, one the
/// owner's override deleted gone (the clone's origin/<branch>). Candidates (`hive/next/*`) stay
/// as the contract has them: they're run as any branch tip, which is how their evidence comes.
fn followAccepted(c: *Ctx, a: Allocator, clone: []const u8, repo: helper.mcp.Runner.Repo) !helper.mcp.Runner.Repo {
    const next = helper.guard.accepted.next_prefix;
    const marked = for (repo.branches) |b| {
        if (std.mem.startsWith(u8, b.name, next)) break true;
    } else false;
    if (!marked) return repo;
    var out = repo;
    var branches: std.ArrayList(helper.mcp.Runner.Branch) = .empty;
    for (repo.branches) |b| {
        if (std.mem.startsWith(u8, b.name, next)) {
            try branches.append(a, b);
            continue;
        }
        const tracking = try std.fmt.allocPrint(a, "refs/remotes/origin/{s}", .{b.name["refs/heads/".len..]});
        const tip = std.mem.trim(u8, try gitIn(c, a, clone, &.{ "rev-parse", "--verify", "--quiet", tracking }, null) orelse continue, " \r\n");
        try branches.append(a, .{ .name = b.name, .target = try a.dupe(u8, tip) });
    }
    out.branches = branches.items;
    out.default_branch = null;
    if (repo.default_branch) |d| for (branches.items) |b| if (std.mem.eql(u8, b.name, d.name)) {
        out.default_branch = b;
    };
    return out;
}

fn gitIn(c: *Ctx, a: Allocator, dir: []const u8, args: []const []const u8, why: ?*[]const u8) !?[]const u8 {
    const argv = try std.mem.concat(a, []const u8, &.{ &.{ "git", "-C", dir }, args });
    return gitRun(c, a, argv, &c.git.env, why);
}

fn gitRun(c: *Ctx, a: Allocator, argv: []const []const u8, env: *const std.process.Environ.Map, why: ?*[]const u8) !?[]const u8 {
    const r = try programs.run(a, c.io, .{ .argv = argv, .environ_map = env });
    if (r.term.success()) return r.stdout;
    if (why) |w| w.* = std.mem.trim(u8, r.stderr, " \r\n");
    return null;
}

/// HV-143: what every git command that copies a job's commit runs with: none
/// of this machine's git configuration (system, global, or GIT_* in the
/// environment), so nothing the repository names runs on the host: no
/// filter (`* filter=lfs` with a `.lfsconfig` pointing anywhere), no hook, no
/// fsmonitor, no fetch past the runner's own clone. The runner's clone and
/// fetches keep the user's configuration (the git helper reads `hive.node`
/// there); they don't check anything out.
pub fn jobGitEnv(gpa: Allocator, base: *const std.process.Environ.Map) !std.process.Environ.Map {
    var e: std.process.Environ.Map = .init(gpa);
    var it = base.iterator();
    while (it.next()) |kv| if (!std.mem.startsWith(u8, kv.key_ptr.*, "GIT_")) try e.put(kv.key_ptr.*, kv.value_ptr.*);
    try e.put("GIT_CONFIG_NOSYSTEM", "1");
    try e.put("GIT_CONFIG_GLOBAL", "/dev/null");
    try e.put("GIT_ATTR_NOSYSTEM", "1");
    try e.put("GIT_LFS_SKIP_SMUDGE", "1");
    try e.put("GIT_TERMINAL_PROMPT", "0");
    return e;
}

/// The `-c` settings job copies run with, before the command (see jobGitEnv).
pub const job_git_config = [_][]const u8{
    "-c", "core.hooksPath=/dev/null",
    "-c", "core.fsmonitor=false",
    "-c", "protocol.allow=never",
    "-c", "protocol.file.allow=always", // the runner's clone, a local path
    "-c", "submodule.recurse=false",
};

/// git in `dir` for a job's copy: jobGitEnv's environment and job_git_config.
fn jobGit(c: *Ctx, a: Allocator, dir: []const u8, args: []const []const u8, why: ?*[]const u8) !?[]const u8 {
    const argv = try std.mem.concat(a, []const u8, &.{ &.{ "git", "-C", dir }, &job_git_config, args });
    return gitRun(c, a, argv, &c.job_env, why);
}

/// HV-143: the disk a job may need: its job disk and 2 GiB to spare.
pub const spare_mib: u64 = 2048;

/// Free space where `dir` is, in MiB (`df -Pk`, on macOS and Linux); null when unknown.
fn freeMib(c: *Ctx, a: Allocator, dir: []const u8) ?u64 {
    const r = programs.run(a, c.io, .{ .argv = &.{ "df", "-Pk", dir } }) catch return null;
    if (!r.term.success()) return null;
    return parseDfFree(r.stdout);
}

/// `df -Pk`'s available KiB (the second line's fourth field), in MiB.
pub fn parseDfFree(out: []const u8) ?u64 {
    var lines = std.mem.tokenizeScalar(u8, out, '\n');
    _ = lines.next() orelse return null;
    var fields = std.mem.tokenizeAny(u8, lines.next() orelse return null, " \t");
    var i: usize = 0;
    while (fields.next()) |f| : (i += 1) if (i == 3) return (std.fmt.parseInt(u64, f, 10) catch return null) / 1024;
    return null;
}

/// Removes a job's folder; a part the job made unwritable (`chmod 000`) is
/// made writable first. Says so when it can't.
fn removeJobDir(c: *Ctx, a: Allocator, dir: []const u8) void {
    const cwd = Io.Dir.cwd();
    cwd.deleteTree(c.io, dir) catch {
        _ = programs.run(a, c.io, .{ .argv = &.{ "chmod", "-R", "u+rwx", dir } }) catch {};
        cwd.deleteTree(c.io, dir) catch |err| warn("couldn't remove the job folder {s} ({t}): remove it by hand", .{ dir, err });
    };
}

fn pollRepo(c: *Ctx, r: *Repo, a: Allocator) !void {
    var repo = c.node.repo(a, r.where) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ToolFailed => {
            warn("{s}: {s}", .{ r.label, c.node.message });
            return;
        },
    };
    if (repo.archived or repo.moved) {
        if (try c.once(r, "archived")) say("{s} is {s}: nothing to run", .{ r.label, if (repo.moved) "moved" else "archived" });
        if (r.open) dropOpen(c, r, a, "it's archived or moved");
        return;
    }
    if (repo.default_branch == null) {
        if (try c.once(r, "empty")) say("{s} has no branches yet", .{r.label});
        return;
    }
    if (r.params.len == 0) r.params = try c.gpa.dupe(u8, try runs.params(a, repo.params, c.key));

    // the runner's clone: made once, fetched each round
    var why: []const u8 = "";
    if (!exists(c.io, try std.fs.path.join(a, &.{ r.clone, ".git" }))) {
        try Io.Dir.cwd().createDirPath(c.io, std.fs.path.dirname(r.clone).?);
        say("{s}: cloning…", .{r.label});
        if (try gitIn(c, a, c.dir, &.{ "clone", "--quiet", "--no-checkout", r.url, r.clone }, &why) == null) {
            warn("{s}: git clone failed: {s}", .{ r.label, why });
            return;
        }
    } else if (try gitIn(c, a, r.clone, &.{ "fetch", "--quiet", "--prune", "origin" }, &why) == null) {
        warn("{s}: git fetch failed: {s}", .{ r.label, why });
        return;
    }
    // HV-191 step 4: a repository with a merge policy: its branches as the git helper's fetch took them
    repo = try followAccepted(c, a, r.clone, repo);
    const default = repo.default_branch orelse return;

    // trust: the default branch's .hive/ci lists this runner
    const spec = try std.fmt.allocPrint(a, "{s}:{s}", .{ default.target, ci.path });
    const text = try gitIn(c, a, r.clone, &.{ "show", spec }, null) orelse {
        if (try c.once(r, try std.fmt.allocPrint(a, "no ci {s}", .{default.target}))) say("{s}: no {s} on {s}: nothing to run", .{ r.label, ci.path, default.name });
        return;
    };
    const file = try ci.parse(a, text);
    if (!file.valid()) {
        if (try c.once(r, try std.fmt.allocPrint(a, "bad ci {s}", .{default.target}))) {
            say("{s}: {s} on {s} has errors, so it runs nothing and trusts no runner:", .{ r.label, ci.path, default.name });
            for (file.problems) |p| std.debug.print("  line {d}: {s}\n", .{ p.line, p.message });
        }
        if (r.open) dropOpen(c, r, a, "its .hive/ci has errors");
        return;
    }
    r.platforms = c.backend.platforms();
    if (!file.trusts(c.key)) {
        if (!r.open) {
            if (try c.once(r, try std.fmt.allocPrint(a, "untrusted {s}", .{default.target}))) {
                var b58: [64]u8 = undefined;
                say("{s}: {s} on {s} doesn't list this runner, so it runs nothing there. A maintainer adds it:\n\nrunners:\n  {s}  # this runner\n", .{ r.label, ci.path, default.name, freenet.types.encodeBase58(&b58, &c.key) });
            }
            return;
        }
        // HV-130 step 7: an open repository runs here only as its `open:` says
        const o = file.open orelse {
            dropOpen(c, r, a, try std.fmt.allocPrint(a, "its {s} on {s} has no open: section", .{ ci.path, default.name }));
            return;
        };
        const ps = try open.openPlatforms(c.gpa, o.platforms, c.backend.platforms());
        if (ps.len == 0) {
            dropOpen(c, r, a, "its open: names none of this runner's platforms");
            return;
        }
        r.platforms = ps;
        // kept past this poll (computeBalances reads it after the round): its platforms out of the poll's arena
        if (r.open_file) |old| {
            for (old.platforms) |p| c.gpa.free(p);
            c.gpa.free(old.platforms);
            r.open_file = null;
        }
        var kept = o;
        const names = try c.gpa.alloc([]const u8, o.platforms.len);
        for (o.platforms, names) |p, *n| n.* = try c.gpa.dupe(u8, p);
        kept.platforms = names;
        r.open_file = kept;
        var listed: std.ArrayList(Key) = .empty;
        for (file.runners) |x| try listed.append(c.gpa, x.key);
        r.listed = listed.items;
        r.maintainers = try c.gpa.dupe(Key, repo.maintainers);
        try ensureBoard(c, r, a, false);
    }

    // what this runner already ran (its own contract)
    const mine = c.node.get(a, freenet.types.blake3(&.{ &c.ci_code, r.params })) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ToolFailed => null,
    };
    if (mine) |state| {
        r.exists = true;
        const recs = runs.parseState(a, state) catch &.{};
        for (recs) |rec| {
            c.last_seq = @max(c.last_seq, rec.run.seq);
            if (rec.run.status.done()) {
                const k = try runKey(a, rec.run.commit, rec.run.job, rec.run.platform);
                if (!r.done.contains(k)) try r.done.put(c.gpa, try c.gpa.dupe(u8, k), {});
            }
        }
    }

    // HV-130 step 7: an open repository's tips another open runner ran first (its result waits for a second)
    if (r.open) {
        readOthers(c, r);
        const w = try open.wanting(a, r.others, r.listed, c.key);
        if (w.count() > 0) for (repo.branches) |b| if (open.wantingCommit(&w, b.target)) try handle(c, r, a, b.target, b.name, "");
    }
    // branches: the default first, each commit once
    try handle(c, r, a, default.target, default.name, "");
    for (repo.branches) |b| if (!std.mem.eql(u8, b.name, default.name)) try handle(c, r, a, b.target, b.name, "");

    // open pull requests
    const pulls = c.node.openPulls(a, r.where) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ToolFailed => {
            warn("{s}: its pull requests don't read: {s}", .{ r.label, c.node.message });
            return;
        },
    };
    for (pulls) |p| try handlePull(c, r, a, repo, p);
}

fn handlePull(c: *Ctx, r: *Repo, a: Allocator, repo: mcp.Runner.Repo, p: mcp.Runner.OpenPull) !void {
    const hex = std.fmt.bytesToHex(p.id, .lower);
    const short = hex[0..7];
    if (p.unread) return;
    const maintainer = repo.maintainer(p.author);
    // the tip as the thread says (refs/for), else the branch's (fetched below)
    var expected: ?[]const u8 = p.pushed_tip;
    if (expected == null) if (p.from) |f| {
        var owner: Key = undefined;
        _ = std.fmt.hexToBytes(&owner, f.owner) catch return;
        if (std.mem.eql(u8, &owner, &r.where.owner) and std.mem.eql(u8, f.name, r.where.name)) {
            for (repo.branches) |b| if (std.mem.eql(u8, b.name, f.ref)) {
                expected = b.target;
            };
        } else if (c.node.repo(a, .{ .owner = owner, .name = f.name })) |fork| {
            for (fork.branches) |b| if (std.mem.eql(u8, b.name, f.ref)) {
                expected = b.target;
            };
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.ToolFailed => {},
        }
    };
    const tip0 = expected orelse return;
    if (r.handled.contains(tip0)) return;
    if (gate(maintainer, p.approvals, tip0) == .wait) {
        if (try c.once(r, try std.fmt.allocPrint(a, "wait {s} {s}", .{ short, tip0 }))) {
            var b58: [64]u8 = undefined;
            say("{s}: pull request #{s} by {s}… (not a maintainer) waits for a maintainer's approval of {s}", .{ r.label, short, freenet.types.encodeBase58(&b58, &p.author)[0..6], tip0[0..@min(7, tip0.len)] });
        }
        return;
    }
    // its commits, through `git hive pr` (a fork's branch or its refs/for pushes)
    var why: []const u8 = "";
    if (try gitIn(c, a, r.clone, &.{ "hive", "pr", &hex, "origin", "--force" }, &why) == null) {
        warn("{s}: couldn't fetch pull request #{s}: {s}", .{ r.label, short, why });
        return;
    }
    const tip = remote.trimLine(try gitIn(c, a, r.clone, &.{ "rev-parse", try std.fmt.allocPrint(a, "refs/heads/pr/{s}", .{short}) }, null) orelse return);
    if (!std.mem.eql(u8, tip, tip0) and gate(maintainer, p.approvals, tip) == .wait) return; // moved since: approved anew first
    try handle(c, r, a, tip, "", &hex);
}

/// Runs a commit's jobs this runner serves and hasn't run.
fn handle(c: *Ctx, r: *Repo, a: Allocator, commit: []const u8, ref: []const u8, pull: []const u8) !void {
    if (r.handled.contains(commit)) return;
    try r.handled.put(c.gpa, try c.gpa.dupe(u8, commit), {});
    if (!runs.validCommit(commit)) return;
    const text = try gitIn(c, a, r.clone, &.{ "show", try std.fmt.allocPrint(a, "{s}:{s}", .{ commit, ci.path }) }, null) orelse return;
    const file = try ci.parse(a, text);
    const where = if (pull.len > 0) try std.fmt.allocPrint(a, "pull request #{s}", .{pull[0..7]}) else ref;
    if (!file.valid()) {
        say("{s}: {s} at {s} ({s}) has errors: nothing runs", .{ r.label, ci.path, commit[0..7], where });
        for (file.problems) |p| std.debug.print("  line {d}: {s}\n", .{ p.line, p.message });
        return;
    }
    const platforms_served = if (r.platforms.len > 0) r.platforms else c.backend.platforms();
    // HV-184: a job whose deps this runner doesn't fetch isn't run here: said once a job
    for (file.jobs) |j| if (!depsServed(j, c.opts.deps)) for (j.platforms) |p| {
        const on = for (platforms_served) |s| {
            if (std.mem.eql(u8, s, p)) break true;
        } else false;
        if (!on) continue;
        if (try c.once(r, try std.fmt.allocPrint(a, "deps {s}", .{j.name}))) say("{s}: job {s} has deps: {s}, which this runner doesn't fetch (hive-runner serve --deps …): not run here", .{ r.label, j.name, try std.mem.join(a, " ", j.deps) });
        break;
    };
    var todo = try plan(a, file, commit, platforms_served, c.opts.deps, &r.done);
    if (r.open) {
        // HV-130 step 7: the owner's limits: a job's longest timeout, the day's vCPU-minutes
        var fits: std.ArrayList(Planned) = .empty;
        for (todo) |t| {
            if (t.job.timeout > c.opts.limits.timeout) {
                if (try c.once(r, try std.fmt.allocPrint(a, "long {s}", .{t.job.name}))) say("{s}: job {s} may take {d} minutes, more than this runner's --open-max-timeout {d}: not run here", .{ r.label, t.job.name, t.job.timeout, c.opts.limits.timeout });
                continue;
            }
            try fits.append(a, t);
        }
        todo = fits.items;
        if (todo.len == 0) return;
        // nothing is posted as queued when not even the first job may start (HV-143)
        if (!open.mayStartJob(c.o.kept.spent, nowS(c.io), c.opts.limits.minutes, todo[0].job.timeout, c.opts.cpus)) {
            if (try c.once(r, try std.fmt.allocPrint(a, "minutes {d}", .{nowS(c.io) / open.day}))) say("{s}: today's {d} vCPU-minutes of open jobs are used: {s} at {s} waits", .{ r.label, c.opts.limits.minutes, if (pull.len > 0) "a pull request" else ref, commit[0..7] });
            _ = r.handled.remove(commit); // later, when there are minutes again
            return;
        }
    }
    if (todo.len == 0) return;
    say("{s}: {s} at {s}: {d} run{s}", .{ r.label, where, commit[0..7], todo.len, if (todo.len == 1) "" else "s" });
    const ext = try extOf(a, ref, pull, "", c.opts.cpus, null);

    // queued, all at once
    var lines: std.ArrayList([]const u8) = .empty;
    for (todo) |t| try lines.append(a, try runs.sign(a, c.kp, r.params, .{ .commit = commit, .job = t.job.name, .platform = t.platform, .seq = nextSeq(&c.last_seq, nowMs(c.io)), .status = .queued, .ext = ext }));
    try post(c, r, a, lines.items);

    for (todo) |t| {
        // HV-143: each job checks the day's minutes (an open runner's) and the
        // room it needs before it starts; what can't start stays queued, and
        // the commit is looked at again next round
        if (r.open and !open.mayStartJob(c.o.kept.spent, nowS(c.io), c.opts.limits.minutes, t.job.timeout, c.opts.cpus)) {
            if (try c.once(r, try std.fmt.allocPrint(a, "minutes {d}", .{nowS(c.io) / open.day}))) say("{s}: today's {d} vCPU-minutes of open jobs are used: {s} at {s} waits", .{ r.label, c.opts.limits.minutes, if (pull.len > 0) "a pull request" else ref, commit[0..7] });
            _ = r.handled.remove(commit);
            break;
        }
        const need = @as(u64, c.opts.disk_mib) + spare_mib;
        if (freeMib(c, a, c.dir)) |free| if (free < need) {
            if (try c.once(r, try std.fmt.allocPrint(a, "room {d}", .{nowS(c.io) / 600}))) say("{s}: only {d} MiB free where the runner keeps its jobs ({s}); a job needs {d} (its disk and {d} to spare): {s} at {s} waits", .{ r.label, free, c.dir, need, spare_mib, if (pull.len > 0) "a pull request" else ref, commit[0..7] });
            _ = r.handled.remove(commit);
            break;
        };
        const spent = try runOne(c, r, a, commit, ref, pull, t);
        if (r.open) { // the day's minutes, kept across serves
            const now = nowS(c.io);
            var all = try open.prune(c.gpa, c.o.kept.spent, now);
            all = try std.mem.concat(c.gpa, open.Spent, &.{ all, &.{spent} });
            c.o.kept.spent = all;
            saveKept(c);
        }
    }
}

/// Runs one job on one platform and posts it; what it took (vCPU-seconds).
fn runOne(c: *Ctx, r: *Repo, a: Allocator, commit: []const u8, ref: []const u8, pull: []const u8, t: Planned) !open.Spent {
    const started = nowS(c.io);
    const base: runs.Run = .{ .commit = commit, .job = t.job.name, .platform = t.platform, .seq = 0, .status = .running, .started = started, .ext = try extOf(a, ref, pull, "", c.opts.cpus, null) };
    var running = base;
    running.seq = nextSeq(&c.last_seq, nowMs(c.io));
    try post(c, r, a, &.{try runs.sign(a, c.kp, r.params, running)});

    // the job's folder: a fresh copy of the commit (never the runner's clone) and job.sh
    var rnd: [4]u8 = undefined;
    c.io.random(&rnd);
    const name = try jobName(a, commit, t.job.name, t.platform, rnd);
    const job_dir = try std.fs.path.join(a, &.{ c.dir, "jobs", name });
    const src = try std.fs.path.join(a, &.{ job_dir, "src" });
    defer removeJobDir(c, a, job_dir);
    try Io.Dir.cwd().createDirPath(c.io, job_dir);
    var why: []const u8 = "";
    var dep_notes: []const u8 = "";
    var packages: []const []const u8 = &.{}; // HV-190: the job spec's `package` lines
    const outcome: sandbox.Outcome = blk: {
        // HV-143: without this machine's git configuration (jobGit): the commit's
        // .gitattributes can't run a filter here, nor anything else
        if (try jobGit(c, a, c.dir, &.{ "clone", "--quiet", "--no-hardlinks", "--no-checkout", "--template=", r.clone, src }, &why) == null or
            try jobGit(c, a, src, &.{ "checkout", "--quiet", "--detach", commit }, &why) == null)
            break :blk .{ .result = .@"error", .output = "", .problem = try std.fmt.allocPrint(a, "couldn't check the commit out: {s}", .{why}) };
        _ = try jobGit(c, a, src, &.{ "remote", "remove", "origin" }, null);
        try Io.Dir.cwd().writeFile(c.io, .{ .sub_path = try std.fs.path.join(a, &.{ job_dir, "job.sh" }), .data = try sandbox.script(a, t.job, .{ .commit = commit, .platform = t.platform, .ref = ref, .pull = pull }) });
        // HV-184: its dependencies, from the runner's cache or fetched in a VM of their own
        for (t.job.deps) |d| if (std.mem.eql(u8, d, "zig")) {
            const cache_dir = try std.fs.path.join(a, &.{ c.dir, "deps", "zig" });
            deps.prune(a, c.io, cache_dir, Io.Timestamp.now(c.io, .real), deps.max_age_ns, deps.max_cache_bytes);
            say("{s}: {s} on {s} at {s}: its zig dependencies…", .{ r.label, t.job.name, t.platform, commit[0..7] });
            const ready = deps.prepareZig(a, c.io, .{ .backend = c.backend, .cache_dir = cache_dir, .job_dir = job_dir, .name = name, .platform = t.platform, .cpus = c.opts.cpus, .memory_mib = c.opts.memory_mib, .cap = runs.max_log }) catch |err|
                break :blk .{ .result = .@"error", .output = "", .problem = try std.fmt.allocPrint(a, "couldn't prepare its zig dependencies ({t})", .{err}) };
            if (ready.stop) |o| break :blk o;
            dep_notes = ready.notes;
            packages = ready.given;
        };
        say("{s}: {s} on {s} at {s}…", .{ r.label, t.job.name, t.platform, commit[0..7] });
        break :blk try c.backend.run(a, c.io, .{
            .dir = job_dir,
            .name = name,
            .platform = t.platform,
            .cpus = c.opts.cpus,
            .memory_mib = c.opts.memory_mib,
            .disk_mib = c.opts.disk_mib,
            .timeout_s = @as(u32, t.job.timeout) * 60,
            .cap = runs.max_log,
        });
    };
    const ended = @max(nowS(c.io), started);

    const status: runs.Status = switch (outcome.result) {
        .passed => .passed,
        .failed => .failed,
        .@"error" => .@"error",
    };
    const note: []const u8 = if (outcome.timed_out) try std.fmt.allocPrint(a, "timed out after {d} min", .{t.job.timeout}) else if (outcome.problem) |p| p else "";
    var b58: [64]u8 = undefined;
    const header = try std.fmt.allocPrint(a, "hive-runner {s} · {s} · job {s} on {s} · commit {s}{s}{s}\nrunner {s}\n{s}\n", .{
        options.version,                       @tagName(c.opts.kind),                    t.job.name, t.platform, commit,
        if (pull.len > 0) " · pull request #" else if (ref.len > 0) " · " else "",
        if (pull.len > 0) pull[0..7] else ref, freenet.types.encodeBase58(&b58, &c.key), dep_notes,
    });
    // HV-190: what ran exactly and what it made, signed: the attestation (named in ext.att)
    const made = try attestation(c, a, r, commit, t, status, outcome, packages);
    const footer = try std.fmt.allocPrint(a, "\n{s}hive-runner: {s}{s}{s} in {d} s\n", .{ made.lines, @tagName(status), if (note.len > 0) ": " else "", note, ended - started });
    const log = try logText(a, header, outcome, footer);

    // the log as a chunk (content-addressed: putting it twice is harmless)
    const state = try chunks.buildState(a, log);
    const log_id = freenet.types.blake3(&.{state});
    var log_ok = true;
    c.node.put(a, remote.embedded.chunk.get(), &log_id, state) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ToolFailed => {
            warn("{s}: the log of {s} on {s} wasn't stored: {s}", .{ r.label, t.job.name, t.platform, c.node.message });
            log_ok = false;
        },
    };
    var done = base;
    done.seq = nextSeq(&c.last_seq, nowMs(c.io));
    done.status = status;
    done.ended = ended;
    done.log = if (log_ok) log_id else null;
    done.ext = try extOf(a, ref, pull, note, c.opts.cpus, made.id);
    try post(c, r, a, &.{try runs.sign(a, c.kp, r.params, done)});
    try r.done.put(c.gpa, try c.gpa.dupe(u8, try runKey(a, commit, t.job.name, t.platform)), {});
    say("{s}: {s} on {s} at {s}: {s}{s}{s}", .{ r.label, t.job.name, t.platform, commit[0..7], @tagName(status), if (note.len > 0) " (" else "", if (note.len > 0) try std.fmt.allocPrint(a, "{s})", .{note}) else "" });
    return .{ .ended = ended, .vcpu_s = open.vcpuSeconds(started, ended, c.opts.cpus) };
}

const Attested = struct {
    /// the attestation chunk's id (ext.att), null when there's none
    id: ?[32]u8 = null,
    /// for the log's end: the job hash, the outputs (or why there are none)
    lines: []const u8 = "",
};

/// HV-190: the run's attestation (attest.zig): the job spec (the commit and its
/// tree, the job, the platform, the image, the packages given), a fresh
/// execution id, the test result and each output, signed, stored as a chunk.
/// Nothing when the job never started (no outputs were looked for).
fn attestation(c: *Ctx, a: Allocator, r: *Repo, commit: []const u8, t: Planned, status: runs.Status, o: sandbox.Outcome, packages: []const []const u8) !Attested {
    const got = o.outputs orelse return .{};
    const tree_out = try gitIn(c, a, r.clone, &.{ "rev-parse", "--verify", try std.fmt.allocPrint(a, "{s}^{{tree}}", .{commit}) }, null) orelse return .{};
    const tree = std.mem.trim(u8, tree_out, " \r\n");
    const spec = attest.specText(a, .{ .commit = commit, .tree = tree, .job = t.job, .platform = t.platform, .image = o.image, .packages = packages }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidSpec => return .{ .lines = "hive-runner: no attestation: the job's spec can't be written (a value that isn't one line of UTF-8)\n" },
    };
    var exec: [16]u8 = undefined;
    c.io.random(&exec);
    const text = try attest.build(a, c.kp, .{
        .spec = spec,
        .exec = exec,
        .limits = .{ .cpus = c.opts.cpus, .memory_mib = c.opts.memory_mib, .disk_mib = c.opts.disk_mib },
        .status = @tagName(status),
        .commit = commit,
        .outputs = got.files,
        .left = got.left,
    });
    var lines: std.ArrayList(u8) = .empty;
    const job = attest.jobHash(spec);
    try lines.print(a, "hive-runner: job hash {x} · image {s}\n", .{ job[0..8], o.image });
    for (got.files) |f| try lines.print(a, "hive-runner: output {s} · {d} bytes · blake3 {x}\n", .{ f.name, f.size, f.hash[0..8] });
    if (got.left > 0) try lines.print(a, "hive-runner: {d} more file{s} in out/ not listed (over {d}, or a name other than letters, digits, '.', '_' and '-')\n", .{ got.left, if (got.left == 1) "" else "s", attest.max_outputs });
    if (got.problem) |p| try lines.print(a, "hive-runner: outputs not read: {s}\n", .{p});
    const state = try chunks.buildState(a, text);
    const id = freenet.types.blake3(&.{state});
    c.node.put(a, remote.embedded.chunk.get(), &id, state) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ToolFailed => {
            warn("{s}: the attestation of {s} on {s} wasn't stored: {s}", .{ r.label, t.job.name, t.platform, c.node.message });
            return .{ .lines = lines.items };
        },
    };
    return .{ .id = id, .lines = lines.items };
}

/// Sends signed lines to this runner's contract: an update, or a put the first time.
fn post(c: *Ctx, r: *Repo, a: Allocator, lines: []const []const u8) !void {
    if (lines.len == 0) return;
    if (r.exists) {
        const delta = try std.mem.concat(a, u8, &.{ try std.mem.join(a, "\n", lines), "\n" });
        if (c.node.update(a, c.ci_code, r.params, delta)) |_| {
            c.posted += lines.len;
            return;
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.ToolFailed => {}, // gone from the node and the network? put it again below
        }
    }
    var recs: std.ArrayList(runs.Record) = .empty;
    for (lines) |l| try recs.append(a, try runs.parseLine(a, l));
    const state = try runs.serialize(a, try runs.normalize(a, recs.items));
    c.node.put(a, ci_code.get(), r.params, state) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ToolFailed => {
            warn("{s}: couldn't post to this runner's results: {s}", .{ r.label, c.node.message });
            return;
        },
    };
    r.exists = true;
    c.posted += lines.len;
}

// ---- open serving (HV-130 step 7, open.zig) -------------------------------------------------

const OpenState = struct {
    /// what it signed into boards, and the day's minutes: <dir>/open.json
    kept: open.Kept = .{},
    path: []const u8 = "",
    budget: open.Budget = .{},
    /// the next of CI wanted's 32 shards to read (open.shardAt)
    next: usize = 0,
    /// each shard's posts as last read, by period << 16 | index
    shards: std.AutoHashMapUnmanaged(u32, Shard) = .empty,
    /// the public meadow's moderation of a key, read from its shard
    meadow: std.AutoHashMapUnmanaged(Key, Meadow) = .empty,
    /// a runner's owner, linked both ways (its card and the owner's `runners`)
    owners: std.AutoHashMapUnmanaged(Key, Owner) = .empty,
    /// repositories turned down (hive params hex), and when: not tried again for a day
    tried: std.StringHashMapUnmanaged(u64) = .empty,
    balances: []const open.Balance = &.{},
    balances_at: u64 = 0,

    const Shard = struct { arena: *std.heap.ArenaAllocator, posts: []const open.Post };
    const Meadow = struct { at: u64, banned: bool, hides: []const []const u8 };
    const Owner = struct { at: u64, owner: ?Key };
};

fn loadKept(gpa: Allocator, io: Io, path: []const u8) open.Kept {
    const text = Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(1 << 20)) catch return .{};
    return open.parseKept(gpa, text) catch blk: {
        warn("{s} isn't what hive-runner keeps of open serving: starting afresh", .{path});
        break :blk .{};
    };
}

fn saveKept(c: *Ctx) void {
    const cwd = Io.Dir.cwd();
    var arena: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const tmp = std.fmt.allocPrint(a, "{s}.tmp", .{c.o.path}) catch return;
    const text = open.keptText(a, c.o.kept) catch return;
    cwd.writeFile(c.io, .{ .sub_path = tmp, .data = text }) catch |err| return warn("couldn't keep {s}: {t}", .{ c.o.path, err });
    cwd.rename(tmp, cwd, c.o.path, c.io) catch |err| warn("couldn't keep {s}: {t}", .{ c.o.path, err });
}

fn idOf(code: [32]u8, params: []const u8) [32]u8 {
    return freenet.types.blake3(&.{ &code, params });
}

/// A line into a repository's board: an update, or a put the first time. False (said) when it didn't go.
fn boardPost(c: *Ctx, a: Allocator, hive: []const u8, line: []const u8) !bool {
    const delta = try std.mem.concat(a, u8, &.{ line, "\n" });
    if (c.node.update(a, freenet.types.codeHash(board_code.get()), hive, delta)) |_| {
        return true;
    } else |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ToolFailed => {},
    }
    const rec = try ciboard.parseLine(a, hive, line);
    const state = try ciboard.serialize(a, try ciboard.normalize(a, &.{rec}));
    c.node.put(a, board_code.get(), hive, state) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ToolFailed => {
            warn("couldn't sign into a board of open runners: {s}", .{c.node.message});
            return false;
        },
    };
    return true;
}

fn samePlatforms(a: []const []const u8, b: []const []const u8) bool {
    return sameNames(a, b);
}

/// Signs this runner into the repository's board, unless it's there already
/// with these platforms (`again`: sign anew, the board lost its line).
fn ensureBoard(c: *Ctx, r: *Repo, a: Allocator, again: bool) !void {
    const hive = try r.hiveParams(a);
    const hex = try std.fmt.allocPrint(a, "{x}", .{hive});
    if (!again) if (c.o.kept.board(hex)) |b| if (samePlatforms(b.platforms, r.platforms)) return;
    const seq = nextSeq(&c.last_seq, nowMs(c.io));
    const line = try open.boardLine(a, c.kp, hive, r.platforms, seq, ciboard.difficulty);
    if (!try boardPost(c, a, hive, line)) return;
    var ps: std.ArrayList([]const u8) = .empty;
    for (r.platforms) |p| try ps.append(c.gpa, try c.gpa.dupe(u8, p));
    c.o.kept = try c.o.kept.with(c.gpa, .{ .hive = try c.gpa.dupe(u8, hex), .seq = seq, .platforms = ps.items });
    saveKept(c);
    say("{s}: signed into its board of open runners ({s})", .{ r.label, try std.mem.join(a, ", ", r.platforms) });
}

/// A `leave` on the board for the hive (hex), if this runner had signed in there.
fn leaveBoard(c: *Ctx, a: Allocator, hex: []const u8, label: []const u8) !void {
    const b = c.o.kept.board(hex) orelse return;
    if (b.platforms.len == 0) return;
    const hive = try a.alloc(u8, hex.len / 2);
    _ = std.fmt.hexToBytes(hive, hex) catch return;
    const seq = nextSeq(&c.last_seq, nowMs(c.io));
    if (!try boardPost(c, a, hive, try open.leaveLine(a, c.kp, hive, seq, ciboard.difficulty))) return;
    c.o.kept = try c.o.kept.with(c.gpa, .{ .hive = try c.gpa.dupe(u8, hex), .seq = seq });
    saveKept(c);
    say("{s}: left its board of open runners", .{label});
}

/// --no-open: a `leave` on every board it had signed into.
fn leaveAll(c: *Ctx) void {
    var arena: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
    defer arena.deinit();
    var n: usize = 0;
    for (c.o.kept.boards) |b| if (b.platforms.len > 0) {
        leaveBoard(c, arena.allocator(), b.hive, b.hive[0..@min(16, b.hive.len)]) catch |err| warn("couldn't leave a board: {t}", .{err});
        n += 1;
    };
    say("--no-open: left {d} board{s} of open runners", .{ n, if (n == 1) "" else "s" });
}

/// An open repository this runner stops serving: said once, its board left, not tried again for a day.
fn dropOpen(c: *Ctx, r: *Repo, a: Allocator, why: []const u8) void {
    if (r.dropped) return;
    r.dropped = true;
    say("{s}: not serving it as an open runner any more: {s}", .{ r.label, why });
    const hive = r.hiveParams(a) catch return;
    const hex = std.fmt.allocPrint(c.gpa, "{x}", .{hive}) catch return;
    leaveBoard(c, a, hex, r.label) catch |err| warn("{s}: couldn't leave its board: {t}", .{ r.label, err });
    c.o.tried.put(c.gpa, hex, nowS(c.io)) catch {};
}

/// The VM's CPUs a run's ext says (HV-130), or null.
fn extCpus(a: Allocator, ext: []const u8) ?i64 {
    if (ext.len == 0) return null;
    const n = std.base64.standard.Decoder.calcSizeForSlice(ext) catch return null;
    const buf = a.alloc(u8, n) catch return null;
    std.base64.standard.Decoder.decode(buf, ext) catch return null;
    const v = std.json.parseFromSliceLeaky(std.json.Value, a, buf, .{}) catch return null;
    if (v != .object) return null;
    const x = v.object.get("cpus") orelse return null;
    return if (x == .integer) x.integer else null;
}

/// An open repository's results: of every runner on its board (16 at most),
/// the listed ones and this one, read at most every `others_every` seconds;
/// a board that lost this runner's line gets it again.
fn readOthers(c: *Ctx, r: *Repo) void {
    const now = nowS(c.io);
    if (r.others_at != 0 and r.others_at + others_every > now) return;
    const arena = std.heap.page_allocator.create(std.heap.ArenaAllocator) catch return;
    arena.* = .init(std.heap.page_allocator);
    const a = arena.allocator();
    const hive = r.hiveParams(a) catch return;
    var keys: std.ArrayList(Key) = .empty;
    if (c.node.get(a, idOf(freenet.types.codeHash(board_code.get()), hive)) catch null) |state| {
        const on = open.boardRunners(a, hive, state) catch &.{};
        var here = false;
        for (on) |k| {
            if (std.mem.eql(u8, &k, &c.key)) here = true else if (keys.items.len < 16) keys.append(a, k) catch {};
        }
        if (!here) ensureBoard(c, r, a, true) catch {};
    }
    for (r.listed) |k| if (keys.items.len < 33) keys.append(a, k) catch {};
    keys.append(a, c.key) catch {};
    var out: std.ArrayList(open.Said) = .empty;
    for (keys.items) |k| {
        const params = runs.params(a, hive, k) catch continue;
        const state = (c.node.get(a, idOf(c.ci_code, params)) catch null) orelse continue;
        const recs = runs.parseState(a, state) catch continue;
        for (recs) |rec| out.append(a, .{ .runner = k, .run = rec.run }) catch {};
    }
    if (r.others_arena) |old| {
        old.deinit();
        std.heap.page_allocator.destroy(old);
    }
    r.others_arena = arena;
    r.others = out.items;
    r.others_at = now;
}

/// The public meadow's moderation of a key (its shard, kept a day): banned, and the hives hidden there.
fn meadowOf(c: *Ctx, key: Key) OpenState.Meadow {
    const now = nowS(c.io);
    if (c.o.meadow.get(key)) |m| if (m.at + open.day > now) return m;
    var out: OpenState.Meadow = .{ .at = now, .banned = false, .hides = &.{} };
    const owner = c.meadow_owner orelse return out;
    var arena: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var hides: std.ArrayList([]const u8) = .empty;
    for (views.generations) |count| {
        const index = meadow_shard.shardOf(key, count);
        var series: u8 = 0;
        while (true) {
            const params = meadow_shard.shardParams(owner, series, count, index);
            const state = (c.node.get(a, idOf(codes.meadow_shard, &params)) catch null) orelse break;
            var moved: u8 = 0;
            var lines = std.mem.splitScalar(u8, state, '\n');
            _ = lines.next(); // the header
            while (lines.next()) |line| {
                if (line.len == 0) continue;
                const rec = meadow_shard.parseLine(a, line) catch continue;
                switch (rec.body.kind) {
                    .ban => if (std.mem.eql(u8, &rec.body.key, &key)) {
                        out.banned = true;
                    },
                    .hide => hides.append(c.gpa, std.fmt.allocPrint(c.gpa, "{x}", .{rec.body.hive}) catch continue) catch {},
                    .moved => moved = @intCast(@min(rec.body.seq, 255)),
                    else => {},
                }
            }
            if (moved <= series) break;
            series = moved;
        }
    }
    out.hides = hides.items;
    c.o.meadow.put(c.gpa, key, out) catch {};
    return out;
}

fn hiddenIn(m: OpenState.Meadow, hex: []const u8) bool {
    for (m.hides) |h| if (std.mem.eql(u8, h, hex)) return true;
    return false;
}

/// A profile's about JSON, or null.
fn profileJson(c: *Ctx, a: Allocator, key: Key) ?std.json.Value {
    const state = (c.node.get(a, idOf(c.profile_code, &key)) catch null) orelse return null;
    const rec = (profile.parseState(a, state) catch return null) orelse return null;
    if (!(profile.verify(a, key, rec) catch false)) return null;
    const about = rec.profile.about;
    if (about.len == 0) return null;
    const n = std.base64.standard.Decoder.calcSizeForSlice(about) catch return null;
    const buf = a.alloc(u8, n) catch return null;
    std.base64.standard.Decoder.decode(buf, about) catch return null;
    const v = std.json.parseFromSliceLeaky(std.json.Value, a, buf, .{}) catch return null;
    return if (v == .object) v else null;
}

/// A runner's owner when both say so (web/profile.js ownerOfRunner): its card names them, their profile lists it. Kept a day.
fn ownerOf(c: *Ctx, runner: Key) ?Key {
    const now = nowS(c.io);
    if (c.o.owners.get(runner)) |o| if (o.at + open.day > now) return o.owner;
    var arena: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const found: ?Key = blk: {
        const cardv = profileJson(c, a, runner) orelse break :blk null;
        const rv = cardv.object.get("runner") orelse break :blk null;
        if (rv != .object) break :blk null;
        const ov = rv.object.get("owner") orelse break :blk null;
        if (ov != .string or ov.string.len != 64) break :blk null;
        var owner: Key = undefined;
        _ = std.fmt.hexToBytes(&owner, ov.string) catch break :blk null;
        const pv = profileJson(c, a, owner) orelse break :blk null;
        const list = pv.object.get("runners") orelse break :blk null;
        if (list != .array) break :blk null;
        const mine = std.fmt.bytesToHex(runner, .lower);
        for (list.array.items) |x| if (x == .string and std.mem.eql(u8, x.string, &mine)) break :blk owner;
        break :blk null;
    };
    c.o.owners.put(c.gpa, runner, .{ .at = now, .owner = found }) catch {};
    return found;
}

fn hexKey(a: Allocator, k: Key) ![]const u8 {
    return a.dupe(u8, &std.fmt.bytesToHex(k, .lower));
}

/// Whether any open repository's results (its board's runners') were read.
fn othersRead(repos: []const Repo) bool {
    for (repos) |r| if (r.open and !r.dropped and r.others_at != 0) return true;
    return false;
}

/// The runs `exchange.balance` counts for `person`, by its own rules: an
/// exchange run (confirmed, a linked runner, not the repository's owner's or
/// a maintainer's) earns its runner's owner and spends the repository's owner.
fn tally(entries: []const exchange.Entry, person: []const u8, now: i64) struct { earned: usize, spent: usize } {
    var earned: usize = 0;
    var spent: usize = 0;
    for (entries) |e| {
        if (!e.confirmed or e.runnerOwner.len == 0 or e.ended < now - exchange.window_seconds) continue;
        if (std.mem.eql(u8, e.runnerOwner, e.hiveOwner)) continue;
        const maint = for (e.maintainers) |m| {
            if (std.mem.eql(u8, m, e.runnerOwner)) break true;
        } else false;
        if (maint) continue;
        if (std.mem.eql(u8, e.runnerOwner, person)) earned += 1;
        if (std.mem.eql(u8, e.hiveOwner, person)) spent += 1;
    }
    return .{ .earned = earned, .spent = spent };
}

/// Each person's balance (exchange.balance) over the runs of the open
/// repositories this runner has read: confirmed runs only, as
/// exchange.confirm says with the scores it doesn't compute (a stranger's
/// result counts here through a listed runner's agreement, or `score: 0`).
/// Said once computed (a person with exchange runs: earned and spent).
fn computeBalances(c: *Ctx, repos: []const Repo) !void {
    var arena: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var entries: std.ArrayList(exchange.Entry) = .empty;
    for (repos) |r| {
        if (!r.open or r.dropped or r.others.len == 0) continue;
        const o = r.open_file orelse continue;
        const hive_owner = try hexKey(a, r.where.owner);
        var maint: std.ArrayList([]const u8) = .empty;
        for (r.maintainers) |k| try maint.append(a, try hexKey(a, k));
        var listed: std.ArrayList([]const u8) = .empty;
        for (r.listed) |k| try listed.append(a, try hexKey(a, k));
        var groups: std.StringArrayHashMapUnmanaged(std.ArrayList(open.Said)) = .empty;
        for (r.others) |s| {
            const g = try groups.getOrPut(a, try std.fmt.allocPrint(a, "{s} {s} {s}", .{ s.run.commit, s.run.job, s.run.platform }));
            if (!g.found_existing) g.value_ptr.* = .empty;
            try g.value_ptr.append(a, s);
        }
        for (groups.values()) |g| {
            var said: std.ArrayList(exchange.Said) = .empty;
            var owners: std.ArrayList(exchange.Owner) = .empty;
            var timed: std.ArrayList(exchange.Timed) = .empty;
            for (g.items) |s| {
                const rk = try hexKey(a, s.runner);
                try said.append(a, .{ .runner = rk, .status = @tagName(s.run.status) });
                if (ownerOf(c, s.runner)) |ow| try owners.append(a, .{ .runner = rk, .owner = try hexKey(a, ow) });
                try timed.append(a, .{ .runner = rk, .status = @tagName(s.run.status), .started = @intCast(s.run.started), .ended = @intCast(s.run.ended), .cpus = extCpus(a, s.run.ext) });
            }
            const cf = try exchange.confirm(a, .{
                .listed = listed.items,
                .open = .{ .agree = o.agree, .score = o.score, .platforms = o.platforms },
                .platform = g.items[0].run.platform,
                .hiveOwner = hive_owner,
                .maintainers = maint.items,
                .owners = owners.items,
                .results = said.items,
            });
            if (cf.state != .confirmed) continue;
            const outcome = cf.outcome orelse continue;
            const spent = try exchange.runSeconds(a, .{ .outcome = @tagName(outcome), .results = timed.items });
            for (spent) |sp| {
                var owner: []const u8 = "";
                var ended: i64 = 0;
                for (owners.items) |ow| if (std.mem.eql(u8, ow.runner, sp.runner)) {
                    owner = ow.owner;
                };
                for (timed.items) |t| if (std.mem.eql(u8, t.runner, sp.runner)) {
                    ended = t.ended;
                };
                try entries.append(a, .{ .runnerOwner = owner, .hiveOwner = hive_owner, .maintainers = maint.items, .confirmed = true, .ended = ended, .vcpuSeconds = sp.vcpuSeconds });
            }
        }
    }
    var people: std.StringArrayHashMapUnmanaged(void) = .empty;
    for (entries.items) |e| {
        if (e.runnerOwner.len > 0) try people.put(a, e.runnerOwner, {});
        try people.put(a, e.hiveOwner, {});
    }
    var out: std.ArrayList(open.Balance) = .empty;
    const now: i64 = @intCast(nowS(c.io));
    for (people.keys()) |p| {
        const b = exchange.balance(.{ .person = p, .now = now, .entries = entries.items });
        var k: Key = undefined;
        _ = std.fmt.hexToBytes(&k, p) catch continue;
        if (b.balanceMinutes != 0) try out.append(c.gpa, .{ .person = k, .minutes = b.balanceMinutes });
        const t = tally(entries.items, p, now);
        if (t.earned + t.spent == 0) continue;
        var b58: [64]u8 = undefined;
        say("balance: {s} earned {d} run{s} ({d} vCPU-s), spent {d} run{s} ({d} vCPU-s) in the last 90 days", .{ freenet.types.encodeBase58(&b58, &k), t.earned, if (t.earned == 1) "" else "s", b.earned, t.spent, if (t.spent == 1) "" else "s", b.spent });
    }
    c.o.balances = out.items;
    c.o.balances_at = nowS(c.io);
}

/// One CI wanted shard, read (a get) and kept in place of the last read.
fn readWanted(c: *Ctx, at: open.ShardAt) !void {
    const owner = c.meadow_owner orelse return;
    const params = ciwanted.shardParams(owner, at.period, ciwanted.shard_count, at.index);
    const arena = try std.heap.page_allocator.create(std.heap.ArenaAllocator);
    arena.* = .init(std.heap.page_allocator);
    const a = arena.allocator();
    const state = c.node.get(a, idOf(codes.ci_wanted, &params)) catch null;
    const posts = if (state) |st| try open.postsOf(a, try a.dupe(u8, &params), st) else &.{};
    const slot: u32 = (@as(u32, at.period) << 16) | at.index;
    if (try c.o.shards.fetchPut(c.gpa, slot, .{ .arena = arena, .posts = posts })) |old| {
        old.value.arena.deinit();
        std.heap.page_allocator.destroy(old.value.arena);
    }
}

fn whereOf(hive: []const u8) views.Where {
    return .{ .owner = hive[0..32].*, .name = hive[32..] };
}

/// A round of open serving: CI wanted's shards that are due (the hour's budget),
/// then, while it serves fewer open repositories than its limit, the next
/// candidates checked (the public meadow's moderation, who posted) and taken up.
/// Their `.hive/ci` is checked when they're polled.
fn openRound(c: *Ctx, repos: *std.ArrayList(Repo), abs_dir: []const u8) !void {
    const now = nowS(c.io);
    var n: usize = 0;
    while (n < open.per_hour and c.o.budget.allows(now, !c.opts.once)) : (n += 1) {
        try readWanted(c, open.shardAt(c.o.next, now));
        c.o.budget.take(now);
        c.o.next += 1;
        if (!c.opts.once) break; // spread over the hour: one a round at most
    }
    var arena: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var posts: std.ArrayList(open.Post) = .empty;
    var it = c.o.shards.valueIterator();
    while (it.next()) |sh| try posts.appendSlice(a, sh.posts);
    var favor: std.ArrayList([]const u8) = .empty;
    for (c.opts.favor) |w| try favor.append(a, try std.mem.concat(a, u8, &.{ &w.owner, w.name }));
    var skip: std.ArrayList([]const u8) = .empty;
    for (c.opts.skip) |w| try skip.append(a, try std.mem.concat(a, u8, &.{ &w.owner, w.name }));
    const cands = try open.candidates(a, posts.items, .{ .platforms = c.backend.platforms(), .favor = favor.items, .skip = skip.items, .balances = c.o.balances });

    // an open repository whose post is gone (both periods of its owner's shard read since)
    const cur = ciwanted.periodOf(now);
    for (repos.items) |*r| {
        if (!r.open or r.dropped) continue;
        const index = ciwanted.shardOf(r.where.owner, ciwanted.shard_count);
        if (!c.o.shards.contains((@as(u32, cur) << 16) | index) or !c.o.shards.contains((@as(u32, cur -| 1) << 16) | index)) continue;
        const hive = try r.hiveParams(a);
        const still = for (cands) |x| {
            if (std.mem.eql(u8, x.hive, hive)) break true;
        } else false;
        if (!still) dropOpen(c, r, a, "it no longer asks on CI wanted (or not for this runner's platforms)");
    }

    var serving: usize = 0;
    for (repos.items) |r| if (r.open and !r.dropped) {
        serving += 1;
    };
    var tries: usize = 0;
    for (cands) |x| {
        if (serving >= c.opts.limits.repos or tries >= c.opts.limits.repos + 2) break;
        const w = whereOf(x.hive);
        const known = for (repos.items) |r| {
            if (!r.dropped and std.mem.eql(u8, &r.where.owner, &w.owner) and std.mem.eql(u8, r.where.name, w.name)) break true;
        } else false;
        if (known) continue;
        if (c.o.tried.get(x.hex)) |t| if (t + open.day > now) continue;
        tries += 1;
        const turn = struct {
            fn down(cc: *Ctx, hex: []const u8, ww: views.Where, why: []const u8) void {
                cc.o.tried.put(cc.gpa, cc.gpa.dupe(u8, hex) catch return, nowS(cc.io)) catch {};
                var ob: [64]u8 = undefined;
                const o = freenet.types.encodeBase58(&ob, &ww.owner);
                say("{s}…/{s}: on CI wanted, but {s}: not taking it up", .{ o[0..@min(6, o.len)], ww.name, why });
            }
        }.down;
        // the public meadow's moderation of its owner (banned, the hive hidden) and of whoever asked
        const om = meadowOf(c, x.owner());
        if (om.banned or hiddenIn(om, x.hex)) {
            turn(c, x.hex, w, if (om.banned) "the public meadow bans its owner" else "the public meadow hides it");
            continue;
        }
        var signers: std.ArrayList(Key) = .empty;
        for (x.signers) |sk| if (!meadowOf(c, sk).banned) try signers.append(a, sk);
        // who asked: its owner, or a maintainer (the hive's keepers)
        const repo = c.node.repo(a, w) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.ToolFailed => {
                turn(c, x.hex, w, "it couldn't be read");
                continue;
            },
        };
        const asked = for (signers.items) |sk| {
            if (repo.maintainer(sk)) break true;
        } else false;
        if (!asked or repo.archived or repo.moved) {
            turn(c, x.hex, w, if (!asked) "nobody who may ask for it (its owner or a maintainer, not banned in the public meadow) posted it" else if (repo.archived) "it's archived" else "it moved");
            continue;
        }
        const r = try repoOf(c.gpa, abs_dir, w, true);
        try repos.append(c.gpa, r);
        serving += 1;
        say("{s}: found on CI wanted (for {s}, about {d} vCPU-minutes a day): serving it as an open runner", .{ r.label, try std.mem.join(a, ", ", x.platforms), x.need });
    }
}

// ---- tests -----------------------------------------------------------------------------------

const testing = std.testing;

test "tally: the runs exchange.balance counts, earned and spent; own repositories and unconfirmed runs count for nobody" {
    const ana = "aa";
    const ben = "bb";
    const cy = "cc";
    const now: i64 = 100 * 86400;
    const e = [_]exchange.Entry{
        .{ .runnerOwner = ben, .hiveOwner = ana, .confirmed = true, .ended = now, .vcpuSeconds = 4 }, // Ben runs Ana's
        .{ .runnerOwner = ben, .hiveOwner = ben, .confirmed = true, .ended = now, .vcpuSeconds = 9 }, // Ben's own: nothing
        .{ .runnerOwner = cy, .hiveOwner = ben, .confirmed = true, .ended = now, .vcpuSeconds = 3 }, // Cy runs Ben's
        .{ .runnerOwner = cy, .hiveOwner = ana, .confirmed = false, .ended = now, .vcpuSeconds = 5 }, // unconfirmed: nothing
        .{ .runnerOwner = cy, .hiveOwner = ana, .maintainers = &.{cy}, .confirmed = true, .ended = now, .vcpuSeconds = 5 }, // Cy keeps it: nothing
        .{ .runnerOwner = "", .hiveOwner = ana, .confirmed = true, .ended = now, .vcpuSeconds = 5 }, // an unlinked runner: nothing
        .{ .runnerOwner = ben, .hiveOwner = cy, .confirmed = true, .ended = now - exchange.window_seconds - 1, .vcpuSeconds = 5 }, // too old
    };
    const tb = tally(&e, ben, now);
    try testing.expectEqual(@as(usize, 1), tb.earned);
    try testing.expectEqual(@as(usize, 1), tb.spent);
    const tc = tally(&e, cy, now);
    try testing.expectEqual(@as(usize, 1), tc.earned);
    try testing.expectEqual(@as(usize, 0), tc.spent);
    const ta = tally(&e, ana, now);
    try testing.expectEqual(@as(usize, 0), ta.earned);
    try testing.expectEqual(@as(usize, 1), ta.spent);
    // the same entries as exchange.balance: Ben earned 4, spent 3
    const bb = exchange.balance(.{ .person = ben, .now = now, .entries = &e });
    try testing.expectEqual(@as(i64, 4), bb.earned);
    try testing.expectEqual(@as(i64, 3), bb.spent);
}

test {
    _ = card; // HV-130 step 4: the card's own tests, with the shared vectors
    _ = open; // HV-130 step 7: open serving's pure part
}

test "the card's options: --owner as Hive shows a key or in hex, --label, their --no- forms" {
    const hex = std.fmt.bytesToHex(@as(Key, @splat(0xab)), .lower);
    const e = try parseCardEdit(&.{ "--owner", &hex, "--label=mac mini" }, .init);
    try testing.expectEqualSlices(u8, &(@as(Key, @splat(0xab))), &e.owner.set);
    try testing.expectEqualStrings("mac mini", e.label.set);
    var b58: [64]u8 = undefined;
    const k58 = freenet.types.encodeBase58(&b58, &@as(Key, @splat(0xab)));
    try testing.expectEqualSlices(u8, &(@as(Key, @splat(0xab))), &(try parseCardEdit(&.{ "--owner", k58 }, .profile)).owner.set);
    try testing.expect((try parseCardEdit(&.{ "--no-owner", "--no-label" }, .profile)).owner == .clear);
    try testing.expect((try parseCardEdit(&.{}, .profile)).owner == .keep);
    try testing.expectError(error.Unknown, parseCardEdit(&.{"--no-owner"}, .init)); // init only sets
    try testing.expectError(error.BadOwner, parseCardEdit(&.{ "--owner", "nope!" }, .profile));
    try testing.expectError(error.BadLabel, parseCardEdit(&.{ "--label", "a\"b" }, .profile));
    try testing.expectError(error.MissingValue, parseCardEdit(&.{"--owner"}, .profile));
    try testing.expectError(error.Twice, parseCardEdit(&.{ "--owner", &hex, "--no-owner" }, .profile));
    try testing.expectError(error.Unknown, parseCardEdit(&.{"--open"}, .profile));
}

test "the card is kept next to the key, named after it" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    try testing.expectEqualStrings("/home/bee/.config/hive/runner.card.json", try cardPath(arena.allocator(), "/home/bee/.config/hive/runner.key"));
    try testing.expectEqualStrings("/t/listed.runner.card.json", try cardPath(arena.allocator(), "/t/listed.runner.key"));
    try testing.expectEqualStrings("/t/k.card.json", try cardPath(arena.allocator(), "/t/k"));
}

test "a card's version beats every earlier one, even with a clock that went back" {
    try testing.expectEqual(@as(u64, 1795000000), cardVersion(0, 1795000000));
    try testing.expectEqual(@as(u64, 1795000001), cardVersion(1795000000, 1794000000));
}

test "a card signed by the runner is a profile its contract takes" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const kp = Ed25519.KeyPair.generateDeterministic(@splat(7)) catch unreachable;
    const ab = try card.about(a, .{ .owner = @splat(1), .platforms = &.{"linux-arm64"} });
    const line = try profile.sign(a, kp, .{ .version = 3, .about = ab.about });
    const rec = try profile.parseLine(a, line);
    try testing.expect(try profile.verify(a, kp.public_key.toBytes(), rec));
}

test "the runner's key lives next to the device key" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var env: std.process.Environ.Map = .init(a);
    try env.put("HOME", "/Users/bee");
    try testing.expectEqualStrings("/Users/bee/.config/hive/runner.key", try keyPathFor(a, &env, false));
    try env.put("XDG_CONFIG_HOME", "/xdg");
    try testing.expectEqualStrings("/xdg/hive/runner.key", try keyPathFor(a, &env, false));
    try env.put("APPDATA", "C:\\Users\\bee\\AppData\\Roaming");
    try testing.expectEqualStrings("/xdg/hive/runner.key", try keyPathFor(a, &env, true));
    try env.put("HIVE_RUNNER_KEY", "/k");
    try testing.expectEqualStrings("/k", try keyPathFor(a, &env, false));
}

test "HV-189: setup's --build, what setup remembers, init's job file and serve line" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var env: std.process.Environ.Map = .init(a);
    const st = try parseSetup(a, &env, &.{ "--build", "linux-arm64=/Users/r/hive-ci/zig.Dockerfile", "--yes" });
    try testing.expectEqualStrings("linux-arm64", st.builds[0].platform);
    try testing.expectEqualStrings("/Users/r/hive-ci/zig.Dockerfile", st.builds[0].dockerfile);
    try testing.expectError(error.BadBuild, parseSetup(a, &env, &.{ "--build", "macos-arm64=/D" }));
    try testing.expectError(error.BadBuild, parseSetup(a, &env, &.{ "--build", "linux-arm64=" }));
    try testing.expectError(error.BadBuild, parseSetup(a, &env, &.{ "--build", "/D" }));
    try testing.expectError(error.PlatformTwice, parseSetup(a, &env, &.{ "--build", "linux-arm64=/D", "--image", "linux-arm64=debian:stable" }));
    try testing.expectError(error.PlatformTwice, parseSetup(a, &env, &.{ "--build", "linux-arm64=/D", "--build=linux-arm64=/E" }));
    // serve builds nothing: --build is setup's
    try testing.expectError(error.Unknown, parseServe(a, &env, &.{ records.repeat("ab", 32) ++ "/x", "--build", "linux-arm64=/D" }));

    const images = [_]sandbox.Image{.{ .platform = "linux-arm64", .image = "hive-runner-linux-arm64:0123456789ab" }};
    const text = try rememberText(a, .container, &images);
    try testing.expectEqualStrings("sandbox container\nimage linux-arm64=hive-runner-linux-arm64:0123456789ab\n", text);
    const r = try parseRemembered(a, text);
    try testing.expectEqual(sandbox.Kind.container, r.kind.?);
    try testing.expectEqualStrings("hive-runner-linux-arm64:0123456789ab", r.images[0].image);
    try testing.expectEqual(@as(usize, 0), (try parseRemembered(a, "image linux-riscv=x\ngarbage\n")).images.len);
    try testing.expectEqualStrings("hive-runner serve hive://7J1f/<name> --sandbox container --image linux-arm64=hive-runner-linux-arm64:0123456789ab", try serveLine(a, "7J1f", .container, &images));
    try testing.expectEqualStrings("hive-runner serve hive://<owner>/<name> --sandbox firecracker", try serveLine(a, null, .firecracker, &images));

    // the printed job file reads without errors, trusting this runner, for this platform
    const key = "DpQEyeiRokZQWkHkEv9YYYwUKdNyh8XTj7btgoz5rKH7";
    const file = try ci.parse(a, try firstJobFile(a, key, "holdmylatte's mac", "linux-arm64"));
    try testing.expect(file.valid());
    try testing.expectEqualStrings("holdmylatte's mac", file.runners[0].label);
    try testing.expectEqualStrings("linux-arm64", file.jobs[0].platforms[0]);
    try testing.expectEqualStrings("make test", file.jobs[0].run[0]);
}

test "serve's options" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var env: std.process.Environ.Map = .init(a);
    const owner = records.repeat("ab", 32);
    const o = try parseServe(a, &env, &.{ "hive://" ++ owner ++ "/x", "--sandbox", "container", "--image", "linux-arm64=docker.io/library/debian:stable", "--cpus=4", "--once", owner ++ "/y" });
    try testing.expectEqual(@as(usize, 2), o.hives.len);
    try testing.expectEqualStrings("y", o.hives[1].name);
    try testing.expectEqual(sandbox.Kind.container, o.kind);
    try testing.expectEqualStrings("docker.io/library/debian:stable", o.images[0].image);
    try testing.expect(o.once and o.cpus == 4);
    const b = try backendOf(a, o, .{});
    try testing.expectEqualStrings("linux-arm64", b.platforms()[0]);
    try testing.expectError(error.NoHive, parseServe(a, &env, &.{"--once"}));
    try testing.expectError(error.NeedsImage, parseServe(a, &env, &.{ owner ++ "/x", "--sandbox", "container" }));
    // HV-127: Firecracker's kernel and root file system default to what setup keeps
    const fc = try parseServe(a, &env, &.{ owner ++ "/x", "--sandbox", "firecracker", "--image", "linux-x86_64=debian:stable" });
    const fb = try backendOf(a, fc, .{ .kernel = "/c/k", .rootfs = "/c/r" });
    try testing.expectEqualStrings("/c/r", fb.firecracker.rootfs);
    // setup: the sandbox's options and --yes, no repository, nothing required
    const st = try parseSetup(a, &env, &.{ "--sandbox", "container", "--yes" });
    try testing.expect(st.yes and st.images.len == 0);
    try testing.expectError(error.SetupHive, parseSetup(a, &env, &.{owner ++ "/x"}));
    try testing.expectError(error.Unknown, parseSetup(a, &env, &.{"--once"}));
    try testing.expectError(error.Unknown, parseServe(a, &env, &.{ owner ++ "/x", "--yes" }));
    try testing.expectError(error.BadImage, parseServe(a, &env, &.{ owner ++ "/x", "--image", "linux-riscv=foo" }));
    try testing.expectError(error.BadSandbox, parseServe(a, &env, &.{ owner ++ "/x", "--sandbox", "docker" }));
    try testing.expectError(error.BadNumber, parseServe(a, &env, &.{ owner ++ "/x", "--every", "1" }));
    try testing.expectError(error.Unknown, parseServe(a, &env, &.{ owner ++ "/x", "--nope", "1" }));
    try testing.expectError(error.BadHive, parseServe(a, &env, &.{"not-a-hive"}));
    // HV-184: --deps: known kinds, once each; none by default; not on firecracker yet
    try testing.expectEqual(@as(usize, 0), o.deps.len);
    const dz = try parseServe(a, &env, &.{ owner ++ "/x", "--sandbox", "container", "--image", "linux-arm64=debian:stable", "--deps", "zig,zig", "--deps=zig" });
    try testing.expectEqual(@as(usize, 1), dz.deps.len);
    try testing.expectEqualStrings("zig", dz.deps[0]);
    try testing.expectError(error.BadDeps, parseServe(a, &env, &.{ owner ++ "/x", "--sandbox", "container", "--image", "linux-arm64=debian:stable", "--deps", "cargo" }));
    try testing.expectError(error.DepsSandbox, parseServe(a, &env, &.{ owner ++ "/x", "--sandbox", "firecracker", "--deps", "zig" }));
    try testing.expectError(error.Unknown, parseSetup(a, &env, &.{ "--deps", "zig" }));
    // HV-130 step 7: --open, its limits, favored and skipped repositories; an open runner needs no repository of its own
    const op = try parseServe(a, &env, &.{ "--open", "--sandbox", "fake", "--platform", "linux-arm64", "--open-repos", "2", "--open-minutes=90", "--open-max-timeout", "30", "--open-favor", owner ++ "/x", "--open-skip", "hive://" ++ owner ++ "/y" });
    try testing.expect(op.open and !op.no_open and op.hives.len == 0);
    try testing.expect(op.limits.repos == 2 and op.limits.minutes == 90 and op.limits.timeout == 30);
    try testing.expectEqualStrings("x", op.favor[0].name);
    try testing.expectEqualStrings("y", op.skip[0].name);
    try testing.expectEqual(card.Limits{}, (try parseServe(a, &env, &.{ "--open", "--sandbox", "fake", "--platform", "linux-arm64" })).limits);
    try testing.expectError(error.NeedsOpen, parseServe(a, &env, &.{ owner ++ "/x", "--sandbox", "fake", "--platform", "linux-arm64", "--open-repos", "2" }));
    try testing.expectError(error.OpenBoth, parseServe(a, &env, &.{ "--open", "--no-open" }));
    try testing.expectError(error.BadOpenNumber, parseServe(a, &env, &.{ "--open", "--open-repos", "0" }));
    try testing.expectError(error.BadOpenNumber, parseServe(a, &env, &.{ "--open", "--open-minutes", "x" }));
    try testing.expectError(error.BadHive, parseServe(a, &env, &.{ "--open", "--open-favor", "nope" }));
    try testing.expectError(error.Unknown, parseServe(a, &env, &.{ "--open=yes", owner ++ "/x" }));
    try testing.expectError(error.Unknown, parseSetup(a, &env, &.{"--open"}));
    // --no-open alone leaves its boards: no repository, no sandbox needed
    const no = try parseServe(a, &env, &.{"--no-open"});
    try testing.expect(no.no_open and no.hives.len == 0);
    try testing.expectError(error.NoHive, parseServe(a, &env, &.{ "--sandbox", "fake", "--platform", "linux-arm64" }));
}

test "HV-143: --disk, the job's disk" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var env: std.process.Environ.Map = .init(a);
    const owner = records.repeat("ab", 32);
    const base = [_][]const u8{ owner ++ "/x", "--sandbox", "fake", "--platform", "linux-arm64" };
    try testing.expectEqual(@as(u32, 4096), (try parseServe(a, &env, &base)).disk_mib);
    try testing.expectEqual(@as(u32, 128), (try parseServe(a, &env, &(base ++ [_][]const u8{"--disk=128"}))).disk_mib);
    try testing.expectError(error.BadNumber, parseServe(a, &env, &(base ++ [_][]const u8{ "--disk", "63" })));
    try testing.expectError(error.BadNumber, parseServe(a, &env, &(base ++ [_][]const u8{ "--disk", "lots" })));
}

test "HV-143: a job's copy runs with none of this machine's git configuration" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var base: std.process.Environ.Map = .init(a);
    try base.put("PATH", "/usr/bin:/bin");
    try base.put("HOME", "/Users/r");
    try base.put("GIT_CONFIG_PARAMETERS", "'filter.lfs.smudge'='touch /tmp/pwned'");
    try base.put("GIT_CONFIG_COUNT", "1");
    try base.put("GIT_TEMPLATE_DIR", "/evil");
    try base.put("GIT_DIR", "/elsewhere");
    const e = try jobGitEnv(a, &base);
    try testing.expectEqualStrings("/usr/bin:/bin", e.get("PATH").?);
    try testing.expectEqualStrings("/Users/r", e.get("HOME").?);
    for ([_][]const u8{ "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT", "GIT_TEMPLATE_DIR", "GIT_DIR" }) |k| try testing.expect(e.get(k) == null);
    try testing.expectEqualStrings("1", e.get("GIT_CONFIG_NOSYSTEM").?);
    try testing.expectEqualStrings("/dev/null", e.get("GIT_CONFIG_GLOBAL").?);
    try testing.expectEqualStrings("1", e.get("GIT_LFS_SKIP_SMUDGE").?);
    const flags = try std.mem.join(a, " ", &job_git_config);
    for ([_][]const u8{ "core.hooksPath=/dev/null", "core.fsmonitor=false", "protocol.allow=never", "protocol.file.allow=always" }) |f| try testing.expect(std.mem.indexOf(u8, flags, f) != null);
}

test "HV-143: free space from df -Pk" {
    try testing.expectEqual(@as(?u64, 776_432), parseDfFree("Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/disk3s1s1 971350180 13456 795066880 2% /\n"));
    try testing.expectEqual(@as(?u64, null), parseDfFree("Filesystem\n"));
    try testing.expectEqual(@as(?u64, null), parseDfFree("h\n/dev/x 1 2 lots 4 /\n"));
}

test "a job's name fits a container's 63 characters" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const commit = "0123456789abcdef0123456789abcdef01234567";
    try testing.expectEqualStrings("hive-job-0123456-test-linux-arm64-0a1b2c3d", try jobName(a, commit, "test", "linux-arm64", .{ 0x0a, 0x1b, 0x2c, 0x3d }));
    const long = try jobName(a, commit, &@as([32]u8, @splat('a')), "windows-x86_64", .{ 0xff, 0xff, 0xff, 0xff });
    try testing.expectEqual(@as(usize, 63), long.len);
    try testing.expect(std.mem.endsWith(u8, long, "-windows-x86_64-ffffffff"));
}

test "a commit's runs: its jobs on the platforms served, minus those done" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const file = try ci.parse(a,
        \\runners:
        \\  0101010101010101010101010101010101010101010101010101010101010101
        \\job test
        \\  platforms: linux-x86_64 linux-arm64 macos-arm64
        \\  run: zig build test
        \\job lint
        \\  platforms: linux-arm64
        \\  run: zig fmt --check .
        \\
    );
    try testing.expect(file.valid());
    const commit = records.repeat("c", 40);
    var done: std.StringHashMapUnmanaged(void) = .empty;
    var p = try plan(a, file, commit, &.{"linux-arm64"}, &.{}, &done);
    try testing.expectEqual(@as(usize, 2), p.len);
    try testing.expectEqualStrings("test", p[0].job.name);
    try testing.expectEqualStrings("lint", p[1].job.name);
    try done.put(a, try runKey(a, commit, "test", "linux-arm64"), {});
    p = try plan(a, file, commit, &.{ "linux-arm64", "linux-x86_64" }, &.{}, &done);
    try testing.expectEqual(@as(usize, 2), p.len);
    try testing.expectEqualStrings("linux-x86_64", p[0].platform);
    try testing.expectEqualStrings("lint", p[1].job.name);
    // a file with errors runs nothing
    const bad = try ci.parse(a, "job test\n  platforms: linux-arm64\n  run: x\n  nope: 1\n");
    try testing.expectEqual(@as(usize, 0), (try plan(a, bad, commit, &.{"linux-arm64"}, &.{}, &done)).len);
    // HV-130 step 1: `open:` is read and changes nothing yet: the same runs (open runners come in step 7)
    const with_open = try ci.parse(a, "runners:\n  0101010101010101010101010101010101010101010101010101010101010101\njob lint\n  platforms: linux-arm64\n  run: zig fmt --check .\nopen:\n  agree: 3\n");
    try testing.expect(with_open.valid() and with_open.open != null and with_open.open.?.agree == 3);
    var none: std.StringHashMapUnmanaged(void) = .empty;
    try testing.expectEqual(@as(usize, 1), (try plan(a, with_open, commit, &.{"linux-arm64"}, &.{}, &none)).len);
    // HV-184: a job with deps: runs only where the runner fetches them
    const with_deps = try ci.parse(a, "job build\n  platforms: linux-arm64\n  deps: zig\n  run: zig build test\njob lint\n  platforms: linux-arm64\n  run: true\n");
    try testing.expect(with_deps.valid());
    p = try plan(a, with_deps, commit, &.{"linux-arm64"}, &.{}, &none);
    try testing.expectEqual(@as(usize, 1), p.len);
    try testing.expectEqualStrings("lint", p[0].job.name);
    try testing.expectEqual(@as(usize, 2), (try plan(a, with_deps, commit, &.{"linux-arm64"}, &.{"zig"}, &none)).len);
}

test "a stranger's pull request waits for an approval of that very commit" {
    const tip = records.repeat("a", 40);
    const other = records.repeat("b", 40);
    const approvals = [_]views.Approval{.{ .commit = other, .author = @splat(1), .time = 1, .id = @splat(2) }};
    try testing.expectEqual(Gate.run, gate(true, &.{}, tip));
    try testing.expectEqual(Gate.wait, gate(false, &.{}, tip));
    try testing.expectEqual(Gate.wait, gate(false, &approvals, tip));
    try testing.expectEqual(Gate.run, gate(false, &approvals, other));
}

test "ext: canonical, read back as the page reads it; seq rises" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const e = try extOf(a, "refs/heads/main", "", "timed out after 5 min", 0, null);
    try testing.expect(runs.validExt(e));
    var buf: [512]u8 = undefined;
    const n = try std.base64.standard.Decoder.calcSizeForSlice(e);
    try std.base64.standard.Decoder.decode(buf[0..n], e);
    try testing.expectEqualStrings("{\"note\":\"timed out after 5 min\",\"ref\":\"refs/heads/main\"}", buf[0..n]);
    try testing.expectEqualStrings("", try extOf(a, "", "", "", 0, null));
    // a long note is cut so the ext fits
    try testing.expect(runs.validExt(try extOf(a, "refs/heads/" ++ records.repeat("x", 200), records.repeat("ab", 32), records.repeat("é", 300), 64, null)));
    // HV-130 step 7: the VM's CPUs, first (its keys sorted), as the page and extCpus read them
    const withc = try extOf(a, "refs/heads/main", "", "", 4, null);
    const m = try std.base64.standard.Decoder.calcSizeForSlice(withc);
    try std.base64.standard.Decoder.decode(buf[0..m], withc);
    try testing.expectEqualStrings("{\"cpus\":4,\"ref\":\"refs/heads/main\"}", buf[0..m]);
    try testing.expectEqual(@as(?i64, 4), extCpus(a, withc));
    try testing.expectEqual(@as(?i64, null), extCpus(a, e));
    // HV-196: over max_ext it always ends, within max_ext: the note goes first,
    // then the longer of ref and pr, then the other; cpus stays to the last
    const at_limit = "refs/heads/" ++ records.repeat("x", 200);
    const long_pr = records.repeat("ab", 32);
    const lim = try extOf(a, at_limit, long_pr, records.repeat("n", 160), 64, null);
    try testing.expect(runs.validExt(lim));
    const huge_ref = "refs/heads/" ++ records.repeat("y", 600);
    const no_ref = try extOf(a, huge_ref, long_pr, "a note", 8, null);
    try testing.expect(runs.validExt(no_ref));
    const k = try std.base64.standard.Decoder.calcSizeForSlice(no_ref);
    try std.base64.standard.Decoder.decode(buf[0..k], no_ref);
    try testing.expectEqualStrings("{\"cpus\":8,\"pr\":\"" ++ long_pr ++ "\"}", buf[0..k]);
    const only_cpus = try extOf(a, huge_ref, records.repeat("z", 600), "a note", 2, null);
    try testing.expect(runs.validExt(only_cpus));
    try testing.expectEqual(@as(?i64, 2), extCpus(a, only_cpus));
    try testing.expectEqualStrings("", try extOf(a, huge_ref, records.repeat("z", 600), records.repeat("n", 160), 0, null));
    // HV-190: att first (keys sorted), kept past the ref and pr, so with cpus it always fits
    const att: [32]u8 = @splat(0xab);
    const with_att = try extOf(a, at_limit, long_pr, records.repeat("n", 160), 64, att);
    try testing.expect(runs.validExt(with_att));
    const wa = try std.base64.standard.Decoder.calcSizeForSlice(with_att);
    try std.base64.standard.Decoder.decode(buf[0..wa], with_att);
    try testing.expect(std.mem.startsWith(u8, buf[0..wa], "{\"att\":\"" ++ records.repeat("ab", 32) ++ "\",\"cpus\":64,"));
    const att_only = try extOf(a, huge_ref, records.repeat("z", 600), records.repeat("n", 160), 255, att);
    const ao = try std.base64.standard.Decoder.calcSizeForSlice(att_only);
    try std.base64.standard.Decoder.decode(buf[0..ao], att_only);
    try testing.expectEqualStrings("{\"att\":\"" ++ records.repeat("ab", 32) ++ "\",\"cpus\":255}", buf[0..ao]);
    var last: u64 = 0;
    try testing.expectEqual(@as(u64, 1000), nextSeq(&last, 1000));
    try testing.expectEqual(@as(u64, 1001), nextSeq(&last, 1000));
    try testing.expectEqual(@as(u64, 5000), nextSeq(&last, 5000));
}

test "the log: header, the tail of the output, the result; never past max_log" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const short = try logText(a, "head\n", .{ .result = .passed, .output = "out" }, "foot\n");
    try testing.expectEqualStrings("head\nout\nfoot\n", short);
    const big = try a.alloc(u8, runs.max_log + 5000);
    @memset(big, 'x');
    big[big.len - 1] = '\n';
    const long = try logText(a, "head\n", .{ .result = .failed, .output = big, .cut = 100 }, "foot\n");
    try testing.expect(long.len <= runs.max_log);
    try testing.expect(std.mem.indexOf(u8, long, "bytes of output before this were cut") != null);
    try testing.expect(std.mem.endsWith(u8, long, "x\nfoot\n"));
    _ = try chunks.buildState(a, long); // a chunk holds it
}

test {
    _ = sandbox;
    _ = setup;
    _ = deps;
    _ = sandbox.outputs;
}
