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
//! Options: `--sandbox container|firecracker` (default: container on macOS,
//! firecracker on Linux), `--image <platform>=<image>` (container: at least
//! one; firecracker: the image setup built the root file system from),
//! `--kernel <file> --rootfs <file>` (firecracker: overrides for what setup
//! keeps in `<dir>/firecracker/`), `--cpus <n>` (default 2), `--memory <MiB>`
//! (default 4096), `--every <seconds>`, `--once`, `--dir <folder>`; setup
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
const remote = helper;
const mcp = helper.mcp;
const pr = helper.pr;
const cache = helper.chunk_cache;
const sandbox = @import("sandbox.zig");
const setup = @import("setup.zig");
const card = @import("card.zig");
const profile = @import("profile");
const options = @import("build_options");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
const Key = records.Key;

const ci_wasm = @embedFile("ci.wasm");
const profile_wasm = @embedFile("profile.wasm");

pub const usage =
    \\usage: hive-runner init [--owner <key>] [--label <text>]
    \\       hive-runner key
    \\       hive-runner profile [--owner <key> | --no-owner] [--label <text> | --no-label]
    \\       hive-runner setup [--sandbox container|firecracker] [--image <platform>=<image>]…
    \\             [--kernel <file>] [--rootfs <file>] [--dir <folder>] [--yes]
    \\       hive-runner serve <hive>… [--sandbox container|firecracker] [--image <platform>=<image>]…
    \\             [--kernel <file> --rootfs <file>] [--cpus <n>] [--memory <MiB>] [--every <seconds>] [--once] [--dir <folder>]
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
        try initCommand(gpa, io, env, true);
        if (edit.owner != .keep or edit.label != .keep) return profileCommand(gpa, io, env, edit);
        return;
    }
    if (std.mem.eql(u8, sub, "key")) return initCommand(gpa, io, env, false);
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

fn initCommand(gpa: Allocator, io: Io, env: *std.process.Environ.Map, make: bool) !void {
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
    std.debug.print(
        \\To let it run a repository's jobs, list it in .hive/ci on the repository's default branch:
        \\
        \\runners:
        \\  {s}  # this runner
        \\
        \\Then: hive-runner serve hive://<owner>/<name> (see hive-runner --help).
        \\
    , .{key});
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
    try node.put(gpa, profile_wasm, &pk, state);
    _ = io;
    const back = node.get(gpa, freenet.types.blake3(&.{ &freenet.types.codeHash(profile_wasm), &pk })) catch null;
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
        \\To finish the link, that person adds this runner in Hive: Home → My runners → {s}
        \\
    , .{ freenet.types.encodeBase58(&o58, &o), key }) else std.debug.print("This runner's card names nobody: it is nobody's runner.\n", .{});
}

/// serve, at its start: the card's platforms and repositories as this serve has
/// them, written only when the runner has a card and they changed.
fn refreshCard(c: *Ctx, key_path: []const u8, platforms: []const []const u8, served: []const []const u8) void {
    var arena: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cpath = cardPath(a, key_path) catch return;
    const had = (loadStored(a, c.io, cpath) catch return) orelse return;
    var now = had.card;
    now.platforms = card.tidyPlatforms(a, platforms) catch return;
    now.served = served[0..@min(served.len, card.max_served)];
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
    kernel: ?[]const u8 = null,
    rootfs: ?[]const u8 = null,
    /// The fake sandbox's platforms (tests).
    platforms: []const []const u8 = &.{},
    cpus: u8 = 2,
    memory_mib: u32 = 4096,
    every_s: u32 = 60,
    once: bool = false,
    dir: ?[]const u8 = null,
    /// setup: what it offers is done without asking.
    yes: bool = false,
};

const ServeError = error{ NoHive, BadHive, BadSandbox, BadImage, BadPlatform, BadNumber, MissingValue, Unknown, NeedsImage, SetupHive };

fn serveMessage(err: ServeError) []const u8 {
    return switch (err) {
        error.NoHive => "name at least one repository to serve: hive://<owner>/<name>",
        error.BadHive => "that isn't a repository: hive://<owner>/<name> (owner in base58 or 64 hex)",
        error.BadSandbox => "--sandbox is container (macOS) or firecracker (Linux)",
        error.BadImage => "--image is <platform>=<image>, a platform the job file names (linux-arm64, linux-x86_64)",
        error.BadPlatform => "--platform names a platform the job file names (linux-x86_64, …)",
        error.BadNumber => "--cpus (1–64), --memory (MiB, 256–1048576) and --every (seconds, 5–86400) take numbers",
        error.MissingValue => "an option is missing its value",
        error.NeedsImage => "--sandbox container needs at least one --image <platform>=<image> (an OCI image with what your jobs need)",
        error.SetupHive => "setup checks this machine, not a repository: hive-runner setup [--sandbox …] [--image …]",
        error.Unknown => "unknown option",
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
    _ = env;
    var hives: std.ArrayList(views.Where) = .empty;
    var images: std.ArrayList(sandbox.Image) = .empty;
    var platforms: std.ArrayList([]const u8) = .empty;
    var out: Serve = .{ .hives = &.{}, .kind = if (builtin.os.tag == .linux) .firecracker else .container };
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
            if (std.mem.eql(u8, name, "--once") or std.mem.eql(u8, name, "--yes")) return error.Unknown;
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
            } else if (std.mem.eql(u8, name, "--platform")) {
                if (!knownPlatform(value)) return error.BadPlatform;
                try platforms.append(gpa, value);
            } else if (std.mem.eql(u8, name, "--kernel")) {
                out.kernel = value;
            } else if (std.mem.eql(u8, name, "--rootfs")) {
                out.rootfs = value;
            } else if (std.mem.eql(u8, name, "--dir")) {
                out.dir = value;
            } else if (std.mem.eql(u8, name, "--cpus")) {
                out.cpus = std.fmt.parseInt(u8, value, 10) catch return error.BadNumber;
                if (out.cpus == 0 or out.cpus > 64) return error.BadNumber;
            } else if (std.mem.eql(u8, name, "--memory")) {
                out.memory_mib = std.fmt.parseInt(u32, value, 10) catch return error.BadNumber;
                if (out.memory_mib < 256 or out.memory_mib > 1 << 20) return error.BadNumber;
            } else if (std.mem.eql(u8, name, "--every")) {
                out.every_s = std.fmt.parseInt(u32, value, 10) catch return error.BadNumber;
                if (out.every_s < 5 or out.every_s > 86400) return error.BadNumber;
            } else return error.Unknown;
        } else {
            if (mode == .setup) return error.SetupHive;
            try hives.append(gpa, mcp.parseWhere(arg) catch return error.BadHive);
        }
    }
    out.hives = hives.items;
    out.images = images.items;
    out.platforms = platforms.items;
    if (mode == .setup) return out;
    if (hives.items.len == 0) return error.NoHive;
    switch (out.kind) {
        .container => if (out.images.len == 0) return error.NeedsImage,
        // HV-127: the kernel and root file system setup keeps, unless given
        .firecracker => {},
        .fake => if (out.platforms.len == 0) return error.BadPlatform,
    }
    return out;
}

/// The backend `opts` describe; a Firecracker one's kernel and root file
/// system as setup's checks found them (`vm`).
pub fn backendOf(gpa: Allocator, opts: Serve, vm: struct { kernel: ?[]const u8 = null, rootfs: ?[]const u8 = null }) !sandbox.Backend {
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
        } },
        .fake => .{ .fake = .{ .platform_names = opts.platforms } },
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

/// The runs of `commit` to do: each job on each of its platforms this
/// runner serves, minus those `done` has (keys from `runKey`).
pub fn plan(gpa: Allocator, file: ci.File, commit: []const u8, served: []const []const u8, done: *const std.StringHashMapUnmanaged(void)) ![]Planned {
    var out: std.ArrayList(Planned) = .empty;
    if (!file.valid()) return out.items;
    for (file.jobs) |job| for (job.platforms) |p| {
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

/// A line's `ext`: canonical base64 of {"ref"|"pr", "note"} (runs.zig).
pub fn extOf(gpa: Allocator, ref: []const u8, pull: []const u8, note: []const u8) ![]const u8 {
    var j: Io.Writer.Allocating = .init(gpa);
    var s: std.json.Stringify = .{ .writer = &j.writer };
    try s.beginObject();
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
    const b64 = try gpa.alloc(u8, std.base64.standard.Encoder.calcSize(json.len));
    _ = std.base64.standard.Encoder.encode(b64, json);
    if (b64.len > runs.max_ext) return extOf(gpa, ref, pull, "");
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
};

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
    last_seq: u64 = 0,
    ci_code: [32]u8,
    /// counts, for --once's summary and the tests
    posted: usize = 0,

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
    // HV-127: setup's checks first, doing nothing: quiet when they pass
    var sys: setup.System = .{ .io = io, .gpa = gpa };
    const report = try setup.check(gpa, sys.host(env), setupOptions(gpa, opts, dir, false));
    const said = try setup.format(gpa, report, true);
    if (!report.ready()) fatal("the {t} sandbox can't run jobs here yet:\n{s}hive-runner setup checks it all and offers what it can do", .{ opts.kind, said });
    if (said.len > 0) std.debug.print("hive-runner: serving, but:\n{s}", .{said});
    const backend = try backendOf(gpa, opts, .{ .kernel = report.kernel, .rootfs = report.rootfs });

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
        .ci_code = freenet.types.codeHash(ci_wasm),
    };
    defer c.node.deinit();
    try c.git.env.put("GIT_TERMINAL_PROMPT", "0");

    var b58: [64]u8 = undefined;
    var repos: std.ArrayList(Repo) = .empty;
    for (opts.hives) |w| {
        const owner = freenet.types.encodeBase58(&b58, &w.owner);
        const owner_hex = std.fmt.bytesToHex(w.owner, .lower);
        try repos.append(gpa, .{
            .where = w,
            .url = try std.fmt.allocPrint(gpa, "hive://{s}/{s}", .{ owner, w.name }),
            .label = try std.fmt.allocPrint(gpa, "{s}…/{s}", .{ owner[0..@min(6, owner.len)], w.name }),
            .clone = try std.fs.path.join(gpa, &.{ abs_dir, "repos", &owner_hex, w.name }),
        });
    }
    {
        var served: std.ArrayList([]const u8) = .empty;
        for (opts.hives) |w| try served.append(gpa, try card.servedName(gpa, freenet.types.encodeBase58(&b58, &w.owner), w.name));
        refreshCard(&c, path, backend.platforms(), served.items);
    }
    say("key {s}; {t} sandbox for {s}; node {s}; {d} repositor{s}", .{ freenet.types.encodeBase58(&b58, &c.key), opts.kind, try std.mem.join(gpa, ", ", backend.platforms()), c.node.node(), repos.items.len, if (repos.items.len == 1) "y" else "ies" });

    while (true) {
        for (repos.items) |*r| {
            var arena: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
            defer arena.deinit();
            pollRepo(&c, r, arena.allocator()) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => warn("{s}: {t}", .{ r.label, err }),
            };
        }
        if (opts.once) break;
        io.sleep(.fromSeconds(opts.every_s), .awake) catch {};
    }
    say("done: {d} line{s} posted", .{ c.posted, if (c.posted == 1) "" else "s" });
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
    var images: std.ArrayList(u8) = .empty;
    for (opts.images) |im| try images.print(gpa, " --image {s}={s}", .{ im.platform, im.image });
    std.debug.print("Ready: hive-runner serve hive://<owner>/<name> --sandbox {t}{s}{s}\n", .{ opts.kind, images.items, if (has_key) "" else "\n(first: hive-runner init makes the runner's key)" });
}

fn exists(io: Io, path: []const u8) bool {
    Io.Dir.cwd().access(io, path, .{}) catch return false;
    return true;
}

/// git in `dir` (a path), its output; null on an error exit (stderr kept in `why`).
fn gitIn(c: *Ctx, a: Allocator, dir: []const u8, args: []const []const u8, why: ?*[]const u8) !?[]const u8 {
    const argv = try std.mem.concat(a, []const u8, &.{ &.{ "git", "-C", dir }, args });
    const r = try std.process.run(a, c.io, .{ .argv = argv, .environ_map = &c.git.env });
    if (r.term.success()) return r.stdout;
    if (why) |w| w.* = std.mem.trim(u8, r.stderr, " \r\n");
    return null;
}

fn pollRepo(c: *Ctx, r: *Repo, a: Allocator) !void {
    const repo = c.node.repo(a, r.where) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ToolFailed => {
            warn("{s}: {s}", .{ r.label, c.node.message });
            return;
        },
    };
    if (repo.archived or repo.moved) {
        if (try c.once(r, "archived")) say("{s} is {s}: nothing to run", .{ r.label, if (repo.moved) "moved" else "archived" });
        return;
    }
    const default = repo.default_branch orelse {
        if (try c.once(r, "empty")) say("{s} has no branches yet", .{r.label});
        return;
    };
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
        return;
    }
    if (!file.trusts(c.key)) {
        if (try c.once(r, try std.fmt.allocPrint(a, "untrusted {s}", .{default.target}))) {
            var b58: [64]u8 = undefined;
            say("{s}: {s} on {s} doesn't list this runner, so it runs nothing there. A maintainer adds it:\n\nrunners:\n  {s}  # this runner\n", .{ r.label, ci.path, default.name, freenet.types.encodeBase58(&b58, &c.key) });
        }
        return;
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
    const todo = try plan(a, file, commit, c.backend.platforms(), &r.done);
    if (todo.len == 0) return;
    say("{s}: {s} at {s}: {d} run{s}", .{ r.label, where, commit[0..7], todo.len, if (todo.len == 1) "" else "s" });
    const ext = try extOf(a, ref, pull, "");

    // queued, all at once
    var lines: std.ArrayList([]const u8) = .empty;
    for (todo) |t| try lines.append(a, try runs.sign(a, c.kp, r.params, .{ .commit = commit, .job = t.job.name, .platform = t.platform, .seq = nextSeq(&c.last_seq, nowMs(c.io)), .status = .queued, .ext = ext }));
    try post(c, r, a, lines.items);

    for (todo) |t| try runOne(c, r, a, commit, ref, pull, t);
}

fn runOne(c: *Ctx, r: *Repo, a: Allocator, commit: []const u8, ref: []const u8, pull: []const u8, t: Planned) !void {
    const started = nowS(c.io);
    const base: runs.Run = .{ .commit = commit, .job = t.job.name, .platform = t.platform, .seq = 0, .status = .running, .started = started, .ext = try extOf(a, ref, pull, "") };
    var running = base;
    running.seq = nextSeq(&c.last_seq, nowMs(c.io));
    try post(c, r, a, &.{try runs.sign(a, c.kp, r.params, running)});

    // the job's folder: a fresh copy of the commit (never the runner's clone) and job.sh
    var rnd: [4]u8 = undefined;
    c.io.random(&rnd);
    const name = try jobName(a, commit, t.job.name, t.platform, rnd);
    const job_dir = try std.fs.path.join(a, &.{ c.dir, "jobs", name });
    const src = try std.fs.path.join(a, &.{ job_dir, "src" });
    defer Io.Dir.cwd().deleteTree(c.io, job_dir) catch {};
    try Io.Dir.cwd().createDirPath(c.io, job_dir);
    var why: []const u8 = "";
    const outcome: sandbox.Outcome = blk: {
        if (try gitIn(c, a, c.dir, &.{ "clone", "--quiet", "--no-hardlinks", "--no-checkout", r.clone, src }, &why) == null or
            try gitIn(c, a, src, &.{ "checkout", "--quiet", "--detach", commit }, &why) == null)
            break :blk .{ .result = .@"error", .output = "", .problem = try std.fmt.allocPrint(a, "couldn't check the commit out: {s}", .{why}) };
        _ = try gitIn(c, a, src, &.{ "remote", "remove", "origin" }, null);
        try Io.Dir.cwd().writeFile(c.io, .{ .sub_path = try std.fs.path.join(a, &.{ job_dir, "job.sh" }), .data = try sandbox.script(a, t.job, .{ .commit = commit, .platform = t.platform, .ref = ref, .pull = pull }) });
        say("{s}: {s} on {s} at {s}…", .{ r.label, t.job.name, t.platform, commit[0..7] });
        break :blk try c.backend.run(a, c.io, .{
            .dir = job_dir,
            .name = name,
            .platform = t.platform,
            .cpus = c.opts.cpus,
            .memory_mib = c.opts.memory_mib,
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
    const header = try std.fmt.allocPrint(a, "hive-runner {s} · {s} · job {s} on {s} · commit {s}{s}{s}\nrunner {s}\n\n", .{
        options.version,                       @tagName(c.opts.kind),                    t.job.name, t.platform, commit,
        if (pull.len > 0) " · pull request #" else if (ref.len > 0) " · " else "",
        if (pull.len > 0) pull[0..7] else ref, freenet.types.encodeBase58(&b58, &c.key),
    });
    const footer = try std.fmt.allocPrint(a, "\nhive-runner: {s}{s}{s} in {d} s\n", .{ @tagName(status), if (note.len > 0) ": " else "", note, ended - started });
    const log = try logText(a, header, outcome, footer);

    // the log as a chunk (content-addressed: putting it twice is harmless)
    const state = try chunks.buildState(a, log);
    const log_id = freenet.types.blake3(&.{state});
    var log_ok = true;
    c.node.put(a, remote.chunk_wasm, &log_id, state) catch |err| switch (err) {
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
    done.ext = try extOf(a, ref, pull, note);
    try post(c, r, a, &.{try runs.sign(a, c.kp, r.params, done)});
    try r.done.put(c.gpa, try c.gpa.dupe(u8, try runKey(a, commit, t.job.name, t.platform)), {});
    say("{s}: {s} on {s} at {s}: {s}{s}{s}", .{ r.label, t.job.name, t.platform, commit[0..7], @tagName(status), if (note.len > 0) " (" else "", if (note.len > 0) try std.fmt.allocPrint(a, "{s})", .{note}) else "" });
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
    c.node.put(a, ci_wasm, r.params, state) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ToolFailed => {
            warn("{s}: couldn't post to this runner's results: {s}", .{ r.label, c.node.message });
            return;
        },
    };
    r.exists = true;
    c.posted += lines.len;
}

// ---- tests -----------------------------------------------------------------------------------

const testing = std.testing;

test {
    _ = card; // HV-130 step 4: the card's own tests, with the shared vectors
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
    var p = try plan(a, file, commit, &.{"linux-arm64"}, &done);
    try testing.expectEqual(@as(usize, 2), p.len);
    try testing.expectEqualStrings("test", p[0].job.name);
    try testing.expectEqualStrings("lint", p[1].job.name);
    try done.put(a, try runKey(a, commit, "test", "linux-arm64"), {});
    p = try plan(a, file, commit, &.{ "linux-arm64", "linux-x86_64" }, &done);
    try testing.expectEqual(@as(usize, 2), p.len);
    try testing.expectEqualStrings("linux-x86_64", p[0].platform);
    try testing.expectEqualStrings("lint", p[1].job.name);
    // a file with errors runs nothing
    const bad = try ci.parse(a, "job test\n  platforms: linux-arm64\n  run: x\n  nope: 1\n");
    try testing.expectEqual(@as(usize, 0), (try plan(a, bad, commit, &.{"linux-arm64"}, &done)).len);
    // HV-130 step 1: `open:` is read and changes nothing yet: the same runs (open runners come in step 7)
    const open = try ci.parse(a, "runners:\n  0101010101010101010101010101010101010101010101010101010101010101\njob lint\n  platforms: linux-arm64\n  run: zig fmt --check .\nopen:\n  agree: 3\n");
    try testing.expect(open.valid() and open.open != null and open.open.?.agree == 3);
    var none: std.StringHashMapUnmanaged(void) = .empty;
    try testing.expectEqual(@as(usize, 1), (try plan(a, open, commit, &.{"linux-arm64"}, &none)).len);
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
    const e = try extOf(a, "refs/heads/main", "", "timed out after 5 min");
    try testing.expect(runs.validExt(e));
    var buf: [512]u8 = undefined;
    const n = try std.base64.standard.Decoder.calcSizeForSlice(e);
    try std.base64.standard.Decoder.decode(buf[0..n], e);
    try testing.expectEqualStrings("{\"note\":\"timed out after 5 min\",\"ref\":\"refs/heads/main\"}", buf[0..n]);
    try testing.expectEqualStrings("", try extOf(a, "", "", ""));
    // a long note is cut so the ext fits
    try testing.expect(runs.validExt(try extOf(a, "refs/heads/" ++ records.repeat("x", 200), records.repeat("ab", 32), records.repeat("é", 300))));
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
}
