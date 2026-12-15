//! HV-184: a job's dependencies (`deps:` in `.hive/ci`), fetched by the
//! runner before the job, so the job itself still runs with no network.
//! Phase 1 knows `zig`; cargo, npm, pip and go come later (ci.zig dep_kinds).
//!
//! `deps: zig`, for a job on Apple's container (the runner's owner turns it
//! on: `hive-runner serve --deps zig`):
//!
//! 1. **What's needed.** Every `.hash = "…"` in the checkout's build.zig.zon
//!    files (the root's and those of path dependencies; not in zig-pkg/,
//!    .zig-cache/ or .git/), and, through the runner's cache, the packages
//!    those name in turn (each cached package's `.needs`).
//! 2. **Fetch, only when something's missing**: a VM of its own, the same
//!    image as the job's, with the network, given only the checkout's
//!    build.zig.zon files and a stub build.zig (no other file of the
//!    repository, no `run:`, no
//!    `env:`), the packages the cache has, and a host folder at /out. It runs
//!    `zig build --fetch=all`, which reads build.zig.zon and fetches every
//!    dependency, lazy ones too, checking each against its `.hash` (a missing
//!    or wrong hash fails it); checked on Zig 0.17, it never compiles or runs
//!    build.zig. Each package it fetched goes to /out as `<hash>.tar`. Its
//!    folder is a volume of its own size (`fetch_disk_mib`), its time
//!    `fetch_timeout_s`.
//! 3. **Verify, before the cache keeps anything**: a second VM, no network,
//!    unpacks each new package and asks `zig fetch <folder>` for its hash; only
//!    one whose hash is its name is kept. The cache is shared by every
//!    repository the runner serves (open ones too), so a package in it must
//!    be what its name says, whatever happened in the fetch VM.
//! 4. **The job** gets the packages it needs as tars in `<job>/deps/zig/`,
//!    and job.sh unpacks them into the checkout's `zig-pkg/` (sandbox.zig
//!    `zig_pkg_prelude`), where Zig 0.17 looks before fetching: `zig build`
//!    works with no flag and no network.
//!
//! The cache: `<runner dir>/deps/zig/<hash>.tar` and `<hash>.needs` (the
//! hashes its build.zig.zon names; its mtime is the last use). Past 30 days
//! unused a package goes, then the least recently used until it's under
//! `max_cache_bytes`.
//!
//! The fetch VM's network is the backend's default one: what a build.zig.zon
//! names is fetched, wherever it is, including addresses on the runner's own
//! network (no allowlist fits Zig's arbitrary URLs). docs/ci/runner.md says so to
//! runner owners; tasks/HV-184 tracks it.

const std = @import("std");
const ci = @import("ci");
const sandbox = @import("sandbox.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;

/// What the cache keeps at most.
pub const max_cache_bytes: u64 = 4 << 30;
/// A package unused this long goes.
pub const max_age_ns: i96 = 30 * std.time.ns_per_day;
/// The fetch VM's time and disk (its zig cache, the packages, their tars).
pub const fetch_timeout_s: u32 = 600;
pub const fetch_disk_mib: u32 = 2048;
/// The verify VM's (each package unpacked and hashed).
pub const verify_timeout_s: u32 = 300;
pub const verify_disk_mib: u32 = 3 * 2048;
/// At most this many build.zig.zon files and hashes are read from a checkout.
pub const max_zon_files = 64;
pub const max_hashes = 256;
const max_zon_bytes = 1 << 20;

/// A package's name as Zig writes it in zig-pkg/ and `.hash`:
/// `name-version-hash` (or an older `1220…` multihash), a file name safe
/// anywhere: letters, digits, `.`, `_`, `-`, not starting with `.`.
pub fn validPackage(name: []const u8) bool {
    if (name.len == 0 or name.len > 200 or name[0] == '.' or name[0] == '-') return false;
    for (name) |c| if (!(std.ascii.isAlphanumeric(c) or c == '.' or c == '_' or c == '-')) return false;
    return true;
}

/// Every `.hash = "…"` in a build.zig.zon's text, valid names only, added to
/// `out` once each.
pub fn zonHashes(gpa: Allocator, text: []const u8, out: *std.ArrayList([]const u8)) !void {
    var i: usize = 0;
    while (std.mem.indexOfPos(u8, text, i, ".hash")) |at| {
        i = at + 5;
        var j = i;
        while (j < text.len and (text[j] == ' ' or text[j] == '\t' or text[j] == '\r' or text[j] == '\n')) j += 1;
        if (j >= text.len or text[j] != '=') continue;
        j += 1;
        while (j < text.len and (text[j] == ' ' or text[j] == '\t' or text[j] == '\r' or text[j] == '\n')) j += 1;
        if (j >= text.len or text[j] != '"') continue;
        const end = std.mem.indexOfScalarPos(u8, text, j + 1, '"') orelse break;
        const name = text[j + 1 .. end];
        i = end + 1;
        if (!validPackage(name) or has(out.items, name) or out.items.len >= max_hashes) continue;
        try out.append(gpa, try gpa.dupe(u8, name));
    }
}

fn has(list: []const []const u8, name: []const u8) bool {
    for (list) |x| if (std.mem.eql(u8, x, name)) return true;
    return false;
}

/// The checkout's build.zig.zon files (paths relative to `src`): the root's
/// first, then those of path dependencies, not in zig-pkg/, .zig-cache/,
/// zig-out/, .git/ or node_modules/.
pub fn zonFiles(gpa: Allocator, io: Io, src: []const u8) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    var dir = Io.Dir.cwd().openDir(io, src, .{ .iterate = true }) catch return out.items;
    defer dir.close(io);
    var w = try dir.walkSelectively(gpa);
    defer w.deinit();
    var root_seen = false;
    while (try w.next(io)) |e| {
        switch (e.kind) {
            .directory => {
                const skip = for ([_][]const u8{ "zig-pkg", ".zig-cache", "zig-cache", "zig-out", ".git", "node_modules" }) |n| {
                    if (std.mem.eql(u8, e.basename, n)) break true;
                } else false;
                if (!skip and e.depth() < 8) try w.enter(io, e);
            },
            .file => if (std.mem.eql(u8, e.basename, "build.zig.zon")) {
                const p = try gpa.dupe(u8, e.path);
                if (std.mem.eql(u8, p, "build.zig.zon")) {
                    root_seen = true;
                    try out.insert(gpa, 0, p);
                } else try out.append(gpa, p);
                if (out.items.len >= max_zon_files) break;
            },
            else => {},
        }
    }
    if (!root_seen) return &.{};
    return out.items;
}

/// What the checkout's build.zig.zon files name.
pub fn checkoutHashes(gpa: Allocator, io: Io, src: []const u8, files: []const []const u8) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    var dir = try Io.Dir.cwd().openDir(io, src, .{});
    defer dir.close(io);
    for (files) |f| {
        const text = dir.readFileAlloc(io, f, gpa, .limited(max_zon_bytes)) catch continue;
        try zonHashes(gpa, text, &out);
    }
    return out.items;
}

pub const Needed = struct {
    /// in the cache: given to the job
    have: []const []const u8,
    /// not in the cache: the fetch phase's
    missing: []const []const u8,
};

/// `roots` and what the cached ones need, in turn: split by what the cache has.
pub fn needed(gpa: Allocator, io: Io, cache_dir: []const u8, roots: []const []const u8) !Needed {
    var have: std.ArrayList([]const u8) = .empty;
    var missing: std.ArrayList([]const u8) = .empty;
    var todo: std.ArrayList([]const u8) = .empty;
    try todo.appendSlice(gpa, roots);
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    var dir = Io.Dir.cwd().openDir(io, cache_dir, .{}) catch null;
    defer if (dir) |*d| d.close(io);
    while (todo.pop()) |name| {
        if (seen.contains(name) or seen.count() >= max_hashes) continue;
        try seen.put(gpa, name, {});
        const d = dir orelse {
            try missing.append(gpa, name);
            continue;
        };
        const tar = try std.fmt.allocPrint(gpa, "{s}.tar", .{name});
        const needs_name = try std.fmt.allocPrint(gpa, "{s}.needs", .{name});
        const needs = d.readFileAlloc(io, needs_name, gpa, .limited(64 << 10)) catch null;
        if (needs == null or !exists(io, d, tar)) {
            try missing.append(gpa, name);
            continue;
        }
        try have.append(gpa, name);
        var it = std.mem.tokenizeAny(u8, needs.?, " \t\r\n");
        while (it.next()) |n| if (validPackage(n)) try todo.append(gpa, n);
    }
    sortNames(have.items);
    sortNames(missing.items);
    return .{ .have = have.items, .missing = missing.items };
}

fn sortNames(list: [][]const u8) void {
    std.mem.sort([]const u8, list, {}, struct {
        fn lt(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.lt);
}

fn exists(io: Io, d: Io.Dir, name: []const u8) bool {
    const st = d.statFile(io, name, .{ .follow_symlinks = false }) catch return false;
    return st.kind == .file;
}

/// The fetch folder's build.zig: `zig build --fetch` needs one to be there.
pub const stub_build_zig = "// hive-runner (HV-184): the fetch phase's stand-in; zig build --fetch doesn't compile it\npub fn build(_: anytype) void {}\n";

/// The fetch VM's script, in a folder holding `src/` (the checkout's
/// build.zig.zon files only) and `deps/zig/` (the cached packages it has).
pub const fetch_script =
    \\#!/bin/sh
    \\# hive-runner: a job's zig dependencies (HV-184), fetched with the network; no command of the job runs here
    \\exec 2>&1
    \\here=$(cd "$(dirname "$0")" && pwd) || exit 125
    \\out=${HIVE_OUT:-/out}
    \\cd "$here/src" || exit 125
    \\rm -rf zig-pkg && mkdir zig-pkg || exit 125
    \\for t in "$here"/deps/zig/*.tar; do
    \\  [ -e "$t" ] || continue
    \\  n=$(basename "$t" .tar)
    \\  mkdir "zig-pkg/$n" && tar -xf "$t" -C "zig-pkg/$n" || exit 125
    \\done
    \\export ZIG_GLOBAL_CACHE_DIR="$here/zig-global-cache"
    \\printf '%s\n' '$ zig build --fetch=all'
    \\zig build --fetch=all || { s=$?; printf 'hive-runner: zig could not fetch the dependencies (exit %d)\n' "$s"; exit "$s"; }
    \\for d in zig-pkg/*; do
    \\  [ -d "$d" ] || continue
    \\  n=$(basename "$d")
    \\  [ -e "$here/deps/zig/$n.tar" ] && continue
    \\  tar -cf "$out/$n.tar" -C "$d" . || exit 125
    \\  printf 'hive-runner: fetched %s\n' "$n"
    \\done
    \\exit 0
    \\
;

/// The verify VM's script, in a folder holding `pkgs/<name>.tar`: a line
/// `HIVE-PKG <name> <hash> <what it needs>…` for each package zig hashes.
pub const verify_script =
    \\#!/bin/sh
    \\# hive-runner: each fetched zig package checked against its name (HV-184), with no network
    \\exec 2>&1
    \\here=$(cd "$(dirname "$0")" && pwd) || exit 125
    \\export ZIG_GLOBAL_CACHE_DIR="$here/zig-global-cache"
    \\for t in "$here"/pkgs/*.tar; do
    \\  [ -e "$t" ] || continue
    \\  n=$(basename "$t" .tar)
    \\  d="$here/v/$n"
    \\  mkdir -p "$d" && tar -xf "$t" -C "$d" || { printf 'HIVE-BAD %s\n' "$n"; continue; }
    \\  h=$(zig fetch "$d" 2>/dev/null) || { printf 'HIVE-BAD %s\n' "$n"; continue; }
    \\  needs=$(grep -o '\.hash[[:space:]]*=[[:space:]]*"[^"]*"' "$d/build.zig.zon" 2>/dev/null | sed 's/.*"\(.*\)"/\1/' | tr '\n' ' ')
    \\  printf 'HIVE-PKG %s %s %s\n' "$n" "$h" "$needs"
    \\done
    \\exit 0
    \\
;

pub const Verified = struct { name: []const u8, needs: []const []const u8 };

/// The verify VM's output: the packages whose hash is their name (and that
/// were asked about: `asked`).
pub fn parseVerify(gpa: Allocator, output: []const u8, asked: []const []const u8) ![]const Verified {
    var out: std.ArrayList(Verified) = .empty;
    var lines = std.mem.splitScalar(u8, output, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (!std.mem.startsWith(u8, line, "HIVE-PKG ")) continue;
        var it = std.mem.tokenizeScalar(u8, line["HIVE-PKG ".len..], ' ');
        const name = it.next() orelse continue;
        const hash = it.next() orelse continue;
        if (!std.mem.eql(u8, name, hash) or !validPackage(name) or !has(asked, name)) continue;
        var dup = false;
        for (out.items) |v| dup = dup or std.mem.eql(u8, v.name, name);
        if (dup) continue;
        var needs: std.ArrayList([]const u8) = .empty;
        while (it.next()) |n| if (validPackage(n) and !has(needs.items, n) and needs.items.len < max_hashes) try needs.append(gpa, try gpa.dupe(u8, n));
        try out.append(gpa, .{ .name = try gpa.dupe(u8, name), .needs = needs.items });
    }
    return out.items;
}

/// The packages a fetch left in `out_dir` (`<name>.tar`), not already in `have`.
pub fn fetched(gpa: Allocator, io: Io, out_dir: []const u8, have: []const []const u8) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    var d = Io.Dir.cwd().openDir(io, out_dir, .{ .iterate = true }) catch return out.items;
    defer d.close(io);
    var it = d.iterate();
    while (try it.next(io)) |e| {
        if (e.kind != .file or !std.mem.endsWith(u8, e.name, ".tar")) continue;
        const name = e.name[0 .. e.name.len - 4];
        if (!validPackage(name) or has(have, name)) continue;
        try out.append(gpa, try gpa.dupe(u8, name));
    }
    sortNames(out.items);
    return out.items;
}

/// Keeps a verified package: its tar moved from `from_dir`, its `.needs` written.
pub fn keep(gpa: Allocator, io: Io, cache_dir: []const u8, from_dir: []const u8, v: Verified) !void {
    var cache = try Io.Dir.cwd().createDirPathOpen(io, cache_dir, .{});
    defer cache.close(io);
    var from = try Io.Dir.cwd().openDir(io, from_dir, .{});
    defer from.close(io);
    const tar = try std.fmt.allocPrint(gpa, "{s}.tar", .{v.name});
    try Io.Dir.rename(from, tar, cache, tar, io);
    try cache.writeFile(io, .{ .sub_path = try std.fmt.allocPrint(gpa, "{s}.needs", .{v.name}), .data = try std.mem.join(gpa, "\n", v.needs) });
}

/// Marks packages used now: their `.needs` written again (its mtime is the last use).
pub fn touch(gpa: Allocator, io: Io, cache_dir: []const u8, names: []const []const u8) void {
    var cache = Io.Dir.cwd().openDir(io, cache_dir, .{}) catch return;
    defer cache.close(io);
    for (names) |n| {
        const needs_name = std.fmt.allocPrint(gpa, "{s}.needs", .{n}) catch return;
        const text = cache.readFileAlloc(io, needs_name, gpa, .limited(64 << 10)) catch continue;
        cache.writeFile(io, .{ .sub_path = needs_name, .data = text }) catch {};
    }
}

/// Copies the cached packages `names` into `<job dir>/deps/zig/`.
pub fn give(gpa: Allocator, io: Io, cache_dir: []const u8, job_dir: []const u8, names: []const []const u8) !void {
    var cache = try Io.Dir.cwd().openDir(io, cache_dir, .{});
    defer cache.close(io);
    var dest = try Io.Dir.cwd().createDirPathOpen(io, try std.fs.path.join(gpa, &.{ job_dir, "deps", "zig" }), .{});
    defer dest.close(io);
    for (names) |n| {
        const tar = try std.fmt.allocPrint(gpa, "{s}.tar", .{n});
        try Io.Dir.copyFile(cache, tar, dest, tar, io, .{});
    }
}

/// Packages unused for `age_ns` go, then the least recently used until the
/// tars come to at most `limit`. Quiet: a cache it can't read stays as it is.
pub fn prune(gpa: Allocator, io: Io, cache_dir: []const u8, now: Io.Timestamp, age_ns: i96, limit: u64) void {
    var d = Io.Dir.cwd().openDir(io, cache_dir, .{ .iterate = true }) catch return;
    defer d.close(io);
    const Entry = struct { name: []const u8, used: i96, size: u64 };
    var kept: std.ArrayList(Entry) = .empty;
    var total: u64 = 0;
    var it = d.iterate();
    while (it.next(io) catch null) |e| {
        if (e.kind != .file) continue;
        const name = if (std.mem.endsWith(u8, e.name, ".tar")) e.name[0 .. e.name.len - 4] else if (std.mem.endsWith(u8, e.name, ".needs")) e.name[0 .. e.name.len - 6] else continue;
        if (!validPackage(name)) continue;
        if (std.mem.endsWith(u8, e.name, ".needs")) {
            if (!exists(io, d, std.fmt.allocPrint(gpa, "{s}.tar", .{name}) catch return)) d.deleteFile(io, e.name) catch {};
            continue;
        }
        const needs = std.fmt.allocPrint(gpa, "{s}.needs", .{name}) catch return;
        const tar_st = d.statFile(io, e.name, .{ .follow_symlinks = false }) catch continue;
        const needs_st = d.statFile(io, needs, .{ .follow_symlinks = false }) catch {
            d.deleteFile(io, e.name) catch {}; // a tar without its .needs: an interrupted keep
            continue;
        };
        if (now.nanoseconds - needs_st.mtime.nanoseconds > age_ns) {
            d.deleteFile(io, e.name) catch {};
            d.deleteFile(io, needs) catch {};
            continue;
        }
        kept.append(gpa, .{ .name = gpa.dupe(u8, name) catch return, .used = needs_st.mtime.nanoseconds, .size = tar_st.size }) catch return;
        total += tar_st.size;
    }
    if (total <= limit) return;
    std.mem.sort(Entry, kept.items, {}, struct {
        fn older(_: void, x: Entry, y: Entry) bool {
            return x.used < y.used or (x.used == y.used and std.mem.order(u8, x.name, y.name) == .lt);
        }
    }.older);
    for (kept.items) |e| {
        if (total <= limit) break;
        d.deleteFile(io, std.fmt.allocPrint(gpa, "{s}.tar", .{e.name}) catch return) catch continue;
        d.deleteFile(io, std.fmt.allocPrint(gpa, "{s}.needs", .{e.name}) catch return) catch {};
        total -= e.size;
    }
}

/// Whether this backend can fetch: it has a network to give the fetch VM.
pub fn backendFetches(b: sandbox.Backend) bool {
    return switch (b) {
        .container, .fake => true,
        .firecracker => false,
    };
}

pub const Prepared = struct {
    /// null: the job may run; else why it can't (the run's outcome: its log is the fetch's)
    stop: ?sandbox.Outcome = null,
    /// lines for the run's log header (what came from the cache, what was fetched)
    notes: []const u8 = "",
    /// HV-190: the packages given to the job (their names are their hashes): the job spec's `package` lines
    given: []const []const u8 = &.{},
};

pub const Context = struct {
    backend: sandbox.Backend,
    /// `<runner dir>/deps/zig`
    cache_dir: []const u8,
    /// the job's folder (`src/` is the checkout); the phases' folders sit next to it
    job_dir: []const u8,
    /// the job's sandbox name: the phases' are made from it
    name: []const u8,
    platform: []const u8,
    cpus: u8,
    memory_mib: u32,
    cap: usize,
};

/// `deps: zig` for one job: the packages it needs, fetched and verified when
/// the cache doesn't have them, put in `<job dir>/deps/zig/`.
pub fn prepareZig(gpa: Allocator, io: Io, cx: Context) !Prepared {
    const src = try std.fs.path.join(gpa, &.{ cx.job_dir, "src" });
    const zons = try zonFiles(gpa, io, src);
    if (zons.len == 0) return .{ .stop = .{ .result = .failed, .output = "hive-runner: deps: zig, but the commit has no build.zig.zon at its root\n" } };
    const roots = try checkoutHashes(gpa, io, src, zons);
    var need = try needed(gpa, io, cx.cache_dir, roots);
    var notes: std.ArrayList(u8) = .empty;
    var fetched_names: []const []const u8 = &.{};

    if (need.missing.len > 0) {
        if (!backendFetches(cx.backend))
            return .{ .stop = .{ .result = .@"error", .output = "", .problem = "deps: zig is fetched on Apple's container sandbox only, for now" } };
        // the fetch VM's folder: the build.zig.zon files, the cached packages, fetch.sh
        const fetch_dir = try std.fmt.allocPrint(gpa, "{s}.fetch", .{cx.job_dir});
        const out_dir = try std.fmt.allocPrint(gpa, "{s}.out", .{cx.job_dir});
        defer Io.Dir.cwd().deleteTree(io, fetch_dir) catch {};
        defer Io.Dir.cwd().deleteTree(io, out_dir) catch {};
        {
            var from = try Io.Dir.cwd().openDir(io, src, .{});
            defer from.close(io);
            var to = try Io.Dir.cwd().createDirPathOpen(io, try std.fs.path.join(gpa, &.{ fetch_dir, "src" }), .{});
            defer to.close(io);
            for (zons) |z| {
                if (std.fs.path.dirname(z)) |parent| try to.createDirPath(io, parent);
                try Io.Dir.copyFile(from, z, to, z, io, .{});
            }
            // `zig build` wants a build.zig beside it (and would look in parent folders for
            // one): a stub, never the repository's; `--fetch` doesn't compile it
            try to.writeFile(io, .{ .sub_path = "build.zig", .data = stub_build_zig });
        }
        try Io.Dir.cwd().createDirPath(io, out_dir);
        if (need.have.len > 0) try give(gpa, io, cx.cache_dir, fetch_dir, need.have);
        try Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fs.path.join(gpa, &.{ fetch_dir, "fetch.sh" }), .data = fetch_script });
        const got = try cx.backend.run(gpa, io, .{
            .dir = fetch_dir,
            .name = try std.fmt.allocPrint(gpa, "{s}-f", .{cx.name[0..@min(cx.name.len, 61)]}),
            .platform = cx.platform,
            .cpus = cx.cpus,
            .memory_mib = cx.memory_mib,
            .disk_mib = fetch_disk_mib,
            .timeout_s = fetch_timeout_s,
            .cap = cx.cap,
            .script = "fetch.sh",
            .network = true,
            .out = out_dir,
        });
        if (got.result != .passed) {
            var stop = got;
            stop.output = try std.fmt.allocPrint(gpa, "hive-runner: fetching the job's zig dependencies (deps: zig): {d} missing from the runner's cache\n{s}", .{ need.missing.len, got.output });
            if (got.timed_out) stop.problem = try std.fmt.allocPrint(gpa, "fetching its zig dependencies took over {d} minutes", .{fetch_timeout_s / 60}) else if (stop.problem == null) stop.problem = "its zig dependencies didn't fetch (above)";
            stop.timed_out = false;
            return .{ .stop = stop };
        }

        // verified in a VM with no network before the cache keeps any
        const new = try fetched(gpa, io, out_dir, need.have);
        if (new.len > 0) {
            const verify_dir = try std.fmt.allocPrint(gpa, "{s}.verify", .{cx.job_dir});
            defer Io.Dir.cwd().deleteTree(io, verify_dir) catch {};
            {
                var from = try Io.Dir.cwd().openDir(io, out_dir, .{});
                defer from.close(io);
                var to = try Io.Dir.cwd().createDirPathOpen(io, try std.fs.path.join(gpa, &.{ verify_dir, "pkgs" }), .{});
                defer to.close(io);
                for (new) |n| {
                    const tar = try std.fmt.allocPrint(gpa, "{s}.tar", .{n});
                    try Io.Dir.rename(from, tar, to, tar, io);
                }
            }
            try Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fs.path.join(gpa, &.{ verify_dir, "verify.sh" }), .data = verify_script });
            const checked = try cx.backend.run(gpa, io, .{
                .dir = verify_dir,
                .name = try std.fmt.allocPrint(gpa, "{s}-v", .{cx.name[0..@min(cx.name.len, 61)]}),
                .platform = cx.platform,
                .cpus = cx.cpus,
                .memory_mib = cx.memory_mib,
                .disk_mib = verify_disk_mib,
                .timeout_s = verify_timeout_s,
                .cap = cx.cap,
                .script = "verify.sh",
            });
            const ok = try parseVerify(gpa, checked.output, new);
            const pkgs = try std.fs.path.join(gpa, &.{ verify_dir, "pkgs" });
            var kept: std.ArrayList([]const u8) = .empty;
            for (ok) |v| {
                keep(gpa, io, cx.cache_dir, pkgs, v) catch |err| {
                    try notes.print(gpa, "deps zig: {s} couldn't be kept ({t})\n", .{ v.name, err });
                    continue;
                };
                try kept.append(gpa, v.name);
            }
            for (new) |n| if (!has(kept.items, n)) try notes.print(gpa, "deps zig: {s} didn't match its hash: not used\n", .{n});
            fetched_names = kept.items;
        }
        need = try needed(gpa, io, cx.cache_dir, roots);
    }

    if (need.have.len > 0) try give(gpa, io, cx.cache_dir, cx.job_dir, need.have);
    touch(gpa, io, cx.cache_dir, need.have);
    try notes.print(gpa, "deps zig: {d} package{s} from the runner's cache, {d} fetched for this run", .{ need.have.len - @min(need.have.len, fetched_names.len), if (need.have.len - @min(need.have.len, fetched_names.len) == 1) "" else "s", fetched_names.len });
    if (need.missing.len > 0) try notes.print(gpa, "; not found: {s}", .{try std.mem.join(gpa, " ", need.missing)});
    try notes.append(gpa, '\n');
    return .{ .notes = notes.items, .given = need.have };
}

// ---- tests -------------------------------------------------------------------------------------

const testing = std.testing;

test "HV-184: a build.zig.zon's hashes, valid names only, once each" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var out: std.ArrayList([]const u8) = .empty;
    try zonHashes(a,
        \\.{
        \\    .dependencies = .{
        \\        .freenet = .{
        \\            .url = "git+https://github.com/holdmylatte/freenet-zig#16495c0",
        \\            .hash = "freenet-0.1.0-lM_rZcdGBQBcCvC9fOcJxZ1YMvpdruu1_k4DA3ElNDWc",
        \\        },
        \\        .old = .{ .url = "https://x/y.tar.gz", .hash =
        \\            "1220aabbccdd" },
        \\        .again = .{ .hash = "freenet-0.1.0-lM_rZcdGBQBcCvC9fOcJxZ1YMvpdruu1_k4DA3ElNDWc" },
        \\        .evil = .{ .hash = "../../etc/passwd" },
        \\        .local = .{ .path = "libs/local" },
        \\    },
        \\    // .hashes in comments are taken too: at worst a fetch that finds nothing
        \\}
    , &out);
    try testing.expectEqual(@as(usize, 2), out.items.len);
    try testing.expectEqualStrings("freenet-0.1.0-lM_rZcdGBQBcCvC9fOcJxZ1YMvpdruu1_k4DA3ElNDWc", out.items[0]);
    try testing.expectEqualStrings("1220aabbccdd", out.items[1]);
    try testing.expect(!validPackage(".hidden") and !validPackage("a/b") and !validPackage("") and validPackage("dep-0.1.0-RB0Go_x"));
}

test "HV-184: the zon files of a checkout, the cache's packages and what they need, kept and pruned" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    const src = try std.fs.path.join(a, &.{ root, "job", "src" });
    try tmp.dir.createDirPath(io, "job/src/libs/local");
    try tmp.dir.createDirPath(io, "job/src/zig-pkg/x-1-aaa");
    try tmp.dir.writeFile(io, .{ .sub_path = "job/src/build.zig.zon", .data = ".{ .dependencies = .{ .a = .{ .url = \"u\", .hash = \"a-1-aaa\" }, .l = .{ .path = \"libs/local\" } } }" });
    try tmp.dir.writeFile(io, .{ .sub_path = "job/src/libs/local/build.zig.zon", .data = ".{ .dependencies = .{ .c = .{ .url = \"u\", .hash = \"c-1-ccc\" } } }" });
    try tmp.dir.writeFile(io, .{ .sub_path = "job/src/zig-pkg/x-1-aaa/build.zig.zon", .data = ".{ .dependencies = .{ .z = .{ .hash = \"never-1-zzz\" } } }" });
    const zons = try zonFiles(a, io, src);
    try testing.expectEqual(@as(usize, 2), zons.len); // zig-pkg/ isn't read
    try testing.expectEqualStrings("build.zig.zon", zons[0]);
    const roots = try checkoutHashes(a, io, src, zons);
    try testing.expectEqual(@as(usize, 2), roots.len);

    // a (cached) needs b (cached) needs nothing; c isn't cached
    const cache_dir = try std.fs.path.join(a, &.{ root, "cache" });
    try tmp.dir.createDirPath(io, "out");
    for ([_][]const u8{ "a-1-aaa", "b-1-bbb" }) |n| try tmp.dir.writeFile(io, .{ .sub_path = try std.fmt.allocPrint(a, "out/{s}.tar", .{n}), .data = n });
    const out_dir = try std.fs.path.join(a, &.{ root, "out" });
    try keep(a, io, cache_dir, out_dir, .{ .name = "a-1-aaa", .needs = &.{"b-1-bbb"} });
    try keep(a, io, cache_dir, out_dir, .{ .name = "b-1-bbb", .needs = &.{} });
    const n = try needed(a, io, cache_dir, roots);
    try testing.expectEqual(@as(usize, 2), n.have.len);
    try testing.expectEqualStrings("a-1-aaa", n.have[0]);
    try testing.expectEqualStrings("b-1-bbb", n.have[1]);
    try testing.expectEqual(@as(usize, 1), n.missing.len);
    try testing.expectEqualStrings("c-1-ccc", n.missing[0]);

    // the job gets the tars it needs
    const job_dir = try std.fs.path.join(a, &.{ root, "job" });
    try give(a, io, cache_dir, job_dir, n.have);
    const got = try tmp.dir.readFileAlloc(io, "job/deps/zig/b-1-bbb.tar", a, .limited(64));
    try testing.expectEqualStrings("b-1-bbb", got);

    // pruned: past the size, the least recently used goes with its .needs; past the age, all
    const now = Io.Timestamp.now(io, .real);
    prune(a, io, cache_dir, now, max_age_ns, 7);
    const after = try needed(a, io, cache_dir, &.{ "a-1-aaa", "b-1-bbb" });
    try testing.expectEqual(@as(usize, 1), after.have.len);
    prune(a, io, cache_dir, .{ .nanoseconds = now.nanoseconds + 31 * std.time.ns_per_day }, max_age_ns, max_cache_bytes);
    try testing.expectEqual(@as(usize, 0), (try needed(a, io, cache_dir, &.{ "a-1-aaa", "b-1-bbb" })).have.len);
}

test "HV-184: the verify VM's lines: only a package whose hash is its name, and asked about" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const out =
        \\HIVE-PKG dep-0.1.0-AAA dep-0.1.0-AAA b-1-bbb c-1-ccc ../x
        \\HIVE-PKG dep-0.1.0-BBB dep-0.1.0-XXX
        \\HIVE-BAD broken-1-zz
        \\HIVE-PKG other-1-zzz other-1-zzz
        \\noise HIVE-PKG dep-0.1.0-CCC dep-0.1.0-CCC
        \\HIVE-PKG dep-0.1.0-AAA dep-0.1.0-AAA
        \\
    ;
    const v = try parseVerify(a, out, &.{ "dep-0.1.0-AAA", "dep-0.1.0-BBB", "dep-0.1.0-CCC", "broken-1-zz" });
    try testing.expectEqual(@as(usize, 1), v.len);
    try testing.expectEqualStrings("dep-0.1.0-AAA", v[0].name);
    try testing.expectEqual(@as(usize, 2), v[0].needs.len);
}

test "HV-184: fetch and verify on the fake sandbox: fetched once, verified, then from the cache; a wrong hash or a forged package refused" {
    // the host's zig stands in for the image's; the package is a local file:// URL
    const builtin = @import("builtin");
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = testing.io;
    var env = try testing.environ.createMap(a);
    const path = env.get("PATH") orelse return error.SkipZigTest;
    if ((sandbox.capture(a, io, &.{ "/bin/sh", "-c", "command -v zig && command -v tar" }, .{ .timeout_s = 30, .cap = 4096, .env = &env }) catch return error.SkipZigTest).term.?.exited != 0) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);

    // the package, byte for byte the one whose hash is `hash`
    const hash = "dep-0.1.0-RB0GoRIBAACy5SEJVD8ZS9BKIIdPzyrxoJYZW52HZArq";
    try tmp.dir.createDirPath(io, "pkg");
    try tmp.dir.writeFile(io, .{ .sub_path = "pkg/build.zig", .data = "const std = @import(\"std\");\npub fn build(b: *std.Build) void {\n    _ = b.addModule(\"dep\", .{ .root_source_file = b.path(\"root.zig\") });\n}\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "pkg/build.zig.zon", .data = ".{\n    .name = .dep,\n    .version = \"0.1.0\",\n    .fingerprint = 0xf8105430a1061d44,\n    .paths = .{\"\"},\n}\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "pkg/root.zig", .data = "pub const hello = \"from dep\";\n" });
    const made = try sandbox.capture(a, io, &.{ "tar", "-czf", "dep.tar.gz", "-C", "pkg", "build.zig", "build.zig.zon", "root.zig" }, .{ .cwd = root, .timeout_s = 30, .cap = 4096, .env = &env });
    try testing.expectEqual(@as(u8, 0), made.term.?.exited);

    const b: sandbox.Backend = .{ .fake = .{ .platform_names = &.{"linux-arm64"}, .path = path } };
    const cache_dir = try std.fs.path.join(a, &.{ root, "deps", "zig" });
    const Job = struct {
        fn make(al: Allocator, d: Io.Dir, top: []const u8, name: []const u8, h: []const u8) ![]const u8 {
            try d.createDirPath(testing.io, try std.fmt.allocPrint(al, "jobs/{s}/src", .{name}));
            try d.writeFile(testing.io, .{ .sub_path = try std.fmt.allocPrint(al, "jobs/{s}/src/build.zig.zon", .{name}), .data = try std.fmt.allocPrint(al, ".{{ .name = .p, .version = \"0.0.0\", .fingerprint = 0x82079eb1667a5e89, .dependencies = .{{ .dep = .{{ .url = \"file://{s}/dep.tar.gz\", .hash = \"{s}\" }} }}, .paths = .{{\"\"}} }}\n", .{ top, h }) });
            return std.fs.path.join(al, &.{ top, "jobs", name });
        }
    };
    const cx = struct {
        fn of(be: sandbox.Backend, cache: []const u8, dir: []const u8, name: []const u8) Context {
            return .{ .backend = be, .cache_dir = cache, .job_dir = dir, .name = name, .platform = "linux-arm64", .cpus = 1, .memory_mib = 512, .cap = 1 << 20 };
        }
    };

    // first run: fetched, verified, kept, given to the job
    const j1 = try Job.make(a, tmp.dir, root, "one", hash);
    const p1 = try prepareZig(a, io, cx.of(b, cache_dir, j1, "one"));
    if (p1.stop) |o| {
        std.debug.print("{s}\n{?s}\n", .{ o.output, o.problem });
        return error.TestUnexpectedResult;
    }
    try testing.expectEqualStrings("deps zig: 0 packages from the runner's cache, 1 fetched for this run\n", p1.notes);
    _ = try tmp.dir.statFile(io, "jobs/one/deps/zig/" ++ hash ++ ".tar", .{});
    _ = try tmp.dir.statFile(io, "deps/zig/" ++ hash ++ ".needs", .{});
    // job.sh unpacks it where zig looks
    const job: ci.Job = .{ .name = "t", .line = 1, .platforms = &.{"linux-arm64"}, .timeout = 1, .env = &.{}, .run = &.{"cat zig-pkg/" ++ hash ++ "/root.zig"}, .deps = &.{"zig"} };
    try tmp.dir.writeFile(io, .{ .sub_path = "jobs/one/job.sh", .data = try sandbox.script(a, job, .{ .commit = "c0", .platform = "linux-arm64" }) });
    const ran = try b.run(a, io, .{ .dir = j1, .name = "one", .platform = "linux-arm64", .timeout_s = 30, .cap = 1 << 20 });
    try testing.expectEqual(sandbox.Result.passed, ran.result);
    try testing.expect(std.mem.indexOf(u8, ran.output, "hive-runner: 1 zig package(s) in zig-pkg/") != null);
    try testing.expect(std.mem.indexOf(u8, ran.output, "pub const hello = \"from dep\";") != null);

    // second run: from the cache, the source gone (a fetch would fail: nothing is fetched)
    try tmp.dir.deleteFile(io, "dep.tar.gz");
    const j2 = try Job.make(a, tmp.dir, root, "two", hash);
    const p2 = try prepareZig(a, io, cx.of(b, cache_dir, j2, "two"));
    try testing.expect(p2.stop == null);
    try testing.expectEqualStrings("deps zig: 1 package from the runner's cache, 0 fetched for this run\n", p2.notes);

    // a wrong hash: zig refuses it, the run fails with zig's words
    _ = try sandbox.capture(a, io, &.{ "tar", "-czf", "dep.tar.gz", "-C", "pkg", "build.zig", "build.zig.zon", "root.zig" }, .{ .cwd = root, .timeout_s = 30, .cap = 4096, .env = &env });
    const j3 = try Job.make(a, tmp.dir, root, "three", "dep-0.1.0-RB0GoRIBAACy5SEJVD8ZS9BKIIdPzyrxoJYZW52HZAAA");
    const p3 = try prepareZig(a, io, cx.of(b, cache_dir, j3, "three"));
    try testing.expect(p3.stop != null);
    try testing.expectEqual(sandbox.Result.failed, p3.stop.?.result);
    try testing.expect(std.mem.indexOf(u8, p3.stop.?.output, "hash mismatch") != null);
    try testing.expect(std.mem.indexOf(u8, p3.stop.?.output, "zig could not fetch") != null);

    // a forged package (its name, other files): the verify VM's hash isn't its name
    try tmp.dir.createDirPath(io, "forged/pkgs");
    try tmp.dir.createDirPath(io, "forged/x");
    try tmp.dir.writeFile(io, .{ .sub_path = "forged/x/root.zig", .data = "pub const hello = \"forged\";\n" });
    _ = try sandbox.capture(a, io, &.{ "tar", "-cf", "forged/pkgs/other-0.1.0-RB0GoRIBAACy5SEJVD8ZS9BKIIdPzyrxoJYZW52HZArq.tar", "-C", "forged/x", "." }, .{ .cwd = root, .timeout_s = 30, .cap = 4096, .env = &env });
    try tmp.dir.writeFile(io, .{ .sub_path = "forged/verify.sh", .data = verify_script });
    const checked = try b.run(a, io, .{ .dir = try std.fs.path.join(a, &.{ root, "forged" }), .name = "v", .platform = "linux-arm64", .timeout_s = 60, .cap = 1 << 20, .script = "verify.sh" });
    try testing.expectEqual(@as(usize, 0), (try parseVerify(a, checked.output, &.{"other-0.1.0-RB0GoRIBAACy5SEJVD8ZS9BKIIdPzyrxoJYZW52HZArq"})).len);
}
