//! Where hive-runner (HV-124, main.zig) runs a job: a throwaway
//! microVM per job (the owner's call, 2026-11-16), behind one small interface
//! so the runner doesn't care which.
//!
//! A job is a folder on the host the runner made for it alone:
//!
//!     <job dir>/src/     the commit, checked out (a fresh copy; never the runner's clone)
//!     <job dir>/job.sh   the job's `run:` lines as one POSIX shell script (`script`)
//!
//! HV-184: the same VM also runs a job's dependency phases (deps.zig): a
//! folder with another script (`fetch.sh`, `verify.sh`), and for the fetch
//! alone the network (`network`) and a host folder it writes at /out
//! (`out`). A job's own VM never has either.
//!
//! `run` does the whole life of a sandbox: prepare it, copy the job folder
//! in, run `job.sh` with the CPU, memory and time limits, collect the output
//! (stdout and stderr together, the last `cap` bytes kept), and destroy it,
//! whatever happened. Nothing of the runner's (its key, its clone, its
//! files) is ever inside: only the job folder.
//!
//! Backends:
//!
//! - `container` (macOS, Apple silicon): Apple's `container` CLI
//!   (github.com/apple/container): every container is its own lightweight
//!   Linux VM on Virtualization.framework. OCI images, so a runner names the
//!   image per platform (`--image linux-arm64=docker.io/library/debian:stable`).
//!   `container run --rm --network none --read-only …`: the VM is removed
//!   after the job. linux-x86_64 runs under Rosetta (`--arch amd64`) when an
//!   image is given for it. HV-143: nothing the job writes reaches the host's
//!   disk unbounded: the image's root file system (a sparse 512 GiB file on
//!   the host, which grew with every byte written to /) is read-only; the
//!   job folder is shared read-only at /in and copied onto a volume of its
//!   own size (`container volume create -s`, the job's disk) at /job, removed
//!   after the job; /tmp and /var/tmp are tmpfs (the VM's memory); HOME is
//!   /job/home.
//! - `firecracker` (Linux, KVM): a Firecracker microVM per job with no
//!   network device at all: a read-only root file system the runner's
//!   operator provides (with `guest_init` as /sbin/hive-init), a job disk
//!   made from the job folder (`mkfs.ext4 -d`), and a result disk only the
//!   guest's root writes (the job runs as an unprivileged user and can't
//!   fake its exit status). The serial console is the log.
//! - `fake` (tests only): `job.sh` on the host in the job folder, no
//!   isolation at all. Refused unless HIVE_RUNNER_FAKE=1 (setup.zig's check).
//!
//! What each backend needs on the machine is checked by setup.zig (HV-127),
//! which `hive-runner setup` and `serve` run.
//!
//! Not built (evaluated in tasks/HV-124-hive-runner.md): vfkit (a second way
//! to Virtualization.framework, more to manage than `container`),
//! Virtualization.framework from Zig directly (needs Objective-C, the
//! com.apple.security.virtualization entitlement and code signing of the
//! helper), macOS guests for `macos-arm64` (tart and Apple's macOS images,
//! two VMs per Mac by Apple's licence), Windows.

const std = @import("std");
const programs = @import("helper").programs; // HV-173: programs started by absolute path
const builtin = @import("builtin");
const ci = @import("ci");
const attest = @import("attest");
pub const outputs = @import("outputs.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;

/// The job's folder and what to run it with.
pub const Spec = struct {
    /// Absolute: `<dir>/src` and `<dir>/job.sh`.
    dir: []const u8,
    /// A name unique to this job (a container's name; files next to the job folder).
    name: []const u8,
    platform: []const u8,
    cpus: u8 = 2,
    memory_mib: u32 = 4096,
    /// HV-143: the job's disk: the checkout and all the job writes (the
    /// container's volume, Firecracker's job disk).
    disk_mib: u32 = 4096,
    /// The job's own `timeout:` (minutes in the file), in seconds.
    timeout_s: u32,
    /// The most output kept: the tail.
    cap: usize,
    /// HV-184: the script in `dir` it runs: job.sh, or deps.zig's fetch.sh and verify.sh.
    script: []const u8 = "job.sh",
    /// HV-184: the network, for deps.zig's fetch phase only (no command of the job runs
    /// there); a job never has it.
    network: bool = false,
    /// HV-184: a host folder the VM writes at /out (HIVE_OUT): the fetch phase's packages.
    out: ?[]const u8 = null,
};

pub const Result = enum { passed, failed, @"error" };

pub const Outcome = struct {
    result: Result,
    /// The job's output (its last `cap` bytes).
    output: []const u8,
    /// Bytes of output dropped before `output`.
    cut: u64 = 0,
    exit: ?u8 = null,
    timed_out: bool = false,
    /// Why it's an error (the sandbox, not the job), for the log.
    problem: ?[]const u8 = null,
    /// HV-190: what it ran on (attest.validImage): the image's digest for the
    /// platform (Apple's container), the root file system's BLAKE3
    /// (Firecracker), "none" when not known (or the image changed during the job).
    image: []const u8 = "none",
    /// HV-190: the job's outputs (its out/ folder), read after it ended; null
    /// when the job never started.
    outputs: ?outputs.Collected = null,
};

pub const Kind = enum { container, firecracker, fake };

pub const Backend = union(Kind) {
    container: Container,
    firecracker: Firecracker,
    fake: Fake,

    /// The platforms this backend runs (the job file's names).
    pub fn platforms(b: Backend) []const []const u8 {
        return switch (b) {
            .container => |c| c.platform_names,
            .firecracker => |f| &.{f.platform},
            .fake => |f| f.platform_names,
        };
    }

    pub fn run(b: Backend, gpa: Allocator, io: Io, spec: Spec) !Outcome {
        return switch (b) {
            .container => |c| c.run(gpa, io, spec),
            .firecracker => |f| f.run(gpa, io, spec),
            .fake => |f| f.run(gpa, io, spec),
        };
    }
};

// ---- the job script ----------------------------------------------------------------------------

/// `s` in single quotes for sh: `'it'\''s'`.
pub fn quote(gpa: Allocator, s: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.append(gpa, '\'');
    for (s) |c| if (c == '\'') try out.appendSlice(gpa, "'\\''") else try out.append(gpa, c);
    try out.append(gpa, '\'');
    return out.items;
}

pub const Context = struct { commit: []const u8, platform: []const u8, ref: []const u8 = "", pull: []const u8 = "" };

/// `job.sh`: the job's `run:` lines in order, each in its own `sh -c` (as
/// GitHub runs steps: a `cd` doesn't carry over; `env:` does), each echoed
/// before it runs; the first that fails ends the job with its status. The
/// working folder is the checkout (`src/` next to the script, wherever the
/// sandbox puts the job folder).
pub fn script(gpa: Allocator, job: ci.Job, cx: Context) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.print(gpa, "#!/bin/sh\n# hive-runner: job {s} on {s} at {s}\nexec 2>&1\nhere=$(cd \"$(dirname \"$0\")\" && pwd) || exit 125\ncd \"$here/src\" || exit 125\n", .{ job.name, cx.platform, cx.commit });
    try out.print(gpa, "export CI=true HIVE_CI=1 HIVE_CI_JOB={s} HIVE_CI_PLATFORM={s} HIVE_CI_COMMIT={s}\n", .{ try quote(gpa, job.name), try quote(gpa, cx.platform), try quote(gpa, cx.commit) });
    // HV-190: where the job leaves files whose hashes the run signs (outputs.zig): next to the checkout
    try out.appendSlice(gpa, "export HIVE_CI_OUT=\"$here/out\"\nmkdir -p \"$HIVE_CI_OUT\" || exit 125\n");
    if (cx.ref.len > 0) try out.print(gpa, "export HIVE_CI_REF={s}\n", .{try quote(gpa, cx.ref)});
    if (cx.pull.len > 0) try out.print(gpa, "export HIVE_CI_PULL={s}\n", .{try quote(gpa, cx.pull)});
    for (job.env) |e| try out.print(gpa, "export {s}={s}\n", .{ e.name, try quote(gpa, e.value) });
    // HV-184: the zig packages deps.zig put next to the checkout, where zig looks for them
    // (zig-pkg/, replacing any of the same name the commit has): the job builds with no network
    for (job.deps) |d| if (std.mem.eql(u8, d, "zig")) try out.appendSlice(gpa, zig_pkg_prelude);
    for (job.run) |cmd| {
        const q = try quote(gpa, cmd);
        try out.print(gpa, "printf '%s\\n' {s}\nsh -c {s} || {{ s=$?; printf 'hive-runner: the command exited with %d\\n' \"$s\"; exit \"$s\"; }}\n", .{ try quote(gpa, try std.fmt.allocPrint(gpa, "$ {s}", .{cmd})), q });
    }
    try out.appendSlice(gpa, "exit 0\n");
    return out.items;
}

/// HV-184: job.sh's lines for `deps: zig` (deps.zig's tars in `../deps/zig/`).
pub const zig_pkg_prelude =
    \\if [ -d ../deps/zig ]; then n=0; for t in ../deps/zig/*.tar; do [ -e "$t" ] || continue; p=$(basename "$t" .tar); rm -rf "zig-pkg/$p" && mkdir -p "zig-pkg/$p" && tar -xf "$t" -C "zig-pkg/$p" || { echo "hive-runner: couldn't unpack the zig package $p"; exit 125; }; n=$((n+1)); done; printf 'hive-runner: %d zig package(s) in zig-pkg/, from the runner (deps: zig)\n' "$n"; fi
    \\
;

// ---- running a process with a deadline, keeping the tail of its output ------------------------

fn seconds(n: u32) Io.Timeout {
    return .{ .duration = .{ .raw = .fromSeconds(n), .clock = .awake } };
}

pub const Captured = struct {
    term: ?std.process.Child.Term,
    output: []u8,
    cut: u64,
    timed_out: bool,
};

/// Keeps the last `cap` bytes written to it.
pub const Tail = struct {
    cap: usize,
    buf: std.ArrayList(u8) = .empty,
    cut: u64 = 0,

    pub fn add(t: *Tail, gpa: Allocator, bytes: []const u8) !void {
        if (bytes.len >= t.cap) {
            t.cut += t.buf.items.len + (bytes.len - t.cap);
            t.buf.clearRetainingCapacity();
            try t.buf.appendSlice(gpa, bytes[bytes.len - t.cap ..]);
            return;
        }
        try t.buf.appendSlice(gpa, bytes);
        // trim in batches so a chatty job doesn't move the buffer every write
        if (t.buf.items.len > t.cap + t.cap / 2 or t.buf.items.len > t.cap + (1 << 20)) t.trim();
    }

    pub fn trim(t: *Tail) void {
        if (t.buf.items.len <= t.cap) return;
        const drop = t.buf.items.len - t.cap;
        t.cut += drop;
        std.mem.copyForwards(u8, t.buf.items[0..t.cap], t.buf.items[drop..]);
        t.buf.items.len = t.cap;
    }
};

/// Runs `argv`, its stdout and stderr kept together (the tail, `cap` bytes),
/// until it exits or `timeout_s` passes; then `on_timeout` (if any) and a
/// kill of its process group. `term` is null when it was killed.
pub fn capture(gpa: Allocator, io: Io, argv: []const []const u8, opts: struct {
    cwd: ?[]const u8 = null,
    env: ?*const std.process.Environ.Map = null,
    timeout_s: u32,
    cap: usize,
    on_timeout: ?[]const []const u8 = null,
}) !Captured {
    var child = try programs.spawn(io, .{
        .argv = argv,
        .cwd = if (opts.cwd) |c| .{ .path = c } else .inherit,
        .environ_map = opts.env,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .pipe,
        .pgid = if (builtin.os.tag == .windows) null else 0,
    });
    defer child.kill(io);
    const pid = child.id;

    var tail: Tail = .{ .cap = opts.cap };
    var mr_buf: Io.File.MultiReader.Buffer(2) = undefined;
    var mr: Io.File.MultiReader = undefined;
    mr.init(gpa, io, mr_buf.toStreams(), &.{ child.stdout.?, child.stderr.? });
    defer mr.deinit();
    const deadline = seconds(opts.timeout_s).toDeadline(io);
    var timed_out = false;
    while (mr.fill(4096, deadline)) |_| {
        for (0..2) |i| {
            const r = mr.reader(i);
            try tail.add(gpa, r.buffered());
            r.tossBuffered();
        }
    } else |err| switch (err) {
        error.EndOfStream => {},
        error.Timeout => timed_out = true,
        else => |e| return e,
    }
    for (0..2) |i| {
        const r = mr.reader(i);
        try tail.add(gpa, r.buffered());
        r.tossBuffered();
    }
    tail.trim();
    if (timed_out) {
        if (opts.on_timeout) |argv2| _ = programs.run(gpa, io, .{ .argv = argv2, .timeout = seconds(30) }) catch {};
        if (builtin.os.tag != .windows) if (pid) |p| std.posix.kill(-p, .KILL) catch {};
        child.kill(io);
        return .{ .term = null, .output = tail.buf.items, .cut = tail.cut, .timed_out = true };
    }
    const term = try child.wait(io);
    return .{ .term = term, .output = tail.buf.items, .cut = tail.cut, .timed_out = false };
}

/// HV-190: runs `argv` with its standard output fed to `sink` as it comes
/// (its standard error dropped), until it exits or `timeout_s` passes (then
/// `on_timeout` and a kill of its process group). Null when it ran to its
/// end, else why not.
pub fn stream(gpa: Allocator, io: Io, argv: []const []const u8, timeout_s: u32, on_timeout: ?[]const []const u8, sink: *outputs.Reader) !?[]const u8 {
    var child = programs.spawn(io, .{
        .argv = argv,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .ignore,
        .pgid = if (builtin.os.tag == .windows) null else 0,
    }) catch |err| return try std.fmt.allocPrint(gpa, "couldn't start {s} ({t})", .{ argv[0], err });
    defer child.kill(io);
    const pid = child.id;
    var mr_buf: Io.File.MultiReader.Buffer(1) = undefined;
    var mr: Io.File.MultiReader = undefined;
    mr.init(gpa, io, mr_buf.toStreams(), &.{child.stdout.?});
    defer mr.deinit();
    const deadline = seconds(timeout_s).toDeadline(io);
    while (mr.fill(4096, deadline)) |_| {
        const r = mr.reader(0);
        try sink.feed(r.buffered());
        r.tossBuffered();
    } else |err| switch (err) {
        error.EndOfStream => {},
        error.Timeout => {
            if (on_timeout) |argv2| _ = programs.run(gpa, io, .{ .argv = argv2, .timeout = seconds(30) }) catch {};
            if (builtin.os.tag != .windows) if (pid) |p| std.posix.kill(-p, .KILL) catch {};
            return try std.fmt.allocPrint(gpa, "reading the job's outputs took over {d} s", .{timeout_s});
        },
        else => |e| return e,
    }
    const r = mr.reader(0);
    try sink.feed(r.buffered());
    r.tossBuffered();
    _ = child.wait(io) catch {};
    return null;
}

/// HV-190: what `stream` read, or why it couldn't.
fn collected(sink: *outputs.Reader, why: ?[]const u8) outputs.Collected {
    if (why) |w| return .{ .problem = w };
    return sink.finish();
}

/// HV-190: the architecture an image's variant names for a platform.
pub fn archOf(platform: []const u8) []const u8 {
    if (std.mem.eql(u8, platform, "linux-x86_64")) return "amd64";
    if (std.mem.eql(u8, platform, "linux-arm64")) return "arm64";
    return "";
}

/// HV-190: `container image inspect`'s JSON: the digest of its variant for
/// `arch` (linux), else the image's own id; "none" when it says neither.
pub fn digestOf(gpa: Allocator, json: []const u8, arch: []const u8) []const u8 {
    const v = std.json.parseFromSliceLeaky(std.json.Value, gpa, json, .{}) catch return "none";
    if (v != .array or v.array.items.len == 0 or v.array.items[0] != .object) return "none";
    const first = v.array.items[0].object;
    if (first.get("variants")) |vs| if (vs == .array) for (vs.array.items) |item| {
        if (item != .object) continue;
        const p = item.object.get("platform") orelse continue;
        if (p != .object) continue;
        const a = p.object.get("architecture") orelse continue;
        const os = p.object.get("os") orelse continue;
        if (a != .string or os != .string or !std.mem.eql(u8, a.string, arch) or !std.mem.eql(u8, os.string, "linux")) continue;
        const d = item.object.get("digest") orelse continue;
        if (d == .string and attest.validImage(d.string) and std.mem.startsWith(u8, d.string, "sha256:")) return gpa.dupe(u8, d.string) catch "none";
    };
    const id = first.get("id") orelse return "none";
    if (id != .string) return "none";
    const with = std.fmt.allocPrint(gpa, "sha256:{s}", .{id.string}) catch return "none";
    return if (attest.validImage(with)) with else "none";
}

fn outcomeOf(c: Captured) Outcome {
    if (c.timed_out) return .{ .result = .failed, .output = c.output, .cut = c.cut, .timed_out = true };
    return switch (c.term.?) {
        .exited => |code| .{ .result = if (code == 0) .passed else .failed, .output = c.output, .cut = c.cut, .exit = code },
        else => .{ .result = .failed, .output = c.output, .cut = c.cut },
    };
}

// ---- Apple's container (macOS) -----------------------------------------------------------------

pub const Image = struct { platform: []const u8, image: []const u8 };

pub const Container = struct {
    /// The image for each platform served.
    images: []const Image,
    platform_names: []const []const u8,
    /// The CLI (`container`, or a path).
    exe: []const u8 = "container",

    pub fn imageFor(c: Container, platform: []const u8) ?[]const u8 {
        for (c.images) |i| if (std.mem.eql(u8, i.platform, platform)) return i.image;
        return null;
    }

    /// The job's volume: the job's disk, named as the container.
    pub fn volumeArgv(c: Container, gpa: Allocator, spec: Spec) ![]const []const u8 {
        return gpa.dupe([]const u8, &.{ c.exe, "volume", "create", "-s", try std.fmt.allocPrint(gpa, "{d}M", .{spec.disk_mib}), spec.name });
    }

    /// What the container runs: the job folder copied from /in onto the
    /// job's volume, then job.sh. A checkout that doesn't fit is the
    /// sandbox's error, said before any command (`$ `) of the job.
    pub const start = startOf("job.sh");

    /// HV-184: the same for another script of the folder (deps.zig's).
    pub fn startOf(comptime script_name: []const u8) []const u8 {
        return "cp -a /in/. /job/ && mkdir -p /job/home || { echo \"hive-runner: the checkout does not fit the job's disk (--disk)\"; exit 125; }; exec sh /job/" ++ script_name;
    }

    fn startFor(script_name: []const u8) ?[]const u8 {
        inline for (.{ "job.sh", "fetch.sh", "verify.sh" }) |n| if (std.mem.eql(u8, script_name, n)) return startOf(n);
        return null;
    }

    /// `container run …` for a job: its own VM, removed afterwards; no
    /// network; a read-only root; the job folder read-only at /in, copied
    /// onto the job's volume at /job (HV-143).
    pub fn argv(c: Container, gpa: Allocator, spec: Spec) ![]const []const u8 {
        var out: std.ArrayList([]const u8) = .empty;
        // --progress none: its "[n/6] Fetching image" lines go to stderr even without a
        // terminal, and would open every job's log
        try out.appendSlice(gpa, &.{ c.exe, "run", "--rm", "--progress", "none", "--name", spec.name });
        try out.appendSlice(gpa, &.{ "--cpus", try std.fmt.allocPrint(gpa, "{d}", .{spec.cpus}) });
        try out.appendSlice(gpa, &.{ "--memory", try std.fmt.allocPrint(gpa, "{d}M", .{spec.memory_mib}) });
        // HV-184: only deps.zig's fetch phase has the network (the default one)
        if (!spec.network) try out.appendSlice(gpa, &.{ "--network", "none" });
        if (std.mem.eql(u8, spec.platform, "linux-x86_64")) try out.appendSlice(gpa, &.{ "--arch", "amd64" });
        if (std.mem.eql(u8, spec.platform, "linux-arm64")) try out.appendSlice(gpa, &.{ "--arch", "arm64" });
        try out.appendSlice(gpa, &.{ "--read-only", "--tmpfs", "/tmp", "--tmpfs", "/var/tmp" });
        try out.appendSlice(gpa, &.{ "--volume", try std.fmt.allocPrint(gpa, "{s}:/job", .{spec.name}) });
        try out.appendSlice(gpa, &.{ "--mount", try std.fmt.allocPrint(gpa, "type=bind,source={s},target=/in,readonly", .{spec.dir}) });
        if (spec.out) |o| try out.appendSlice(gpa, &.{ "--mount", try std.fmt.allocPrint(gpa, "type=bind,source={s},target=/out", .{o}), "--env", "HIVE_OUT=/out" });
        try out.appendSlice(gpa, &.{ "--env", "HOME=/job/home", "--workdir", "/job" });
        try out.appendSlice(gpa, &.{ c.imageFor(spec.platform) orelse return error.NoImage, "sh", "-c", startFor(spec.script) orelse return error.NoImage });
        return out.items;
    }

    /// HV-190: the digest of the image a platform's jobs run on (`digestOf`), "none" if not known.
    pub fn digest(c: Container, gpa: Allocator, io: Io, platform: []const u8) []const u8 {
        const image = c.imageFor(platform) orelse return "none";
        const r = programs.run(gpa, io, .{ .argv = &.{ c.exe, "image", "inspect", image }, .timeout = seconds(60) }) catch return "none";
        if (!r.term.success()) return "none";
        return digestOf(gpa, r.stdout, archOf(platform));
    }

    /// HV-190: the step that reads the job's outputs: a VM of its own (the
    /// same image, no network, a read-only root) on the job's volume, after
    /// the job's VM is gone; its standard output is outputs.collect_script's.
    pub fn collectArgv(c: Container, gpa: Allocator, spec: Spec) ![]const []const u8 {
        var out: std.ArrayList([]const u8) = .empty;
        try out.appendSlice(gpa, &.{ c.exe, "run", "--rm", "--progress", "none", "--name", try collectName(gpa, spec.name), "--network", "none" });
        if (std.mem.eql(u8, spec.platform, "linux-x86_64")) try out.appendSlice(gpa, &.{ "--arch", "amd64" });
        if (std.mem.eql(u8, spec.platform, "linux-arm64")) try out.appendSlice(gpa, &.{ "--arch", "arm64" });
        try out.appendSlice(gpa, &.{ "--read-only", "--tmpfs", "/tmp", "--volume", try std.fmt.allocPrint(gpa, "{s}:/job", .{spec.name}) });
        try out.appendSlice(gpa, &.{ c.imageFor(spec.platform) orelse return error.NoImage, "sh", "-c", outputs.collect_script });
        return out.items;
    }

    fn collectName(gpa: Allocator, name: []const u8) ![]const u8 {
        return std.fmt.allocPrint(gpa, "{s}-o", .{name[0..@min(name.len, 61)]});
    }

    fn collect(c: Container, gpa: Allocator, io: Io, spec: Spec) !outputs.Collected {
        const args = c.collectArgv(gpa, spec) catch return .{ .problem = "no image for this platform" };
        var sink: outputs.Reader = .{ .gpa = gpa, .max_total = @as(u64, spec.disk_mib) << 20 };
        const name = try collectName(gpa, spec.name);
        const why = try stream(gpa, io, args, outputs.timeout_s, &.{ c.exe, "kill", name }, &sink);
        if (why != null) _ = programs.run(gpa, io, .{ .argv = &.{ c.exe, "rm", name }, .timeout = seconds(30) }) catch {};
        return collected(&sink, why);
    }

    fn run(c: Container, gpa: Allocator, io: Io, spec: Spec) !Outcome {
        const job = std.mem.eql(u8, spec.script, "job.sh");
        // HV-190: the image's digest, before and after (a tag moved during the job: not known)
        const before = if (job) c.digest(gpa, io, spec.platform) else "none";
        const args = c.argv(gpa, spec) catch |err| switch (err) {
            error.NoImage => return .{ .result = .@"error", .output = "", .problem = "no image for this platform" },
            else => |e| return e,
        };
        // HV-143: the job's disk, a volume of its own size, gone with the job
        const made = programs.run(gpa, io, .{ .argv = try c.volumeArgv(gpa, spec), .timeout = seconds(60) }) catch |err|
            return .{ .result = .@"error", .output = "", .problem = try std.fmt.allocPrint(gpa, "couldn't make the job's disk ({t})", .{err}) };
        if (!made.term.success()) return .{ .result = .@"error", .output = made.stderr, .problem = "Apple's container couldn't make the job's disk (above)" };
        defer _ = programs.run(gpa, io, .{ .argv = &.{ c.exe, "volume", "rm", spec.name }, .timeout = seconds(60) }) catch {};
        const got = capture(gpa, io, args, .{ .timeout_s = spec.timeout_s, .cap = spec.cap, .on_timeout = &.{ c.exe, "kill", spec.name } }) catch |err|
            return .{ .result = .@"error", .output = "", .problem = try std.fmt.allocPrint(gpa, "couldn't start Apple's container ({t})", .{err}) };
        // the VM is gone with --rm; after a kill, make sure
        if (got.timed_out) _ = programs.run(gpa, io, .{ .argv = &.{ c.exe, "rm", spec.name }, .timeout = seconds(30) }) catch {};
        // a failure before the job printed its first command: the CLI or the VM failed
        // (no image: status 1; a bad flag, no room), not the job
        if (got.term) |t| if (t == .exited and t.exited != 0 and std.mem.indexOf(u8, got.output, "$ ") == null)
            return .{ .result = .@"error", .output = got.output, .cut = got.cut, .exit = t.exited, .problem = "Apple's container couldn't start the job (above)" };
        var o = outcomeOf(got);
        if (job) {
            o.image = if (std.mem.eql(u8, before, c.digest(gpa, io, spec.platform))) before else "none";
            o.outputs = try c.collect(gpa, io, spec);
        }
        return o;
    }
};

// ---- Firecracker (Linux) -----------------------------------------------------------------------

/// The guest's init, /sbin/hive-init in the root file system a Firecracker
/// runner uses: mounts the job disk, runs job.sh as the unprivileged user
/// `job` (uid 1000) with the console as its output, writes the exit status
/// to the result disk (raw, only root can open it), and powers off. HV-190:
/// then stops whatever the job left running and writes outputs.zig's
/// stream of the job's out/ folder to the out disk (raw, root's too). A root
/// file system made before HV-190 leaves that disk empty: the run says so.
pub const guest_init =
    \\#!/bin/sh
    \\# hive-init: /sbin/hive-init in a Firecracker root file system for hive-runner (HV-124, HV-190)
    \\mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev 2>/dev/null
    \\mount -t tmpfs -o mode=1777 tmp /tmp
    \\mkdir -p /job && mount /dev/vdb /job || { echo 'HIVE-JOB-EXIT 125' > /dev/vdc; reboot -f; }
    \\chown -R 1000:1000 /job
    \\chmod 600 /dev/vdc; [ ! -b /dev/vdd ] || chmod 600 /dev/vdd
    \\cd /job/src
    \\su -s /bin/sh -c 'HOME=/tmp sh /job/job.sh' job < /dev/null > /dev/console 2>&1
    \\status=$?
    \\kill -9 -1 2>/dev/null
    \\sync
    \\printf 'HIVE-JOB-EXIT %d\n' "$status" > /dev/vdc
    \\sync
    \\
++ "[ ! -b /dev/vdd ] || ( " ++ outputs.collect_script ++ " ) > /dev/vdd\n" ++
    \\sync
    \\reboot -f
    \\
;

/// HV-190: the root file system's BLAKE3, "rootfs-blake3:<hex>", kept while
/// its size and modification time stay the same (hashed again when `--rootfs`
/// names another file or it's replaced); "none" if it can't be read.
var rootfs_known: struct { path: []const u8 = "", size: u64 = 0, mtime: i96 = 0, image: []const u8 = "none" } = .{};

pub fn rootfsImage(gpa: Allocator, io: Io, path: []const u8) []const u8 {
    var file = Io.Dir.cwd().openFile(io, path, .{}) catch return "none";
    defer file.close(io);
    const st = file.stat(io) catch return "none";
    const mtime = st.mtime.nanoseconds;
    if (std.mem.eql(u8, rootfs_known.path, path) and rootfs_known.size == st.size and rootfs_known.mtime == mtime) return rootfs_known.image;
    var h: std.crypto.hash.Blake3 = .init(.{});
    var buf: [256 * 1024]u8 = undefined;
    var fr = file.reader(io, &buf);
    while (true) {
        const got = fr.interface.peekGreedy(1) catch |err| switch (err) {
            error.EndOfStream => break,
            error.ReadFailed => return "none",
        };
        h.update(got);
        fr.interface.toss(got.len);
    }
    var hash: [32]u8 = undefined;
    h.final(&hash);
    const image = std.fmt.allocPrint(std.heap.page_allocator, "rootfs-blake3:{x}", .{&hash}) catch return "none";
    const kept_path = std.heap.page_allocator.dupe(u8, path) catch return image;
    rootfs_known = .{ .path = kept_path, .size = st.size, .mtime = mtime, .image = image };
    _ = gpa;
    return image;
}

pub const Firecracker = struct {
    platform: []const u8,
    kernel: []const u8,
    rootfs: []const u8,
    exe: []const u8 = "firecracker",

    /// The VM's configuration (`firecracker --no-api --config-file`): no
    /// network interface, a read-only root, the job and result disks, and
    /// (HV-190) the out disk hive-init writes the job's outputs to.
    pub fn config(f: Firecracker, gpa: Allocator, spec: Spec, job_img: []const u8, result_img: []const u8, out_img: []const u8, log_path: []const u8) ![]u8 {
        var out: std.Io.Writer.Allocating = .init(gpa);
        var s: std.json.Stringify = .{ .writer = &out.writer, .options = .{ .whitespace = .indent_2 } };
        try s.write(.{
            .@"boot-source" = .{ .kernel_image_path = f.kernel, .boot_args = "console=ttyS0 reboot=k panic=1 pci=off quiet loglevel=0 init=/sbin/hive-init" },
            .drives = .{
                .{ .drive_id = "rootfs", .path_on_host = f.rootfs, .is_root_device = true, .is_read_only = true },
                .{ .drive_id = "job", .path_on_host = job_img, .is_root_device = false, .is_read_only = false },
                .{ .drive_id = "result", .path_on_host = result_img, .is_root_device = false, .is_read_only = false },
                .{ .drive_id = "out", .path_on_host = out_img, .is_root_device = false, .is_read_only = false },
            },
            .@"machine-config" = .{ .vcpu_count = spec.cpus, .mem_size_mib = spec.memory_mib },
            .logger = .{ .log_path = log_path, .level = "Warning" },
        });
        return out.written();
    }

    /// The exit status the guest wrote, if it did.
    pub fn resultOf(bytes: []const u8) ?u8 {
        const prefix = "HIVE-JOB-EXIT ";
        if (!std.mem.startsWith(u8, bytes, prefix)) return null;
        const rest = bytes[prefix.len..];
        const end = std.mem.indexOfScalar(u8, rest, '\n') orelse return null;
        return std.fmt.parseInt(u8, rest[0..end], 10) catch null;
    }

    fn run(f: Firecracker, gpa: Allocator, io: Io, spec: Spec) !Outcome {
        // HV-184: no network device, and hive-init runs job.sh only: a job's deps are
        // fetched on Apple's container for now (deps.zig refuses before it gets here)
        if (spec.network or spec.out != null or !std.mem.eql(u8, spec.script, "job.sh"))
            return .{ .result = .@"error", .output = "", .problem = "the firecracker sandbox can't fetch a job's dependencies yet" };
        const cwd = Io.Dir.cwd();
        const job_img = try std.fmt.allocPrint(gpa, "{s}.ext4", .{spec.dir});
        const result_img = try std.fmt.allocPrint(gpa, "{s}.result", .{spec.dir});
        const out_img = try std.fmt.allocPrint(gpa, "{s}.outdisk", .{spec.dir});
        const vm_json = try std.fmt.allocPrint(gpa, "{s}.vm.json", .{spec.dir});
        const fc_log = try std.fmt.allocPrint(gpa, "{s}.firecracker.log", .{spec.dir});
        defer for ([_][]const u8{ job_img, result_img, out_img, vm_json, fc_log }) |p| cwd.deleteFile(io, p) catch {};

        const mk = programs.run(gpa, io, .{ .argv = &.{ "mkfs.ext4", "-q", "-F", "-L", "job", "-d", spec.dir, job_img, try std.fmt.allocPrint(gpa, "{d}M", .{spec.disk_mib}) }, .timeout = seconds(300) }) catch |err|
            return .{ .result = .@"error", .output = "", .problem = try std.fmt.allocPrint(gpa, "couldn't make the job's disk ({t})", .{err}) };
        if (!mk.term.success()) return .{ .result = .@"error", .output = mk.stderr, .problem = "mkfs.ext4 couldn't make the job's disk (above)" };
        try cwd.writeFile(io, .{ .sub_path = result_img, .data = &@as([4096]u8, @splat(0)) });
        { // HV-190: the out disk, sparse, as big as the job's disk (out/ is on it)
            var od = try cwd.createFile(io, out_img, .{});
            defer od.close(io);
            try od.setLength(io, @as(u64, spec.disk_mib) << 20);
        }
        try cwd.writeFile(io, .{ .sub_path = fc_log, .data = "" });
        try cwd.writeFile(io, .{ .sub_path = vm_json, .data = try f.config(gpa, spec, job_img, result_img, out_img, fc_log) });
        const image = rootfsImage(gpa, io, f.rootfs);

        const got = capture(gpa, io, &.{ f.exe, "--no-api", "--config-file", vm_json }, .{ .timeout_s = spec.timeout_s, .cap = spec.cap }) catch |err|
            return .{ .result = .@"error", .output = "", .problem = try std.fmt.allocPrint(gpa, "couldn't start Firecracker ({t})", .{err}) };
        if (got.timed_out) {
            var o = outcomeOf(got);
            o.image = image;
            return o;
        }
        const result = cwd.readFileAlloc(io, result_img, gpa, .limited(4096)) catch "";
        const code = resultOf(result) orelse
            return .{ .result = .@"error", .output = got.output, .cut = got.cut, .problem = "the VM stopped without writing the job's status (its init isn't hive-init, or it crashed)" };
        if (code == 125) return .{ .result = .@"error", .output = got.output, .cut = got.cut, .exit = code, .problem = "the guest couldn't mount the job's disk" };
        return .{ .result = if (code == 0) .passed else .failed, .output = got.output, .cut = got.cut, .exit = code, .image = image, .outputs = try readOutDisk(gpa, io, out_img, spec.disk_mib) };
    }

    /// HV-190: the out disk hive-init wrote, read strictly (outputs.Reader), no further than the disk.
    fn readOutDisk(gpa: Allocator, io: Io, path: []const u8, disk_mib: u32) !outputs.Collected {
        var file = Io.Dir.cwd().openFile(io, path, .{}) catch return .{ .problem = "the out disk couldn't be opened" };
        defer file.close(io);
        var sink: outputs.Reader = .{ .gpa = gpa, .max_total = @as(u64, disk_mib) << 20 };
        var buf: [64 * 1024]u8 = undefined;
        var fr = file.reader(io, &buf);
        while (sink.state != .done and sink.state != .failed) {
            const got = fr.interface.peekGreedy(1) catch |err| switch (err) {
                error.EndOfStream => break,
                error.ReadFailed => return .{ .problem = "the out disk couldn't be read" },
            };
            try sink.feed(got);
            fr.interface.toss(got.len);
        }
        return sink.finish();
    }
};

// ---- fake (tests) ------------------------------------------------------------------------------

pub const Fake = struct {
    platform_names: []const []const u8,
    /// The scripts' PATH (HV-184: the runner's own, for a test that fetches with zig).
    path: []const u8 = "/usr/bin:/bin:/usr/sbin:/sbin",

    fn run(f: Fake, gpa: Allocator, io: Io, spec: Spec) !Outcome {
        var env: std.process.Environ.Map = .init(gpa);
        try env.put("PATH", f.path);
        try env.put("HOME", spec.dir);
        if (spec.out) |o| try env.put("HIVE_OUT", o);
        const got = capture(gpa, io, &.{ "/bin/sh", try std.fmt.allocPrint(gpa, "{s}/{s}", .{ spec.dir, spec.script }) }, .{ .cwd = spec.dir, .env = &env, .timeout_s = spec.timeout_s, .cap = spec.cap }) catch |err|
            return .{ .result = .@"error", .output = "", .problem = try std.fmt.allocPrint(gpa, "couldn't start sh ({t})", .{err}) };
        var o = outcomeOf(got);
        // HV-190: out/ read directly (no VM here: tests only)
        if (std.mem.eql(u8, spec.script, "job.sh")) o.outputs = try outputs.fromDir(gpa, io, try std.fs.path.join(gpa, &.{ spec.dir, "out" }));
        return o;
    }
};

// ---- tests -------------------------------------------------------------------------------------

const testing = std.testing;

test "the job script: quoting, env, each line in its own shell" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("'it'\\''s'", try quote(a, "it's"));
    const job: ci.Job = .{ .name = "test", .line = 1, .platforms = &.{"linux-arm64"}, .timeout = 5, .env = &.{.{ .name = "GREETING", .value = "a 'quoted' value" }}, .run = &.{ "echo hi", "exit 3" } };
    const s = try script(a, job, .{ .commit = "c0ffee", .platform = "linux-arm64", .ref = "refs/heads/main" });
    try testing.expect(std.mem.indexOf(u8, s, "export GREETING='a '\\''quoted'\\'' value'\n") != null);
    try testing.expect(std.mem.indexOf(u8, s, "export HIVE_CI_REF='refs/heads/main'\n") != null);
    try testing.expect(std.mem.indexOf(u8, s, "sh -c 'echo hi' ||") != null);
    try testing.expect(std.mem.indexOf(u8, s, "printf '%s\\n' '$ exit 3'\n") != null);
}

test "the script runs: output, the failing line's status, the rest skipped" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try tmp.dir.realPathFileAlloc(io, ".", a);
    try tmp.dir.createDirPath(io, "src");
    try tmp.dir.writeFile(io, .{ .sub_path = "src/file.txt", .data = "from the checkout\n" });
    const job: ci.Job = .{ .name = "t", .line = 1, .platforms = &.{"linux-x86_64"}, .timeout = 1, .env = &.{.{ .name = "WHO", .value = "bees" }}, .run = &.{ "cat file.txt", "echo hello $WHO >&2", "exit 3", "echo never" } };
    try tmp.dir.writeFile(io, .{ .sub_path = "job.sh", .data = try script(a, job, .{ .commit = "c0", .platform = "linux-x86_64" }) });
    // (whether this machine may use it is setup.zig's check, HV-127)
    const b: Backend = .{ .fake = .{ .platform_names = &.{"linux-x86_64"} } };
    const o = try b.run(a, io, .{ .dir = dir, .name = "t", .platform = "linux-x86_64", .timeout_s = 30, .cap = 1 << 20 });
    try testing.expectEqual(Result.failed, o.result);
    try testing.expectEqual(@as(?u8, 3), o.exit);
    try testing.expectEqualStrings("$ cat file.txt\nfrom the checkout\n$ echo hello $WHO >&2\nhello bees\n$ exit 3\nhive-runner: the command exited with 3\n", o.output);
}

test "HV-190: a job's outputs, hashed after it; a root file system's hash" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try tmp.dir.realPathFileAlloc(io, ".", a);
    try tmp.dir.createDirPath(io, "src");
    const job: ci.Job = .{ .name = "t", .line = 1, .platforms = &.{"linux-x86_64"}, .timeout = 1, .env = &.{}, .run = &.{"printf bee > \"$HIVE_CI_OUT/report.txt\"; ln -s /etc/hosts \"$HIVE_CI_OUT/hosts\""} };
    try tmp.dir.writeFile(io, .{ .sub_path = "job.sh", .data = try script(a, job, .{ .commit = "c0", .platform = "linux-x86_64" }) });
    const b: Backend = .{ .fake = .{ .platform_names = &.{"linux-x86_64"} } };
    const o = try b.run(a, io, .{ .dir = dir, .name = "t", .platform = "linux-x86_64", .timeout_s = 30, .cap = 1 << 20 });
    try testing.expectEqual(Result.passed, o.result);
    const got = o.outputs.?;
    try testing.expectEqual(@as(usize, 1), got.files.len);
    try testing.expectEqualStrings("report.txt", got.files[0].name);
    try testing.expectEqual(@as(u64, 3), got.files[0].size);
    try testing.expectEqualStrings("none", o.image);
    // a root file system: its BLAKE3, again from what's kept while it's unchanged
    try tmp.dir.writeFile(io, .{ .sub_path = "rootfs.ext4", .data = "a root file system" });
    const fs = try std.fs.path.join(a, &.{ dir, "rootfs.ext4" });
    var want: [32]u8 = undefined;
    std.crypto.hash.Blake3.hash("a root file system", &want, .{});
    try testing.expectEqualStrings(try std.fmt.allocPrint(a, "rootfs-blake3:{x}", .{&want}), rootfsImage(a, io, fs));
    try testing.expectEqualStrings(rootfsImage(a, io, fs), rootfsImage(a, io, fs));
    try testing.expectEqualStrings("none", rootfsImage(a, io, "/nonexistent/rootfs"));
}

test "a job past its time is killed, children too" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = testing.io;
    const got = try capture(a, io, &.{ "/bin/sh", "-c", "echo started; sleep 30 & sleep 30; echo never" }, .{ .timeout_s = 1, .cap = 100 });
    try testing.expect(got.timed_out and got.term == null);
    try testing.expectEqualStrings("started\n", got.output);
}

test "the tail of a long output is kept" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var t: Tail = .{ .cap = 10 };
    try t.add(a, "0123456789");
    try t.add(a, "abcdef");
    t.trim();
    try testing.expectEqualStrings("6789abcdef", t.buf.items);
    try testing.expectEqual(@as(u64, 6), t.cut);
    try t.add(a, "xxxxxxxxxxxxxxxxxxxxxxxxx");
    try testing.expectEqualStrings("xxxxxxxxxx", t.buf.items);
    try testing.expectEqual(@as(u64, 31), t.cut);
}

test "Apple's container: one VM per job, no network, only the job folder" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c: Container = .{ .images = &.{ .{ .platform = "linux-arm64", .image = "docker.io/library/debian:stable" }, .{ .platform = "linux-x86_64", .image = "docker.io/library/debian:stable" } }, .platform_names = &.{ "linux-arm64", "linux-x86_64" } };
    const spec: Spec = .{ .dir = "/tmp/hive-runner/jobs/j1", .name = "hive-job-j1", .platform = "linux-x86_64", .cpus = 4, .memory_mib = 2048, .timeout_s = 60, .cap = 1 };
    const argv = try c.argv(a, spec);
    // HV-143: a read-only root, the job folder read-only at /in, the job's own volume at /job
    try testing.expectEqualStrings("container run --rm --progress none --name hive-job-j1 --cpus 4 --memory 2048M --network none --arch amd64 --read-only --tmpfs /tmp --tmpfs /var/tmp --volume hive-job-j1:/job --mount type=bind,source=/tmp/hive-runner/jobs/j1,target=/in,readonly --env HOME=/job/home --workdir /job docker.io/library/debian:stable sh -c " ++ Container.start, try std.mem.join(a, " ", argv));
    try testing.expectEqualStrings("container volume create -s 4096M hive-job-j1", try std.mem.join(a, " ", try c.volumeArgv(a, spec)));
    var s2 = spec;
    s2.platform = "linux-riscv64";
    try testing.expectError(error.NoImage, c.argv(a, s2));
    // HV-184: deps.zig's fetch VM: the network, a host folder at /out, fetch.sh; the verify VM: neither
    var f = spec;
    f.script = "fetch.sh";
    f.network = true;
    f.out = "/tmp/hive-runner/jobs/j1.out";
    const fetch = try std.mem.join(a, " ", try c.argv(a, f));
    try testing.expect(std.mem.indexOf(u8, fetch, "--network") == null);
    try testing.expect(std.mem.indexOf(u8, fetch, "--mount type=bind,source=/tmp/hive-runner/jobs/j1.out,target=/out --env HIVE_OUT=/out") != null);
    try testing.expect(std.mem.endsWith(u8, fetch, "exec sh /job/fetch.sh"));
    var v = spec;
    v.script = "verify.sh";
    const verify = try std.mem.join(a, " ", try c.argv(a, v));
    try testing.expect(std.mem.indexOf(u8, verify, "--network none") != null and std.mem.indexOf(u8, verify, "/out") == null);
    try testing.expect(std.mem.endsWith(u8, verify, "exec sh /job/verify.sh"));
    var bad = spec;
    bad.script = "anything.sh";
    try testing.expectError(error.NoImage, c.argv(a, bad));
}

test "HV-190: the outputs' step on Apple's container: a VM of its own on the job's volume; the image's digest" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c: Container = .{ .images = &.{.{ .platform = "linux-arm64", .image = "hive-ci-zig:0.17" }}, .platform_names = &.{"linux-arm64"} };
    const spec: Spec = .{ .dir = "/tmp/j1", .name = "hive-job-j1", .platform = "linux-arm64", .timeout_s = 60, .cap = 1 };
    try testing.expectEqualStrings("container run --rm --progress none --name hive-job-j1-o --network none --arch arm64 --read-only --tmpfs /tmp --volume hive-job-j1:/job hive-ci-zig:0.17 sh -c " ++ outputs.collect_script, try std.mem.join(a, " ", try c.collectArgv(a, spec)));
    // the job's script says where outputs go, on the job's disk next to the checkout
    const job: ci.Job = .{ .name = "t", .line = 1, .platforms = &.{"linux-arm64"}, .timeout = 1, .env = &.{}, .run = &.{"true"} };
    try testing.expect(std.mem.indexOf(u8, try script(a, job, .{ .commit = "c0", .platform = "linux-arm64" }), "export HIVE_CI_OUT=\"$here/out\"\n") != null);
    // `container image inspect`: the variant for the platform's architecture, else the image's id
    const inspect =
        \\[{"id":"3f0347f4b50e7a54a91d1beaf6ce6fa5aec392347da6a9184b5bfe4e1b814538","variants":[
        \\{"digest":"sha256:857f4a15f965588659d26be22cb50bb87a9e3b6f2395c9aa3d9a646244ccaa54","platform":{"architecture":"amd64","os":"linux"}},
        \\{"digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","platform":{"architecture":"arm64","os":"linux","variant":"v8"}}]}]
    ;
    try testing.expectEqualStrings("sha256:1111111111111111111111111111111111111111111111111111111111111111", digestOf(a, inspect, archOf("linux-arm64")));
    try testing.expectEqualStrings("sha256:857f4a15f965588659d26be22cb50bb87a9e3b6f2395c9aa3d9a646244ccaa54", digestOf(a, inspect, archOf("linux-x86_64")));
    try testing.expectEqualStrings("sha256:3f0347f4b50e7a54a91d1beaf6ce6fa5aec392347da6a9184b5bfe4e1b814538", digestOf(a, "[{\"id\":\"3f0347f4b50e7a54a91d1beaf6ce6fa5aec392347da6a9184b5bfe4e1b814538\"}]", "arm64"));
    try testing.expectEqualStrings("none", digestOf(a, "[{\"id\":\"local\"}]", "arm64"));
    try testing.expectEqualStrings("none", digestOf(a, "not json", "arm64"));
    // hive-init collects after the job, into the out disk
    try testing.expect(std.mem.indexOf(u8, guest_init, "kill -9 -1") != null and std.mem.indexOf(u8, guest_init, outputs.collect_script ++ " ) > /dev/vdd") != null);
}

test "Firecracker: the VM's configuration and the guest's status" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Firecracker = .{ .platform = "linux-x86_64", .kernel = "/srv/fc/vmlinux", .rootfs = "/srv/fc/rootfs.ext4" };
    const text = try f.config(a, .{ .dir = "/j/1", .name = "j1", .platform = "linux-x86_64", .cpus = 2, .memory_mib = 1024, .timeout_s = 60, .cap = 1 }, "/j/1.ext4", "/j/1.result", "/j/1.outdisk", "/j/1.log");
    const v = try std.json.parseFromSliceLeaky(std.json.Value, a, text, .{});
    const drives = v.object.get("drives").?.array.items;
    try testing.expectEqual(@as(usize, 4), drives.len);
    try testing.expectEqualStrings("/j/1.outdisk", drives[3].object.get("path_on_host").?.string);
    try testing.expect(drives[0].object.get("is_read_only").?.bool);
    try testing.expectEqualStrings("/j/1.ext4", drives[1].object.get("path_on_host").?.string);
    try testing.expect(v.object.get("network-interfaces") == null); // no network at all
    try testing.expectEqual(@as(i64, 1024), v.object.get("machine-config").?.object.get("mem_size_mib").?.integer);
    try testing.expect(std.mem.indexOf(u8, v.object.get("boot-source").?.object.get("boot_args").?.string, "init=/sbin/hive-init") != null);
    try testing.expectEqual(@as(?u8, 0), Firecracker.resultOf("HIVE-JOB-EXIT 0\n\x00\x00"));
    try testing.expectEqual(@as(?u8, 7), Firecracker.resultOf("HIVE-JOB-EXIT 7\n"));
    try testing.expectEqual(@as(?u8, null), Firecracker.resultOf(&@as([16]u8, @splat(0))));
    try testing.expectEqual(@as(?u8, null), Firecracker.resultOf("HIVE-JOB-EXIT 300\n"));
    // HV-184: no network and no other script: a job's deps aren't fetched here yet
    const b: Backend = .{ .firecracker = f };
    const o = try b.run(a, testing.io, .{ .dir = "/nonexistent", .name = "x", .platform = "linux-x86_64", .timeout_s = 1, .cap = 1, .script = "fetch.sh", .network = true });
    try testing.expectEqual(Result.@"error", o.result);
}
