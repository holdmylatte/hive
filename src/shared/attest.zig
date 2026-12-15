//! HV-190: what a CI run was, exactly, and what it made: the job spec, its
//! hash, the run's execution id, and signed certificates, bundled in an
//! attestation that `hive-runner` stores as a chunk and names in the run's
//! `ext.att` (runs.zig). web/ci.js (`HiveCI.attest`) is the page's twin; both
//! run the vectors in testdata/ci_attest_vectors.json (tests/ci_test.js).
//!
//! **The job spec** is text, one field a line, in this order:
//!
//!     hive-v1 job
//!     commit <hex>            the commit run
//!     tree <hex>              its tree
//!     job <name>              the job's name in `.hive/ci`
//!     platform <platform>
//!     image <id>              sha256:<64 hex> (the image's digest for the platform, Apple's
//!                             container), rootfs-blake3:<64 hex> (Firecracker's root file
//!                             system), or none (not known)
//!     timeout <minutes>
//!     deps <kind>…            only with `deps:`, as written
//!     package <name>          each package the runner gave the job, sorted (Zig's are hashes)
//!     env <NAME>=<value>      each `env:`, in the file's order
//!     run <command>           each `run:`, in order
//!
//! Its **job hash** is BLAKE3 of that text (UTF-8, each line ending in
//! "\n"). Two runners that ran the same commit's job on the same platform,
//! image and packages get the same hash. The runner's limits (CPUs, memory,
//! disk) aren't in it, so runners of different sizes still match; they are
//! in the attestation beside it. Neither is the branch or pull request it
//! was run for (HIVE_CI_REF and HIVE_CI_PULL are context, not the job).
//!
//! **A certificate** is a claim a runner signs, readable alone, anywhere: in
//! an attestation, attached to a pull request, a release (HV-191, HV-97):
//!
//!     hive-v1 cert
//!     kind <kind>             test-result | output
//!     subject <hex>           what's certified: the commit (test-result), the file's BLAKE3 (output)
//!     job <64 hex>            the job hash
//!     exec <32 hex>           the run's execution id: 16 random bytes, one per run
//!     runner <64 hex>         the runner's key, which signs
//!     input <64 hex>          0 to 16: ids of the certificates this one builds on, sorted
//!     status <status>         test-result: passed | failed | error
//!     name <file>             output: the file's name in the job's out/ folder
//!     size <bytes>            output
//!     sig <128 hex>           Ed25519 by `runner` over the text before this line
//!
//! A certificate's **id** is BLAKE3 of its whole text, `sig` line included.
//! Its first line is the signature's domain: no other Hive signature starts
//! with "hive-v1 cert\n". `input` makes certificates a graph (a test of a
//! patch names the patch's certificate, HV-195): one can only name
//! certificates that existed before it, so the graph has no cycles; readers
//! still bound a walk (HV-191). No certificate has inputs yet.
//!
//! What it proves: who claims what, for which job and run; not that the claim
//! is true. Agreement between independent runners is the check on that.
//!
//! **The attestation** is a JSON object, the chunk's whole text:
//!
//!     {"v":1,"runner":"<64 hex>","exec":"<32 hex>","spec":"<the spec text>",
//!      "limits":{"cpus":2,"memory_mib":4096,"disk_mib":4096},"left":0,
//!      "certs":["<certificate text>",…]}
//!
//! one test-result certificate and one output certificate a file (at most
//! `max_outputs`; `left` is how many more regular files out/ had). The run's
//! line signs `ext`, so its `att` (the chunk's id) signs all of it; each
//! certificate is signed on its own as well, so it can travel alone.

const std = @import("std");
const records = @import("records");
const ed25519 = @import("ed25519");
const ci = @import("ci");

const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
const Blake3 = std.crypto.hash.Blake3;

pub const Key = records.Key;
pub const Sig = records.Sig;

pub const spec_header = "hive-v1 job";
pub const cert_header = "hive-v1 cert";
/// Output files an attestation lists at most (the job's out/ folder, its regular files).
pub const max_outputs = 64;
/// A certificate's inputs at most.
pub const max_inputs = 16;
/// An output file's name at most.
pub const max_name = 128;
/// An attestation's text at most (a reader takes no more).
pub const max_attestation = 256 * 1024;
/// A certificate's text at most.
pub const max_cert = 4096;

pub const Kind = enum { @"test-result", output };

// ---- the job spec ----------------------------------------------------------------------------

pub const Spec = struct {
    commit: []const u8,
    tree: []const u8,
    job: ci.Job,
    platform: []const u8,
    /// `validImage`'s
    image: []const u8,
    /// the packages given to the job (deps.zig), any order: written sorted
    packages: []const []const u8 = &.{},
};

fn isHex(s: []const u8, n: usize) bool {
    if (s.len != n) return false;
    for (s) |c| if (!((c >= '0' and c <= '9') or (c >= 'a' and c <= 'f'))) return false;
    return true;
}

pub fn validCommit(s: []const u8) bool {
    return isHex(s, 40) or isHex(s, 64);
}

/// "sha256:<64 hex>", "rootfs-blake3:<64 hex>" or "none".
pub fn validImage(s: []const u8) bool {
    if (std.mem.eql(u8, s, "none")) return true;
    if (std.mem.startsWith(u8, s, "sha256:")) return isHex(s["sha256:".len..], 64);
    if (std.mem.startsWith(u8, s, "rootfs-blake3:")) return isHex(s["rootfs-blake3:".len..], 64);
    return false;
}

/// An output's name: letters, digits, `.`, `_`, `-`, not starting with `.` or `-`, at most `max_name`.
pub fn validName(s: []const u8) bool {
    if (s.len == 0 or s.len > max_name or s[0] == '.' or s[0] == '-') return false;
    for (s) |c| if (!(std.ascii.isAlphanumeric(c) or c == '.' or c == '_' or c == '-')) return false;
    return true;
}

fn lessStr(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

/// The spec's text. error.InvalidSpec when a field can't be written (a
/// line break in a value, a bad image or commit, text that isn't UTF-8).
pub fn specText(gpa: Allocator, s: Spec) (Allocator.Error || error{InvalidSpec})![]u8 {
    if (!validCommit(s.commit) or !validCommit(s.tree) or !validImage(s.image)) return error.InvalidSpec;
    var out: std.ArrayList(u8) = .empty;
    try out.print(gpa, "{s}\ncommit {s}\ntree {s}\njob {s}\nplatform {s}\nimage {s}\ntimeout {d}\n", .{ spec_header, s.commit, s.tree, s.job.name, s.platform, s.image, s.job.timeout });
    if (s.job.deps.len > 0) try out.print(gpa, "deps {s}\n", .{try std.mem.join(gpa, " ", s.job.deps)});
    const pkgs = try gpa.dupe([]const u8, s.packages);
    std.mem.sort([]const u8, pkgs, {}, lessStr);
    for (pkgs) |p| try out.print(gpa, "package {s}\n", .{p});
    for (s.job.env) |e| try out.print(gpa, "env {s}={s}\n", .{ e.name, e.value });
    for (s.job.run) |r| try out.print(gpa, "run {s}\n", .{r});
    // every value is one line: as many lines as fields
    const lines = @as(usize, 7) + @intFromBool(s.job.deps.len > 0) + pkgs.len + s.job.env.len + s.job.run.len;
    if (std.mem.count(u8, out.items, "\n") != lines or std.mem.indexOfScalar(u8, out.items, '\r') != null) return error.InvalidSpec;
    if (!std.unicode.utf8ValidateSlice(out.items)) return error.InvalidSpec;
    return out.items;
}

/// BLAKE3 of the spec's text.
pub fn jobHash(spec: []const u8) [32]u8 {
    var h: [32]u8 = undefined;
    Blake3.hash(spec, &h, .{});
    return h;
}

/// The value of a spec's first `<name> ` line, or null.
pub fn specField(spec: []const u8, name: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, spec, '\n');
    while (it.next()) |line| {
        if (line.len > name.len and std.mem.startsWith(u8, line, name) and line[name.len] == ' ') return line[name.len + 1 ..];
    }
    return null;
}

// ---- certificates ----------------------------------------------------------------------------

pub const Cert = struct {
    kind: Kind,
    /// hex: a commit (test-result) or a file's BLAKE3 (output)
    subject: []const u8,
    job: [32]u8,
    exec: [16]u8,
    runner: Key,
    /// sorted, at most `max_inputs`
    inputs: []const [32]u8 = &.{},
    /// test-result: passed | failed | error
    status: []const u8 = "",
    /// output
    name: []const u8 = "",
    size: u64 = 0,
};

fn validStatus(s: []const u8) bool {
    for ([_][]const u8{ "passed", "failed", "error" }) |x| if (std.mem.eql(u8, s, x)) return true;
    return false;
}

fn lessId(_: void, a: [32]u8, b: [32]u8) bool {
    return std.mem.order(u8, &a, &b) == .lt;
}

/// The text a certificate's signature covers (everything before `sig`).
pub fn certBody(gpa: Allocator, c: Cert) (Allocator.Error || error{InvalidCert})![]u8 {
    switch (c.kind) {
        .@"test-result" => if (!validCommit(c.subject) or !validStatus(c.status)) return error.InvalidCert,
        .output => if (!isHex(c.subject, 64) or !validName(c.name)) return error.InvalidCert,
    }
    if (c.inputs.len > max_inputs) return error.InvalidCert;
    for (c.inputs[0..c.inputs.len -| 1], 0..) |x, i| if (!lessId({}, x, c.inputs[i + 1])) return error.InvalidCert;
    var out: std.ArrayList(u8) = .empty;
    try out.print(gpa, "{s}\nkind {t}\nsubject {s}\njob {x}\nexec {x}\nrunner {x}\n", .{ cert_header, c.kind, c.subject, &c.job, &c.exec, &c.runner });
    for (c.inputs) |x| try out.print(gpa, "input {x}\n", .{&x});
    switch (c.kind) {
        .@"test-result" => try out.print(gpa, "status {s}\n", .{c.status}),
        .output => try out.print(gpa, "name {s}\nsize {d}\n", .{ c.name, c.size }),
    }
    return out.items;
}

/// A signed certificate's text: its body and `sig`. `key_pair` must be `c.runner`'s.
pub fn signCert(gpa: Allocator, key_pair: Ed25519.KeyPair, c: Cert) ![]u8 {
    if (!std.mem.eql(u8, &key_pair.public_key.toBytes(), &c.runner)) return error.InvalidCert;
    const body = try certBody(gpa, c);
    const sig = try key_pair.sign(body, null);
    return std.fmt.allocPrint(gpa, "{s}sig {x}\n", .{ body, &sig.toBytes() });
}

/// BLAKE3 of a certificate's whole text.
pub fn certId(text: []const u8) [32]u8 {
    var h: [32]u8 = undefined;
    Blake3.hash(text, &h, .{});
    return h;
}

pub const Parsed = struct {
    cert: Cert,
    /// the whole text
    text: []const u8,
    id: [32]u8,
    sig: Sig,
};

/// A certificate's text, read strictly: the one way `signCert` writes it.
/// The signature isn't checked here (`verifyCert`).
pub fn parseCert(gpa: Allocator, text: []const u8) (Allocator.Error || error{InvalidCert})!Parsed {
    if (text.len > max_cert or text.len == 0 or text[text.len - 1] != '\n') return error.InvalidCert;
    const body_end = std.mem.lastIndexOf(u8, text[0 .. text.len - 1], "\n") orelse return error.InvalidCert;
    const sig_line = text[body_end + 1 .. text.len - 1];
    if (!std.mem.startsWith(u8, sig_line, "sig ") or !isHex(sig_line[4..], 128)) return error.InvalidCert;
    var sig: Sig = undefined;
    _ = std.fmt.hexToBytes(&sig, sig_line[4..]) catch return error.InvalidCert;
    const body = text[0 .. body_end + 1];
    var lines = std.mem.splitScalar(u8, body[0 .. body.len - 1], '\n');
    if (!std.mem.eql(u8, lines.next() orelse "", cert_header)) return error.InvalidCert;
    const field = struct {
        fn of(it: *std.mem.SplitIterator(u8, .scalar), name: []const u8) error{InvalidCert}![]const u8 {
            const line = it.next() orelse return error.InvalidCert;
            if (line.len <= name.len or !std.mem.startsWith(u8, line, name) or line[name.len] != ' ') return error.InvalidCert;
            return line[name.len + 1 ..];
        }
    }.of;
    var c: Cert = .{ .kind = std.meta.stringToEnum(Kind, try field(&lines, "kind")) orelse return error.InvalidCert, .subject = try field(&lines, "subject"), .job = undefined, .exec = undefined, .runner = undefined };
    _ = std.fmt.hexToBytes(&c.job, try field(&lines, "job")) catch return error.InvalidCert;
    _ = std.fmt.hexToBytes(&c.exec, try field(&lines, "exec")) catch return error.InvalidCert;
    _ = std.fmt.hexToBytes(&c.runner, try field(&lines, "runner")) catch return error.InvalidCert;
    var inputs: std.ArrayList([32]u8) = .empty;
    var next = lines.next() orelse return error.InvalidCert;
    while (std.mem.startsWith(u8, next, "input ")) : (next = lines.next() orelse return error.InvalidCert) {
        var x: [32]u8 = undefined;
        _ = std.fmt.hexToBytes(&x, next["input ".len..]) catch return error.InvalidCert;
        try inputs.append(gpa, x);
    }
    c.inputs = inputs.items;
    var rest = std.mem.splitScalar(u8, next, '\n'); // the line already read, as an iterator
    switch (c.kind) {
        .@"test-result" => c.status = try field(&rest, "status"),
        .output => {
            c.name = try field(&rest, "name");
            const size = try field(&lines, "size");
            c.size = records.int(size) catch return error.InvalidCert;
        },
    }
    if (lines.next() != null) return error.InvalidCert;
    // the one spelling: written again, the same bytes (hex case, sorted inputs, numbers)
    const again = certBody(gpa, c) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidCert => return error.InvalidCert,
    };
    if (!std.mem.eql(u8, again, body)) return error.InvalidCert;
    return .{ .cert = c, .text = text, .id = certId(text), .sig = sig };
}

/// Whether its runner signed it.
pub fn verifyCert(p: Parsed) bool {
    const body = p.text[0 .. p.text.len - ("sig ".len + 128 + 1)];
    ed25519.verifyStrict(p.sig, p.cert.runner, &.{body}) catch return false;
    return true;
}

// ---- the attestation ---------------------------------------------------------------------------

pub const Limits = struct { cpus: u8, memory_mib: u32, disk_mib: u32 };

pub const Output = struct {
    name: []const u8,
    size: u64,
    hash: [32]u8,
};

pub const Made = struct {
    spec: []const u8,
    exec: [16]u8,
    limits: Limits,
    status: []const u8,
    commit: []const u8,
    outputs: []const Output = &.{},
    /// regular files of out/ past `max_outputs` (or left out for their names)
    left: u32 = 0,
};

/// The attestation's text, every certificate signed with `key_pair` (the runner's).
pub fn build(gpa: Allocator, key_pair: Ed25519.KeyPair, m: Made) ![]u8 {
    const runner = key_pair.public_key.toBytes();
    const job = jobHash(m.spec);
    var certs: std.ArrayList([]const u8) = .empty;
    try certs.append(gpa, try signCert(gpa, key_pair, .{ .kind = .@"test-result", .subject = m.commit, .job = job, .exec = m.exec, .runner = runner, .status = m.status }));
    for (m.outputs[0..@min(m.outputs.len, max_outputs)]) |o| {
        const hex = std.fmt.bytesToHex(o.hash, .lower);
        try certs.append(gpa, try signCert(gpa, key_pair, .{ .kind = .output, .subject = &hex, .job = job, .exec = m.exec, .runner = runner, .name = o.name, .size = o.size }));
    }
    var j: std.Io.Writer.Allocating = .init(gpa);
    var s: std.json.Stringify = .{ .writer = &j.writer };
    try s.beginObject();
    try s.objectField("v");
    try s.write(1);
    const runner_hex = std.fmt.bytesToHex(runner, .lower);
    const exec_hex = std.fmt.bytesToHex(m.exec, .lower);
    try s.objectField("runner");
    try s.write(@as([]const u8, &runner_hex));
    try s.objectField("exec");
    try s.write(@as([]const u8, &exec_hex));
    try s.objectField("spec");
    try s.write(m.spec);
    try s.objectField("limits");
    try s.write(m.limits);
    try s.objectField("left");
    try s.write(m.left + @as(u32, @intCast(m.outputs.len -| max_outputs)));
    try s.objectField("certs");
    try s.write(certs.items);
    try s.endObject();
    return j.written();
}

pub const Read = struct {
    spec: []const u8,
    job: [32]u8,
    exec: [16]u8,
    limits: ?Limits,
    left: u32,
    /// the test-result certificate
    result: Parsed,
    /// the output certificates, by name
    outputs: []const Parsed,
};

/// An attestation, checked: every certificate this reader knows is signed by
/// `runner`, for its spec's hash and its exec; one test-result; outputs with
/// different names, at most `max_outputs`. Certificates of kinds this reader
/// doesn't know are skipped.
pub fn read(gpa: Allocator, text: []const u8, runner: Key) (Allocator.Error || error{InvalidAttestation})!Read {
    if (text.len > max_attestation) return error.InvalidAttestation;
    const v = std.json.parseFromSliceLeaky(std.json.Value, gpa, text, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidAttestation,
    };
    if (v != .object) return error.InvalidAttestation;
    const o = v.object;
    const str = struct {
        fn of(obj: std.json.ObjectMap, name: []const u8) error{InvalidAttestation}![]const u8 {
            const x = obj.get(name) orelse return error.InvalidAttestation;
            return if (x == .string) x.string else error.InvalidAttestation;
        }
    }.of;
    const ver = o.get("v") orelse return error.InvalidAttestation;
    if (ver != .integer or ver.integer != 1) return error.InvalidAttestation;
    if (!std.mem.eql(u8, try str(o, "runner"), &std.fmt.bytesToHex(runner, .lower))) return error.InvalidAttestation;
    var exec: [16]u8 = undefined;
    const exec_hex = try str(o, "exec");
    if (!isHex(exec_hex, 32)) return error.InvalidAttestation;
    _ = std.fmt.hexToBytes(&exec, exec_hex) catch return error.InvalidAttestation;
    const spec = try str(o, "spec");
    if (!std.mem.startsWith(u8, spec, spec_header ++ "\n")) return error.InvalidAttestation;
    const job = jobHash(spec);
    var limits: ?Limits = null;
    if (o.get("limits")) |l| if (l == .object) {
        const n = struct {
            fn of(obj: std.json.ObjectMap, name: []const u8, max: i64) ?i64 {
                const x = obj.get(name) orelse return null;
                return if (x == .integer and x.integer >= 0 and x.integer <= max) x.integer else null;
            }
        }.of;
        if (n(l.object, "cpus", 255)) |cpus| if (n(l.object, "memory_mib", std.math.maxInt(u32))) |mem| if (n(l.object, "disk_mib", std.math.maxInt(u32))) |disk| {
            limits = .{ .cpus = @intCast(cpus), .memory_mib = @intCast(mem), .disk_mib = @intCast(disk) };
        };
    };
    var left: u32 = 0;
    if (o.get("left")) |l| if (l == .integer and l.integer >= 0 and l.integer <= std.math.maxInt(u32)) {
        left = @intCast(l.integer);
    };
    const list = o.get("certs") orelse return error.InvalidAttestation;
    if (list != .array) return error.InvalidAttestation;
    var result: ?Parsed = null;
    var outputs: std.ArrayList(Parsed) = .empty;
    for (list.array.items) |item| {
        if (item != .string) return error.InvalidAttestation;
        const p = parseCert(gpa, item.string) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            // a kind this reader doesn't know: skipped (a known kind's bad text isn't)
            error.InvalidCert => if (std.mem.indexOf(u8, item.string, "\nkind test-result\n") == null and std.mem.indexOf(u8, item.string, "\nkind output\n") == null) continue else return error.InvalidAttestation,
        };
        if (!std.mem.eql(u8, &p.cert.runner, &runner) or !std.mem.eql(u8, &p.cert.job, &job) or !std.mem.eql(u8, &p.cert.exec, &exec) or !verifyCert(p)) return error.InvalidAttestation;
        switch (p.cert.kind) {
            .@"test-result" => {
                if (result != null) return error.InvalidAttestation;
                if (!std.mem.eql(u8, p.cert.subject, specField(spec, "commit") orelse "")) return error.InvalidAttestation;
                result = p;
            },
            .output => {
                if (outputs.items.len == max_outputs) return error.InvalidAttestation;
                for (outputs.items) |x| if (std.mem.eql(u8, x.cert.name, p.cert.name)) return error.InvalidAttestation;
                try outputs.append(gpa, p);
            },
        }
    }
    std.mem.sort(Parsed, outputs.items, {}, struct {
        fn lt(_: void, a: Parsed, b: Parsed) bool {
            return std.mem.order(u8, a.cert.name, b.cert.name) == .lt;
        }
    }.lt);
    return .{ .spec = spec, .job = job, .exec = exec, .limits = limits, .left = left, .result = result orelse return error.InvalidAttestation, .outputs = outputs.items };
}

// ---- tests -------------------------------------------------------------------------------------

const testing = std.testing;

/// The vectors web/ci.js runs too.
const vectors_json = @embedFile("testdata/ci_attest_vectors.json");

const Vectors = struct {
    /// the key that signed the vectors: records.testKeyPair(seed)
    seed: u8,
    specs: []const struct {
        name: []const u8,
        spec: []const u8,
        job: []const u8,
    },
    certs: []const struct {
        name: []const u8,
        text: []const u8,
        /// its id, or null when it doesn't read
        id: ?[]const u8,
        /// whether its signature is good (when it reads)
        signed: bool = true,
    },
    attestations: []const struct {
        name: []const u8,
        text: []const u8,
        runner: []const u8,
        /// the job hash, or null when it's refused
        job: ?[]const u8,
        outputs: []const []const u8 = &.{},
    },
};

/// The spec of the vectors' first job.
fn vectorSpec(a: Allocator) ![]u8 {
    return specText(a, .{
        .commit = "1111111111111111111111111111111111111111",
        .tree = "2222222222222222222222222222222222222222",
        .job = .{ .name = "test", .line = 3, .platforms = &.{ "linux-arm64", "linux-x86_64" }, .timeout = 30, .env = &.{.{ .name = "MODE", .value = "fast \"quoted\" é" }}, .run = &.{ "zig build test", "echo done > \"$HIVE_CI_OUT/report.txt\"" }, .deps = &.{"zig"} },
        .platform = "linux-arm64",
        .image = "sha256:" ++ records.repeat("ab", 32),
        .packages = &.{ "zzz-0.1.0-AAAA", "freenet-0.1.0-lM_rZcdG" },
    });
}

test "the shared vectors (web/ci.js runs them too)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const v = try std.json.parseFromSliceLeaky(Vectors, a, vectors_json, .{});
    try testing.expectEqualStrings(v.specs[0].spec, try vectorSpec(a));
    for (v.specs) |s| {
        errdefer std.debug.print("spec vector: {s}\n", .{s.name});
        try testing.expectEqualStrings(s.job, &std.fmt.bytesToHex(jobHash(s.spec), .lower));
    }
    for (v.certs) |c| {
        errdefer std.debug.print("cert vector: {s}\n", .{c.name});
        const p = parseCert(a, c.text) catch |err| switch (err) {
            error.InvalidCert => {
                try testing.expect(c.id == null);
                continue;
            },
            else => |e| return e,
        };
        try testing.expectEqualStrings(c.id.?, &std.fmt.bytesToHex(p.id, .lower));
        try testing.expectEqual(c.signed, verifyCert(p));
    }
    for (v.attestations) |t| {
        errdefer std.debug.print("attestation vector: {s}\n", .{t.name});
        var runner: Key = undefined;
        _ = try std.fmt.hexToBytes(&runner, t.runner);
        const r = read(a, t.text, runner) catch |err| switch (err) {
            error.InvalidAttestation => {
                try testing.expect(t.job == null);
                continue;
            },
            else => |e| return e,
        };
        try testing.expectEqualStrings(t.job.?, &std.fmt.bytesToHex(r.job, .lower));
        try testing.expectEqual(t.outputs.len, r.outputs.len);
        for (t.outputs, r.outputs) |want, got| try testing.expectEqualStrings(want, got.cert.name);
    }
}

test "the spec: one line a field, sorted packages, nothing that breaks a line" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const spec = try vectorSpec(a);
    try testing.expectEqualStrings(
        "hive-v1 job\ncommit 1111111111111111111111111111111111111111\ntree 2222222222222222222222222222222222222222\njob test\nplatform linux-arm64\nimage sha256:" ++ records.repeat("ab", 32) ++ "\ntimeout 30\ndeps zig\npackage freenet-0.1.0-lM_rZcdG\npackage zzz-0.1.0-AAAA\nenv MODE=fast \"quoted\" é\nrun zig build test\nrun echo done > \"$HIVE_CI_OUT/report.txt\"\n",
        spec,
    );
    try testing.expectEqualStrings("sha256:" ++ records.repeat("ab", 32), specField(spec, "image").?);
    try testing.expectEqualStrings("1111111111111111111111111111111111111111", specField(spec, "commit").?);
    const job: ci.Job = .{ .name = "t", .line = 1, .platforms = &.{"linux-arm64"}, .timeout = 1, .env = &.{}, .run = &.{"a\nb"} };
    try testing.expectError(error.InvalidSpec, specText(a, .{ .commit = records.repeat("1", 40), .tree = records.repeat("2", 40), .job = job, .platform = "linux-arm64", .image = "none" }));
    var ok = job;
    ok.run = &.{"a"};
    _ = try specText(a, .{ .commit = records.repeat("1", 40), .tree = records.repeat("2", 40), .job = ok, .platform = "linux-arm64", .image = "none" });
    try testing.expectError(error.InvalidSpec, specText(a, .{ .commit = records.repeat("1", 40), .tree = records.repeat("2", 40), .job = ok, .platform = "linux-arm64", .image = "debian:stable" }));
    try testing.expect(validImage("rootfs-blake3:" ++ records.repeat("0", 64)) and !validImage("sha256:AB"));
    try testing.expect(validName("hive-linux-arm64.tar.xz") and !validName(".hidden") and !validName("a/b") and !validName("-rf") and !validName(""));
}

test "certificates: signed, read back the one way, ids, inputs, a stranger's signature refused" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const kp = records.testKeyPair(9);
    const c: Cert = .{ .kind = .output, .subject = records.repeat("cd", 32), .job = @splat(1), .exec = @splat(2), .runner = kp.public_key.toBytes(), .inputs = &.{ @splat(3), @splat(4) }, .name = "app.bin", .size = 12345 };
    const text = try signCert(a, kp, c);
    const p = try parseCert(a, text);
    try testing.expect(verifyCert(p));
    try testing.expectEqualStrings("app.bin", p.cert.name);
    try testing.expectEqual(@as(u64, 12345), p.cert.size);
    try testing.expectEqual(@as(usize, 2), p.cert.inputs.len);
    try testing.expectEqualSlices(u8, &certId(text), &p.id);
    // another key's signature
    try testing.expectError(error.InvalidCert, signCert(a, records.testKeyPair(10), c));
    var forged = try a.dupe(u8, text);
    forged[std.mem.indexOf(u8, forged, "size 12345").? + 5] = '2';
    try testing.expect(!verifyCert(try parseCert(a, forged)));
    // unsorted inputs, upper-case hex, a leading zero: not the one spelling
    var unsorted = c;
    unsorted.inputs = &.{ @splat(4), @splat(3) };
    try testing.expectError(error.InvalidCert, certBody(a, unsorted));
    try testing.expectError(error.InvalidCert, parseCert(a, try std.mem.replaceOwned(u8, a, text, "size 12345", "size 012345")));
    try testing.expectError(error.InvalidCert, parseCert(a, try std.mem.replaceOwned(u8, a, text, "subject cdcd", "subject CDCD")));
    try testing.expectError(error.InvalidCert, parseCert(a, text[0 .. text.len - 1]));
}

test "an attestation: built, read, checked against its runner, spec and exec" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const kp = records.testKeyPair(9);
    const runner = kp.public_key.toBytes();
    const spec = try vectorSpec(a);
    const made: Made = .{ .spec = spec, .exec = @splat(7), .limits = .{ .cpus = 4, .memory_mib = 8192, .disk_mib = 4096 }, .status = "passed", .commit = specField(spec, "commit").?, .outputs = &.{
        .{ .name = "z.txt", .size = 3, .hash = @splat(0xee) },
        .{ .name = "a.bin", .size = 0, .hash = @splat(0xaf) },
    }, .left = 2 };
    const text = try build(a, kp, made);
    const r = try read(a, text, runner);
    try testing.expectEqualSlices(u8, &jobHash(spec), &r.job);
    try testing.expectEqualStrings("passed", r.result.cert.status);
    try testing.expectEqual(@as(usize, 2), r.outputs.len);
    try testing.expectEqualStrings("a.bin", r.outputs[0].cert.name);
    try testing.expectEqual(@as(u32, 2), r.left);
    try testing.expectEqual(@as(u32, 8192), r.limits.?.memory_mib);
    // read for another runner: refused
    try testing.expectError(error.InvalidAttestation, read(a, text, records.testKeyPair(10).public_key.toBytes()));
    // a spec changed after signing: its hash isn't the certificates' job
    try testing.expectError(error.InvalidAttestation, read(a, try std.mem.replaceOwned(u8, a, text, "timeout 30", "timeout 31"), runner));
    // more outputs than fit: the rest counted in `left`
    var many: [max_outputs + 3]Output = undefined;
    for (&many, 0..) |*o, i| o.* = .{ .name = try std.fmt.allocPrint(a, "f{d:0>3}", .{i}), .size = i, .hash = @splat(@intCast(i)) };
    var big = made;
    big.outputs = &many;
    big.left = 0;
    const r2 = try read(a, try build(a, kp, big), runner);
    try testing.expectEqual(@as(usize, max_outputs), r2.outputs.len);
    try testing.expectEqual(@as(u32, 3), r2.left);
}
