//! git-remote-hive: plain git for Hive repositories (HV-11).
//!
//!     git clone hive://<owner>/<hive>        owner: base58 (as in the page's links) or 64 hex
//!     git pull
//!     git push                               as the user once paired (HV-79), or with a device key the owner made a keeper
//!     git push origin HEAD:refs/for/<branch> a pull request without a fork, as the user once paired (HV-91)
//!     git hive whoami                        this machine's device key (the same program as git-hive),
//!                                            and the user's key when paired
//!     git hive pair                          pairs this machine with the user's key (HV-79)
//!     git hive mcp                           an MCP server for Claude and other agents: reads, and posts as you once paired (HV-78, src/helper/mcp.zig)
//!     git hive reseed [--dry-run] [<remote>]  puts a repository's contracts back on the network from your node (HV-89, src/helper/reseed.zig)
//!     git hive pr <id> [<remote>] [--rev <n>]  a pull request's commits as branch pr/<id>, to review and test (HV-110, src/helper/pr.zig)
//!     git hive source <tag> [<remote>]       a tag's source archive at a plain URL, for zig fetch (HV-104, src/helper/source.zig)
//!     git hive compact [--dry-run] [--full] [<remote>]  a maintainer's full clone makes one push of the repository's pushes,
//!                                            of any size, and covers them (HV-116, src/helper/compact.zig)
//!     git hive signing on [--global] [--force] | off [--global] | status
//!                                         commits signed with the user's Hive key, Verified in Hive
//!                                            (HV-166, src/helper/signing.zig; git runs this program as its gpg.ssh.program)
//!     git hive version                       this helper's version (HV-102, src/helper/update.zig)
//!     git hive update [--force]              installs the published helper in this one's place, if it's newer (HV-102)
//!
//! git runs this as `git-remote-hive <remote> <url>` and talks to it on
//! stdin/stdout (https://git-scm.com/docs/gitremote-helpers):
//!
//! - `list`: the hive's branches and tags, from its signed records (the
//!   effective refs, as the page computes them), and HEAD as its default
//!   branch. Not from the pushes' bundles: a bundle names the refs it had when
//!   it was pushed, and a pollen merge moves `main` to a commit whose bundle
//!   calls it `feature`.
//! - `fetch`: the hive's pushes, each a git bundle inside a comb contract,
//!   unbundled into the repository (`git bundle unbundle`, which completes
//!   thin packs) in prerequisite order. Pushes already unbundled are listed
//!   in `$GIT_DIR/hive/<remote>/combs` and not fetched again (`<remote>` is
//!   a URL for an anonymous remote, `git pull hive://…`: then encoded, see
//!   `cacheName`). One push is in memory at a time (HV-49): each is written
//!   there as a bundle file before the next is fetched. A manifest comb
//!   (HV-112: one blob under `refs/hive/chunks`) is a chunked push: its
//!   chunks are fetched one at a time into that file, each checked against
//!   its id and length and the whole against the manifest's hash, and that
//!   bundle is unbundled, never the manifest's own. A chunk still missing
//!   after HV-85's retries is rebuilt from the rest of its group and the
//!   group's 2 parity chunks (HV-115, src/shared/parity.zig), checked
//!   against its id, used and put back. Pushes that earlier
//!   helpers split by commits into several combs (HV-12) read as before.
//! - `push`: the commits the hive doesn't have, as a self-contained pack
//!   (`git pack-objects` without thin deltas, so this program indexes it
//!   itself) in a bundle, stored as a comb; then comb and ref records signed
//!   with the device key, sent as one update, and checked against the hive
//!   read back (a hive drops records of keys that aren't keepers, silently).
//!   Fast-forwards only, unless forced (`git push --force`: a higher seq).
//!   Over 20 MiB (HV-112), the bundle is cut by bytes into chunks, each a
//!   `chunk` contract, and the comb listed is a manifest naming them
//!   (src/shared/chunks.zig): one push line whatever its size, a commit or
//!   file of any size. The pack goes from git to a file in that directory
//!   and is read a chunk at a time (HV-49), so a push of any size needs
//!   about one chunk's memory, and two more for the parity chunks made
//!   as the chunks pass (HV-115: 2 for every group of up to 8). Deleting
//!   a ref signs its slot to all zeros. Each pushed branch gets a quick-browse
//!   snapshot (HV-09, HV-31), as the page makes one: a comb of its tip's
//!   trees, recent commits, tags and small files, signed as a `snap` record
//!   in the same update. A push that lost its branch move to another push
//!   with the same key at the same time is signed again (HV-14), twice at
//!   most. An archived hive (HV-20) takes no pushes; a moved one says where
//!   it went.
//! - push options (HV-81): `--force-with-lease` (`option cas`): each leased
//!   ref is checked against the hive as read before storing and again right
//!   before it's signed, and a lost same-key race isn't signed again over the
//!   winner; a mismatch is `stale info`, git's own words. `--dry-run`: every
//!   check, nothing stored or signed, no device key made. `--atomic`: one
//!   refused ref refuses them all ("atomic push failure", receive-pack's
//!   words) before anything is stored; the branch moves go as one update, but
//!   if the hive's read-back shows only some kept (a lost race the retry
//!   can't win), the kept ones stay: nothing can be taken back.
//!   `--force-if-includes` (and push.useForceIfIncludes, which sends it with
//!   every push) is "ok": git checks it itself before sending. `--signed`
//!   stays unsupported: Hive's records are signed anyway. Push options (`-o`)
//!   go with refs/for only (below); with a branch push they're refused.
//! - `push` to `refs/for/<branch>[/<topic>]` (HV-91, `pushFor`): a pull
//!   request without a fork, by anyone paired (`git hive pair`), maintainer
//!   or not: the commits as pushes nothing lists, then a pull request naming
//!   them, posted as the user through mcp.zig, its link printed. Pushing
//!   again updates the same one. `-o title=`, `-o description=`, `-o topic=`.
//!
//! The device key: this machine's own Ed25519 key in
//! $XDG_CONFIG_HOME/hive/device.key (~/.config/...; on Windows
//! %APPDATA%\hive\device.key; HIVE_DEVICE_KEY names another file), made on
//! first use. Paired with the user's Hive key (HV-79: `git hive pair`, then
//! Devices on Hive's Home), the helper signs as the user through the keeper
//! on the node, sending requests signed with the device key (see "signing"
//! below and keeper.zig, Devices); the key never leaves the keeper.
//! Otherwise `git hive whoami` prints the device key, for a hive's owner to
//! add as a keeper in the hive's Settings, and the device key signs.
//!
//! Windows (HV-40): the same program as git-remote-hive.exe and
//! git-hive.exe. freenet-zig's client times requests out there too.
//!
//! The node: `git config hive.node` (host:port), default 127.0.0.1:7509. A
//! request the node doesn't answer in `git config hive.timeout` seconds
//! (HIVE_TIMEOUT; default 120) ends the helper with a clear message (HV-31).
//! Contracts are addressed with the hive and comb code this build embeds;
//! hives and pushes earlier releases made (release/hashes.txt, embedded) are
//! read at their older addresses, as the page reads them (HV-31). A hive only
//! an earlier release's contract holds is moved to this build's by a git
//! push (or `git hive compact`) first, as the page's Move it does (HV-197).
//! HIVE_STATES_DIR (tests only) reads states from files named by
//! contract id (hex) instead of a node.

const std = @import("std");
const builtin = @import("builtin");
const freenet = @import("freenet");
const records = @import("records");
const hive = @import("hive");
const views = @import("views");
const archive = @import("archive");
/// HV-124: hive-runner (src/runner/main.zig) imports this module and uses
/// mcp.Runner (its node reads and writes), pr.Git, cache.root.
pub const mcp = @import("mcp.zig");
const reseed = @import("reseed.zig");
const update = @import("update.zig");
pub const pr = @import("pr.zig");
const source_cmd = @import("source.zig");
const compact = @import("compact.zig");
const partial = @import("partial.zig");
/// HV-191 step 4: guarded branches' accepted tips, candidates, seals
pub const guard = @import("guard.zig");
const importer = @import("importer.zig");
const signing = @import("signing.zig");
pub const chunk_cache = @import("cache.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;

const Client = freenet.client.Client;

/// HV-170: the code of the contracts it puts (hive, comb, chunk, …), unpacked when used.
pub const embedded = @import("embedded.zig");
/// HV-173: the programs the helper starts (git, ssh-keygen, curl, gh), by absolute path
pub const programs = @import("programs.zig");
/// HV-172: keeper questions on the terminal, the console on Windows
pub const terminal = @import("terminal.zig");

const comb_page = @embedFile("comb.html"); // every comb's index.html (comb.zig)
const hashes_txt = @embedFile("hashes.txt"); // release/hashes.txt: earlier releases' code
/// The keeper delegate's code hash and the app's id (its params), to sign as
/// the user once this machine is paired (HV-79).
const keeper_code = @import("keeper_code");
const app_id_txt = @embedFile("app_id.txt");
const packindex = @import("packindex");
const chunks = @import("chunks");
const parity = @import("parity");
const Ed25519 = std.crypto.sign.Ed25519;
pub const max_bundle = 20 * 1024 * 1024; // comb.zig max_bundle

/// Where contract states come from.
pub const Source = union(enum) {
    dir: Io.Dir,
    node: *Client,

    fn get(s: Source, gpa: Allocator, io: Io, id: [32]u8, piece: bool) !?[]u8 {
        return s.read(gpa, io, id, .{ .strict = true, .piece = piece });
    }

    pub const Probe = union(enum) { state: []u8, missing, timed_out };

    /// HV-154: one ask that waits at most `probe_s` (hive.timeout, if shorter) and isn't asked
    /// again: no answer in that time, or a read the network failed, is `timed_out`, for the caller
    /// to ask elsewhere first. A refusal is fatal with `strict`, else `missing`.
    fn probe(s: Source, gpa: Allocator, io: Io, id: [32]u8, strict: bool) !Probe {
        return s.probeFor(gpa, io, id, strict, probe_s);
    }

    /// `probe`, waiting at most `wait_s` (hive.timeout, if shorter).
    fn probeFor(s: Source, gpa: Allocator, io: Io, id: [32]u8, strict: bool, wait_s: i64) !Probe {
        switch (s) {
            .dir => return if (try s.read(gpa, io, id, .{ .strict = strict })) |st| .{ .state = st } else .missing,
            .node => |c| {
                const full = c.timeout;
                c.timeout = Io.Duration.fromSeconds(@min(wait_s, timeout.seconds));
                defer c.timeout = full;
                if (c.get(gpa, id)) |st| return if (st) |x| .{ .state = x } else .missing else |err| switch (err) {
                    error.NodeError => {
                        if (c.lastErrorTransient()) return .timed_out;
                        if (strict) fatal("your node refused to read a contract: {s}", .{c.lastError()});
                        return .missing;
                    },
                    error.Timeout => {
                        reconnect(c); // the connection is unusable after a timeout (HV-120); `full` is restored on the new one
                        return .timed_out;
                    },
                    else => |e| return e,
                }
            },
        }
    }

    const How = struct {
        /// A node's refusal is fatal; else it reads as "not there" (an
        /// earlier release's contract the node can't run, say).
        strict: bool,
        /// HV-120: a push or a chunk, which the caller asks for again and
        /// rebuilds from parity: a read the network fails (`transient`)
        /// reads as "not there" after one more ask, instead of stopping.
        piece: bool = false,
    };

    fn read(s: Source, gpa: Allocator, io: Io, id: [32]u8, how: How) !?[]u8 {
        switch (s) {
            .dir => |d| {
                const name = std.fmt.bytesToHex(id, .lower);
                const st = d.readFileAlloc(io, &name, gpa, .limited(64 << 20)) catch |err| switch (err) {
                    error.FileNotFound => return null,
                    else => |e| return e,
                };
                // HV-90: as from a node (empty_is_missing): no Hive contract's state is ever zero bytes
                if (st.len == 0) {
                    gpa.free(st);
                    return null;
                }
                return st;
            },
            .node => |c| {
                // HV-120: what the network failed (freenet-zig's lastErrorTransient,
                // or no answer in hive.timeout) is asked for again; a refusal isn't
                const waits: []const i64 = if (how.piece) &piece_waits_s else &transient_waits_s;
                var round: usize = 0;
                while (true) : (round += 1) {
                    const why: []const u8 = if (c.get(gpa, id)) |st| return st else |err| switch (err) {
                        error.NodeError => if (c.lastErrorTransient()) c.lastError() else if (how.strict) fatal("your node refused to read a contract: {s}", .{c.lastError()}) else return null,
                        error.Timeout => blk: {
                            reconnect(c);
                            break :blk try std.fmt.allocPrint(gpa, "no answer in {d} s", .{timeout.seconds});
                        },
                        else => |e| return e,
                    };
                    transients += 1;
                    var b58: [64]u8 = undefined;
                    const name = freenet.types.encodeBase58(&b58, &id);
                    if (round == waits.len) {
                        if (how.piece) return null; // the caller asks again, then rebuilds it from parity
                        fatal("your node couldn't read contract {s} from the network ({s}). That's the network, not the repository: try again in a minute", .{ name, why });
                    }
                    progress("hive: your node couldn't read {s}… from the network this time ({s}); asking again in {d} s…", .{ name[0..8], why, waits[round] });
                    io.sleep(.fromSeconds(waits[round]), .awake) catch {};
                }
            },
        }
    }
};

/// HV-191 step 4: a contract that may not exist (a maintainer's seal contract, a
/// runner's results, a profile, a seal's evidence): `optional_s` at most, then
/// it counts as not there (a network node doesn't answer for a contract nobody
/// put), as the page's optional reads (OPTIONAL_MS) and `git hive mcp`'s.
pub fn quickRead(ctx: *Ctx, id: [32]u8) !?[]u8 {
    return switch (try ctx.source.probeFor(ctx.gpa, ctx.io, id, false, optional_s)) {
        .state => |st| st,
        .missing, .timed_out => null,
    };
}

pub const optional_s = 8;

/// HV-199: how long the owner's seal contract may take (hive.timeout, if shorter): what every
/// guarded branch starts from, so not read is unknown, not empty.
pub const owner_seal_s = 30;

/// HV-199: a read that tells "not there" from "no answer in `wait_s`" (hive.timeout, if shorter):
/// a seal contract not read is unknown, not empty.
pub fn probeRead(ctx: *Ctx, id: [32]u8, wait_s: i64) !Source.Probe {
    return ctx.source.probeFor(ctx.gpa, ctx.io, id, false, wait_s);
}

/// HV-120: waits before asking again for a contract the network failed to
/// read (freenet-zig's `lastErrorTransient`: "GET response stream assembly
/// failed … after exhausting retries", say), when nothing else would ask
/// again: the hive, its about. About a minute in all.
pub const transient_waits_s = [_]i64{ 3, 6, 10, 20, 30 };
/// HV-120: the same for a push or a chunk: one more ask at once, then it
/// counts as missing, so a fetch's own rounds ask again (`retryRounds`) and
/// then rebuild it from parity.
const piece_waits_s = [_]i64{2};
/// HV-120: reads the network failed (or the node didn't answer) this run:
/// then a fetch asks for what's missing in more rounds (`retryRounds`).
pub var transients: usize = 0;

/// HV-120: a request the node didn't answer in hive.timeout leaves
/// freenet-zig's connection unusable: a new one, to ask again. One that
/// can't be opened ends the run as a timeout did.
fn reconnect(c: *Client) void {
    const colon = std.mem.lastIndexOfScalar(u8, timeout.node, ':') orelse timeout.fail();
    const port = std.fmt.parseInt(u16, timeout.node[colon + 1 ..], 10) catch timeout.fail();
    const gpa = c.gpa;
    const io = c.io;
    c.close();
    c.* = Client.connectWith(gpa, io, timeout.node[0..colon], port, .{ .timeout = .fromSeconds(timeout.seconds), .empty_is_missing = true }) catch timeout.fail();
}

/// The state of contract `module` (`wasm`) with `params`: the instance of the
/// code this build embeds, else one of an earlier release's code (`code`),
/// as the page's olderInstances (web/model.js) finds them (HV-31).
pub const Found = struct { state: []u8, code: ?[32]u8 = null };

pub fn stateOf(ctx: *Ctx, module: []const u8, wasm: []const u8, params: []const u8) !?Found {
    // HV-120: pushes and chunks: a read the network fails counts as missing (asked again, rebuilt from parity)
    const content = std.mem.eql(u8, module, "comb") or std.mem.eql(u8, module, "chunk");
    const piece = !ctx.patient and content;
    const now = freenet.types.codeHash(wasm);
    const olds = try olderCodes(ctx.gpa, ctx.hashes, module, now);
    // HV-154: a push or a chunk is named by its own bytes, so every code's instance of it holds the same
    // state: they're asked in the order that last answered. A hive isn't: an older instance left behind by
    // a move holds an old state, so the current code's goes first, as before.
    if (content and olds.len > 0) return contentStateOf(ctx, module, now, olds, params, piece);
    // HV-197: a hive this run moved is read from the current code's instance, which the node just took
    if (moved_here and std.mem.eql(u8, module, "hive")) if (try ctx.source.get(ctx.gpa, ctx.io, freenet.types.contractInstanceId(wasm, params), piece)) |st| return .{ .state = st };
    // HV-186: a hive's codes are raced, the current one winning (a network node doesn't answer for an unmoved one's)
    if (!content and olds.len > 0 and ctx.source == .node) if (try hiveStateOf(ctx, wasm, olds, params)) |got| return got.found;
    if (try ctx.source.get(ctx.gpa, ctx.io, freenet.types.contractInstanceId(wasm, params), piece)) |st| return .{ .state = st };
    for (olds) |code|
        if (try ctx.source.read(ctx.gpa, ctx.io, freenet.types.blake3(&.{ &code, params }), .{ .strict = false, .piece = piece })) |st| return .{ .state = st, .code = code };
    return null;
}

/// HV-154: per run, the code (by module) whose instance last answered for a push or a chunk.
var answered: [2]struct { module: []const u8 = "", code: [32]u8 = @splat(0) } = .{ .{}, .{} };

fn answeredCode(module: []const u8) ?[32]u8 {
    for (answered) |x| if (std.mem.eql(u8, x.module, module)) return x.code;
    return null;
}

fn learnCode(module: []const u8, code: [32]u8) void {
    for (&answered) |*x| if (x.module.len == 0 or std.mem.eql(u8, x.module, module)) {
        x.* = .{ .module = module, .code = code };
        return;
    };
}

/// HV-154: how long an instance that may not exist is asked before the next code's is: a network node
/// doesn't answer "not found" for a contract nobody put, it just doesn't answer (the page's own wait
/// is 30 s). One that does exist answers sooner on almost every read; one that times out here is
/// asked again patiently once no other code had it.
const probe_s = 15;

/// HV-154: a push or chunk whose module has earlier releases' code: each code's instance asked in turn,
/// the one that last answered first; all but the last only for `probe_s` (a timeout there moves on);
/// then, if none had it, the ones that timed out, patiently.
fn contentStateOf(ctx: *Ctx, module: []const u8, now: [32]u8, olds: []const [32]u8, params: []const u8, piece: bool) !?Found {
    var order: std.ArrayList([32]u8) = .empty;
    const first = answeredCode(module) orelse now;
    try order.append(ctx.gpa, first);
    if (!std.mem.eql(u8, &first, &now)) try order.append(ctx.gpa, now);
    for (olds) |code| if (!std.mem.eql(u8, &code, &first)) try order.append(ctx.gpa, code);
    var late: std.ArrayList([32]u8) = .empty;
    for (order.items, 0..) |code, i| {
        const id = freenet.types.blake3(&.{ &code, params });
        const strict = std.mem.eql(u8, &code, &now); // an older code's contract the node can't run reads as missing
        const st = if (i + 1 < order.items.len) switch (try ctx.source.probe(ctx.gpa, ctx.io, id, strict)) {
            .state => |st| st,
            .missing => null,
            .timed_out => blk: {
                try late.append(ctx.gpa, code);
                break :blk null;
            },
        } else try ctx.source.read(ctx.gpa, ctx.io, id, .{ .strict = strict, .piece = piece });
        if (st) |s| {
            learnCode(module, code);
            return .{ .state = s, .code = if (strict) null else code };
        }
    }
    for (late.items) |code| {
        const strict = std.mem.eql(u8, &code, &now);
        if (try ctx.source.read(ctx.gpa, ctx.io, freenet.types.blake3(&.{ &code, params }), .{ .strict = strict, .piece = piece })) |s| {
            learnCode(module, code);
            return .{ .state = s, .code = if (strict) null else code };
        }
    }
    return null;
}

// ---- HV-186: a hive's codes asked together ----------------------------------------------------

/// HV-186: how long the current hive code's instance is asked alone before the older codes' are
/// asked too (unless it answers "not found" sooner): a node that has the hive (it follows it, or a
/// local node) answers within it, and no GET goes out for an older instance nobody put. As the page's
/// HIVE_HEAD_START_MS and COMB_HEAD_START_MS (HV-154).
pub const hive_head_start_ms = 1500;
/// HV-186: how long an older code's hive state waits for the current code's, which wins when it has
/// the hive (a repository "Move it" moved is under both, the older one as it was at the move). A node
/// that says "not found" at once costs nothing here: it's paid where the current code's instance
/// doesn't exist and the node doesn't say so (a network node), once per run (helper) or per
/// repository for `hive_absent_ns` (MCP), until the repository is moved. The page waits as long
/// (HIVE_CURRENT_GRACE_MS, web/model.js).
pub const hive_current_grace_ms = 5000;

/// HV-186: what one instance's ask came to.
pub const HiveGot = enum { state, missing, timed_out, failed, refused, canceled };
pub const HiveAnswer = struct { got: HiveGot = .canceled, state: []u8 = &.{}, text: []const u8 = "" };

/// HV-186: one instance asked, `k` of a race's codes (the current code's is 0): a node's on a
/// connection of its own, a test's however it likes. Allocates with `std.heap.smp_allocator`.
pub const HiveAsker = struct {
    ptr: *anyopaque,
    askFn: *const fn (ptr: *anyopaque, k: usize) HiveAnswer,
};

/// HV-186: the outcome of `raceHive`. `answers[k]` hold no state (only `state` is kept, in the
/// caller's allocator): those not in when the race ended are `canceled` (or never asked).
pub const HiveRace = struct { winner: ?usize, state: []u8 = &.{}, answers: []const HiveAnswer };

/// HV-186: how `raceHive` waits (ms).
pub const HiveWaits = struct {
    head_start: i64 = hive_head_start_ms,
    grace: i64 = hive_current_grace_ms,
    /// the caller learned the current code's instance isn't there: every code at once, no grace
    learned: bool = false,
};

/// HV-186: a hive's instances under each of `n` codes (the current code's first), each ask running
/// on its own: the current code's first, the others once it has had `head_start` without an answer
/// or answered without a state. The current code's state is taken as soon as it comes; an older
/// code's (the first to come) waits `grace` more for the current one's, or none when the current one
/// had nothing; with no state anywhere, it ends when every ask has. Asks still out then are canceled
/// (a pending read on a node's connection is interrupted). Null when the asks can't run at once
/// (`io` without concurrency): the caller asks one after another, as before.
pub fn raceHive(gpa: Allocator, io: Io, asker: HiveAsker, n: usize, waits: HiveWaits) !?HiveRace {
    const answers = try gpa.alloc(HiveAnswer, n);
    @memset(answers, .{});
    const Ev = union(enum) { done: usize, grace: void, head: void };
    const buf = try gpa.alloc(Ev, n + 2);
    const Run = struct {
        fn ask(a: HiveAsker, out: []HiveAnswer, k: usize) usize {
            out[k] = a.askFn(a.ptr, k);
            return k;
        }
        fn sleep(io_: Io, ms: i64) void {
            io_.sleep(.fromMilliseconds(ms), .awake) catch {};
        }
    };
    var sel: Io.Select(Ev) = .init(io, buf);
    var asked: usize = 0;
    const first = if (waits.learned) n else 1;
    var failed = false;
    while (asked < first) : (asked += 1) sel.concurrent(.done, Run.ask, .{ asker, answers, asked }) catch {
        failed = true;
        break;
    };
    if (!failed and asked < n) sel.concurrent(.head, Run.sleep, .{ io, waits.head_start }) catch {
        failed = true;
    };
    var pending = asked;
    var held: ?usize = null;
    var cur_out = false;
    var winner: ?usize = null;
    while (!failed) {
        const ev = sel.await() catch break;
        const k = switch (ev) {
            .grace => {
                winner = held;
                break;
            },
            .head => null,
            .done => |k| k,
        };
        if (k) |i| {
            pending -= 1;
            const got = answers[i].got == .state;
            if (i == 0) {
                if (got) {
                    winner = 0;
                    break;
                }
                cur_out = true;
                if (held != null) {
                    winner = held;
                    break;
                }
            } else if (got and held == null) {
                held = i;
                if (cur_out or waits.learned) {
                    winner = i;
                    break;
                }
                sel.concurrent(.grace, Run.sleep, .{ io, waits.grace }) catch {
                    winner = i;
                    break;
                };
            }
        }
        // the head start is over, or the current code had nothing: the older codes too
        if (asked < n and (k == null or k.? == 0)) {
            while (asked < n) : (asked += 1) {
                sel.concurrent(.done, Run.ask, .{ asker, answers, asked }) catch {
                    failed = true;
                    break;
                };
                pending += 1;
            }
            if (failed) break;
        }
        if (pending == 0 and asked == n) {
            winner = held;
            break;
        }
    }
    sel.cancelDiscard(); // the asks still out, and the clocks
    if (failed) {
        for (answers) |x| if (x.got == .state) std.heap.smp_allocator.free(x.state);
        return null;
    }
    var state: []u8 = &.{};
    if (winner) |k| state = try gpa.dupe(u8, answers[k].state);
    for (answers) |*x| if (x.got == .state) {
        std.heap.smp_allocator.free(x.state);
        x.state = &.{};
    };
    return .{ .winner = winner, .state = state, .answers = answers };
}

/// HV-186: a node's asker for `raceHive`: instance `ids[k]` on a connection of its own to
/// `host:port`, waiting at most `ask_s`.
pub const NodeHiveAsker = struct {
    io: Io,
    host: []const u8,
    port: u16,
    ask_s: i64,
    ids: []const [32]u8,

    pub fn asker(x: *NodeHiveAsker) HiveAsker {
        return .{ .ptr = x, .askFn = ask };
    }

    fn ask(ptr: *anyopaque, k: usize) HiveAnswer {
        const x: *NodeHiveAsker = @ptrCast(@alignCast(ptr));
        const gpa = std.heap.smp_allocator;
        var c = Client.connectWith(gpa, x.io, x.host, x.port, .{ .timeout = .fromSeconds(x.ask_s), .empty_is_missing = true }) catch |err| return switch (err) {
            error.Timeout => .{ .got = .timed_out },
            error.Canceled => .{ .got = .canceled },
            else => .{ .got = .failed, .text = @errorName(err) },
        };
        defer c.close();
        const st = c.get(gpa, x.ids[k]) catch |err| return switch (err) {
            error.Timeout => .{ .got = .timed_out },
            error.Canceled => .{ .got = .canceled },
            // the error's text outlives the connection: a few bytes the run keeps
            error.NodeError => .{ .got = if (c.lastErrorTransient()) .failed else .refused, .text = gpa.dupe(u8, c.lastError()) catch "" },
            else => .{ .got = .failed, .text = @errorName(err) },
        };
        return if (st) |s| .{ .got = .state, .state = s } else .{ .got = .missing };
    }
};

/// HV-186: per run, the current hive code's instance didn't have this hive (an older code's did,
/// first): a later read takes the older code's answer without waiting for the current one's.
var hive_current_absent = false;

/// HV-186: the hive from the node, racing the current code's instance and the older codes' (`olds`,
/// `raceHive`: the current one with a head start): HV-154's lesson for hives. A network node doesn't answer for a contract
/// nobody put, so asking the current code first left an unmoved repository unreadable there (the
/// current code's ask timed out, and was asked again, and again). An older code's state waits
/// `hive_current_grace_ms` for the current one's (once a run). When no instance had it, those that
/// didn't answer or that the network failed are asked again patiently, the current one first, as
/// before; a refusal of the current one's ends the run, as before. Null (no `found`) without concurrency.
fn hiveStateOf(ctx: *Ctx, wasm: []const u8, olds: []const [32]u8, params: []const u8) !?struct { found: ?Found } {
    const colon = std.mem.lastIndexOfScalar(u8, timeout.node, ':') orelse return null;
    const port = std.fmt.parseInt(u16, timeout.node[colon + 1 ..], 10) catch return null;
    const ids = try ctx.gpa.alloc([32]u8, 1 + olds.len);
    ids[0] = freenet.types.contractInstanceId(wasm, params);
    for (olds, 1..) |code, k| ids[k] = freenet.types.blake3(&.{ &code, params });
    var node: NodeHiveAsker = .{ .io = ctx.io, .host = timeout.node[0..colon], .port = port, .ask_s = timeout.seconds, .ids = ids };
    const race = try raceHive(ctx.gpa, ctx.io, node.asker(), ids.len, .{ .learned = hive_current_absent }) orelse return null;
    if (race.winner) |k| {
        hive_current_absent = k > 0;
        return .{ .found = .{ .state = race.state, .code = if (k == 0) null else olds[k - 1] } };
    }
    const cur = race.answers[0];
    if (cur.got == .refused) fatal("your node refused to read a contract: {s}", .{cur.text});
    for (race.answers, 0..) |x, k| switch (x.got) {
        .timed_out, .failed, .canceled => {
            if (k == 0) {
                if (try ctx.source.get(ctx.gpa, ctx.io, ids[0], false)) |st| return .{ .found = .{ .state = st } };
            } else if (try ctx.source.read(ctx.gpa, ctx.io, ids[k], .{ .strict = false })) |st| {
                hive_current_absent = true;
                return .{ .found = .{ .state = st, .code = olds[k - 1] } };
            }
        },
        .state, .missing, .refused => {},
    };
    return .{ .found = null };
}

/// `module`'s released code hashes in release/hashes.txt, the `current` line
/// first, then the `previous` ones (newest first), without `now` (the code
/// this build embeds): as versions.js lists them for the page.
pub fn olderCodes(gpa: Allocator, text: []const u8, module: []const u8, now: [32]u8) ![]const [32]u8 {
    var current: std.ArrayList([32]u8) = .empty;
    var previous: std.ArrayList([32]u8) = .empty;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        var w = std.mem.tokenizeAny(u8, line, " \t");
        const kind = w.next() orelse continue;
        const name = w.next() orelse continue;
        const hex = w.next() orelse continue;
        if (!std.mem.eql(u8, name, module) or hex.len != 64) continue;
        var h: [32]u8 = undefined;
        _ = std.fmt.hexToBytes(&h, hex) catch continue;
        if (std.mem.eql(u8, &h, &now)) continue;
        const list_ = if (std.mem.eql(u8, kind, "current")) &current else if (std.mem.eql(u8, kind, "previous")) &previous else continue;
        try list_.append(gpa, h);
    }
    var out: std.ArrayList([32]u8) = .empty;
    for ([_][]const [32]u8{ current.items, previous.items }) |part| for (part) |h| {
        if (for (out.items) |x| {
            if (std.mem.eql(u8, &x, &h)) break false;
        } else true) try out.append(gpa, h);
    };
    return out.items;
}

/// The default for `hive.timeout`: seconds a request to the node may take
/// (a 20 MiB put through a real network can be slow).
const default_timeout_s = 120;

/// The node and `hive.timeout`, for the message when a request runs over
/// (freenet-zig's client gives up with `error.Timeout`, HV-38).
var timeout: struct {
    node: []const u8 = "",
    seconds: i64 = default_timeout_s,

    fn fail(t: @This()) noreturn {
        fatal("the Freenet node at {s} didn't answer in {d} s. Is it running? (git config hive.timeout <seconds> waits longer)", .{ t.node, t.seconds });
    }
} = .{};

/// Seconds a request to the node may take: HIVE_TIMEOUT, else `git config hive.timeout`, else 120.
pub fn timeoutSeconds(gpa: Allocator, io: Io, env: *std.process.Environ.Map) !i64 {
    const text = env.get("HIVE_TIMEOUT") orelse try gitConfig(gpa, io, "hive.timeout") orelse return default_timeout_s;
    const n = std.fmt.parseInt(i64, std.mem.trim(u8, text, " "), 10) catch fatal("hive.timeout is a number of seconds, not {s}", .{text});
    if (n <= 0) fatal("hive.timeout is a number of seconds above 0, not {s}", .{text});
    return n;
}

pub const Ctx = struct {
    gpa: Allocator,
    io: Io,
    env: *std.process.Environ.Map,
    remote: []const u8,
    params: []const u8,
    owner: records.Key,
    /// The hive's name (a refs/for push posts to it through mcp.zig, HV-91).
    name: []const u8 = "",
    source: Source,
    /// The hive's records, read once per run.
    recs: ?[]const records.Record = null,
    object_format: bool = false,
    warned_moved: bool = false,
    /// release/hashes.txt (tests give their own).
    hashes: []const u8 = hashes_txt,
    /// The earlier release's hive code holding this hive, when the current one doesn't (HV-31).
    older_hive: ?[32]u8 = null,
    /// HV-197: the hive's state as read (an unmoved one's is what a move puts again).
    hive_state: []const u8 = "",
    /// The coming push batch's options (HV-81).
    push_opts: PushOptions = .{},
    /// What git asked of its fetches (HV-114): a depth, a filter.
    fetch_opts: partial.Options = .{},
    /// HV-120: pushes and chunks are asked for as patiently as the hive, and
    /// a read the network keeps failing ends the run, instead of counting as
    /// missing: `git hive compact` decides from what it reads.
    patient: bool = false,
    /// HV-114: in a partial clone, git fetches an object it lacks when asked
    /// about it, by starting another helper, which would ask git again. So
    /// during a fetch the helper's questions to git (is this object here?) run
    /// with this environment (`quietEnv`), in which nothing is fetched for
    /// them. A fetch that takes part of the pushes (partial.zig) runs every
    /// git command that way; a fetch of whole pushes leaves `git bundle
    /// unbundle` free to fetch a thin pack's base, and a push a file it must pack.
    probe_env: ?*std.process.Environ.Map = null,
    /// HV-191 step 4: the guarded branches as `list` read them (null: the repository uses no policy)
    reading: ?guard.Reading = null,

    pub fn putComb(ctx: *Ctx, id: *const [32]u8, state: []const u8) !void {
        switch (ctx.source) {
            .dir => |d| try d.writeFile(ctx.io, .{ .sub_path = &std.fmt.bytesToHex(freenet.types.contractInstanceId(embedded.comb.get(), id), .lower), .data = state }),
            .node => |c| {
                c.put(ctx.gpa, embedded.comb.get(), id, state) catch |err| switch (err) {
                    error.NodeError => fatal("your node refused the push: {s}", .{c.lastError()}),
                    error.Timeout => timeout.fail(),
                    else => |e| return e,
                };
            },
        }
    }

    /// HV-112: one chunk of a push over a comb's size.
    pub fn putChunk(ctx: *Ctx, id: *const [32]u8, state: []const u8) !void {
        switch (ctx.source) {
            .dir => |d| try d.writeFile(ctx.io, .{ .sub_path = &std.fmt.bytesToHex(freenet.types.contractInstanceId(embedded.chunk.get(), id), .lower), .data = state }),
            .node => |c| {
                c.put(ctx.gpa, embedded.chunk.get(), id, state) catch |err| switch (err) {
                    error.NodeError => fatal("your node refused a chunk of the push: {s}", .{c.lastError()}),
                    error.Timeout => timeout.fail(),
                    else => |e| return e,
                };
            },
        }
    }

    pub fn updateHive(ctx: *Ctx, delta: []const u8) !void {
        switch (ctx.source) {
            .dir => fatal("HIVE_STATES_DIR is read-only", .{}),
            .node => |c| {
                _ = c.update(ctx.gpa, freenet.types.contractInstanceId(embedded.hive.get(), ctx.params), freenet.types.codeHash(embedded.hive.get()), delta) catch |err| switch (err) {
                    error.NodeError => {
                        const why = try ctx.gpa.dupe(u8, c.lastError());
                        // HV-185: the contract's words for both limits; which one, counted (another push came in between)
                        if (std.mem.indexOf(u8, why, "the hive is full") != null) {
                            ctx.recs = null;
                            fatal("{s}", .{try fullHiveMessage(ctx.gpa, try hiveRecords(ctx), delta, ctx.remote)});
                        }
                        fatal("your node refused the hive update: {s}", .{why});
                    },
                    error.Timeout => timeout.fail(),
                    else => |e| return e,
                };
            },
        }
    }
};

pub fn main(init: std.process.Init) !void {
    const gpa = init.arena.allocator();
    const io = init.io;
    programs.init(init.environ_map);
    const args = try init.minimal.args.toSlice(gpa);
    // HV-166: git's SSH signing program (gpg.ssh.program, set by git hive signing on), called as
    // ssh-keygen; under either name (gpg.ssh.program is this program's own file, git-remote-hive)
    if (args.len > 1 and std.mem.eql(u8, args[1], "-Y")) return signing.sshProgram(gpa, io, init.environ_map, args[1..]);
    if (std.mem.endsWith(u8, programName(args[0]), "git-hive")) return hiveCommand(gpa, io, init.environ_map, args[1..]);
    if (args.len != 3) fatal("usage: git-remote-hive <remote> hive://<owner>/<hive> (git runs this for hive:// URLs)", .{});
    if (init.environ_map.get(no_nested) != null) return nested(gpa, io);

    const where = parseUrl(args[2]) catch fatal("{s} isn't a hive address: use hive://<owner key>/<hive name>", .{args[2]});
    const params = records.hiveParams(gpa, where.owner, where.name) catch fatal("{s}: hive names are 1 to 64 of a-z, 0-9, . _ -, starting with a letter or digit", .{args[2]});

    var client: Client = undefined;
    const source: Source = if (init.environ_map.get("HIVE_STATES_DIR")) |dir|
        .{ .dir = Io.Dir.cwd().openDir(io, dir, .{}) catch |err| fatal("HIVE_STATES_DIR {s}: {t}", .{ dir, err }) }
    else blk: {
        client = try connectNode(gpa, io, init.environ_map);
        break :blk .{ .node = &client };
    };

    var ctx: Ctx = .{ .gpa = gpa, .io = io, .env = init.environ_map, .remote = args[1], .params = params, .owner = where.owner, .name = where.name, .source = source };

    var in_buf: [4096]u8 = undefined;
    var out_buf: [4096]u8 = undefined;
    var stdin = Io.File.stdin().readerStreaming(io, &in_buf);
    var stdout = Io.File.stdout().writerStreaming(io, &out_buf);
    const in = &stdin.interface;
    const out = &stdout.interface;

    var wanted: std.ArrayList(partial.Want) = .empty;
    var pushes: std.ArrayList(Update) = .empty;
    // HV-191 step 4: whether git's last `list` was a fetch's (a push reads the policy itself)
    var fetch_list = false;
    while (try in.takeDelimiter('\n')) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (std.mem.eql(u8, line, "capabilities")) {
            try out.writeAll("fetch\npush\noption\nobject-format\n\n");
        } else if (std.mem.startsWith(u8, line, "option ")) {
            switch (try parseOption(gpa, line)) {
                .object_format => ctx.object_format = true,
                .dry_run => |on| ctx.push_opts.dry_run = on,
                .atomic => |on| ctx.push_opts.atomic = on,
                .force_if_includes => {},
                .cas => |l| try ctx.push_opts.leases.append(gpa, l),
                .push_option => |v| try ctx.push_opts.push_options.append(gpa, v),
                .depth => |n| ctx.fetch_opts.depth = if (n == 0) null else n,
                .deepen_relative => |on| ctx.fetch_opts.deepen_relative = on,
                .blobless => ctx.fetch_opts.blobless = true,
                .from_promisor => {},
                .cas_unreadable => {
                    // git ignores the answer to `cas` (it can't tell which ref it was): no ref is pushed instead
                    ctx.push_opts.lease_unreadable = true;
                    try out.writeAll("error the helper can't read this --force-with-lease value\n");
                    try out.flush();
                    continue;
                },
                .not_built => |why| {
                    warn("{s}", .{why});
                    try out.writeAll("unsupported\n");
                    try out.flush();
                    continue;
                },
                .unsupported => {
                    try out.writeAll("unsupported\n");
                    try out.flush();
                    continue;
                },
            }
            try out.writeAll("ok\n");
        } else if (std.mem.eql(u8, line, "list") or std.mem.eql(u8, line, "list for-push")) {
            fetch_list = line.len == "list".len;
            try list(&ctx, out);
        } else if (std.mem.startsWith(u8, line, "fetch ")) {
            var words = std.mem.splitScalar(u8, line["fetch ".len..], ' ');
            const id = try gpa.dupe(u8, words.next().?);
            try wanted.append(gpa, .{ .id = id, .name = try gpa.dupe(u8, words.rest()) });
        } else if (std.mem.startsWith(u8, line, "push ")) {
            try pushes.append(gpa, try parsePush(gpa, line["push ".len..]));
        } else if (line.len == 0) {
            if (wanted.items.len > 0) {
                try fetch(&ctx, wanted.items);
                wanted.clearRetainingCapacity();
                try out.writeAll("\n");
                try out.flush();
                sealFetched(&ctx, fetch_list);
            } else if (pushes.items.len > 0) {
                try pushAll(&ctx, pushes.items, ctx.push_opts, out);
                pushes.clearRetainingCapacity();
                ctx.push_opts = .{}; // a batch's options are its own
                try out.writeAll("\n");
            } else break; // end of the commands
        } else fatal("unknown command from git: {s}", .{line});
        try out.flush();
    }
    try out.flush();
    // a fetch that found everything here already (the objects pushed from this clone) asks for nothing
    sealFetched(&ctx, fetch_list);
}

/// HV-191 step 4: after a fetch, a maintainer's machine seals what met the policy, as their
/// page would. Not after a shallow or blobless one (the steps' objects may not be here), once.
fn sealFetched(ctx: *Ctx, fetch_list: bool) void {
    const r = ctx.reading orelse return;
    ctx.reading = null;
    if (!fetch_list or ctx.fetch_opts.depth != null or ctx.fetch_opts.blobless) return;
    guard.sealAfterFetch(ctx, r);
}

/// The node `git config hive.node` names (default 127.0.0.1:7509), with `hive.timeout`.
pub fn connectNode(gpa: Allocator, io: Io, env: *std.process.Environ.Map) !Client {
    const node = try gitConfig(gpa, io, "hive.node") orelse "127.0.0.1:7509";
    const colon = std.mem.lastIndexOfScalar(u8, node, ':') orelse fatal("hive.node is host:port, not {s}", .{node});
    const port = std.fmt.parseInt(u16, node[colon + 1 ..], 10) catch fatal("hive.node is host:port, not {s}", .{node});
    timeout = .{ .node = node, .seconds = try timeoutSeconds(gpa, io, env) };
    return Client.connectWith(gpa, io, node[0..colon], port, .{ .timeout = .fromSeconds(timeout.seconds), .empty_is_missing = true }) catch |err| switch (err) {
        error.Timeout => timeout.fail(),
        else => fatal("can't reach your Freenet node at {s} ({t}). Is it running? (git config hive.node <host:port> to use another)", .{ node, err }),
    };
}

// ---- list ---------------------------------------------------------------------------

pub fn hiveRecords(ctx: *Ctx) ![]const records.Record {
    if (ctx.recs) |r| return r;
    const found = try stateOf(ctx, "hive", embedded.hive.get(), ctx.params) orelse
        fatal("no hive {s} by that owner on your node or the network (yet)", .{ctx.params[32..]});
    if (found.code) |code| if (ctx.older_hive == null)
        warn("this hive is in an earlier release's contract ({x}…): git fetches from it, and a push moves it to this version first (as Hive's page's Move it does).", .{code[0..4]});
    ctx.older_hive = found.code;
    ctx.hive_state = found.state;
    ctx.recs = hive.parseState(ctx.gpa, found.state) catch fatal("the hive's state doesn't parse: is this build older than the hive's contract?", .{});
    return ctx.recs.?;
}

/// HV-197: per run, this run moved the hive to the current code's instance: reads take that one.
var moved_here = false;

/// HV-185, HV-197: a state an older release's hive contract made, as the current contract keeps
/// it (web/hive.js `movableState`): at most `hive.max_snaps` snapshot lines (the first ones; the
/// rest are a cache), everything else as it is.
pub fn movableState(gpa: Allocator, text: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    var snaps: usize = 0;
    var first = true;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        if (std.mem.startsWith(u8, line, "snap ")) {
            snaps += 1;
            if (snaps > hive.max_snaps) continue;
        }
        if (!first) try out.append(gpa, '\n');
        first = false;
        try out.appendSlice(gpa, line);
    }
    return out.toOwnedSlice(gpa);
}

/// HV-197: the repository's page on the user's node, for "open it and choose Move it".
fn hivePageLink(ctx: *Ctx) ![]const u8 {
    var b58: [64]u8 = undefined;
    return std.fmt.allocPrint(ctx.gpa, "{s}#/h/{s}/{s}", .{ try pageUrl(ctx.gpa, if (timeout.node.len > 0) timeout.node else "127.0.0.1:7509"), freenet.types.encodeBase58(&b58, &ctx.owner), ctx.name });
}

/// HV-197: moves a hive an earlier release's contract holds (`ctx.older_hive`) to this build's,
/// as Hive's page's "Move it" does (web/model.js `moveHive`): its state as read, at most
/// `hive.max_snaps` snapshots, put at the current code's address. Needs no key: the records keep
/// their signatures, which the current contract checks. Pushes stay where they are (readers find
/// them under the older comb code too). Then the hive is read again, from the current code's
/// instance (`moved_here`: right after a move the older one may still answer first). False,
/// after saying what to do, when the node didn't take it.
pub fn moveOlderHive(ctx: *Ctx) !bool {
    const code = ctx.older_hive orelse return true;
    const c = switch (ctx.source) {
        .node => |c| c,
        .dir => return false,
    };
    progress("hive: this repository is in an earlier release's contract ({x}…): moving it to this version first, as Hive's page's Move it does (no key needed: its records keep their signatures)…", .{code[0..4]});
    const state = try movableState(ctx.gpa, ctx.hive_state);
    c.put(ctx.gpa, embedded.hive.get(), ctx.params, state) catch |err| switch (err) {
        error.NodeError => {
            warn("your node didn't take the moved repository ({s}). Open it in Hive's page and choose Move it: {s}", .{ c.lastError(), try hivePageLink(ctx) });
            return false;
        },
        error.Timeout => timeout.fail(),
        else => |e| return e,
    };
    moved_here = true;
    hive_current_absent = false;
    ctx.older_hive = null;
    ctx.recs = null;
    _ = try hiveRecords(ctx);
    if (ctx.older_hive != null) {
        warn("the moved repository isn't readable at its new address yet. Open it in Hive's page and choose Move it: {s}", .{try hivePageLink(ctx)});
        return false;
    }
    progress("hive: moved: the repository is in this version's contract now.", .{});
    return true;
}

fn list(ctx: *Ctx, out: *Io.Writer) !void {
    const recs = try hiveRecords(ctx);
    try warnMoved(ctx, recs);
    const raw = try hive.effectiveRefs(ctx.gpa, recs);
    // HV-191 step 4: guarded branches at their accepted tips
    ctx.reading = guard.read(ctx, recs, .list) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => blk: {
            warn("couldn't read the repository's merge policy ({t}): its branches are listed as the contract has them", .{err});
            break :blk null;
        },
    };
    if (ctx.reading) |r| guard.sayList(r);
    const refs = try guard.advertised(ctx.gpa, ctx.reading, raw);
    if (ctx.object_format) try out.print(":object-format {s}\n", .{try objectFormat(ctx, raw)});
    const head = try defaultBranch(ctx.gpa, recs);
    for (refs) |r| if (std.mem.eql(u8, r.name, head)) try out.print("@{s} HEAD\n", .{r.name});
    for (refs) |r| try out.print("{s} {s}\n", .{ r.target, r.name });
    try out.writeAll("\n");
}

/// The hive's object format: its refs', or for an empty hive the local
/// repository's (a first push from a sha256 repository, HV-31).
pub fn objectFormat(ctx: *Ctx, refs: []const hive.Effective) ![]const u8 {
    if (refs.len > 0) return if (refs[0].target.len == 64) "sha256" else "sha1";
    const local = std.mem.trim(u8, (try gitTry(ctx, &.{ "rev-parse", "--show-object-format" })) orelse "sha1", "\n");
    return if (std.mem.eql(u8, local, "sha256")) "sha256" else "sha1";
}

/// What the page keeps in the meta's `about` (web/hive.js decodeAbout) that git needs.
pub const About = struct {
    default_branch: ?[]const u8 = null,
    /// HV-20: read-only, no pushes.
    archived: bool = false,
    /// HV-20: where the hive went (validated: a key and a hive name).
    moved_to: ?Where = null,
};

/// The meta's `about`, or the defaults when there's none or it doesn't parse.
pub fn aboutOf(gpa: Allocator, recs: []const records.Record) !About {
    for (recs) |r| if (r.body == .meta and r.body.meta.about.len > 0) {
        const about = r.body.meta.about;
        const json = try gpa.alloc(u8, std.base64.standard.Decoder.calcSizeForSlice(about) catch break);
        std.base64.standard.Decoder.decode(json, about) catch break;
        const v = std.json.parseFromSliceLeaky(std.json.Value, gpa, json, .{}) catch break;
        if (v != .object) break;
        var out: About = .{};
        if (v.object.get("default_branch")) |d| if (d == .string) {
            out.default_branch = d.string;
        };
        if (v.object.get("archived")) |a| out.archived = a == .bool and a.bool;
        if (v.object.get("moved_to")) |m| if (m == .object) {
            const o = m.object.get("owner") orelse break;
            const n = m.object.get("name") orelse break;
            if (o != .string or n != .string or o.string.len != 64) break;
            var key: records.Key = undefined;
            _ = std.fmt.hexToBytes(&key, o.string) catch break;
            _ = records.hiveParams(gpa, key, n.string) catch break; // a hive name
            out.moved_to = .{ .owner = key, .name = n.string };
        };
        return out;
    };
    return .{};
}

/// refs/heads/<the meta's default branch>, or refs/heads/main.
pub fn defaultBranch(gpa: Allocator, recs: []const records.Record) ![]const u8 {
    const name = (try aboutOf(gpa, recs)).default_branch orelse return "refs/heads/main";
    const ref = try std.fmt.allocPrint(gpa, "refs/heads/{s}", .{name});
    return if (records.validRefName(ref)) ref else "refs/heads/main";
}

/// A moved hive's new address, said once per run (HV-20).
fn warnMoved(ctx: *Ctx, recs: []const records.Record) !void {
    if (ctx.warned_moved) return;
    ctx.warned_moved = true;
    const to = (try aboutOf(ctx.gpa, recs)).moved_to orelse return;
    var b58: [64]u8 = undefined;
    const url = try std.fmt.allocPrint(ctx.gpa, "hive://{s}/{s}", .{ freenet.types.encodeBase58(&b58, &to.owner), to.name });
    warn("this hive moved to {s}. To follow it: git remote set-url {s} {s}", .{ url, ctx.remote, url });
}

// ---- fetch ---------------------------------------------------------------------------

/// A push read and waiting for its prerequisites. `pieces`: a chunked push's
/// chunks, deleted from the user's cache once it's unbundled (HV-121).
const Pending = struct { id: [32]u8, path: []const u8, prerequisites: []const []const u8, pieces: []const chunks.Piece = &.{} };

fn fetch(ctx: *Ctx, wants: []const partial.Want) !void {
    const gpa = ctx.gpa;
    const io = ctx.io;
    const wanted = try gpa.alloc([]const u8, wants.len);
    for (wants, wanted) |w, *id| id.* = w.id;
    // asking git whether an object is here must not make it fetch the object
    ctx.probe_env = try quietEnv(ctx);
    // HV-121: chunks a fetch that stopped read before are taken from the user's cache
    if (ctx.source == .node) chunk_cache.openChunks(gpa, io, ctx.env);

    // HV-114: git asked for less than everything (a depth, `blob:none`), or
    // this repository is a shallow one: the objects wanted are read out of
    // the pushes (partial.zig). `--unshallow` without a filter is the fetch
    // below, of every push, whatever the repository has of the tips.
    const o = ctx.fetch_opts;
    const unshallow = o.depth != null and o.depth.? >= partial.unshallow_depth;
    const shallow = std.mem.eql(u8, trimLine((try gitTry(ctx, &.{ "rev-parse", "--is-shallow-repository" })) orelse ""), "true");
    if (o.blobless or (o.depth != null and !unshallow) or (shallow and !unshallow)) {
        var ids: std.ArrayList([32]u8) = .empty;
        for (try hiveRecords(ctx)) |r| if (r.body == .comb) {
            if (for (ids.items) |t| {
                if (std.mem.eql(u8, &t, &r.body.comb.id)) break false;
            } else true) try ids.append(gpa, r.body.comb.id);
        };
        return partial.fetch(ctx, o, wants, ids.items);
    }
    const whole_again = unshallow and shallow;
    if (!whole_again and try missingObjects(ctx, wanted) == 0) return;

    const cache = try cacheDir(ctx);
    const cwd = Io.Dir.cwd();
    const done_path = try std.fmt.allocPrint(gpa, "{s}/combs", .{cache});
    const done_text = cwd.readFileAlloc(io, done_path, gpa, .limited(1 << 20)) catch |err| switch (err) {
        error.FileNotFound => "",
        else => |e| return e,
    };
    var done: std.ArrayList(u8) = .empty;
    try done.appendSlice(gpa, done_text);

    // the hive's pushes not unbundled yet
    // (each once: a push can have two records, HV-116: `git hive compact` signs a big push again,
    // and two maintainers doing that at the same time leave both records listed)
    var todo: std.ArrayList([32]u8) = .empty;
    for (try hiveRecords(ctx)) |r| if (r.body == .comb) {
        const hex = std.fmt.bytesToHex(r.body.comb.id, .lower);
        if (std.mem.indexOf(u8, done_text, &hex) != null) continue;
        if (for (todo.items) |t| {
            if (std.mem.eql(u8, &t, &r.body.comb.id)) break false;
        } else true) try todo.append(gpa, r.body.comb.id);
    };

    if (whole_again) {
        // every push, in order, whatever the tips: a shallow clone has those
        const left = try fetchRound(ctx, todo.items, &.{}, cache, &done, done_path, null);
        if (try partial.unshallowWhole(ctx) > 0 or try missingObjects(ctx, wanted) > 0) fatal("{s}", .{try fetchFailure(gpa, left.missing, left.unreadable, left.out_of_order)});
        return;
    }
    try fetchList(ctx, todo.items, wanted, cache, &done, done_path);
}

/// Unbundles pushes `todo` (comb ids) into the repository in prerequisite
/// order, asking again for those the node didn't find (HV-85), until the
/// repository has every one of `wanted`; fails, naming the missing pushes,
/// if it doesn't. Shared by `fetch` and `git hive pr` (HV-110).
///
/// HV-116: a push stored in chunks that names only tips this repository
/// already has, reachable from its own refs, is left for last: it's what a
/// compaction (`git hive compact`) or this clone's own big push looks like
/// from here. If the other pushes bring every one of `wanted`, it's noted as
/// fetched without one of its chunks being read (a clone made before a
/// compaction doesn't download the repository again); if not, it's fetched
/// as any other. Not in a shallow or partial clone, where having a tip
/// doesn't mean having what's behind it.
fn fetchList(ctx: *Ctx, todo: []const [32]u8, wanted: []const []const u8, cache: []const u8, done: *std.ArrayList(u8), done_path: []const u8) !void {
    const gpa = ctx.gpa;
    var later: std.ArrayList([32]u8) = .empty;
    var left = try fetchRound(ctx, todo, wanted, cache, done, done_path, if (try wholeClone(ctx)) &later else null);
    if (later.items.len > 0) {
        if (try missingObjects(ctx, wanted) == 0) {
            for (later.items) |id| {
                progress("hive: push {x}… is stored in chunks and this clone has every commit it names: not downloaded", .{id[0..6]});
                try done.print(gpa, "{x}\n", .{&id});
            }
            try Io.Dir.cwd().writeFile(ctx.io, .{ .sub_path = done_path, .data = done.items });
        } else {
            const more = try fetchRound(ctx, later.items, wanted, cache, done, done_path, null);
            left = .{ .missing = try std.mem.concat(gpa, Missing, &.{ left.missing, more.missing }), .unreadable = left.unreadable + more.unreadable, .out_of_order = left.out_of_order + more.out_of_order };
        }
    }
    if (try missingObjects(ctx, wanted) > 0) fatal("{s}", .{try fetchFailure(gpa, left.missing, left.unreadable, left.out_of_order)});
    for (left.missing) |m| warn("push {x} isn't on your node or the network: skipped", .{m.id[0..6]});
}

/// What a round of `fetchList` couldn't bring.
const Unfetched = struct { missing: []const Missing = &.{}, unreadable: usize = 0, out_of_order: usize = 0 };

/// Whether this repository is a full clone: not shallow, not a partial clone.
pub fn wholeClone(ctx: *Ctx) !bool {
    if (std.mem.eql(u8, trimLine((try gitTry(ctx, &.{ "rev-parse", "--is-shallow-repository" })) orelse ""), "true")) return false;
    return !try partialClone(ctx);
}

/// Whether git may fetch this repository's missing objects when asked for
/// them: `extensions.partialclone`, or a remote marked `promisor`.
pub fn partialClone(ctx: *Ctx) !bool {
    if (trimLine((try gitTry(ctx, &.{ "config", "--get", "extensions.partialclone" })) orelse "").len > 0) return true;
    var lines = std.mem.tokenizeAny(u8, (try gitTry(ctx, &.{ "config", "--get-regexp", "^remote\\..*\\.promisor$" })) orelse "", "\r\n");
    while (lines.next()) |l| if (std.mem.endsWith(u8, l, " true")) return true;
    return false;
}

/// A bundle header's tips: the ids of its "<id> <ref>" lines. Only object
/// ids (40 or 64 lowercase hex): the tips go to git, which would resolve a
/// name such as `HEAD` in this repository (HV-141; chunks.parse refuses
/// such a header already, this is the second check).
pub fn headerTips(gpa: Allocator, header: []const u8) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    var lines = std.mem.tokenizeScalar(u8, header, '\n');
    while (lines.next()) |line| {
        if (line[0] == '#' or line[0] == '@' or line[0] == '-') continue;
        const sp = std.mem.indexOfScalar(u8, line, ' ') orelse continue;
        const id = line[0..sp];
        if ((id.len == 40 or id.len == 64) and chunks.lowerHex(id)) try out.append(gpa, id);
    }
    return out.items;
}

/// Whether every one of `tips` is in the repository and reachable from its
/// refs (so what's behind each is here too): `git rev-list --count <tips>
/// --not --all` says 0. A tip that isn't here, or no tips, is a no.
fn tipsReachable(ctx: *Ctx, tips: []const []const u8) !bool {
    if (tips.len == 0) return false;
    var input: std.ArrayList(u8) = .empty;
    for (tips) |t| try input.print(ctx.gpa, "{s}\n", .{t});
    try input.appendSlice(ctx.gpa, "--not\n--all\n");
    // (only in a full clone, `fetchList`: nothing is fetched lazily there)
    const out = try gitTryPipe(ctx, &.{ "rev-list", "--count", "--stdin" }, input.items) orelse return false;
    return std.mem.eql(u8, trimLine(out), "0");
}

/// One round of `fetchList` over `todo`: what it couldn't bring. `later`:
/// where to leave the pushes HV-116 puts off (null: none are put off).
fn fetchRound(ctx: *Ctx, todo: []const [32]u8, wanted: []const []const u8, cache: []const u8, done: *std.ArrayList(u8), done_path: []const u8, later: ?*std.ArrayList([32]u8)) !Unfetched {
    // (no `wanted`: every push is, HV-114's --unshallow)
    const all = wanted.len == 0;
    const gpa = ctx.gpa;
    const io = ctx.io;
    const cwd = Io.Dir.cwd();
    // each push's state, archive and bundle in memory only while it's written to
    // disk (HV-49): a clone holds one push at a time, not every one
    var scratch: Scratch = .init(ctx);
    defer scratch.deinit();
    var pending: std.ArrayList(Pending) = .empty;
    var missing: std.ArrayList(Missing) = .empty; // not found: asked again below (HV-85)
    var unreadable: usize = 0;
    for (todo, 1..) |id, n| {
        progress("hive: fetching push {d} of {d}…", .{ n, todo.len });
        switch (try loadPush(&scratch, id, cache, &pending, null, false, later != null)) {
            .loaded => {},
            .later => try later.?.append(gpa, id),
            .missing => |chunk| try missing.append(gpa, .{ .id = id, .chunk = chunk }),
            .unreadable => unreadable += 1,
        }
    }
    try unbundleReady(&scratch, &pending, done, done_path);

    // HV-85: a network node can answer "not found" at once for a push the
    // network has (its search stopped early); asking again a few seconds
    // later often finds it. Only while the branches still lack commits, and
    // never for HIVE_STATES_DIR, where nothing more can come.
    if (ctx.source == .node) for (retry_waits_s, 1..) |wait, round| {
        if (round > retryRounds()) break;
        if (missing.items.len == 0 or (!all and try missingObjects(ctx, wanted) == 0)) break;
        io.sleep(.fromSeconds(wait), .awake) catch {};
        var i: usize = 0;
        while (i < missing.items.len) {
            const was = missing.items[i];
            const id = was.id;
            if (was.chunk) |ch|
                progress("hive: push {x}…: chunk {d} of {d} {s}, asking again ({d} of {d})…", .{ id[0..6], ch.n, ch.of, notYet(), round, retryRounds() })
            else
                progress("hive: push {x}… {s}, asking again ({d} of {d})…", .{ id[0..6], notYet(), round, retryRounds() });
            switch (try loadPush(&scratch, id, cache, &pending, was, false, false)) {
                .loaded => _ = missing.orderedRemove(i),
                .later => unreachable,
                .missing => |chunk| {
                    missing.items[i].chunk = chunk;
                    i += 1;
                },
                .unreadable => {
                    unreadable += 1;
                    _ = missing.orderedRemove(i);
                },
            }
        }
        try unbundleReady(&scratch, &pending, done, done_path);
    };

    // HV-115: a chunk still missing after that is rebuilt from the rest of
    // its group and the group's parity chunks, and put back
    if (missing.items.len > 0 and (all or try missingObjects(ctx, wanted) > 0)) {
        var i: usize = 0;
        while (i < missing.items.len) {
            const was = missing.items[i];
            if (was.chunk == null or !was.chunk.?.parity) {
                i += 1;
                continue;
            }
            switch (try loadPush(&scratch, was.id, cache, &pending, was, true, false)) {
                .loaded => _ = missing.orderedRemove(i),
                .later => unreachable,
                .missing => |chunk| {
                    missing.items[i].chunk = chunk;
                    i += 1;
                },
                .unreadable => {
                    unreadable += 1;
                    _ = missing.orderedRemove(i);
                },
            }
        }
        try unbundleReady(&scratch, &pending, done, done_path);
    }

    for (pending.items) |p| cwd.deleteFile(io, p.path) catch {};
    return .{ .missing = try gpa.dupe(Missing, missing.items), .unreadable = unreadable, .out_of_order = pending.items.len };
}

/// A push a fetch didn't find: its comb, or (HV-112) one chunk of a chunked push.
pub const Missing = struct { id: [32]u8, chunk: ?MissingChunk = null };
/// The first chunk of a chunked push the node didn't find: its id and place among the bundle's chunks.
pub const MissingChunk = struct {
    id: [32]u8,
    n: usize,
    of: usize,
    /// HV-115: the push lists parity chunks, so the chunk can be rebuilt from its group
    parity: bool = false,
    /// HV-115: when rebuilding failed, the chunks of the group that are
    /// missing ("chunk 3 of 9, chunk 5 of 9 and parity chunk 1 of 4"): more
    /// than its parity chunks rebuild
    lost: []const u8 = "",
};
const Loaded = union(enum) {
    loaded,
    /// HV-116: a chunked push whose tips this clone has: not read yet (`fetchList`)
    later,
    missing: ?MissingChunk,
    unreadable,
};

/// HV-110 (`git hive pr`): unbundles a refs/for pull request's pushes (comb
/// ids, hex) into the repository `env`'s GIT_DIR names, as `fetch` does a
/// hive's listed pushes: the remote's cache of pushes already unbundled is
/// shared, and those are skipped. Fails, naming the missing pushes, unless
/// the repository then has `tip`. Reads only (a push found only when asked
/// again is put back once, as a fetch does, HV-107).
pub fn fetchPushed(gpa: Allocator, io: Io, env: *std.process.Environ.Map, remote_name: []const u8, where: Where, combs: []const []const u8, tip: []const u8) !void {
    const params = try records.hiveParams(gpa, where.owner, where.name);
    var client: Client = undefined;
    const source: Source = if (env.get("HIVE_STATES_DIR")) |dir|
        .{ .dir = Io.Dir.cwd().openDir(io, dir, .{}) catch |err| fatal("HIVE_STATES_DIR {s}: {t}", .{ dir, err }) }
    else blk: {
        client = try connectNode(gpa, io, env);
        break :blk .{ .node = &client };
    };
    var ctx: Ctx = .{ .gpa = gpa, .io = io, .env = env, .remote = remote_name, .params = params, .owner = where.owner, .name = where.name, .source = source };
    // (HV-114: in a partial clone, asking git for the tip must not make it fetch the tip: it's in no listed push)
    ctx.probe_env = try quietEnv(&ctx);
    const wanted: []const []const u8 = &.{tip};
    if (try missingObjects(&ctx, wanted) == 0) return;
    if (source == .node) chunk_cache.openChunks(gpa, io, env); // HV-121
    const cache = try cacheDir(&ctx);
    const done_path = try std.fmt.allocPrint(gpa, "{s}/combs", .{cache});
    const done_text = Io.Dir.cwd().readFileAlloc(io, done_path, gpa, .limited(1 << 20)) catch |err| switch (err) {
        error.FileNotFound => "",
        else => |e| return e,
    };
    var done: std.ArrayList(u8) = .empty;
    try done.appendSlice(gpa, done_text);
    var todo: std.ArrayList([32]u8) = .empty;
    for (combs) |hex| {
        if (hex.len != 64 or std.mem.indexOf(u8, done_text, hex) != null) continue;
        var id: [32]u8 = undefined;
        _ = std.fmt.hexToBytes(&id, hex) catch continue;
        try todo.append(gpa, id);
    }
    try fetchList(&ctx, todo.items, wanted, cache, &done, done_path);
}

/// Seconds to wait before each new ask for pushes the node didn't find
/// (HV-85): about 20 s in all, the first `retryRounds()` of them; HV-120:
/// all five, about a minute, once the network has failed a read this run.
pub const retry_waits_s = [_]i64{ 3, 6, 10, 20, 30 };

/// HV-120: how many of `retry_waits_s` a fetch uses: 3 for what the node
/// only didn't find, 5 once a read failed for the network's reasons.
pub fn retryRounds() usize {
    return if (transients > 0) retry_waits_s.len else 3;
}

/// HV-120: what a round's progress line says of what it asks for again.
pub fn notYet() []const u8 {
    return if (transients > 0) "not read yet" else "not found yet";
}

/// Reads push `id` and writes its bundle to the cache, for `unbundleReady`:
/// a comb's own bundle, or for a manifest comb (HV-112) the bundle its chunks
/// make. `again` is how an earlier ask missed it (HV-85): what was missing
/// then, the comb or one chunk, is also put again from the copy read now
/// (HV-107), once, so the next reader finds it at once: a put refreshes a
/// contract on every node on its way. A failed put only warns. `repair`
/// (HV-115): a chunk the node doesn't find is rebuilt from its group.
/// `put_off` (HV-116): a chunked push whose tips the repository has,
/// reachable from its refs, isn't read: `.later`.
fn loadPush(scratch: *Scratch, id: [32]u8, cache: []const u8, pending: *std.ArrayList(Pending), again: ?Missing, repair: bool, put_off: bool) !Loaded {
    const gpa = scratch.ctx.gpa;
    const sub = scratch.fresh();
    // HV-191 step 4: a plain push `list` read whole for the merge policy (partial.zig's lean copy) isn't read again
    if (again == null) if (try leanBundle(sub, id)) |bundle| {
        const path = try std.fmt.allocPrint(gpa, "{s}/{x}.bundle", .{ cache, &id });
        try Io.Dir.cwd().writeFile(sub.io, .{ .sub_path = path, .data = bundle });
        var prerequisites: std.ArrayList([]const u8) = .empty;
        for (try prerequisitesOf(sub.gpa, bundle)) |p| try prerequisites.append(gpa, try gpa.dupe(u8, p));
        try pending.append(gpa, .{ .id = id, .path = path, .prerequisites = prerequisites.items });
        return .loaded;
    };
    const found = try stateOf(sub, "comb", embedded.comb.get(), &id) orelse return .{ .missing = null };
    const state = found.state;
    const bundle = bundleOf(sub.gpa, state) catch |err| {
        warn("push {x} doesn't read as a comb ({t}): skipped", .{ id[0..6], err });
        return .unreadable;
    };
    if (again) |a| if (a.chunk == null and found.code == null) reputComb(sub, &id, state); // an older release's: that's Move it, in the page
    const path = try std.fmt.allocPrint(gpa, "{s}/{x}.bundle", .{ cache, &id });
    const manifest = chunks.manifestOf(sub.gpa, bundle) catch |err| {
        warn("push {x} names chunks but doesn't read as a chunked push ({t}): skipped", .{ id[0..6], err });
        return .unreadable;
    };
    if (manifest) |text| {
        // kept past the chunks' scratch memory: a few KiB (at most about 400 KiB)
        const m = chunks.parse(gpa, try gpa.dupe(u8, text)) catch |err| {
            if (chunks.newer(text))
                warn("push {x} is stored in a way this git helper doesn't read yet: a newer Hive made it. Update the helper (git hive update), then try again", .{id[0..6]})
            else
                warn("push {x} names chunks but its list of them doesn't read ({t}): skipped", .{ id[0..6], err });
            return .unreadable;
        };
        if (put_off and try tipsReachable(scratch.ctx, try headerTips(gpa, m.header))) return .later;
        const reput: ?[32]u8 = if (again) |a| (if (a.chunk) |ch| ch.id else null) else null;
        // HV-179: the first read of a push's chunks asks for them a few at a time; a fetch's later
        // rounds (`again`, `repair`) ask only for what that left out, in full, as before
        if (reput == null and !repair) {
            var all: std.ArrayList(usize) = .empty;
            for (0..m.chunks.len) |i| try all.append(gpa, i);
            try readAhead(scratch, id, m, all.items, false);
        }
        const got = try loadChunks(scratch, id, m, Io.Dir.cwd(), path, reput, repair);
        if (got == .loaded) try pending.append(gpa, .{ .id = id, .path = path, .prerequisites = try m.prerequisites(gpa), .pieces = try chunk_cache.piecesOf(gpa, m) });
        return got;
    }
    try Io.Dir.cwd().writeFile(sub.io, .{ .sub_path = path, .data = bundle });
    var prerequisites: std.ArrayList([]const u8) = .empty;
    for (try prerequisitesOf(sub.gpa, bundle)) |p| try prerequisites.append(gpa, try gpa.dupe(u8, p));
    try pending.append(gpa, .{ .id = id, .path = path, .prerequisites = prerequisites.items });
    return .loaded;
}

/// HV-191 step 4: plain push `id`'s bundle as partial.zig's Store kept it whole (lean/<id>.bundle), or null.
fn leanBundle(ctx: *Ctx, id: [32]u8) !?[]const u8 {
    const dir = try std.fmt.allocPrint(ctx.gpa, "{s}/lean/{x}", .{ try cacheDir(ctx), &id });
    const cwd = Io.Dir.cwd();
    if (cwd.access(ctx.io, try std.fmt.allocPrint(ctx.gpa, "{s}.manifest", .{dir}), .{})) |_| return null else |_| {}
    const bundle = cwd.readFileAlloc(ctx.io, try std.fmt.allocPrint(ctx.gpa, "{s}.bundle", .{dir}), ctx.gpa, .limited(64 << 20)) catch return null;
    // whole: Store writes it in one go (a file cut short doesn't start as a bundle, or git says so)
    if (!std.mem.startsWith(u8, bundle, "# v2 git bundle\n") and !std.mem.startsWith(u8, bundle, "# v3 git bundle\n")) return null;
    return bundle;
}

/// HV-112: writes the bundle of chunked push `id` to `path` from its chunks,
/// one in memory at a time (HV-49). Each chunk must be the state its id
/// hashes, of the length the manifest lists; the bundle must start with the
/// header the manifest gives and hash to the manifest's total. The index's
/// chunks aren't read: git indexes the pack itself. `reput`: the chunk an
/// earlier ask missed, put again when it's found now (HV-107).
///
/// `repair` (HV-115): a chunk the node doesn't find is rebuilt from the rest
/// of its group and the group's parity chunks (`rebuildGroup`), when the
/// push lists parity. Without it, the first chunk not found ends the read:
/// the caller asks again first (HV-85).
fn loadChunks(scratch: *Scratch, id: [32]u8, m: chunks.Manifest, cwd: Io.Dir, path: []const u8, reput: ?[32]u8, repair: bool) !Loaded {
    const io = scratch.ctx.io;
    var done = false;
    defer if (!done) cwd.deleteFile(io, path) catch {};
    const file = try cwd.createFile(io, path, .{});
    defer file.close(io);
    var wbuf: [64 * 1024]u8 = undefined;
    var fw = file.writer(io, &wbuf);
    var hasher = std.crypto.hash.Blake3.init(.{});
    var header = m.header;
    // HV-115: the chunks rebuilt for the group being read: two chunks' memory at most
    var heal: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
    defer heal.deinit();
    var healed: ?usize = null;
    var rebuilt: []const parity.Rebuilt = &.{};
    const has_parity = m.parity.len > 0;
    // HV-179: chunks read ahead were named as they came: here they're only taken from the cache
    const ahead = if (ahead_push) |p| std.mem.eql(u8, &p, &id) else false;
    for (m.chunks, 1..) |piece, n| {
        const sub = scratch.fresh();
        if (!ahead or !chunk_cache.has(io, piece)) progress("hive: fetching chunk {d} of {d} of push {x}…", .{ n, m.chunks.len, id[0..6] });
        const g = if (has_parity) chunks.groupOf(m.dataCount(), n - 1) else 0;
        if (healed != null and healed.? != g) {
            _ = heal.reset(.free_all);
            healed = null;
            rebuilt = &.{};
        }
        const place = if (has_parity) n - 1 - chunks.group(m.dataCount(), g).first else 0;
        var bytes: []const u8 = for (rebuilt) |r| {
            if (r.place == place) break r.bytes;
        } else "";
        var found: ?Found = null;
        // HV-114: a chunk an earlier shallow or partial fetch left in its sparse file isn't asked of the node again
        if (bytes.len == 0 and scratch.ctx.env.get("GIT_DIR") != null) {
            if (try partial.keptChunk(scratch.ctx, sub.gpa, id, m, n - 1)) |kept| bytes = kept;
        }
        // HV-121: one a fetch that stopped read before is in the user's cache (checked against its id there)
        if (bytes.len == 0) if (chunk_cache.get(sub.gpa, io, piece)) |kept| {
            if (!ahead) progress("hive: chunk {d} of {d} was read before: taken from your cache", .{ n, m.chunks.len });
            bytes = kept;
        };
        if (bytes.len == 0) {
            found = try stateOf(sub, "chunk", embedded.chunk.get(), &piece.id);
            if (found) |f| {
                const got = if (std.mem.eql(u8, &freenet.types.blake3(&.{f.state}), &piece.id)) chunks.checkState(sub.gpa, f.state) catch null else null;
                if (got == null or got.?.len != piece.len) {
                    warn("push {x}: chunk {d} of {d} ({x}…) isn't the chunk the push lists: skipped", .{ id[0..6], n, m.chunks.len, piece.id[0..6] });
                    return .unreadable;
                }
                bytes = got.?;
                chunk_cache.put(io, piece.id, f.state);
            } else {
                const miss: MissingChunk = .{ .id = piece.id, .n = n, .of = m.chunks.len, .parity = has_parity };
                if (!repair or !has_parity or healed != null) return .{ .missing = miss };
                // nothing of `sub` is used past here: rebuilding reuses the scratch memory
                switch (try rebuildGroup(scratch, id, m, g, heal.allocator())) {
                    .rebuilt => |r| rebuilt = r,
                    .lost => |names| return .{ .missing = .{ .id = piece.id, .n = n, .of = m.chunks.len, .parity = false, .lost = names } },
                    .unreadable => return .unreadable,
                }
                healed = g;
                bytes = for (rebuilt) |r| {
                    if (r.place == place) break r.bytes;
                } else return .{ .missing = miss }; // (it was missing a moment ago and is there now: the next ask reads it)
            }
        }
        const k = @min(header.len, bytes.len);
        if (!std.mem.eql(u8, bytes[0..k], header[0..k])) {
            warn("push {x}: its chunks don't start with the bundle header it lists: skipped", .{id[0..6]});
            return .unreadable;
        }
        header = header[k..];
        hasher.update(bytes);
        try fw.interface.writeAll(bytes);
        if (found) |f| if (reput) |r| if (std.mem.eql(u8, &r, &piece.id) and f.code == null) {
            progress("hive: putting chunk {x}… again, so the next reader finds it at once…", .{piece.id[0..6]});
            switch (sub.source) {
                .dir => {},
                .node => |c| c.put(sub.gpa, embedded.chunk.get(), &piece.id, f.state) catch |err| warn("couldn't put chunk {x} again ({t}); the clone goes on", .{ piece.id[0..6], err }),
            }
        };
    }
    try fw.interface.flush();
    var sum: [32]u8 = undefined;
    hasher.final(&sum);
    if (!std.mem.eql(u8, &sum, &m.bundle_hash)) {
        warn("push {x}: its chunks together aren't the bundle it lists: skipped", .{id[0..6]});
        return .unreadable;
    }
    done = true;
    return .loaded;
}

/// HV-115: a chunk of `m`'s group `g` wasn't found. Reads the group's other
/// chunks and its two parity chunks, one in memory at a time, and rebuilds
/// every chunk of the group that's missing, data or parity: 2 at most. Each
/// is checked against its id in the manifest (a chunk that doesn't hash to
/// it is never used or put), then put back, so the next reader finds it: a
/// failed put only warns. The rebuilt chunks are `keep`'s. Both parity
/// chunks are always read: a repair is the one time anyone asks for them,
/// so it's also when a lost one is noticed and made again (HV-107's rule:
/// on evidence, never on a schedule).
pub const RebuiltGroup = union(enum) {
    rebuilt: []const parity.Rebuilt,
    /// more than 2 of the group are missing: their names, for the message
    lost: []const u8,
    unreadable,
};

pub fn rebuildGroup(scratch: *Scratch, id: [32]u8, m: chunks.Manifest, g: usize, keep: Allocator) !RebuiltGroup {
    const gr = chunks.group(m.dataCount(), g);
    progress("hive: push {x}…: a chunk isn't on your node or the network: reading its group ({d} chunks and 2 parity chunks) to rebuild it…", .{ id[0..6], gr.len });
    var reader: ChunkReader = .{ .ctx = scratch.ctx };
    return rebuildWith(scratch, id, m, g, keep, .{ .ptr = &reader, .readFn = ChunkReader.read });
}

/// `rebuildGroup` with the group's chunks read by `reader`. Every chunk rebuilt goes to the
/// user's cache (HV-121) and, from a node, back on the network.
fn rebuildWith(scratch: *Scratch, id: [32]u8, m: chunks.Manifest, g: usize, keep: Allocator, reader: parity.Reader) !RebuiltGroup {
    const ctx = scratch.ctx;
    const got = try parity.repairGroup(keep, &scratch.arena, m, g, reader);
    switch (got) {
        .lost => |places| {
            var names: std.ArrayList(u8) = .empty;
            for (places, 0..) |place, i| {
                if (i > 0) try names.appendSlice(ctx.gpa, if (i == places.len - 1) " and " else ", ");
                try names.appendSlice(ctx.gpa, try parity.nameAt(ctx.gpa, m, g, place));
            }
            return .{ .lost = names.items };
        },
        .mismatch => {
            warn("push {x}: its parity chunks don't rebuild the chunk that's missing (they aren't this push's): skipped", .{id[0..6]});
            return .unreadable;
        },
        .rebuilt => |all| {
            for (all) |r| {
                const name = try parity.nameAt(keep, m, g, r.place);
                switch (ctx.source) {
                    .dir => {
                        const sub = scratch.fresh();
                        chunk_cache.put(ctx.io, r.piece.id, try chunks.buildState(sub.gpa, r.bytes)); // (open only in tests here)
                        progress("hive: {s} rebuilt from parity", .{name});
                    },
                    .node => |c| {
                        const sub = scratch.fresh();
                        const state = try chunks.buildState(sub.gpa, r.bytes);
                        chunk_cache.put(ctx.io, r.piece.id, state); // HV-121: checked against its id by repairGroup
                        if (c.put(sub.gpa, embedded.chunk.get(), &r.piece.id, state)) |_| {
                            progress("hive: {s} rebuilt from parity and put back", .{name});
                        } else |err| warn("{s} rebuilt from parity, but it couldn't be put back ({t}); the clone goes on", .{ name, err });
                    },
                }
            }
            return .{ .rebuilt = all };
        },
    }
}

/// How `parity.repairGroup` reads a chunk here: as a fetch does, checked
/// against its id and length. One that's wrong counts as missing.
pub const ChunkReader = struct {
    ctx: *Ctx,

    pub fn read(ptr: *anyopaque, a: Allocator, piece: chunks.Piece) anyerror!?[]const u8 {
        const r: *ChunkReader = @ptrCast(@alignCast(ptr));
        // HV-121: the user's cache first (a fetch's, never reseed's: it's open only in a fetch)
        if (chunk_cache.get(a, r.ctx.io, piece)) |kept| return kept;
        var sub = r.ctx.*;
        sub.gpa = a;
        const found = try stateOf(&sub, "chunk", embedded.chunk.get(), &piece.id) orelse return null;
        if (!std.mem.eql(u8, &freenet.types.blake3(&.{found.state}), &piece.id)) return null;
        const bytes = chunks.checkState(a, found.state) catch return null;
        if (bytes.len != piece.len) return null;
        chunk_cache.put(r.ctx.io, piece.id, found.state);
        return bytes;
    }
};

// ---- HV-179: a push's chunks read a few at a time ---------------------------------------------

/// HV-179: how many chunks a fetch asks the node for at once, each on a connection of its own:
/// as many as the page's lanes (freenet.js). Plain Gets: nothing is subscribed.
pub const ahead_reads = 4;
/// HV-179: how long a first ask for a chunk waits (`hive.timeout`, if shorter) before the chunk is
/// set aside, so one the network is slow to find doesn't hold up the others.
pub const first_ask_s = 30;
/// HV-179: the push whose chunks `readAhead` last read: `loadChunks` doesn't name them again.
var ahead_push: ?[32]u8 = null;

const AheadStatus = enum(u8) { unasked, got, missing, slow, failed };

/// One `readAhead` batch: its chunks, asked for by `aheadWorker`s, each chunk by one of them.
const Ahead = struct {
    io: Io,
    dir: ?Io.Dir,
    host: []const u8,
    port: u16,
    ask_s: i64,
    /// the chunk contract's code first, then older releases' (HV-154's order)
    codes: []const [32]u8,
    push: [32]u8,
    pieces: []const chunks.Piece,
    names: []const []const u8,
    quiet: bool,
    /// how many workers at once
    reads: usize,
    status: []AheadStatus,
    /// which of `codes` answered
    code_at: []u8,
    /// a chunk the cache couldn't keep
    keep_failed: std.atomic.Value(u16) = .init(0),
    next: std.atomic.Value(usize) = .init(0),
};

fn aheadWorker(a: *Ahead) void {
    var mem: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
    defer mem.deinit();
    var client: ?Client = null;
    defer if (client) |*c| c.close();
    while (true) {
        const i = a.next.fetchAdd(1, .monotonic);
        if (i >= a.pieces.len) return;
        _ = mem.reset(.retain_capacity);
        a.status[i] = askAhead(a, mem.allocator(), &client, i);
    }
}

/// Asks for chunk `i` of `a` once, at each of its addresses (`codes`), and keeps it in the cache.
fn askAhead(a: *Ahead, mem: Allocator, client: *?Client, i: usize) AheadStatus {
    const piece = a.pieces[i];
    if (!a.quiet) progress("hive: fetching {s} of push {x}…", .{ a.names[i], a.push[0..6] });
    var slow = false;
    var failed = false;
    for (a.codes, 0..) |code, k| {
        const iid = freenet.types.blake3(&.{ &code, &piece.id });
        const state: ?[]u8 = if (a.dir) |d| blk: {
            const name = std.fmt.bytesToHex(iid, .lower);
            // tests: a file `<id>.stuck` stands for a Get the node never answers
            var sb: [80]u8 = undefined;
            if (d.access(a.io, std.fmt.bufPrint(&sb, "{s}.stuck", .{&name}) catch unreachable, .{})) |_| {
                slow = true;
                continue;
            } else |_| {}
            const s = d.readFileAlloc(a.io, &name, mem, .limited(chunks.max_chunk + (1 << 20))) catch break :blk null;
            break :blk if (s.len == 0) null else s;
        } else blk: {
            if (client.* == null) client.* = Client.connectWith(std.heap.smp_allocator, a.io, a.host, a.port, .{ .timeout = .fromSeconds(a.ask_s), .empty_is_missing = true }) catch
                return if (slow) .slow else if (failed) .failed else .unasked;
            const c = &client.*.?;
            break :blk c.get(mem, iid) catch |err| {
                // a refusal reads as "not there", as an older code's contract the node can't run does
                if (err == error.NodeError and !c.lastErrorTransient()) continue;
                // a read the network failed, or no answer in time: set aside (then on a new connection)
                if (err == error.NodeError) failed = true else slow = true;
                if (err != error.NodeError or c.broken) {
                    c.close();
                    client.* = null;
                }
                continue;
            };
        };
        const s = state orelse continue;
        if (!std.mem.eql(u8, &freenet.types.blake3(&.{s}), &piece.id)) continue;
        const bytes = chunks.checkState(mem, s) catch continue;
        if (bytes.len != piece.len) continue;
        if (chunk_cache.keep(a.io, piece.id, s)) |err| {
            a.keep_failed.store(@intFromError(err), .monotonic); // (the main thread turns the cache off)
            return .unasked;
        }
        a.code_at[i] = @intCast(k);
        return .got;
    }
    return if (slow) .slow else if (failed) .failed else .missing;
}

/// Runs one batch: `ahead_reads` workers at once where `io` allows it, else one after another.
fn runAhead(scratch: *Scratch, a: *Ahead) void {
    const io = scratch.ctx.io;
    var group: Io.Group = .init;
    const workers = @min(a.reads, a.pieces.len);
    var started: usize = 0;
    for (0..workers) |_| {
        group.concurrent(io, aheadWorker, .{a}) catch break;
        started += 1;
    }
    if (started == 0) aheadWorker(a);
    group.await(io) catch {};
    if (a.keep_failed.load(.monotonic) != 0) chunk_cache.turnOff(@errorFromInt(a.keep_failed.load(.monotonic)));
    for (a.status, a.code_at) |st, k| if (st == .got) {
        learnCode("chunk", a.codes[k]);
        break;
    };
}

/// HV-179: chunked push `id`'s data chunks `want` (by index, the bundle's then the index's), read
/// ahead of whoever needs them: `ahead_reads` at a time, each kept in the user's chunk cache
/// (HV-121) as it comes, where `loadChunks` and a partial fetch (partial.zig) then take it. Memory
/// stays a chunk per connection (HV-49); the bundle is still written in order and checked as
/// before. Chunks the cache or a partial fetch's file (HV-114) already holds aren't asked for.
///
/// A chunk that doesn't come within `first_ask_s` (no answer, or a read the network failed), or
/// that the node doesn't find, is set aside while the others go on. Then every group with chunks
/// set aside, as long as its parity can cover them (2 at most), has its two parity chunks asked for
/// the same way and is rebuilt from what's kept (any 8 of its 10), checked against the ids, kept,
/// and put back (HV-107, HV-115): sooner than asking for the slow chunk again and again first.
/// What that leaves out is asked for in full by the reader, as before (HV-85, HV-120). Nothing is
/// read ahead while the cache is off. `quiet`: no line per chunk (a partial fetch names its own).
pub fn readAhead(scratch: *Scratch, id: [32]u8, m: chunks.Manifest, want: []const usize, quiet: bool) !void {
    const ctx = scratch.ctx;
    const io = ctx.io;
    if (!chunk_cache.on()) return;
    const reads = aheadReads(ctx.env);
    if (reads == 0) return;
    var arena: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    ahead_push = id;

    // what's here already: the cache's, and a partial fetch's file (its `have` map)
    const have = keptMap(ctx, a, id, m);
    var had = try a.alloc(bool, m.dataCount());
    @memset(had, false);
    var jobs: std.ArrayList(usize) = .empty;
    var cached: usize = 0;
    for (want) |i| {
        if (i < m.chunks.len and have != null and have.?[i] == '1') {
            had[i] = true;
        } else if (chunk_cache.has(io, m.data(i))) {
            had[i] = true;
            cached += 1;
        } else try jobs.append(a, i);
    }
    if (cached > 0 and !quiet) progress("hive: push {x}…: {d} of its chunks were read before: taken from your cache", .{ id[0..6], cached });
    if (jobs.items.len == 0) return;

    // the addresses a chunk may be at, the one that answered last first (HV-154)
    const now = freenet.types.codeHash(embedded.chunk.get());
    var codes: std.ArrayList([32]u8) = .empty;
    const first = answeredCode("chunk") orelse now;
    try codes.append(a, first);
    if (!std.mem.eql(u8, &first, &now)) try codes.append(a, now);
    for (try olderCodes(a, ctx.hashes, "chunk", now)) |code| if (!std.mem.eql(u8, &code, &first)) try codes.append(a, code);

    var node_host: []const u8 = "";
    var node_port: u16 = 0;
    if (ctx.source == .node) {
        const colon = std.mem.lastIndexOfScalar(u8, timeout.node, ':') orelse return;
        node_host = timeout.node[0..colon];
        node_port = std.fmt.parseInt(u16, timeout.node[colon + 1 ..], 10) catch return;
    }
    const ask_s = @min(first_ask_s, timeout.seconds);

    // 1. the chunks wanted
    var pieces: std.ArrayList(chunks.Piece) = .empty;
    var names: std.ArrayList([]const u8) = .empty;
    for (jobs.items) |i| {
        try pieces.append(a, m.data(i));
        try names.append(a, try dataName(a, m, i));
    }
    if (!quiet) progress("hive: push {x}…: fetching {d} chunks, {d} at a time…", .{ id[0..6], jobs.items.len, @min(reads, jobs.items.len) });
    var one = try makeAhead(a, ctx, node_host, node_port, ask_s, codes.items, id, pieces.items, names.items, quiet);
    runAhead(scratch, &one);
    const asked = try a.alloc(bool, m.dataCount());
    @memset(asked, false);
    for (jobs.items, one.status, names.items) |i, st, name| {
        asked[i] = true;
        switch (st) {
            .got => had[i] = true,
            .slow => progress("hive: push {x}…: {s} didn't come in {d} s: set aside while the others came", .{ id[0..6], name, ask_s }),
            .failed => progress("hive: push {x}…: your node couldn't read {s} from the network this time: set aside while the others came", .{ id[0..6], name }),
            .missing => progress("hive: push {x}…: {s} isn't on your node or the network yet: set aside", .{ id[0..6], name }),
            .unasked => {},
        }
    }
    if (m.parity.len == 0) return;

    // 2. each group whose chunks set aside its parity covers (2 at most): the rest of the group
    // that isn't here (its parity chunks; for a partial fetch, its other chunks too), then the rebuild
    var groups: std.ArrayList(usize) = .empty;
    var more: std.ArrayList(chunks.Piece) = .empty;
    var more_names: std.ArrayList([]const u8) = .empty;
    for (0..chunks.groupCount(m.dataCount())) |g| {
        const gr = chunks.group(m.dataCount(), g);
        var aside: usize = 0;
        for (gr.first..gr.first + gr.len) |i| aside += @intFromBool(asked[i] and !had[i]);
        if (aside == 0 or aside > chunks.group_parity) continue;
        try groups.append(a, g);
        for (0..gr.len + chunks.group_parity) |place| {
            const pc = parity.pieceAt(m, g, place);
            if (place < gr.len) {
                const i = gr.first + place;
                if (asked[i] or had[i]) continue;
                if (i < m.chunks.len and have != null and have.?[i] == '1') continue;
            }
            if (chunk_cache.has(io, pc)) continue;
            try more.append(a, pc);
            try more_names.append(a, try parity.nameAt(a, m, g, place));
        }
    }
    if (groups.items.len == 0) return;
    if (more.items.len > 0) {
        progress("hive: push {x}…: rebuilding what was set aside from parity: reading {d} more chunks of {d} group{s}…", .{ id[0..6], more.items.len, groups.items.len, if (groups.items.len == 1) "" else "s" });
        var two = try makeAhead(a, ctx, node_host, node_port, ask_s, codes.items, id, more.items, more_names.items, true);
        runAhead(scratch, &two);
    }
    var heal: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
    defer heal.deinit();
    var reader: KeptReader = .{ .ctx = ctx, .id = id, .m = m };
    for (groups.items) |g| {
        _ = heal.reset(.free_all);
        // what parity can't rebuild yet (a parity chunk slow too) is left to the reader's full asks
        _ = try rebuildWith(scratch, id, m, g, heal.allocator(), .{ .ptr = &reader, .readFn = KeptReader.read });
    }
}

fn makeAhead(al: Allocator, c: *Ctx, host: []const u8, port: u16, ask_s: i64, codes: []const [32]u8, comb: [32]u8, pieces: []const chunks.Piece, names: []const []const u8, quiet: bool) !Ahead {
    const status = try al.alloc(AheadStatus, pieces.len);
    @memset(status, .unasked);
    const code_at = try al.alloc(u8, pieces.len);
    @memset(code_at, 0);
    return .{ .io = c.io, .dir = switch (c.source) {
        .dir => |d| d,
        .node => null,
    }, .host = host, .port = port, .ask_s = ask_s, .codes = codes, .push = comb, .pieces = pieces, .names = names, .quiet = quiet, .reads = aheadReads(c.env), .status = status, .code_at = code_at };
}

/// `ahead_reads`, or HIVE_AHEAD_READS (tests, measurements): 1 asks in order, 0 reads nothing ahead.
fn aheadReads(env: *std.process.Environ.Map) usize {
    const text = env.get("HIVE_AHEAD_READS") orelse return ahead_reads;
    return @min(std.fmt.parseInt(usize, text, 10) catch ahead_reads, 16);
}

/// What a person calls data chunk `i` of `m`: "chunk 7 of 53", "index chunk 1 of 2".
fn dataName(a: Allocator, m: chunks.Manifest, i: usize) ![]const u8 {
    if (i < m.chunks.len) return std.fmt.allocPrint(a, "chunk {d} of {d}", .{ i + 1, m.chunks.len });
    return std.fmt.allocPrint(a, "index chunk {d} of {d}", .{ i - m.chunks.len + 1, m.ichunks.len });
}

/// HV-114: the `have` map of what a shallow or partial fetch kept of push `id` (one '1' per bundle
/// chunk kept), or null.
fn keptMap(ctx: *Ctx, a: Allocator, id: [32]u8, m: chunks.Manifest) ?[]const u8 {
    if (ctx.env.get("GIT_DIR") == null) return null;
    const dir = cacheDir(ctx) catch return null;
    const have = Io.Dir.cwd().readFileAlloc(ctx.io, std.fmt.allocPrint(a, "{s}/lean/{x}.have", .{ dir, &id }) catch return null, a, .limited(1 << 20)) catch return null;
    return if (have.len == m.chunks.len) have else null;
}

/// How `readAhead`'s rebuild reads a group: only what's kept (the cache, a partial fetch's file),
/// never the node: what isn't kept counts as lost.
const KeptReader = struct {
    ctx: *Ctx,
    id: [32]u8,
    m: chunks.Manifest,

    fn read(ptr: *anyopaque, a: Allocator, piece: chunks.Piece) anyerror!?[]const u8 {
        const r: *KeptReader = @ptrCast(@alignCast(ptr));
        if (chunk_cache.get(a, r.ctx.io, piece)) |b| return b;
        if (r.ctx.env.get("GIT_DIR") == null) return null;
        for (r.m.chunks, 0..) |c, i| if (std.mem.eql(u8, &c.id, &piece.id))
            return partial.keptChunk(r.ctx, a, r.id, r.m, i) catch null;
        return null;
    }
};

/// HV-107: puts push `id` again, best effort (see `loadPush`).
pub fn reputComb(ctx: *Ctx, id: *const [32]u8, state: []const u8) void {
    switch (ctx.source) {
        .dir => {},
        .node => |c| {
            progress("hive: putting push {x}… again, so the next reader finds it at once…", .{id[0..6]});
            c.put(ctx.gpa, embedded.comb.get(), id, state) catch |err| warn("couldn't put push {x} again ({t}); the clone goes on", .{ id[0..6], err });
        },
    }
}

/// Unbundles each pending push once its prerequisites are in the repository,
/// noting it in the fetched-pushes list; the rest stay pending.
fn unbundleReady(scratch: *Scratch, pending: *std.ArrayList(Pending), done: *std.ArrayList(u8), done_path: []const u8) !void {
    const gpa = scratch.ctx.gpa;
    const io = scratch.ctx.io;
    const cwd = Io.Dir.cwd();
    var grew = true;
    while (grew and pending.items.len > 0) {
        grew = false;
        var i: usize = 0;
        while (i < pending.items.len) {
            const p = pending.items[i];
            const sub = scratch.fresh(); // git's output for each check and unbundle
            if (try missingObjects(sub, p.prerequisites) > 0) {
                i += 1;
                continue;
            }
            try git(sub, &.{ "bundle", "unbundle", p.path });
            cwd.deleteFile(io, p.path) catch {};
            chunk_cache.drop(io, p.pieces); // HV-121: its objects are in
            partial.forget(sub, p.id); // HV-114: what a shallow or partial fetch kept of it
            try done.print(gpa, "{x}\n", .{&p.id});
            try cwd.writeFile(io, .{ .sub_path = done_path, .data = done.items });
            _ = pending.orderedRemove(i);
            grew = true;
        }
    }
}

/// Why a fetch ends without all of the branches' commits (HV-85): the pushes
/// the node didn't find, by short id, first (the likely cause, and one a
/// retry can fix; for a chunked push, HV-112, the chunk that's missing),
/// then the unreadable ones and those left out of order.
pub fn fetchFailure(gpa: Allocator, missing: []const Missing, unreadable: usize, out_of_order: usize) ![]const u8 {
    var w: std.Io.Writer.Allocating = .init(gpa);
    const out = &w.writer;
    try out.writeAll("the hive's pushes don't hold all of its branches' commits");
    if (missing.len > 0) {
        try out.writeAll(if (missing.len == 1) ": push " else ": pushes ");
        const shown = @min(missing.len, 5);
        for (missing[0..shown], 0..) |m, i| {
            try out.print("{s}{x}", .{ if (i == 0) "" else ", ", m.id[0..6] });
            // HV-112: a chunked push is there, one of its chunks isn't
            // HV-115: more of a group than its parity chunks rebuild
            if (m.chunk) |ch| {
                if (ch.lost.len > 0) try out.print(" (its {s}: parity rebuilds 2 chunks of a group, not more)", .{ch.lost}) else try out.print(" (its chunk {d} of {d}, {x})", .{ ch.n, ch.of, ch.id[0..6] });
            }
        }
        if (missing.len > shown) try out.print(" and {d} more", .{missing.len - shown});
        try out.writeAll(if (missing.len == 1) " wasn't" else " weren't");
        try out.writeAll(" found on your node or the network");
        // HV-120: some reads failed for the network's reasons, not for being missing
        if (transients > 0) try out.writeAll(" (the network also failed some of your node's reads this time)");
    }
    if (unreadable > 0) try out.print("{s}{d} {s} read as a comb", .{ if (missing.len > 0) "; " else ": ", unreadable, if (unreadable == 1) "push doesn't" else "pushes don't" });
    if (out_of_order > 0) try out.print("{s}{d} {s} in order", .{ if (missing.len + unreadable > 0) "; " else ": ", out_of_order, if (out_of_order == 1) "push couldn't be read" else "pushes couldn't be read" });
    // HV-89: a node that has them can put them back
    // HV-116: and a maintainer's full clone can store the repository again
    if (missing.len > 0) try out.writeAll(". Try again in a minute: the network may not have answered yet. If they stay missing, whoever pushed them (or anyone whose node has them) can put them back with git hive reseed, and a maintainer with a full clone can store the repository again with git hive compact --full")
    else if (unreadable + out_of_order == 0) try out.writeAll(": some pushes may not be on the network");
    // HV-133 follow-up: a whole push not found under any comb code this build knows may be under a
    // newer release's (pushes from a newer helper); a missing chunk's push was found, so not then
    if (for (missing) |m| {
        if (m.chunk == null) break true;
    } else false) try out.writeAll(". If someone pushed with a newer Hive, this version may not know where it stored them: run git hive update");
    return w.written();
}

/// A per-step allocator for what a step needs only while it runs (HV-49): the
/// helper's own allocator is an arena that never frees, so a clone or push of
/// many 20 MiB pushes would otherwise hold them all. `fresh` frees the last
/// step's memory and gives a copy of the context allocating from it.
pub const Scratch = struct {
    arena: std.heap.ArenaAllocator,
    ctx: *Ctx,
    sub: Ctx,

    pub fn init(ctx: *Ctx) Scratch {
        return .{ .arena = .init(std.heap.page_allocator), .ctx = ctx, .sub = ctx.* };
    }

    pub fn deinit(s: *Scratch) void {
        s.arena.deinit();
    }

    /// Nothing allocated from the previous `fresh` may be used after this.
    pub fn fresh(s: *Scratch) *Ctx {
        _ = s.arena.reset(.free_all);
        s.sub = s.ctx.*;
        s.sub.gpa = s.arena.allocator();
        return &s.sub;
    }
};

/// $GIT_DIR/hive/<remote>: the fetched-pushes list, bundles on their way in or out.
pub fn cacheDir(ctx: *Ctx) ![]const u8 {
    const git_dir = ctx.env.get("GIT_DIR") orelse fatal("GIT_DIR isn't set: git runs this helper, not people", .{});
    const dir = try std.fmt.allocPrint(ctx.gpa, "{s}/hive/{s}", .{ git_dir, try cacheName(ctx.gpa, ctx.remote) });
    try Io.Dir.cwd().createDirPath(ctx.io, dir);
    return dir;
}

/// The push.bundle inside a comb state (a web container: index.html, push.bundle, push.idx).
pub fn bundleOf(gpa: Allocator, state: []const u8) ![]const u8 {
    const parsed = freenet.webapp.parseState(state) catch return error.InvalidComb;
    const files = try archive.unpack(gpa, parsed.archive, 64 << 20);
    const bundle = archive.find(files, "push.bundle") orelse return error.InvalidComb;
    return bundle.data;
}

/// A bundle's prerequisite object ids ("-<id>" header lines).
fn prerequisitesOf(gpa: Allocator, bundle: []const u8) ![]const []const u8 {
    const end = std.mem.indexOf(u8, bundle[0..@min(bundle.len, 1 << 20)], "\n\n") orelse return error.InvalidBundle;
    var out: std.ArrayList([]const u8) = .empty;
    var lines = std.mem.splitScalar(u8, bundle[0..end], '\n');
    while (lines.next()) |line| if (line.len > 1 and line[0] == '-') {
        const sp = std.mem.indexOfScalar(u8, line, ' ') orelse line.len;
        try out.append(gpa, line[1..sp]);
    };
    return out.items;
}

/// How many of `ids` the repository lacks.
pub fn missingObjects(ctx: *Ctx, ids: []const []const u8) !usize {
    var n: usize = 0;
    for (ids) |id| {
        const r = try programs.run(ctx.gpa, ctx.io, .{ .argv = &.{ "git", "cat-file", "-e", id }, .environ_map = ctx.probe_env orelse ctx.env });
        if (!r.term.success()) n += 1;
    }
    return n;
}

pub fn gitArgv(ctx: *Ctx, argv: []const []const u8) ![]const []const u8 {
    return std.mem.concat(ctx.gpa, []const u8, &.{ &.{"git"}, argv });
}

/// The variable a helper sets for the git commands it asks questions with:
/// a helper that such a command starts (git fetching, from a partial
/// clone's promisor remote, the object it was asked about) finds it set and
/// fetches nothing (`nested`).
pub const no_nested = "HIVE_NO_NESTED_FETCH";

/// A copy of the environment in which git fetches nothing lazily:
/// GIT_NO_LAZY_FETCH for git 2.45 and later, which then starts no fetch at
/// all; for an earlier git, `no_nested`, which makes the fetch it starts an
/// empty one. (Switching a promisor remote off with `-c
/// remote.<name>.promisor=false` doesn't do it: git only ever adds them.)
pub fn quietEnv(ctx: *Ctx) !*std.process.Environ.Map {
    const env = try ctx.gpa.create(std.process.Environ.Map);
    env.* = try ctx.env.clone(ctx.gpa);
    try makeQuiet(env);
    return env;
}

pub fn makeQuiet(env: *std.process.Environ.Map) !void {
    // (HIVE_TEST_OLD_GIT, tests: as with a git before 2.45, which doesn't know the variable)
    if (env.get("HIVE_TEST_OLD_GIT") == null) try env.put("GIT_NO_LAZY_FETCH", "1");
    try env.put(no_nested, "1");
}

/// The helper when a git command of another helper's fetch started it
/// (`no_nested`): it has no refs and fetches nothing, and git's lazy fetch
/// ends well with the object still missing, which is the answer the first
/// helper asked for. Without this the two would ask each other forever, or
/// (when the object is a commit) the inner one would fetch a history the
/// outer one is about to.
fn nested(gpa: Allocator, io: Io) !void {
    var in_buf: [4096]u8 = undefined;
    var out_buf: [256]u8 = undefined;
    var stdin = Io.File.stdin().readerStreaming(io, &in_buf);
    var stdout = Io.File.stdout().writerStreaming(io, &out_buf);
    const in = &stdin.interface;
    const out = &stdout.interface;
    var fetching = false;
    var object_format = false;
    while (try in.takeDelimiter('\n')) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (std.mem.eql(u8, line, "capabilities")) {
            try out.writeAll("fetch\noption\nobject-format\n\n");
        } else if (std.mem.startsWith(u8, line, "option ")) {
            // (object-format gets "ok" as always: git 2.44 and earlier end without a word on anything else)
            if (isObjectFormatOption(line)) object_format = true;
            try out.writeAll(if (isObjectFormatOption(line)) "ok\n" else "unsupported\n");
        } else if (std.mem.startsWith(u8, line, "list")) {
            // no refs; the repository's own object format, so git doesn't find a mismatch
            if (object_format) {
                const r = try programs.run(gpa, io, .{ .argv = &.{ "git", "rev-parse", "--show-object-format" } });
                try out.print(":object-format {s}\n", .{if (std.mem.eql(u8, trimLine(r.stdout), "sha256")) "sha256" else "sha1"});
            }
            try out.writeAll("\n");
        } else if (std.mem.startsWith(u8, line, "fetch ")) {
            fetching = true;
        } else if (line.len == 0) {
            if (!fetching) break;
            fetching = false;
            try out.writeAll("\n");
        } else break;
        try out.flush();
    }
    try out.flush();
}

/// git's stdout; fails on an error exit.
pub fn gitOut(ctx: *Ctx, argv: []const []const u8) ![]const u8 {
    const full = try gitArgv(ctx, argv);
    const r = try programs.run(ctx.gpa, ctx.io, .{ .argv = full, .environ_map = ctx.env });
    if (!r.term.success()) fatal("git {s} failed: {s}", .{ argv[0], std.mem.trim(u8, r.stderr, "\n") });
    return r.stdout;
}

/// Whether git exits 0.
pub fn gitOk(ctx: *Ctx, argv: []const []const u8) !bool {
    const full = try gitArgv(ctx, argv);
    return (try programs.run(ctx.gpa, ctx.io, .{ .argv = full, .environ_map = ctx.env })).term.success();
}

/// git with `input` on stdin, its stdout streamed to `w` (a pack of any
/// size, HV-49); whether git ended well (its own words are on stderr).
fn gitPipeTo(ctx: *Ctx, argv: []const []const u8, input: []const u8, w: *Io.Writer) !bool {
    const full = try gitArgv(ctx, argv);
    var child = try programs.spawn(ctx.io, .{ .argv = full, .environ_map = ctx.env, .stdin = .pipe, .stdout = .pipe, .stderr = .inherit });
    defer child.kill(ctx.io);
    try child.stdin.?.writeStreamingAll(ctx.io, input);
    child.stdin.?.close(ctx.io);
    child.stdin = null;
    var buf: [64 * 1024]u8 = undefined;
    var r = child.stdout.?.readerStreaming(ctx.io, &buf);
    _ = r.interface.streamRemaining(w) catch |err| switch (err) {
        error.ReadFailed => return r.err.?,
        error.WriteFailed => return error.WriteFailed,
    };
    return (try child.wait(ctx.io)).success();
}

/// git's stdout, or null on an error exit (for what a push can do without).
pub fn gitTry(ctx: *Ctx, argv: []const []const u8) !?[]const u8 {
    const full = try gitArgv(ctx, argv);
    const r = try programs.run(ctx.gpa, ctx.io, .{ .argv = full, .environ_map = ctx.env });
    return if (r.term.success()) r.stdout else null;
}

/// git with `input` on stdin (from a file in $GIT_DIR/hive, so a command that
/// answers as it reads, like cat-file --batch-check, can't fill a pipe both
/// ways); its stdout, or null on an error exit.
pub fn gitTryPipe(ctx: *Ctx, argv: []const []const u8, input: []const u8) !?[]const u8 {
    const gpa = ctx.gpa;
    const io = ctx.io;
    const git_dir = ctx.env.get("GIT_DIR") orelse return error.NoGitDir;
    const dir = try std.fmt.allocPrint(gpa, "{s}/hive/{s}", .{ git_dir, try cacheName(gpa, ctx.remote) });
    const cwd = Io.Dir.cwd();
    try cwd.createDirPath(io, dir);
    const path = try std.fmt.allocPrint(gpa, "{s}/stdin", .{dir});
    try cwd.writeFile(io, .{ .sub_path = path, .data = input });
    defer cwd.deleteFile(io, path) catch {};
    const f = try cwd.openFile(io, path, .{});
    defer f.close(io);
    const full = try gitArgv(ctx, argv);
    var child = try programs.spawn(io, .{ .argv = full, .environ_map = ctx.env, .stdin = .{ .file = f }, .stdout = .pipe, .stderr = .ignore });
    defer child.kill(io);
    var buf: [64 * 1024]u8 = undefined;
    var r = child.stdout.?.readerStreaming(io, &buf);
    const data = try r.interface.allocRemaining(gpa, .unlimited);
    return if ((try child.wait(io)).success()) data else null;
}

pub fn git(ctx: *Ctx, argv: []const []const u8) !void {
    const full = try gitArgv(ctx, argv);
    const r = try programs.run(ctx.gpa, ctx.io, .{ .argv = full, .environ_map = ctx.env });
    if (!r.term.success()) fatal("git {s} failed: {s}", .{ argv[0], std.mem.trim(u8, r.stderr, "\n") });
}

pub fn gitConfig(gpa: Allocator, io: Io, key: []const u8) !?[]const u8 {
    const r = try programs.run(gpa, io, .{ .argv = &.{ "git", "config", "--get", key } });
    const v = trimLine(r.stdout);
    return if (r.term.success() and v.len > 0) v else null;
}

/// A line of git's output without its end, `\n` or `\r\n` (Windows).
pub fn trimLine(text: []const u8) []const u8 {
    return std.mem.trim(u8, text, " \r\n");
}

/// args[0] without `.exe` (Windows, any case), so `git-hive.exe` is git-hive.
fn programName(arg0: []const u8) []const u8 {
    if (arg0.len >= 4 and std.ascii.eqlIgnoreCase(arg0[arg0.len - 4 ..], ".exe")) return arg0[0 .. arg0.len - 4];
    return arg0;
}

/// The directory name for a remote's cache in $GIT_DIR/hive. A configured
/// remote's name as it is (so caches made before HV-40 are still found); a
/// URL, which git passes for an anonymous remote (`git pull hive://…`), with
/// `:`, `/`, `\` and `%` as %XX: `:` can't be in a Windows file name, and `/`
/// made nested directories. Any name with `:`, `/` or `\` is encoded, the
/// same on every OS.
fn cacheName(gpa: Allocator, remote: []const u8) ![]const u8 {
    if (std.mem.indexOfAny(u8, remote, ":/\\") == null) return remote;
    var out: std.ArrayList(u8) = .empty;
    for (remote) |ch| switch (ch) {
        ':', '/', '\\', '%' => try out.print(gpa, "%{X:0>2}", .{ch}),
        else => try out.append(gpa, ch),
    };
    return out.items;
}

// ---- addresses ------------------------------------------------------------------------

pub const Where = struct { owner: records.Key, name: []const u8 };

/// hive://<owner>/<name>, owner in base58 or 64 hex.
pub fn parseUrl(url: []const u8) !Where {
    const prefix = "hive://";
    if (!std.mem.startsWith(u8, url, prefix)) return error.InvalidUrl;
    const rest = std.mem.trimEnd(u8, url[prefix.len..], "/");
    const slash = std.mem.indexOfScalar(u8, rest, '/') orelse return error.InvalidUrl;
    const owner_text = rest[0..slash];
    const name = rest[slash + 1 ..];
    if (name.len == 0 or std.mem.indexOfScalar(u8, name, '/') != null) return error.InvalidUrl;
    var owner: records.Key = undefined;
    if (owner_text.len == 64) {
        _ = std.fmt.hexToBytes(&owner, owner_text) catch return error.InvalidUrl;
    } else owner = try base58Key(owner_text);
    return .{ .owner = owner, .name = name };
}

const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Base58 (Bitcoin alphabet) of exactly 32 bytes.
pub fn base58Key(text: []const u8) error{InvalidUrl}!records.Key {
    if (text.len == 0 or text.len > 50) return error.InvalidUrl;
    var n: [40]u8 = @splat(0); // big-endian, with room to spot overflow
    for (text) |ch| {
        var carry: u32 = @intCast(std.mem.indexOfScalar(u8, alphabet, ch) orelse return error.InvalidUrl);
        var i: usize = n.len;
        while (i > 0) {
            i -= 1;
            carry += @as(u32, n[i]) * 58;
            n[i] = @truncate(carry);
            carry >>= 8;
        }
        if (carry != 0) return error.InvalidUrl;
    }
    var zeros: usize = 0; // leading '1's are leading zero bytes
    while (zeros < text.len and text[zeros] == '1') zeros += 1;
    var first: usize = 0;
    while (first < n.len and n[first] == 0) first += 1;
    if (n.len - first + zeros != 32) return error.InvalidUrl;
    var out: records.Key = @splat(0);
    @memcpy(out[zeros..], n[first..]);
    return out;
}

pub fn progress(comptime fmt: []const u8, args: anytype) void {
    if (builtin.is_test) return;
    std.debug.print(fmt ++ "\n", args);
}

pub fn warn(comptime fmt: []const u8, args: anytype) void {
    if (builtin.is_test) return;
    std.debug.print("hive: " ++ fmt ++ "\n", args);
}

pub fn fatal(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("fatal: hive: " ++ fmt ++ "\n", args);
    if (fatal_hint) |h| std.debug.print("hint: {s}\n", .{h});
    std.process.exit(128);
}

/// A line `fatal` adds after its message (HV-177: git's signing program says how to commit
/// without it when the node is down or a signature is refused).
pub var fatal_hint: ?[]const u8 = null;

/// git asks for the object format before `list`: "option object-format true"
/// from 2.45, a bare "option object-format" up to 2.44 (Ubuntu 22.04 and
/// 24.04, Debian 12). Anything but "ok" to the bare one makes old git exit
/// 128 without a word, and `git clone` removes the folder it began.
fn isObjectFormatOption(line: []const u8) bool {
    return std.mem.eql(u8, line, "option object-format") or std.mem.eql(u8, line, "option object-format true");
}

test "HV-90: a zero-length state reads as not there, never as an empty contract" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const empty: [32]u8 = @splat(1);
    const full: [32]u8 = @splat(2);
    const empty_name = std.fmt.bytesToHex(empty, .lower);
    const full_name = std.fmt.bytesToHex(full, .lower);
    try tmp.dir.writeFile(io, .{ .sub_path = &empty_name, .data = "" });
    try tmp.dir.writeFile(io, .{ .sub_path = &full_name, .data = records.header ++ "\n" });
    const source: Source = .{ .dir = tmp.dir };
    try std.testing.expect(try source.get(gpa, io, empty, false) == null);
    const st = (try source.get(gpa, io, full, false)).?;
    defer gpa.free(st);
    try std.testing.expectEqualStrings(records.header ++ "\n", st);
}

test "object-format: git 2.44 and earlier ask without a value" {
    try std.testing.expect(isObjectFormatOption("option object-format"));
    try std.testing.expect(isObjectFormatOption("option object-format true"));
    try std.testing.expect(!isObjectFormatOption("option object-format false"));
    try std.testing.expect(!isObjectFormatOption("option progress true"));
}

// ---- push options (HV-81) ----------------------------------------------------------
//
// git sends them with a batch, before its blank line, and they hold for that
// batch only. In practice they come *before* its `push` lines:
// transport-helper.c push_refs_with_push builds the lines in a buffer, sets
// the `cas` options and then set_common_push_options, and only then sends the
// buffer (gitremote-helpers says after; seen with GIT_TRANSPORT_HELPER_DEBUG,
// git 2.54). Either order works here.

/// `--force-with-lease`: git's expectation for one remote ref, as
/// "option cas <ref>:<hex>" (transport-helper.c). git checks it first against
/// `list for-push` (remote.c set_ref_status_for_push: REF_STATUS_REJECT_STALE)
/// and, when it holds, sends that ref without "+": the lease is what allows
/// it to move other than forward. This side checks it again against the hive
/// as it is when the push is signed. An all-zero (or empty)
/// expectation means the ref must not exist yet: `--force-with-lease=<ref>:`
/// with no value, or a lease on a branch git has no remote-tracking ref for
/// (remote.c parse_push_cas_option and apply_cas: oidclr).
const Lease = struct { ref: []const u8, expect: []const u8 };

pub const PushOptions = struct {
    /// `--dry-run`: every check, nothing stored, signed or sent.
    dry_run: bool = false,
    /// `--atomic`: all of the batch's refs or none.
    atomic: bool = false,
    leases: std.ArrayList(Lease) = .empty,
    /// A `cas` value that didn't read: its ref is unknown, so no ref is pushed.
    lease_unreadable: bool = false,
    /// `-o <option>` (HV-91): title=, description= and topic= for a refs/for push.
    push_options: std.ArrayList([]const u8) = .empty,
};

const PushOption = union(enum) {
    object_format,
    dry_run: bool,
    atomic: bool,
    /// `--force-if-includes` (push.useForceIfIncludes): checked by git itself
    /// before it sends anything (remote.c check_if_includes_upstream, through
    /// apply_push_cas: REF_STATUS_REJECT_REMOTE_UPDATED). git sends it with
    /// every push when the config is set, lease or not (builtin/push.c), and
    /// dies on "unsupported": so "ok", with nothing left to do here.
    force_if_includes,
    cas: Lease,
    cas_unreadable,
    /// `-o <value>` (git sends each as `option push-option <value>`, C-quoted when it needs it).
    push_option: []const u8,
    /// HV-114, a fetch's: `--depth N` (`--unshallow` is 2147483647), `--deepen N`
    /// (`deepen-relative true` beside the depth), `--filter=blob:none`, and
    /// `from-promisor`, which git sends with a filter.
    depth: u32,
    deepen_relative: bool,
    blobless,
    from_promisor,
    /// A fetch option that isn't built: git takes "unsupported" for these
    /// without a word and fetches everything, so the helper says it (the text).
    not_built: []const u8,
    unsupported,
};

/// One `option` line from git.
fn parseOption(gpa: Allocator, line: []const u8) !PushOption {
    if (isObjectFormatOption(line)) return .object_format;
    const rest = if (std.mem.startsWith(u8, line, "option ")) line["option ".len..] else return .unsupported;
    const space = std.mem.indexOfScalar(u8, rest, ' ') orelse return .unsupported;
    const name = rest[0..space];
    const value = rest[space + 1 ..];
    if (std.mem.eql(u8, name, "dry-run") or std.mem.eql(u8, name, "atomic")) {
        const on = if (std.mem.eql(u8, value, "true")) true else if (std.mem.eql(u8, value, "false")) false else return .unsupported;
        return if (name[0] == 'd') .{ .dry_run = on } else .{ .atomic = on };
    }
    // HV-114. `--shallow-since` and `--shallow-exclude` (deepen-since, deepen-not) and the
    // other filters stay unsupported: git then fetches everything, which is right, only
    // bigger, and a clone doesn't say so: this helper does (`not_built`).
    if (std.mem.eql(u8, name, "depth")) return .{ .depth = std.fmt.parseInt(u32, value, 10) catch return .unsupported };
    if (std.mem.eql(u8, name, "deepen-relative")) return if (std.mem.eql(u8, value, "true")) .{ .deepen_relative = true } else if (std.mem.eql(u8, value, "false")) .{ .deepen_relative = false } else .unsupported;
    if (std.mem.eql(u8, name, "filter")) return if (std.mem.eql(u8, value, "blob:none")) .blobless else .{ .not_built = "of git's filters Hive takes --filter=blob:none only: everything is fetched" };
    if (std.mem.eql(u8, name, "deepen-since")) return .{ .not_built = "--shallow-since isn't built yet (--depth is): everything is fetched" };
    if (std.mem.eql(u8, name, "deepen-not")) return .{ .not_built = "--shallow-exclude isn't built yet (--depth is): everything is fetched" };
    if (std.mem.eql(u8, name, "from-promisor")) return .from_promisor;
    if (std.mem.eql(u8, name, "force-if-includes")) return if (std.mem.eql(u8, value, "true")) .force_if_includes else .unsupported;
    if (std.mem.eql(u8, name, "push-option")) return .{ .push_option = try gpa.dupe(u8, (try unquoteC(gpa, value)) orelse return .unsupported) };
    if (std.mem.eql(u8, name, "cas")) {
        // set_helper_option C-quotes a value that needs it (quote_c_style)
        const v = try unquoteC(gpa, value) orelse return .cas_unreadable;
        const colon = std.mem.indexOfScalar(u8, v, ':') orelse return .cas_unreadable; // ref names have no ':'
        const expect = v[colon + 1 ..];
        if (colon == 0 or !(expect.len == 0 or expect.len == 40 or expect.len == 64)) return .cas_unreadable;
        for (expect) |c| if (!std.ascii.isHex(c)) return .cas_unreadable;
        // copies: `line` is the reader's buffer, which git's next line overwrites
        return .{ .cas = .{ .ref = try gpa.dupe(u8, v[0..colon]), .expect = try std.ascii.allocLowerString(gpa, expect) } };
    }
    return .unsupported;
}

/// A C-style quoted string (git's quote_c_style) without its quotes and
/// escapes; `text` itself when it isn't quoted; null if it doesn't read.
fn unquoteC(gpa: Allocator, text: []const u8) !?[]const u8 {
    if (text.len == 0 or text[0] != '"') return text;
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 1;
    while (i < text.len) : (i += 1) {
        const c = text[i];
        if (c == '"') return if (i == text.len - 1) out.items else null;
        if (c != '\\') {
            try out.append(gpa, c);
            continue;
        }
        i += 1;
        if (i >= text.len) return null;
        const e = text[i];
        const byte: u8 = switch (e) {
            'a' => 7,
            'b' => 8,
            'f' => 12,
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'v' => 11,
            '"', '\\' => e,
            '0'...'3' => blk: {
                if (i + 2 >= text.len) return null;
                const oct = std.fmt.parseInt(u8, text[i .. i + 3], 8) catch return null;
                i += 2;
                break :blk oct;
            },
            else => return null,
        };
        try out.append(gpa, byte);
    }
    return null; // no closing quote
}

/// The lease on `ref` in this batch, if any (the last one, as git sends one per ref).
fn leaseFor(leases: []const Lease, ref: []const u8) ?Lease {
    var found: ?Lease = null;
    for (leases) |l| if (std.mem.eql(u8, l.ref, ref)) {
        found = l;
    };
    return found;
}

/// Whether `ref`'s lease holds against `current`, its target in the hive (null: none).
fn leaseHolds(expect: []const u8, current: ?[]const u8) bool {
    const absent = expect.len == 0 or std.mem.allEqual(u8, expect, '0');
    const cur = current orelse return absent;
    if (std.mem.allEqual(u8, cur, '0')) return absent;
    return !absent and std.ascii.eqlIgnoreCase(cur, expect);
}

/// What git's receive-pack answers for the other refs of an atomic push that
/// failed (builtin/receive-pack.c execute_commands_atomic); a helper can only
/// send `error <ref> <why>`, which git shows as "[remote rejected] (<why>)".
const atomic_failure = "atomic push failure";

/// `--atomic`: if any update is refused, refuses the others too. Returns
/// whether it did.
fn failAtomic(updates: []Update) bool {
    const refused = for (updates) |u| {
        if (u.err) |e| if (e.len > 0) break true;
    } else false;
    if (!refused) return false;
    for (updates) |*u| if (u.err == null or u.err.?.len == 0) {
        u.err = atomic_failure;
    };
    return true;
}

/// Whether every update is refused (nothing to store or sign).
fn allRefused(updates: []const Update) bool {
    for (updates) |u| if (u.err == null or u.err.?.len == 0) return false;
    return true;
}

test "HV-81: push options as git sends them" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();
    const t = std.testing;
    try t.expectEqual(PushOption.object_format, try parseOption(gpa, "option object-format"));
    try t.expectEqual(PushOption{ .dry_run = true }, try parseOption(gpa, "option dry-run true"));
    try t.expectEqual(PushOption{ .dry_run = false }, try parseOption(gpa, "option dry-run false"));
    try t.expectEqual(PushOption{ .atomic = true }, try parseOption(gpa, "option atomic true"));
    try t.expectEqual(PushOption.force_if_includes, try parseOption(gpa, "option force-if-includes true"));
    try t.expectEqual(PushOption.unsupported, try parseOption(gpa, "option pushcert true"));
    try t.expectEqualStrings("ci.skip", (try parseOption(gpa, "option push-option ci.skip")).push_option);
    try t.expectEqualStrings("title=Fix the \"typo\"", (try parseOption(gpa, "option push-option \"title=Fix the \\\"typo\\\"\"")).push_option);
    try t.expectEqual(PushOption.unsupported, try parseOption(gpa, "option progress true"));
    try t.expectEqual(PushOption.unsupported, try parseOption(gpa, "option atomic maybe"));

    const sha = "5afdcf90217e4451706fef7ea8e0233d7fd2a3e5";
    // from a buffer git's next line overwrites, as the main loop reads it
    var buf = ("option cas refs/heads/main:" ++ sha).*;
    const lease = (try parseOption(gpa, &buf)).cas;
    @memset(&buf, 'x');
    try t.expectEqualStrings("refs/heads/main", lease.ref);
    try t.expectEqualStrings(sha, lease.expect);
    // upper case hex reads too; sha256; must-not-exist; quoted (a ref with a '"', which Hive refuses later anyway)
    try t.expectEqualStrings(sha, (try parseOption(gpa, "option cas refs/heads/main:5AFDCF90217E4451706FEF7EA8E0233D7FD2A3E5")).cas.expect);
    try t.expectEqual(@as(usize, 64), (try parseOption(gpa, "option cas refs/heads/main:" ++ records.repeat("ab", 32))).cas.expect.len);
    try t.expectEqualStrings("", (try parseOption(gpa, "option cas refs/heads/new:")).cas.expect);
    try t.expectEqualStrings("refs/heads/a\"b", (try parseOption(gpa, "option cas \"refs/heads/a\\\"b:" ++ sha ++ "\"")).cas.ref);
    try t.expectEqualStrings("refs/heads/\xe2\x9c\x93", (try parseOption(gpa, "option cas \"refs/heads/\\342\\234\\223:" ++ sha ++ "\"")).cas.ref);
    for ([_][]const u8{
        "option cas refs/heads/main",
        "option cas :" ++ sha,
        "option cas refs/heads/main:abc",
        "option cas refs/heads/main:" ++ records.repeat("g", 40),
        "option cas \"refs/heads/main:" ++ sha,
        "option cas \"refs/heads/main\\q:" ++ sha ++ "\"",
    }) |bad| try t.expectEqual(PushOption.cas_unreadable, try parseOption(gpa, bad));
}

test "HV-81: a lease holds only against what it expects" {
    const a = records.repeat("a", 40);
    const b = records.repeat("b", 40);
    const zero = records.repeat("0", 40);
    const t = std.testing;
    try t.expect(leaseHolds(a, a));
    try t.expect(leaseHolds(records.repeat("A", 40), a));
    try t.expect(!leaseHolds(a, b)); // moved since: stale
    try t.expect(!leaseHolds(a, null)); // deleted since
    try t.expect(leaseHolds(zero, null)); // must not exist, doesn't
    try t.expect(leaseHolds("", null));
    try t.expect(leaseHolds(zero, zero)); // a deleted slot is no ref
    try t.expect(!leaseHolds(zero, a)); // made since: stale
    try t.expect(!leaseHolds("", a));

    const leases = [_]Lease{ .{ .ref = "refs/heads/main", .expect = a }, .{ .ref = "refs/heads/dev", .expect = zero }, .{ .ref = "refs/heads/main", .expect = b } };
    try t.expectEqualStrings(b, leaseFor(&leases, "refs/heads/main").?.expect);
    try t.expect(leaseFor(&leases, "refs/heads/other") == null);
}

test "HV-81: atomic refuses all or none" {
    const t = std.testing;
    var ok = [_]Update{ .{ .force = false, .src = "a", .dst = "refs/heads/a" }, .{ .force = false, .src = "b", .dst = "refs/heads/b", .err = "" } };
    try t.expect(!failAtomic(&ok));
    try t.expect(ok[0].err == null);
    var one = [_]Update{
        .{ .force = false, .src = "a", .dst = "refs/heads/a" },
        .{ .force = true, .src = "b", .dst = "refs/heads/b", .err = "stale info" },
        .{ .force = false, .src = "c", .dst = "refs/heads/c", .err = "" },
    };
    try t.expect(failAtomic(&one));
    try t.expectEqualStrings(atomic_failure, one[0].err.?);
    try t.expectEqualStrings("stale info", one[1].err.?); // keeps its own reason
    try t.expectEqualStrings(atomic_failure, one[2].err.?);
}

test "addresses: base58 or hex owners" {
    const key: records.Key = .{ 0x8a, 0x88, 0xe3, 0xdd, 0x74, 0x09, 0xf1, 0x95, 0xfd, 0x52, 0xdb, 0x2d, 0x3c, 0xba, 0x5d, 0x72, 0xca, 0x67, 0x09, 0xbf, 0x1d, 0x94, 0x12, 0x1b, 0xf3, 0x74, 0x88, 0x01, 0xb4, 0x0f, 0x6f, 0x5c };
    var b58: [64]u8 = undefined;
    const enc = freenet.types.encodeBase58(&b58, &key);
    const url = try std.fmt.allocPrint(std.testing.allocator, "hive://{s}/bee-hive/", .{enc});
    defer std.testing.allocator.free(url);
    const w = try parseUrl(url);
    try std.testing.expectEqual(key, w.owner);
    try std.testing.expectEqualStrings("bee-hive", w.name);
    try std.testing.expectEqual(key, (try parseUrl("hive://8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c/x")).owner);
    // a leading zero byte is a leading '1'
    var zero: records.Key = key;
    zero[0] = 0;
    try std.testing.expectEqual(zero, try base58Key(freenet.types.encodeBase58(&b58, &zero)));
    for ([_][]const u8{ "http://x/y", "hive://x", "hive://0OIl/y", "hive://abc/y/z", "hive://abc/" }) |bad|
        try std.testing.expectError(error.InvalidUrl, parseUrl(bad));
}

test "HV-85: a fetch's failure names the pushes the node didn't find" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const eq = std.testing.expectEqualStrings;
    var one: [32]u8 = @splat(0);
    one[0] = 0x7b;
    one[1] = 0x92;
    one[2] = 0x6c;
    const ids = [_]Missing{ .{ .id = one }, .{ .id = @splat(1) }, .{ .id = @splat(2) }, .{ .id = @splat(3) }, .{ .id = @splat(4) }, .{ .id = @splat(5) }, .{ .id = @splat(6) } };
    try eq("the hive's pushes don't hold all of its branches' commits: push 7b926c000000 wasn't found on your node or the network. Try again in a minute: the network may not have answered yet. If they stay missing, whoever pushed them (or anyone whose node has them) can put them back with git hive reseed, and a maintainer with a full clone can store the repository again with git hive compact --full. If someone pushed with a newer Hive, this version may not know where it stored them: run git hive update", try fetchFailure(a, ids[0..1], 0, 0));
    // the missing push's children wait on it: both said, the missing one first
    try eq("the hive's pushes don't hold all of its branches' commits: pushes 7b926c000000, 010101010101 weren't found on your node or the network; 1 push couldn't be read in order. Try again in a minute: the network may not have answered yet. If they stay missing, whoever pushed them (or anyone whose node has them) can put them back with git hive reseed, and a maintainer with a full clone can store the repository again with git hive compact --full. If someone pushed with a newer Hive, this version may not know where it stored them: run git hive update", try fetchFailure(a, ids[0..2], 0, 1));
    try eq("the hive's pushes don't hold all of its branches' commits: pushes 7b926c000000, 010101010101, 020202020202, 030303030303, 040404040404 and 2 more weren't found on your node or the network. Try again in a minute: the network may not have answered yet. If they stay missing, whoever pushed them (or anyone whose node has them) can put them back with git hive reseed, and a maintainer with a full clone can store the repository again with git hive compact --full. If someone pushed with a newer Hive, this version may not know where it stored them: run git hive update", try fetchFailure(a, &ids, 0, 0));
    try eq("the hive's pushes don't hold all of its branches' commits: 1 push doesn't read as a comb; 2 pushes couldn't be read in order", try fetchFailure(a, &.{}, 1, 2));
    try eq("the hive's pushes don't hold all of its branches' commits: some pushes may not be on the network", try fetchFailure(a, &.{}, 0, 0));
    // HV-112: a chunked push whose chunk the node didn't find names the chunk
    const chunked = [_]Missing{.{ .id = one, .chunk = .{ .id = @splat(0xc4), .n = 7, .of = 54 } }};
    try eq("the hive's pushes don't hold all of its branches' commits: push 7b926c000000 (its chunk 7 of 54, c4c4c4c4c4c4) wasn't found on your node or the network. Try again in a minute: the network may not have answered yet. If they stay missing, whoever pushed them (or anyone whose node has them) can put them back with git hive reseed, and a maintainer with a full clone can store the repository again with git hive compact --full", try fetchFailure(a, &chunked, 0, 0));
}

test "HV-86: a keeper's push suggests compacting past 30 pushes (HV-107), more strongly near the limit" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try std.testing.expect(try compactionHint(a, 0, false) == null);
    try std.testing.expect(try compactionHint(a, compact_hint_at - 1, false) == null);
    try std.testing.expectEqualStrings("this repository has 30 pushes: git hive compact makes one push of them (or Compact pushes in Hive's Settings), and clones get faster. It asks for a confirmation in your browser, after the upload: be there for it.", (try compactionHint(a, compact_hint_at, false)).?);
    try std.testing.expectEqualStrings("this repository has 449 pushes: git hive compact makes one push of them (or Compact pushes in Hive's Settings), and clones get faster. It asks for a confirmation in your browser, after the upload: be there for it.", (try compactionHint(a, compact_urgent_at - 1, false)).?);
    try std.testing.expectEqualStrings("this repository has 450 of the 512 pushes a hive can list: run git hive compact soon (or Compact pushes in Hive's Settings), or new pushes stop fitting. It asks for a confirmation in your browser, after the upload: be there for it.", (try compactionHint(a, compact_urgent_at, false)).?);
    // HV-116: a repository over 20 MiB is told at 100, and only of the command: the page can't compact it
    try std.testing.expect(try compactionHint(a, compact_hint_big_at - 1, true) == null);
    try std.testing.expectEqualStrings("this repository has 100 pushes: git hive compact makes one push of them, and clones get faster. It asks for a confirmation in your browser, after the upload: be there for it.", (try compactionHint(a, compact_hint_big_at, true)).?);
    try std.testing.expectEqualStrings("this repository has 450 of the 512 pushes a hive can list: run git hive compact soon, or new pushes stop fitting. It asks for a confirmation in your browser, after the upload: be there for it.", (try compactionHint(a, compact_urgent_at, true)).?);
    try std.testing.expect(compact_hint_at < compact_hint_big_at and compact_hint_big_at < compact_urgent_at);
    try std.testing.expect(compact_hint_at < compact_urgent_at and compact_urgent_at < hive.max_comb_lines);

    // only comb records count, not refs or snapshots
    const owner = records.testKeyPair(1);
    const me = owner.public_key.toBytes();
    const params = try records.hiveParams(a, me, "x");
    const recs = [_]records.Record{
        try records.parseLine(a, try records.sign(a, owner, params, .{ .comb = .{ .signer = me, .n = 1, .id = @splat(1) } })),
        try records.parseLine(a, try records.sign(a, owner, params, .{ .comb = .{ .signer = me, .n = 2, .id = @splat(2) } })),
        try records.parseLine(a, try records.sign(a, owner, params, .{ .ref = .{ .name = "refs/heads/main", .signer = me, .seq = 1, .target = records.repeat("c", 40) } })),
    };
    try std.testing.expectEqual(@as(usize, 2), combCount(&recs));
}

test "HV-185: a push's refs are one batch; near the hive's records it folds the signer's; over a limit it says which" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const t = std.testing;
    const kp = records.testKeyPair(1);
    const okp = records.testKeyPair(2);
    const me = kp.public_key.toBytes();
    const other = okp.public_key.toBytes();
    const params = try records.hiveParams(a, me, "x");
    const sha = records.repeat("a", 40);
    const shb = records.repeat("b", 40);
    const zeros = records.repeat("0", 40);
    const rec = struct {
        fn f(al: Allocator, k: Ed25519.KeyPair, p: []const u8, body: records.Body) !records.Record {
            return records.parseLine(al, try records.sign(al, k, p, body));
        }
    }.f;

    // a small hive: one batch, gen above mine, seqs above any slot's, entries by name
    var recs: std.ArrayList(records.Record) = .empty;
    try recs.append(a, try rec(a, okp, params, .{ .ref = .{ .name = "refs/heads/main", .signer = other, .seq = 4, .target = sha } }));
    try recs.append(a, try rec(a, kp, params, .{ .refs = .{ .signer = me, .gen = 2, .entries = &.{
        .{ .name = "refs/heads/main", .seq = 3, .target = shb },
        .{ .name = "refs/tags/v1", .seq = 1, .target = sha },
    } } }));
    try t.expectEqual(@as(u64, 5), nextSeq(recs.items, "refs/heads/main"));
    try t.expectEqual(@as(u64, 2), nextSeq(recs.items, "refs/tags/v1"));
    try t.expectEqual(@as(u64, 1), nextSeq(recs.items, "refs/tags/v2"));
    var p = try planRefs(a, recs.items, me, &.{ .{ .name = "refs/tags/v2", .target = sha }, .{ .name = "refs/heads/main", .target = sha }, .{ .name = "refs/tags/v1", .target = zeros } });
    try t.expect(!p.ok.compacted);
    try t.expectEqual(@as(u64, 3), p.ok.body.gen);
    try t.expectEqualStrings("refs/heads/main", p.ok.body.entries[0].name);
    try t.expectEqual(@as(u64, 5), p.ok.body.entries[0].seq);
    try t.expectEqualStrings("refs/tags/v1", p.ok.body.entries[1].name);
    try t.expectEqual(@as(u64, 2), p.ok.body.entries[1].seq);
    try t.expectEqual(@as(usize, 2), p.ok.room.records); // my old batch holds no winner then
    try t.expectEqualStrings(sha, myWinner(recs.items, me, "refs/tags/v1").?.target);
    try t.expectEqualStrings(shb, myWinner(recs.items, me, "refs/heads/main").?.target);
    try t.expect(myWinner(recs.items, other, "refs/tags/v1") == null);
    try t.expect(try refsCompaction(a, recs.items, me) == null); // one record of mine: nothing to fold

    // 460 records of mine (one ref line each) beside another's: a push folds them, its move in
    // place, every other slot as it is (main's winner of mine stays under the other's)
    for (1..461) |i| try recs.append(a, try rec(a, kp, params, .{ .ref = .{ .name = try std.fmt.allocPrint(a, "refs/tags/t{d:0>3}", .{i}), .signer = me, .seq = 1, .target = if (i == 7) zeros else sha } }));
    p = try planRefs(a, recs.items, me, &.{.{ .name = "refs/tags/t001", .target = shb }});
    try t.expect(p.ok.compacted);
    try t.expectEqual(@as(usize, 461), p.ok.replaced);
    try t.expectEqual(@as(usize, 2), p.ok.room.records);
    try t.expectEqual(@as(usize, 2 + 460), p.ok.body.entries.len);
    try t.expectEqual(@as(u64, 3), p.ok.body.gen);
    const t001 = findEntry(p.ok.body.entries, "refs/tags/t001").?;
    try t.expectEqual(@as(u64, 2), t001.seq);
    try t.expectEqualStrings(shb, t001.target);
    try t.expectEqualStrings(zeros, findEntry(p.ok.body.entries, "refs/tags/t007").?.target); // a deletion stays
    try t.expectEqual(@as(u64, 3), findEntry(p.ok.body.entries, "refs/heads/main").?.seq);
    // and the contract keeps exactly the other's line and the compaction
    {
        const signed = try rec(a, kp, params, .{ .refs = p.ok.body });
        const meta = try rec(a, kp, params, .{ .meta = .{ .version = 1, .keepers = &.{other} } }); // the other is a maintainer
        const kept = try hive.normalize(a, me, try std.mem.concat(a, records.Record, &.{ recs.items, &.{ signed, meta } }));
        try t.expectEqual(@as(usize, 3), kept.len); // the meta, the other's line, the compaction
        try t.expectEqual(p.ok.room.bytes, (try hive.refRoom(a, kept)).bytes);
    }
    // `git hive compact`: the same, with no move
    const folded = (try refsCompaction(a, recs.items, me)).?;
    try t.expectEqual(@as(usize, 462), folded.entries.len);
    try t.expectEqualStrings(sha, findEntry(folded.entries, "refs/tags/t001").?.target);

    // 8191 branches and tags of the other's: two more don't fit, and no folding of mine helps
    var many: std.ArrayList(records.Entry) = .empty;
    for (0..8191) |i| try many.append(a, .{ .name = try std.fmt.allocPrint(a, "refs/tags/o{d:0>5}", .{i}), .seq = 1, .target = sha });
    const full_of_theirs = [_]records.Record{try rec(a, okp, params, .{ .refs = .{ .signer = other, .gen = 1, .entries = many.items } })};
    p = try planRefs(a, &full_of_theirs, me, &.{ .{ .name = "refs/tags/a", .target = sha }, .{ .name = "refs/tags/b", .target = sha } });
    try t.expectEqual(hive.Full.RefEntriesFull, p.full.err);
    try t.expectEqual(@as(usize, 8193), p.full.room.entries);
    try t.expectEqualStrings("this push would give the repository 8193 branches and tags, and a hive holds 8192. A deleted branch or tag still counts. Push fewer of them, for example only the release tags with git push hive 'refs/tags/v*'", try refsFullMessage(a, p.full.err, p.full.room, "hive"));
    _ = try planRefs(a, &full_of_theirs, me, &.{.{ .name = "refs/tags/a", .target = sha }});

    // 8192 of mine: moving one fits only inside a compaction (the old batch still holds the rest)
    try many.append(a, .{ .name = "refs/tags/o99999", .seq = 1, .target = sha });
    const full_of_mine = [_]records.Record{try rec(a, kp, params, .{ .refs = .{ .signer = me, .gen = 1, .entries = many.items } })};
    p = try planRefs(a, &full_of_mine, me, &.{.{ .name = "refs/tags/o00005", .target = shb }});
    try t.expect(p.ok.compacted);
    try t.expectEqual(@as(usize, 8192), p.ok.room.entries);
    // a new one doesn't fit either way
    p = try planRefs(a, &full_of_mine, me, &.{.{ .name = "refs/tags/new", .target = shb }});
    try t.expectEqual(hive.Full.RefEntriesFull, p.full.err);

    // 512 records of the other's: none of mine to fold
    var theirs: std.ArrayList(records.Record) = .empty;
    for (0..hive.max_ref_records) |i| try theirs.append(a, try rec(a, okp, params, .{ .ref = .{ .name = try std.fmt.allocPrint(a, "refs/tags/x{d}", .{i}), .signer = other, .seq = 1, .target = sha } }));
    p = try planRefs(a, theirs.items, me, &.{.{ .name = "refs/tags/mine", .target = sha }});
    try t.expectEqual(hive.Full.RefRecordsFull, p.full.err);
    try t.expectEqualStrings("the repository's branches and tags would be in 513 signed records, and a hive holds 512. Folding yours into one isn't enough: the other maintainers fold theirs with git hive compact. Ask them to, then push again", try refsFullMessage(a, p.full.err, p.full.room, "hive"));
    // 511 of theirs: one more record fits (near the cap, but there's nothing of mine to fold)
    p = try planRefs(a, theirs.items[1..], me, &.{.{ .name = "refs/tags/mine", .target = sha }});
    try t.expect(!p.ok.compacted);

    // the contract's refusal (a race): which limit, counted from the hive as it is now
    const line = struct {
        fn f(gpa: Allocator, k: Ed25519.KeyPair, pp: []const u8, body: records.Body) ![]const u8 {
            return std.fmt.allocPrint(gpa, "{s}\n", .{try records.sign(gpa, k, pp, body)});
        }
    }.f;
    const batch = try line(a, kp, params, .{ .refs = .{ .signer = me, .gen = 1, .entries = &.{.{ .name = "refs/tags/mine", .seq = 1, .target = sha }} } });
    const comb = try line(a, kp, params, .{ .comb = .{ .signer = me, .n = 2, .id = @splat(2) } });
    try t.expectEqualStrings(
        "the repository's branches and tags would be in 513 signed records, and a hive holds 512. Folding yours into one isn't enough: the other maintainers fold theirs with git hive compact. Ask them to, then push again",
        try fullHiveMessage(a, theirs.items, try std.mem.concat(a, u8, &.{ comb, batch }), "origin"),
    );
    try t.expectEqualStrings("your node refused the hive update as full. The repository has 511 of the 8192 branches and tags a hive can hold (a deleted one still counts), in 511 of its 512 signed records, and 0 of the 512 pushes", try fullHiveMessage(a, theirs.items[1..], try std.mem.concat(a, u8, &.{ batch, batch }), "origin"));
    try t.expectEqualStrings("this push would make the repository list 513 pushes, and a hive lists 512. Run git hive compact (or Compact pushes in Hive's Settings), then push again", try combsFullMessage(a, 513));
    // full of pushes
    var combs: std.ArrayList(records.Record) = .empty;
    for (0..hive.max_comb_lines) |i| try combs.append(a, .{ .body = .{ .comb = .{ .signer = me, .n = i + 1, .id = @splat(@truncate(i)) } }, .sig = undefined, .line = "" });
    try t.expectEqualStrings(try combsFullMessage(a, 513), try fullHiveMessage(a, combs.items, comb, "origin"));
    // a compaction's comb doesn't add one
    const compacted = try line(a, kp, params, .{ .comb = .{ .signer = me, .n = 513, .id = @splat(3), .covers = &.{.{ .key = me, .n = 512 }} } });
    try t.expect(std.mem.startsWith(u8, try fullHiveMessage(a, combs.items, compacted, "origin"), "your node refused the hive update as full"));
}

test "HV-185: a keeper's push says when the hive nears a limit of its branches and tags" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try std.testing.expect(try refsHint(a, .{}) == null);
    try std.testing.expect(try refsHint(a, .{ .records = ref_records_urgent_at - 1, .entries = refs_urgent_at - 1, .bytes = ref_bytes_urgent_at - 1 }) == null);
    try std.testing.expectEqualStrings("this repository has 7680 of the 8192 branches and tags a hive can hold, and a deleted one still counts: past that, new ones don't fit", (try refsHint(a, .{ .entries = refs_urgent_at })).?);
    try std.testing.expectEqualStrings("this repository's branches and tags take 704 of the 768 KiB a hive holds for them, and a deleted one still counts: past that, new ones don't fit", (try refsHint(a, .{ .bytes = ref_bytes_urgent_at })).?);
    try std.testing.expectEqualStrings("this repository's branches and tags are in 480 of the 512 signed records a hive holds: each maintainer folds theirs into one with git hive compact", (try refsHint(a, .{ .records = ref_records_urgent_at })).?);
    try std.testing.expect(refs_urgent_at < hive.max_ref_entries and ref_bytes_urgent_at < hive.max_ref_bytes and ref_records_urgent_at < hive.max_ref_records);
    try std.testing.expect(refs_compact_at < ref_records_urgent_at);
}

test "HV-116: a bundle header's tips" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const tips = try headerTips(a, "# v3 git bundle\n@object-format=sha256\n-" ++ records.repeat("c", 64) ++ " an earlier commit\n" ++ records.repeat("a", 64) ++ " refs/heads/main\n" ++ records.repeat("b", 64) ++ " refs/tags/v1\n\n");
    try std.testing.expectEqual(@as(usize, 2), tips.len);
    try std.testing.expectEqualStrings(records.repeat("a", 64), tips[0]);
    try std.testing.expectEqualStrings(records.repeat("b", 64), tips[1]);
    try std.testing.expectEqual(@as(usize, 0), (try headerTips(a, "# v2 git bundle\n\n")).len);
    // HV-141: a name instead of an id is no tip: git would resolve it in this repository
    const named = try headerTips(a, "# v2 git bundle\nHEAD x\nrefs/heads/main x\n" ++ records.repeat("A", 40) ++ " refs/heads/up\n" ++ records.repeat("d", 41) ++ " refs/heads/long\n" ++ records.repeat("e", 40) ++ " refs/heads/main\n\n");
    try std.testing.expectEqual(@as(usize, 1), named.len);
    try std.testing.expectEqualStrings(records.repeat("e", 40), named[0]);
}

test "a bundle's prerequisites" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const b = "# v2 git bundle\n-8fcd742f2ef96c4ebc389edbdc3b47fe43abfa60 Plant the hive\n-" ++ records.repeat("ab", 20) ++ "\n563842c21154856dbef8b0b1f08f5c4dbc168695 refs/heads/main\n\nPACK...";
    const got = try prerequisitesOf(a, b);
    try std.testing.expectEqual(@as(usize, 2), got.len);
    try std.testing.expectEqualStrings("8fcd742f2ef96c4ebc389edbdc3b47fe43abfa60", got[0]);
    try std.testing.expectEqualStrings(records.repeat("ab", 20), got[1]);
    try std.testing.expectError(error.InvalidBundle, prerequisitesOf(a, "# v2 git bundle\nno end"));
}

test "HEAD is the meta's default branch" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const owner = records.testKeyPair(1);
    const params = try records.hiveParams(a, owner.public_key.toBytes(), "x");
    const meta = try records.parseLine(a, try records.sign(a, owner, params, .{ .meta = .{ .version = 1, .about = "eyJkZWZhdWx0X2JyYW5jaCI6ImRldiJ9" } })); // {"default_branch":"dev"}
    try std.testing.expectEqualStrings("refs/heads/dev", try defaultBranch(a, &.{meta}));
    try std.testing.expectEqualStrings("refs/heads/main", try defaultBranch(a, &.{}));
}


// ---- push -----------------------------------------------------------------------------

const Update = struct {
    force: bool,
    /// The local side: a ref, an id, or "" to delete.
    src: []const u8,
    dst: []const u8,
    // filled in by push
    new: []const u8 = "",
    err: ?[]const u8 = null,
    /// HV-191 step 4: the guarded branch git asked for, when `dst` is the pusher's candidate slot (hive/next/…) instead
    asked: ?[]const u8 = null,
    /// HV-191 step 4: the pusher approves `new` for `asked` (a push counts as their approval)
    approve: bool = false,

    /// The ref git asked for: what the push answers about.
    fn shown(u: Update) []const u8 {
        return u.asked orelse u.dst;
    }
};

/// "[+]<src>:<dst>"
fn parsePush(gpa: Allocator, spec: []const u8) !Update {
    const force = spec.len > 0 and spec[0] == '+';
    const rest = if (force) spec[1..] else spec;
    const colon = std.mem.indexOfScalar(u8, rest, ':') orelse fatal("git sent a push without a destination: {s}", .{spec});
    return .{ .force = force, .src = try gpa.dupe(u8, rest[0..colon]), .dst = try gpa.dupe(u8, rest[colon + 1 ..]) };
}

/// One batch of `push` lines: `opts` are the options git sent with it (HV-81).
///
/// A dry run (`opts.dry_run`) makes every check a push makes from the hive as
/// it is now (archived or moved, which key would sign, ref names, leases,
/// fast-forwards, atomic) and stores, signs and sends nothing: no comb, no
/// keeper request but `whoami`, no device key file. What it can't know: a
/// keeper question the real push would raise (a force-push), the node or
/// contract refusing at store time, and pushes others make in between.
fn push(ctx: *Ctx, updates: []Update, opts: PushOptions, out: *Io.Writer) !void {
    const gpa = ctx.gpa;
    ctx.recs = null; // read the hive as it is now
    var recs = try hiveRecords(ctx);
    var refs = try hive.effectiveRefs(gpa, recs);
    try warnMoved(ctx, recs);
    if ((try aboutOf(gpa, recs)).archived) {
        warn("this hive is archived: it's read-only. Its owner can unarchive it in the hive's Settings.", .{});
        for (updates) |u| try out.print("error {s} the hive is archived (read-only)\n", .{u.dst});
        return;
    }
    const signer = try chooseSigner(ctx, recs, opts.dry_run) orelse {
        for (updates) |u| try out.print("error {s} neither your Hive key nor this machine's device key is a maintainer of this hive\n", .{u.dst});
        return;
    };
    // HV-197: an unmoved hive is moved first (no key needed), then pushed to as any other
    if (ctx.older_hive != null) {
        if (opts.dry_run) {
            for (updates) |u| try out.print("error {s} the hive is in an earlier release's contract: a push moves it to this version first (a dry run doesn't)\n", .{u.dst});
            return;
        }
        if (!try moveOlderHive(ctx)) {
            for (updates) |u| try out.print("error {s} the hive is in an earlier release's contract and couldn't be moved: open it in Hive's page and choose Move it\n", .{u.dst});
            return;
        }
        recs = try hiveRecords(ctx);
        refs = try hive.effectiveRefs(gpa, recs);
    }
    const me = signer.me;
    const zeros = if (std.mem.eql(u8, try objectFormat(ctx, refs), "sha256")) records.repeat("0", 64) else records.repeat("0", 40);
    // HV-191 step 4: a push to a branch the merge policy guards is a candidate, in the pusher's slot of hive/next/<branch>
    const guarded = guard.read(ctx, recs, .push) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => fatal("couldn't read the repository's merge policy ({t}), so nothing was pushed", .{err}),
    };

    // what each ref becomes, and whether that's allowed
    for (updates) |*u| {
        if (!records.validRefName(u.dst)) {
            u.err = "Hive keeps only refs/heads/* and refs/tags/* named with letters, digits, . _ - and /, no part starting with . or -";
            continue;
        }
        if (opts.lease_unreadable) {
            u.err = "the helper couldn't read a --force-with-lease value git sent: nothing pushed";
            continue;
        }
        if (guarded) |g| {
            // HV-199: where the guarded branches are isn't known now: nothing pushed to a branch
            if (g.defaultUnread() and std.mem.startsWith(u8, u.dst, "refs/heads/")) {
                u.err = "Hive couldn't read the owner's seal contract, so where the merge policy has the branches isn't known: nothing pushed, try again in a minute";
                continue;
            }
            if (g.guarded(u.dst)) |b| {
                if (b.unknown == .unread) {
                    u.err = "Hive couldn't read a seal contract it needs, so where the merge policy has this branch isn't known: nothing pushed, try again in a minute";
                    continue;
                }
                // a branch keepers sealed and nobody checkpointed: a candidate, as any push
                if (b.start != null or b.unknown == .no_checkpoint) {
                    try candidate(ctx, refs, u, b.*, opts);
                    continue;
                }
            }
        }
        // git checked the lease against `list for-push`; the hive may have moved since.
        // A lease that holds is the force: git sends the ref without "+" (remote.c
        // set_ref_status_for_push keeps force_ref_update to itself; transport-helper.c
        // adds "+" only for a +refspec or --force)
        if (leaseFor(opts.leases.items, u.dst)) |l| {
            if (!leaseHolds(l.expect, tipOf(refs, u.dst))) {
                u.err = "stale info";
                continue;
            }
            u.force = true;
        }
        if (u.src.len == 0) {
            u.new = zeros;
            continue;
        }
        // a branch names a commit; a tag its tag object when it's annotated (HV-17: the Tags view shows its message)
        const rev = if (std.mem.startsWith(u8, u.dst, "refs/tags/")) u.src else try std.fmt.allocPrint(gpa, "{s}^{{commit}}", .{u.src});
        u.new = std.mem.trim(u8, try gitOut(ctx, &.{ "rev-parse", "--verify", rev }), "\n");
        const old = for (refs) |r| {
            if (std.mem.eql(u8, r.name, u.dst)) break r.target;
        } else null;
        if (old) |o| {
            if (std.mem.eql(u8, o, u.new)) {
                u.err = ""; // nothing to do: ok
                continue;
            }
            if (!u.force and !(try gitOk(ctx, &.{ "merge-base", "--is-ancestor", o, u.new }))) u.err = "non-fast-forward";
        }
    }
    // HV-185: the push's refs are one batch, within a hive's limits of refs (a deleted
    // one included): counted before anything is stored (a dry run says so too)
    switch (try planRefs(gpa, recs, me, try movesOf(gpa, updates, null))) {
        .ok => {},
        .full => |f| {
            warn("{s}", .{try refsFullMessage(gpa, f.err, f.room, ctx.remote)});
            for (updates) |*u| if (u.err == null) {
                u.err = refs_full_error;
            };
        },
    }
    if (opts.atomic) _ = failAtomic(updates);
    if (opts.dry_run or allRefused(updates)) {
        for (updates) |u| try reply(out, u.shown(), u.err orelse "");
        return;
    }

    // the objects: everything the pushed commits reach that the hive's refs don't
    var tips: std.ArrayList([]const u8) = .empty;
    for (updates) |u| if (u.err == null and u.src.len > 0) try tips.append(gpa, u.new);
    var have: std.ArrayList([]const u8) = .empty;
    for (refs) |r| if (try missingObjects(ctx, &.{r.target}) == 0) try have.append(gpa, r.target);

    var lines: std.ArrayList(u8) = .empty;
    var combs: std.ArrayList([32]u8) = .empty;
    // the pack is a file in $GIT_DIR/hive/<remote>, read a chunk at a time (HV-49, HV-112)
    var scratch: Scratch = .init(ctx);
    defer scratch.deinit();
    if (tips.items.len > 0 and try newObjects(ctx, tips.items, have.items) > 0) {
        // HV-185: a new push wouldn't fit in the list: said before it's stored
        if (combCount(recs) >= hive.max_comb_lines) {
            warn("{s}", .{try combsFullMessage(gpa, combCount(recs) + 1)});
            for (updates) |*u| if (u.err == null) {
                u.err = combs_full_error;
            };
            for (updates) |u| try reply(out, u.shown(), u.err orelse "");
            return;
        }
        const pk = try packPush(ctx, tips.items, have.items, try bundleRefs(gpa, updates));
        defer Io.Dir.cwd().deleteFile(ctx.io, pk.pack_path) catch {};
        const id = try storePush(ctx, &scratch, pk);
        try combs.append(gpa, id);
        try lines.print(gpa, "{s}\n", .{try signer.sign(ctx, .{ .comb = .{ .signer = me, .n = nextN(recs, me), .id = id } }, null)});
    }

    // a quick-browse snapshot of each pushed branch (HV-09, HV-31), unless its commit has
    // one: the page then opens it from one small fetch. A push works without one.
    var snaps: std.ArrayList(SnapOf) = .empty;
    const tags = try snapshotTags(ctx, updates, refs);
    for (updates) |u| if (u.err == null and u.src.len > 0 and std.mem.startsWith(u8, u.dst, "refs/heads/") and !hasSnap(recs, u.new) and
        for (snaps.items) |x| {
            if (std.mem.eql(u8, x.target, u.new)) break false;
        } else true)
    {
        progress("hive: storing a snapshot of {s}…", .{u.dst["refs/heads/".len..]});
        const id = storeSnapshot(scratch.fresh(), u.dst, u.new, tags) catch |err| {
            warn("no quick-browse snapshot of {s} ({t}): the page reads it from the pushes", .{ u.dst, err });
            continue;
        };
        try snaps.append(gpa, .{ .target = u.new, .id = id });
    };

    // storing took a while: a leased ref is checked again against the hive as
    // it is right before it's signed, and the refs are signed from that read
    // (HV-81). A ref pushed without a lease and without force isn't moved past
    // a push it didn't see either.
    if (opts.leases.items.len > 0) {
        ctx.recs = null;
        recs = try hiveRecords(ctx);
        refs = try hive.effectiveRefs(gpa, recs);
        var refused = false;
        for (updates) |*u| if (u.err == null) {
            const now = tipOf(refs, u.dst);
            if (leaseFor(opts.leases.items, u.dst)) |l| {
                if (!leaseHolds(l.expect, now)) {
                    u.err = "stale info";
                    refused = true;
                }
            } else if (!u.force and u.src.len > 0) if (now) |t| if (!std.mem.eql(u8, t, u.new) and !(try gitOk(ctx, &.{ "merge-base", "--is-ancestor", t, u.new }))) {
                u.err = "non-fast-forward";
                refused = true;
            };
        };
        if (refused and opts.atomic) _ = failAtomic(updates);
        // the pushes stored are left unlisted: nothing points at them
        if (refused and allRefused(updates)) {
            for (updates) |u| try reply(out, u.shown(), u.err orelse "");
            return;
        }
    }

    // HV-185: one batch for the refs, signed from the hive as read last
    if (!try signMoves(ctx, signer, recs, refs, updates, null, &lines)) {
        for (updates) |u| try reply(out, u.shown(), u.err orelse "");
        return;
    }
    for (snaps.items) |sp| try lines.print(gpa, "{s}\n", .{try signer.sign(ctx, .{ .snap = .{ .signer = me, .target = sp.target, .id = sp.id } }, null)});
    if (lines.items.len == 0) {
        for (updates) |u| try reply(out, u.shown(), u.err orelse "");
        return;
    }

    // n and seq come from the records read; another push with this key at the
    // same time (the page, another clone) can take the same ones and win the
    // tie (HV-14): what was lost is signed again from the hive as it is now
    const race = std.fmt.parseInt(usize, ctx.env.get("HIVE_TEST_RACE") orelse "0", 10) catch 0; // tests only
    var attempt: usize = 0;
    while (true) : (attempt += 1) {
        // (with the device key only: a rival signed by the keeper would be a branch move it asks about)
        if (attempt < race and signer.keeper == null) try ctx.updateHive(try rivalRefs(gpa, signer.kp, ctx.params, lines.items));
        if (attempt == 0) progress("hive: updating the hive…", .{}) else progress("hive: another push came in at the same time: signed the branches again", .{});
        try ctx.updateHive(lines.items);
        ctx.recs = null;
        const now = try hiveRecords(ctx);
        const lost = try lostRecords(gpa, now, me, combs.items, updates);
        if (lost.combs.len == 0 and lost.refs.len == 0) break;
        if (!isKeeper(gpa, now, ctx.owner, me)) {
            for (updates) |u| if (u.err == null) try out.print("error {s} the hive didn't keep the push: is {s} still a maintainer?\n", .{ u.shown(), if (signer.keeper != null) "your Hive key" else "this machine's device key" });
            for (updates) |u| if (u.err) |e| try reply(out, u.shown(), e);
            return;
        }
        if (attempt >= 2) {
            for (lost.refs) |i| {
                const name = updates[i].shown();
                const short = if (std.mem.startsWith(u8, name, "refs/heads/")) name["refs/heads/".len..] else name;
                updates[i].err = try std.fmt.allocPrint(gpa, "someone else is pushing to {s} with your key right now: wait for it to finish, then push again", .{short});
            }
            if (lost.combs.len > 0) for (updates) |*u| if (u.err == null) {
                u.err = "someone else is pushing to this hive with your key right now: wait for it to finish, then push again";
            };
            break;
        }
        lines.clearRetainingCapacity();
        var m = nextN(now, me);
        for (lost.combs) |id| {
            try lines.print(gpa, "{s}\n", .{try signer.sign(ctx, .{ .comb = .{ .signer = me, .n = m, .id = id } }, null)});
            m += 1;
        }
        const now_refs = try hive.effectiveRefs(gpa, now);
        var again: usize = lost.combs.len;
        for (lost.refs) |i| {
            const u = updates[i];
            // a leased ref isn't signed again over the push that won (HV-81): with
            // --atomic the others may be kept already, and nothing rolls them back
            if (leaseFor(opts.leases.items, u.dst)) |l| if (!leaseHolds(l.expect, tipOf(now_refs, u.dst))) {
                updates[i].err = "stale info";
                continue;
            };
            again += 1;
        }
        // the lost refs that are still to move, in one batch again
        if (again > lost.combs.len and !try signMoves(ctx, signer, now, now_refs, updates, lost.refs, &lines)) break;
        if (again == 0) break; // only leased refs were lost, and they're refused: a snapshot alone moves nothing
        for (snaps.items) |sp| if (!hasSnap(now, sp.target))
            try lines.print(gpa, "{s}\n", .{try signer.sign(ctx, .{ .snap = .{ .signer = me, .target = sp.target, .id = sp.id } }, null)});
    }
    if (!allRefused(updates)) if (ctx.recs) |now| if (isKeeper(gpa, now, ctx.owner, me)) {
        const count = combCount(now);
        // (how big the repository is matters from the first hint on: one more git call only then)
        if (try compactionHint(gpa, count, count >= compact_hint_at and try repositoryBytes(ctx) > max_bundle)) |hint| warn("{s}", .{hint});
        if (try refsHint(gpa, try hive.refRoom(gpa, now))) |hint| warn("{s}", .{hint});
    };
    // HV-191 step 4: each candidate's approval, what it still needs, and what met the policy sealed
    if (!allRefused(updates)) {
        var pushed: std.ArrayList(guard.Pushed) = .empty;
        var touched_default = false;
        const default_ref = try defaultBranch(gpa, recs);
        for (updates) |u| {
            if (u.err != null and u.err.?.len > 0) continue;
            if (u.asked) |asked| {
                if (u.approve) try pushed.append(gpa, .{ .ref = asked, .commit = u.new });
            } else if (u.err == null and std.mem.eql(u8, u.dst, default_ref)) touched_default = true;
        }
        guard.afterPush(ctx, signer, pushed.items, touched_default, guarded != null);
    }
    for (updates) |u| try reply(out, u.shown(), u.err orelse "");
}

/// HV-191 step 4: an update of guarded branch `b`, made the pusher's candidate: its slot of
/// `hive/next/<branch>`. Checked against the accepted tip (as git checked it against `list
/// for-push`); a force-push is a rewrite, which the policy's strictest rule judges. The keeper's
/// own check (HV-13) is against the slot's target in the hive: a candidate that doesn't build on
/// another maintainer's is a force-push of `hive/next/<branch>` to it, which the keeper asks about.
fn candidate(ctx: *Ctx, refs: []const hive.Effective, u: *Update, b: guard.accepted.Branch, opts: PushOptions) !void {
    const gpa = ctx.gpa;
    if (u.src.len == 0) {
        u.err = "only the repository's owner deletes a branch its merge policy guards: Delete… under Guarded branches, in the repository's Settings in Hive's page (the owner's override)";
        return;
    }
    const tip = b.accepted;
    if (leaseFor(opts.leases.items, u.dst)) |l| {
        if (!leaseHolds(l.expect, tip)) {
            u.err = "stale info";
            return;
        }
        u.force = true;
    }
    u.new = std.mem.trim(u8, try gitOut(ctx, &.{ "rev-parse", "--verify", try std.fmt.allocPrint(gpa, "{s}^{{commit}}", .{u.src}) }), "\n");
    if (tip) |t| {
        if (std.mem.eql(u8, t, u.new)) {
            u.err = ""; // the branch is there already
            return;
        }
        if (!u.force and !(try gitOk(ctx, &.{ "merge-base", "--is-ancestor", t, u.new }))) {
            u.err = "non-fast-forward";
            return;
        }
    }
    u.asked = u.dst;
    u.dst = try std.fmt.allocPrint(gpa, "{s}{s}", .{ guard.accepted.next_prefix, b.name });
    u.approve = true;
    u.force = false;
    if (tipOf(refs, u.dst)) |next| {
        if (std.mem.eql(u8, next, u.new)) {
            u.err = ""; // a candidate already: the push approves it
            return;
        }
        if (!(try gitOk(ctx, &.{ "merge-base", "--is-ancestor", next, u.new }))) u.force = true;
    }
}

/// A push batch: refs/for/* (HV-91) go to `pushFor`, one at a time, the rest to `push`.
fn pushAll(ctx: *Ctx, updates: []Update, opts: PushOptions, out: *Io.Writer) !void {
    const gpa = ctx.gpa;
    var refs: std.ArrayList(Update) = .empty;
    var fors: std.ArrayList(Update) = .empty;
    for (updates) |u| try (if (std.mem.startsWith(u8, u.dst, for_prefix)) &fors else &refs).append(gpa, u);
    if (opts.atomic and fors.items.len > 0 and (refs.items.len > 0 or fors.items.len > 1)) {
        for (updates) |u| try reply(out, u.dst, "a refs/for push goes alone: --atomic can't take it back if the branches aren't kept");
        return;
    }
    if (refs.items.len > 0) {
        if (opts.push_options.items.len > 0) {
            // git died on any -o before HV-91; they only mean something to a pull request
            for (refs.items) |u| try reply(out, u.dst, "push options (-o) go with refs/for/<branch> only");
        } else try push(ctx, refs.items, opts, out);
    }
    for (fors.items) |*u| try reply(out, u.dst, (try pushFor(ctx, u, opts)) orelse "");
}

const for_prefix = "refs/for/";

/// HV-101: an imported pull request's opening post, from the file `git hive
/// import` names in HIVE_IMPORT_PULL: `{"time": <unix>, "text": <the post's
/// text JSON, as posting.zig writes it>}`.
const ImportedPull = struct { title: []const u8, body: []const u8, time: u64, tags: []const u16, imported: ?views.Imported };

fn importedPull(gpa: Allocator, io: Io, path: []const u8) !ImportedPull {
    const text = try Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(1 << 20));
    const v = try std.json.parseFromSliceLeaky(std.json.Value, gpa, text, .{});
    if (v != .object) return error.BadImport;
    const time = v.object.get("time") orelse return error.BadImport;
    const t = v.object.get("text") orelse return error.BadImport;
    if (time != .integer or time.integer < 0 or t != .object) return error.BadImport;
    const o = t.object;
    const title = if (o.get("title")) |x| (if (x == .string) x.string else "") else "";
    if (std.mem.trim(u8, title, " \t\r\n").len == 0) return error.BadImport;
    var tags: std.ArrayList(u16) = .empty;
    if (o.get("labels")) |ls| if (ls == .array) for (ls.array.items) |x| if (x == .integer and x.integer >= 1 and x.integer <= 9999) try tags.append(gpa, @intCast(x.integer));
    return .{
        .title = title,
        .body = if (o.get("body")) |x| (if (x == .string) x.string else "") else "",
        .time = @intCast(time.integer),
        .tags = tags.items,
        .imported = if (o.get("imported")) |x| (if (x == .object) views.importedFrom(x.object) else null) else null,
    };
}

/// What a refs/for push takes from `-o`: AGit's names.
const ForOptions = struct { title: ?[]const u8 = null, description: ?[]const u8 = null, topic: ?[]const u8 = null };

/// The push options, or why not.
fn forOptions(list_: []const []const u8) union(enum) { ok: ForOptions, bad: []const u8 } {
    var o: ForOptions = .{};
    for (list_) |x| {
        const eq = std.mem.indexOfScalar(u8, x, '=') orelse return .{ .bad = "push options are title=…, description=… and topic=…" };
        const name = x[0..eq];
        const value = x[eq + 1 ..];
        if (std.mem.eql(u8, name, "title")) o.title = value else if (std.mem.eql(u8, name, "description")) o.description = value else if (std.mem.eql(u8, name, "topic")) o.topic = value else return .{ .bad = "push options are title=…, description=… and topic=…" };
    }
    return .{ .ok = o };
}

/// A refs/for name's branch and topic: the longest of the hive's branches
/// it starts with (branch names have slashes too), then the rest.
pub fn forTarget(refs: []const hive.Effective, rest: []const u8) ?struct { into: []const u8, topic: []const u8 } {
    var best: ?[]const u8 = null;
    for (refs) |r| {
        if (!std.mem.startsWith(u8, r.name, "refs/heads/")) continue;
        const b = r.name["refs/heads/".len..];
        if (!std.mem.startsWith(u8, rest, b)) continue;
        if (rest.len != b.len and rest[b.len] != '/') continue;
        if (best == null or r.name.len > best.?.len) best = r.name;
    }
    const into = best orelse return null;
    const b = into["refs/heads/".len..];
    return .{ .into = into, .topic = if (rest.len > b.len) rest[b.len + 1 ..] else "" };
}

/// A topic as a pull request's `from` keeps it (web/buzz.js pushedFrom).
pub fn validTopic(gpa: Allocator, topic: []const u8) !bool {
    if (topic.len == 0) return true;
    return topic.len <= 64 and records.validRefName(try std.fmt.allocPrint(gpa, "refs/heads/{s}", .{topic}));
}

/// The pull request's description when `-o description=` gives none: its commits.
pub fn pushedBody(gpa: Allocator, description: ?[]const u8, commits: []const []const u8, more: usize, into: []const u8, topic: []const u8, version: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    if (description) |d| {
        try out.appendSlice(gpa, d);
    } else {
        for (commits) |c| try out.print(gpa, "- {s}\n", .{c});
        if (more > 0) try out.print(gpa, "- and {d} more\n", .{more});
    }
    const short = into["refs/heads/".len..];
    // what older pages show of it: they can't read where it comes from
    try out.print(gpa, "\n---\n_Pushed with `git push <remote> HEAD:refs/for/{s}{s}{s}`. Hive {s} or later shows its commits and merges it._\n", .{ short, if (topic.len > 0) "/" else "", topic, version });
    return out.items;
}

/// HV-91: `git push <hive remote> HEAD:refs/for/<branch>[/<topic>]`, by anyone
/// paired with their Hive key: the commits the hive doesn't have, stored as
/// pushes (combs) that nothing lists, and a pull request naming them
/// (`from: { combs, tip, topic }`), posted as the user through mcp.zig. A
/// keeper's merge in the page lists them. Pushing again to the same branch
/// and topic updates the user's newest open one made this way: its opening
/// post is edited with the new pushes and tip, and a comment says so.
/// Nothing is subscribed (HV-107). Why it's refused, or null.
fn pushFor(ctx: *Ctx, u: *Update, opts: PushOptions) !?[]const u8 {
    const gpa = ctx.gpa;
    if (u.src.len == 0) return "a pull request isn't deleted by a push: close it in Hive's page";
    const fo = switch (forOptions(opts.push_options.items)) {
        .ok => |o| o,
        .bad => |why| return why,
    };
    // HV-101: `git hive import` brings an open pull request's branch this way, its opening post as the forge has it
    const imported_path = ctx.env.get("HIVE_IMPORT_PULL");
    const imported: ?ImportedPull = if (imported_path) |path| importedPull(gpa, ctx.io, path) catch return "git hive import's file for this pull request doesn't read" else null;
    ctx.recs = null;
    var recs = try hiveRecords(ctx);
    var refs = try hive.effectiveRefs(gpa, recs);
    try warnMoved(ctx, recs);
    if ((try aboutOf(gpa, recs)).archived) return "the hive is archived (read-only)";
    // HV-197: an unmoved hive is moved first (no key needed)
    if (ctx.older_hive != null) {
        if (opts.dry_run) return "the hive is in an earlier release's contract: a push moves it to this version first (a dry run doesn't)";
        if (!try moveOlderHive(ctx)) return "the hive is in an earlier release's contract and couldn't be moved: open it in Hive's page and choose Move it";
        recs = try hiveRecords(ctx);
        refs = try hive.effectiveRefs(gpa, recs);
    }
    const rest = u.dst[for_prefix.len..];
    const target = forTarget(refs, rest) orelse return try std.fmt.allocPrint(gpa, "the hive has no branch {s} to bring it into (refs/for/<branch>[/<topic>])", .{rest});
    const topic = if (target.topic.len > 0) target.topic else fo.topic orelse "";
    if (!try validTopic(gpa, topic)) return "a topic is up to 64 of letters, digits, . _ - and /, no part starting with . or -";
    const short = target.into["refs/heads/".len..];
    u.new = std.mem.trim(u8, try gitOut(ctx, &.{ "rev-parse", "--verify", try std.fmt.allocPrint(gpa, "{s}^{{commit}}", .{u.src}) }), "\n");
    if (tipOf(refs, target.into)) |t| {
        if (std.mem.eql(u8, t, u.new)) return try std.fmt.allocPrint(gpa, "{s} already points at it: nothing to bring", .{short});
        if (try gitOk(ctx, &.{ "merge-base", "--is-ancestor", u.new, t })) return try std.fmt.allocPrint(gpa, "{s} already has it: nothing to bring", .{short});
    }
    const where: views.Where = .{ .owner = ctx.owner, .name = ctx.name };
    // paired, allowed to post: asked before anything is stored
    if (ctx.source == .node) if (try mcp.pushedReady(gpa, ctx.io, ctx.env, where)) |why| {
        warn("{s}", .{why});
        return "can't open a pull request as you: see above";
    };

    // what it brings: the commits since the branch (when this clone has its tip), else since what the hive has
    var have: std.ArrayList([]const u8) = .empty;
    for (refs) |r| if (try missingObjects(ctx, &.{r.target}) == 0) try have.append(gpa, r.target);
    var since: std.ArrayList([]const u8) = .empty;
    try since.appendSlice(gpa, &.{ "log", "--format=%h %s", u.new });
    if (tipOf(refs, target.into)) |t| if (try missingObjects(ctx, &.{t}) == 0) try since.append(gpa, try std.fmt.allocPrint(gpa, "^{s}", .{t}));
    if (since.items.len == 3) for (have.items) |h| try since.append(gpa, try std.fmt.allocPrint(gpa, "^{s}", .{h}));
    var subjects: std.ArrayList([]const u8) = .empty;
    var lines_ = std.mem.tokenizeScalar(u8, try gitOut(ctx, since.items), '\n');
    while (lines_.next()) |l| try subjects.append(gpa, l);
    if (opts.dry_run) {
        progress("hive: would open or update a pull request into {s} with {d} commit{s} (dry run)", .{ short, subjects.items.len, if (subjects.items.len == 1) "" else "s" });
        return null;
    }

    var combs: std.ArrayList([]const u8) = .empty;
    var scratch: Scratch = .init(ctx);
    defer scratch.deinit();
    const tips: []const []const u8 = &.{u.new};
    if (try newObjects(ctx, tips, have.items) > 0) {
        // one push whatever its size (HV-112): a pull request holds up to views.max_pushed_combs of them
        const pk = try packPush(ctx, tips, have.items, try bundleRefs(gpa, u[0..1]));
        defer Io.Dir.cwd().deleteFile(ctx.io, pk.pack_path) catch {};
        const id = try storePush(ctx, &scratch, pk);
        try combs.append(gpa, try gpa.dupe(u8, &std.fmt.bytesToHex(id, .lower)));
    }

    const shown = subjects.items[0..@min(subjects.items.len, 20)];
    const title = if (imported) |im| im.title else fo.title orelse blk: {
        const s = std.mem.trim(u8, try gitOut(ctx, &.{ "log", "-1", "--format=%s", u.new }), " \n");
        break :blk if (s.len > 0) s[0..@min(s.len, 200)] else "Changes";
    };
    if (std.mem.trim(u8, title, " \t\r\n").len == 0) return "-o title= is empty";
    progress("hive: posting the pull request as you…", .{});
    const result = try mcp.postPushed(gpa, ctx.io, ctx.env, .{
        .where = where,
        .into = target.into,
        .topic = topic,
        .combs = combs.items,
        .tip = u.new,
        .title = title,
        .body = if (imported) |im| im.body else try pushedBody(gpa, fo.description, shown, subjects.items.len - shown.len, target.into, topic, update.own_version),
        .commits = subjects.items.len,
        .time = if (imported) |im| im.time else null,
        .tags = if (imported) |im| im.tags else &.{},
        .imported = if (imported) |im| im.imported else null,
    });
    // HV-101: the thread's id, for git hive import's journal
    if (imported_path) |path| switch (result) {
        .opened, .updated, .unchanged => |p| Io.Dir.cwd().writeFile(ctx.io, .{ .sub_path = try std.fmt.allocPrint(gpa, "{s}.id", .{path}), .data = &std.fmt.bytesToHex(p.id, .lower) }) catch |err| warn("couldn't write {s}.id ({t})", .{ path, err }),
        .failed => {},
    };
    const idHex = struct {
        fn f(id: views.Id) [7]u8 {
            return std.fmt.bytesToHex(id, .lower)[0..7].*;
        }
    }.f;
    switch (result) {
        .failed => |why| {
            warn("{s}", .{why});
            return "the push is stored, but no pull request names it: see above";
        },
        .opened => |p| {
            progress("hive: opened pull request #{s} “{s}” into {s}:", .{ &idHex(p.id), p.title, short });
            progress("hive:   {s}", .{p.link});
            if (!p.listed) warn("the repository's list didn't keep its entry yet: opening the pull request in Hive's page puts it there again", .{});
        },
        .updated => |p| {
            progress("hive: updated pull request #{s} “{s}”: {s} → {s}", .{ &idHex(p.id), p.title, p.old_tip[0..@min(7, p.old_tip.len)], u.new[0..7] });
            progress("hive:   {s}", .{p.link});
        },
        .unchanged => |p| {
            progress("hive: pull request #{s} “{s}” already brings {s}", .{ &idHex(p.id), p.title, u.new[0..7] });
            progress("hive:   {s}", .{p.link});
        },
    }
    return null;
}

/// HV-86: from this many listed pushes a keeper's `git push` suggests
/// compacting (each push is one more fetch for a clone, one more chance of a
/// miss), and from `compact_urgent_at` it says the hive is nearly full
/// (`hive.max_comb_lines`). The page's notice uses the same numbers
/// (web/app.js COMPACT_HINT_AT). HV-107 lowered the hint from 100: each push
/// is also one more contract the network has to keep.
const compact_hint_at = 30;
/// HV-116: a repository bigger than one push holds (`max_bundle`) is
/// compacted with `git hive compact` only, which stores again at least
/// everything since its big push: asked for less often.
const compact_hint_big_at = 100;
const compact_urgent_at = 450;

pub fn combCount(recs: []const records.Record) usize {
    var n: usize = 0;
    for (recs) |r| n += @intFromBool(r.body == .comb);
    return n;
}

/// The line a keeper's push ends with when the hive lists many pushes, or
/// null. `big`: the repository is over `max_bundle`, so Hive's page can't
/// compact it and only the command is named.
fn compactionHint(gpa: Allocator, combs: usize, big: bool) !?[]const u8 {
    const page = if (big) "" else " (or Compact pushes in Hive's Settings)";
    // HV-197: it uploads first, then asks: be at your browser for the question
    const asks = " It asks for a confirmation in your browser, after the upload: be there for it";
    if (combs >= compact_urgent_at)
        return try std.fmt.allocPrint(gpa, "this repository has {d} of the {d} pushes a hive can list: run git hive compact soon{s}, or new pushes stop fitting.{s}.", .{ combs, hive.max_comb_lines, page, asks });
    if (combs >= if (big) @as(usize, compact_hint_big_at) else compact_hint_at)
        return try std.fmt.allocPrint(gpa, "this repository has {d} pushes: git hive compact makes one push of them{s}, and clones get faster.{s}.", .{ combs, page, asks });
    return null;
}

// ---- refs: one batch a push (HV-185) ------------------------------------------------
//
// A push signs its refs as one `refs` batch (records.zig): one signature
// however many branches and tags it moves, each entry a (name, seq, target)
// of its signer's slot, with the batch's `gen` one above the signer's
// highest (a `ref` line counts 0). The hive keeps a ref record while it holds
// a slot's winner, at most `hive.max_ref_records` of them, `max_ref_entries`
// entries in all (losers in a kept batch and deletions count) in
// `max_ref_bytes` (hive.zig). When a push's batch would pass a limit, or
// would leave the hive with `refs_compact_at` records or more and folding
// frees at least `compact_refs_min`, it signs a compaction instead: one batch
// of every slot of the signer's (its winner, seq kept: hive.zig breaks the
// tie by gen), the push's moves in it. The signer's other ref records then
// hold no winner and drop out. The keeper asks nothing for the slots that
// stay as they are (keeper.zig, "batches of refs"); `git hive compact` does
// the same for the signer's refs alone.

/// A ref a push moves: its name and new target (all zeros deletes it).
pub const RefMove = struct { name: []const u8, target: []const u8 };

/// From this many ref records a push folds its signer's into one, when that
/// frees at least `compact_refs_min` of them.
const refs_compact_at = 448;
const compact_refs_min = 16;

/// What a push signs for its refs: `body`, a batch or (`compacted`) a
/// compaction of the signer's refs that replaces `replaced` of their records;
/// `room`, the hive's refs once it's kept.
pub const RefPlan = struct { body: records.Refs, compacted: bool = false, replaced: usize = 0, room: hive.RefRoom };

pub const Planned = union(enum) {
    ok: RefPlan,
    /// over a limit even folded: which, and the refs then
    full: struct { err: hive.Full, room: hive.RefRoom },
};

/// The highest gen of `me`'s ref records (a `ref` line's is 0).
fn highestGen(recs: []const records.Record, me: records.Key) u64 {
    var g: u64 = 0;
    for (recs) |r| if (r.body == .refs and std.mem.eql(u8, &r.body.refs.signer, &me)) {
        g = @max(g, r.body.refs.gen);
    };
    return g;
}

/// `me`'s ref records (a normalized state's: every one is kept).
pub fn refRecordsOf(recs: []const records.Record, me: records.Key) usize {
    var n: usize = 0;
    for (recs) |r| switch (r.body) {
        .ref => |x| n += @intFromBool(std.mem.eql(u8, &x.signer, &me)),
        .refs => |x| n += @intFromBool(std.mem.eql(u8, &x.signer, &me)),
        else => {},
    };
    return n;
}

/// The winning entry of `me`'s slot for `name`: the highest seq, then gen,
/// then the smaller line (hive.zig rule 3); null if `me` has none.
fn myWinner(recs: []const records.Record, me: records.Key, name: []const u8) ?records.Entry {
    var best: ?records.Entry = null;
    var best_gen: u64 = 0;
    var best_line: []const u8 = "";
    for (recs) |r| {
        const one: records.Entry, const gen: u64 = switch (r.body) {
            .ref => |x| if (std.mem.eql(u8, &x.signer, &me) and std.mem.eql(u8, x.name, name)) .{ .{ .name = x.name, .seq = x.seq, .target = x.target }, 0 } else continue,
            .refs => |x| blk: {
                if (!std.mem.eql(u8, &x.signer, &me)) continue;
                const e = findEntry(x.entries, name) orelse continue;
                break :blk .{ e, x.gen };
            },
            else => continue,
        };
        const better = best == null or one.seq > best.?.seq or (one.seq == best.?.seq and (gen > best_gen or (gen == best_gen and std.mem.order(u8, r.line, best_line) == .lt)));
        if (better) {
            best = one;
            best_gen = gen;
            best_line = r.line;
        }
    }
    return best;
}

/// A batch's entry for `name` (entries are sorted by name).
fn findEntry(entries: []const records.Entry, name: []const u8) ?records.Entry {
    var lo: usize = 0;
    var hi: usize = entries.len;
    while (lo < hi) {
        const mid = (lo + hi) / 2;
        switch (std.mem.order(u8, entries[mid].name, name)) {
            .eq => return entries[mid],
            .lt => lo = mid + 1,
            .gt => hi = mid,
        }
    }
    return null;
}

/// Every slot of `me`'s, its winning entry, sorted by name.
fn myWinners(gpa: Allocator, recs: []const records.Record, me: records.Key) ![]records.Entry {
    const cands = try hive.refCandidates(gpa, recs); // by name, then signer, each slot's winner first
    var out: std.ArrayList(records.Entry) = .empty;
    for (cands, 0..) |x, i| {
        if (!std.mem.eql(u8, &x.signer, &me)) continue;
        if (i > 0 and std.mem.eql(u8, &cands[i - 1].signer, &me) and std.mem.eql(u8, cands[i - 1].name, x.name)) continue; // a loser
        try out.append(gpa, .{ .name = x.name, .seq = x.seq, .target = x.target });
    }
    return out.items;
}

fn lessEntry(_: void, a: records.Entry, b: records.Entry) bool {
    return std.mem.order(u8, a.name, b.name) == .lt;
}

/// `recs` and the record `body` would be (its signature left zero: the
/// limits count bytes, not who signed).
fn withBody(gpa: Allocator, recs: []const records.Record, body: records.Body) ![]const records.Record {
    const line = try std.fmt.allocPrint(gpa, "{s} {s}", .{ try records.formatBody(gpa, body), records.repeat("0", records.sig_hex_len) });
    return std.mem.concat(gpa, records.Record, &.{ recs, &.{.{ .body = body, .sig = @splat(0), .line = line }} });
}

/// What `me` signs for `moves` (distinct names) in the hive `recs` (normalized):
/// one batch, or a compaction of `me`'s refs with the moves in it (see above).
pub fn planRefs(gpa: Allocator, recs: []const records.Record, me: records.Key, moves: []const RefMove) !Planned {
    const gen = highestGen(recs, me) + 1;
    const entries = try gpa.alloc(records.Entry, moves.len);
    for (moves, entries) |m, *e| e.* = .{ .name = m.name, .seq = nextSeq(recs, m.name), .target = m.target };
    std.mem.sort(records.Entry, entries, {}, lessEntry);
    const batch: records.Refs = .{ .signer = me, .gen = gen, .entries = entries };
    const room = try hive.refRoom(gpa, try withBody(gpa, recs, .{ .refs = batch }));
    const mine = refRecordsOf(recs, me);
    const fits = room.over() == null;
    const near = room.records >= refs_compact_at and mine + 1 >= compact_refs_min;
    if (fits and !near) return .{ .ok = .{ .body = batch, .room = room } };
    if (mine > 0) if (try compactionOf(gpa, recs, me, entries)) |c| {
        const c_room = try hive.refRoom(gpa, try withBody(gpa, recs, .{ .refs = c }));
        if (c_room.over() == null) return .{ .ok = .{ .body = c, .compacted = true, .replaced = mine, .room = c_room } };
        if (!fits) return .{ .full = .{ .err = c_room.over().?, .room = c_room } };
    };
    if (fits) return .{ .ok = .{ .body = batch, .room = room } };
    return .{ .full = .{ .err = room.over().?, .room = room } };
}

/// One batch of every slot of `me`'s (its winner), with `moves` (entries,
/// sorted) in place of theirs, one gen above `me`'s highest; null past a
/// batch's `max_batch_entries`.
fn compactionOf(gpa: Allocator, recs: []const records.Record, me: records.Key, moves: []const records.Entry) !?records.Refs {
    const winners = try myWinners(gpa, recs, me);
    var out: std.ArrayList(records.Entry) = .empty;
    var i: usize = 0;
    var j: usize = 0;
    while (i < winners.len or j < moves.len) {
        if (j == moves.len or (i < winners.len and std.mem.order(u8, winners[i].name, moves[j].name) == .lt)) {
            try out.append(gpa, winners[i]);
            i += 1;
        } else {
            if (i < winners.len and std.mem.eql(u8, winners[i].name, moves[j].name)) i += 1;
            try out.append(gpa, moves[j]);
            j += 1;
        }
    }
    if (out.items.len == 0 or out.items.len > records.max_batch_entries) return null;
    return .{ .signer = me, .gen = highestGen(recs, me) + 1, .entries = out.items };
}

/// `git hive compact` (and a push near the limit): `me`'s refs folded into
/// one batch, or null when they are in one record or none already.
pub fn refsCompaction(gpa: Allocator, recs: []const records.Record, me: records.Key) !?records.Refs {
    if (refRecordsOf(recs, me) < 2) return null;
    return compactionOf(gpa, recs, me, &.{});
}

/// The refs `updates` move: those at `only`, or every one without an error.
fn movesOf(gpa: Allocator, updates: []const Update, only: ?[]const usize) ![]const RefMove {
    var out: std.ArrayList(RefMove) = .empty;
    if (only) |idx| {
        for (idx) |i| if (updates[i].err == null) try out.append(gpa, .{ .name = updates[i].dst, .target = updates[i].new });
    } else for (updates) |u| if (u.err == null) try out.append(gpa, .{ .name = u.dst, .target = u.new });
    return out.items;
}

/// HV-185: signs the refs `updates` still move (those at `only`, or every one
/// without an error) as one batch planned from `recs` (`refs` their effective
/// refs), its line appended to `lines`. False when they no longer fit the
/// hive's refs (another push came in): said, and their updates refused.
fn signMoves(ctx: *Ctx, signer: Signer, recs: []const records.Record, refs: []const hive.Effective, updates: []Update, only: ?[]const usize, lines: *std.ArrayList(u8)) !bool {
    const gpa = ctx.gpa;
    const moves = try movesOf(gpa, updates, only);
    if (moves.len == 0) return true;
    switch (try planRefs(gpa, recs, signer.me, moves)) {
        .full => |f| {
            warn("{s}", .{try refsFullMessage(gpa, f.err, f.room, ctx.remote)});
            for (moves) |m| for (updates) |*u| if (u.err == null and std.mem.eql(u8, u.dst, m.name)) {
                u.err = refs_full_error;
            };
            return false;
        },
        .ok => |pl| {
            if (pl.compacted) progress("hive: folding your {d} record{s} of branches and tags into one (a hive holds {d})…", .{ pl.replaced, if (pl.replaced == 1) "" else "s", hive.max_ref_records });
            var checks: std.ArrayList(EntryCheck) = .empty;
            for (moves) |m| {
                const u = for (updates) |x| {
                    if (x.err == null and std.mem.eql(u8, x.dst, m.name)) break x;
                } else unreachable;
                try checks.append(gpa, .{ .name = m.name, .tip = tipOf(refs, m.name), .checked = !u.force });
            }
            try lines.print(gpa, "{s}\n", .{try signer.signRefs(ctx, pl.body, checks.items)});
            return true;
        },
    }
}

/// HV-185: from these a keeper's push says the hive is running out of room
/// for branches and tags; the page uses the same numbers (web/app.js
/// REFS_URGENT_AT, REF_BYTES_URGENT_AT, REF_RECORDS_URGENT_AT).
const refs_urgent_at = 7680;
const ref_bytes_urgent_at = 704 * 1024;
const ref_records_urgent_at = 480;

const refs_full_error = "too many branches and tags for one hive (see above)";
const combs_full_error = "the hive lists as many pushes as it can (see above)";

/// HV-185: what a push over a limit of refs says, once, above git's report.
fn refsFullMessage(gpa: Allocator, err: hive.Full, room: hive.RefRoom, remote: []const u8) ![]const u8 {
    const fewer = try std.fmt.allocPrint(gpa, "A deleted branch or tag still counts. Push fewer of them, for example only the release tags with git push {s} 'refs/tags/v*'", .{remote});
    return switch (err) {
        error.RefEntriesFull => std.fmt.allocPrint(gpa, "this push would give the repository {d} branches and tags, and a hive holds {d}. {s}", .{ room.entries, hive.max_ref_entries, fewer }),
        error.RefBytesFull => std.fmt.allocPrint(gpa, "this push would make the repository's branches and tags take {d} KiB, and a hive holds {d} KiB of them (long names take more). {s}", .{ (room.bytes + 1023) / 1024, hive.max_ref_bytes / 1024, fewer }),
        error.RefRecordsFull => std.fmt.allocPrint(gpa, "the repository's branches and tags would be in {d} signed records, and a hive holds {d}. Folding yours into one isn't enough: the other maintainers fold theirs with git hive compact. Ask them to, then push again", .{ room.records, hive.max_ref_records }),
        error.CombsFull => combsFullMessage(gpa, 0),
    };
}

/// HV-185: what a push that would list one push too many says.
fn combsFullMessage(gpa: Allocator, combs: usize) ![]const u8 {
    return std.fmt.allocPrint(gpa, "this push would make the repository list {d} pushes, and a hive lists {d}. Run git hive compact (or Compact pushes in Hive's Settings), then push again", .{ combs, hive.max_comb_lines });
}

/// HV-185: the contract refused `delta` as full ("the hive is full" starts
/// each of its limits): which one, counted from `now`, the hive as it is
/// after the refusal (another push may have come in since the push counted).
fn fullHiveMessage(gpa: Allocator, now: []const records.Record, delta: []const u8, remote: []const u8) ![]const u8 {
    const sent: []const records.Record = hive.parseLines(gpa, delta) catch &.{};
    var combs = combCount(now);
    for (sent) |r| switch (r.body) {
        .comb => |x| combs += @intFromBool(x.covers.len == 0), // a compaction's comb drops the ones it covers
        else => {},
    };
    const room = try hive.refRoom(gpa, try std.mem.concat(gpa, records.Record, &.{ now, sent }));
    if (room.over()) |err| return refsFullMessage(gpa, err, room, remote);
    if (combs > hive.max_comb_lines) return combsFullMessage(gpa, combs);
    const was = try hive.refRoom(gpa, now);
    return std.fmt.allocPrint(gpa, "your node refused the hive update as full. The repository has {d} of the {d} branches and tags a hive can hold (a deleted one still counts), in {d} of its {d} signed records, and {d} of the {d} pushes", .{ was.entries, hive.max_ref_entries, was.records, hive.max_ref_records, combCount(now), hive.max_comb_lines });
}

/// HV-185: the line a keeper's push ends with when the hive is near a limit
/// of its branches and tags, or null.
fn refsHint(gpa: Allocator, room: hive.RefRoom) !?[]const u8 {
    if (room.entries >= refs_urgent_at)
        return try std.fmt.allocPrint(gpa, "this repository has {d} of the {d} branches and tags a hive can hold, and a deleted one still counts: past that, new ones don't fit", .{ room.entries, hive.max_ref_entries });
    if (room.bytes >= ref_bytes_urgent_at)
        return try std.fmt.allocPrint(gpa, "this repository's branches and tags take {d} of the {d} KiB a hive holds for them, and a deleted one still counts: past that, new ones don't fit", .{ (room.bytes + 1023) / 1024, hive.max_ref_bytes / 1024 });
    if (room.records >= ref_records_urgent_at)
        return try std.fmt.allocPrint(gpa, "this repository's branches and tags are in {d} of the {d} signed records a hive holds: each maintainer folds theirs into one with git hive compact", .{ room.records, hive.max_ref_records });
    return null;
}

/// Bytes of this repository's objects, packed and loose (`git count-objects -v`); 0 if git doesn't say.
pub fn repositoryBytes(ctx: *Ctx) !u64 {
    var kib: u64 = 0;
    var lines = std.mem.tokenizeAny(u8, (try gitTry(ctx, &.{ "count-objects", "-v" })) orelse "", "\r\n");
    while (lines.next()) |l| inline for (.{ "size: ", "size-pack: " }) |key| {
        if (std.mem.startsWith(u8, l, key)) kib += std.fmt.parseInt(u64, l[key.len..], 10) catch 0;
    };
    return kib * 1024;
}

const SnapOf = struct { target: []const u8, id: [32]u8 };

/// Whether the owner or a keeper of the hive is `me`.
pub fn isKeeper(gpa: Allocator, recs: []const records.Record, owner: records.Key, me: records.Key) bool {
    const keepers = keepersOf(gpa, recs, owner) catch return false;
    for (keepers) |k| if (std.mem.eql(u8, &k, &me)) return true;
    return false;
}

fn hasSnap(recs: []const records.Record, target: []const u8) bool {
    for (recs) |r| if (r.body == .snap and std.mem.eql(u8, r.body.snap.target, target)) return true;
    return false;
}

const Lost = struct { combs: []const [32]u8, refs: []const usize };

/// What of a push the hive didn't keep: its combs (by id) and its ref moves
/// (indexes into `updates`: no ref of `me` at that name and target).
fn lostRecords(gpa: Allocator, now: []const records.Record, me: records.Key, combs: []const [32]u8, updates: []const Update) !Lost {
    var lc: std.ArrayList([32]u8) = .empty;
    for (combs) |id| {
        const kept = for (now) |r| {
            if (r.body == .comb and std.mem.eql(u8, &r.body.comb.id, &id)) break true;
        } else false;
        if (!kept) try lc.append(gpa, id);
    }
    var lr: std.ArrayList(usize) = .empty;
    for (updates, 0..) |u, i| if (u.err == null) {
        // HV-185: the winner of my slot (in a batch or a line) is the move
        const w = myWinner(now, me, u.dst);
        if (w == null or !std.mem.eql(u8, w.?.target, u.new)) try lr.append(gpa, i);
    };
    return .{ .combs = lc.items, .refs = lr.items };
}

/// Tests only (HIVE_TEST_RACE): for each ref line or batch in `lines`,
/// another one with the same key, names, seqs (and gen) that wins every tie
/// (a smaller line: its targets are 0…01), as a concurrent push would.
fn rivalRefs(gpa: Allocator, kp: Ed25519.KeyPair, params: []const u8, lines: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    var it = std.mem.tokenizeScalar(u8, lines, '\n');
    while (it.next()) |l| {
        const r = try records.parseLine(gpa, l);
        const rival = struct {
            fn of(al: Allocator, t: []const u8) ![]const u8 {
                const x = try al.dupe(u8, t);
                @memset(x, '0');
                x[x.len - 1] = '1';
                return x;
            }
        }.of;
        const body: records.Body = switch (r.body) {
            .ref => |x| .{ .ref = .{ .name = x.name, .signer = x.signer, .seq = x.seq, .target = try rival(gpa, x.target) } },
            .refs => |x| blk: {
                const entries = try gpa.dupe(records.Entry, x.entries);
                for (entries) |*e| e.target = try rival(gpa, e.target);
                break :blk .{ .refs = .{ .signer = x.signer, .gen = x.gen, .entries = entries } };
            },
            else => continue,
        };
        try out.print(gpa, "{s}\n", .{try records.sign(gpa, kp, params, body)});
    }
    return out.items;
}

fn reply(out: *Io.Writer, dst: []const u8, err: []const u8) !void {
    if (err.len == 0) try out.print("ok {s}\n", .{dst}) else try out.print("error {s} {s}\n", .{ dst, err });
}

/// The owner and the meta's keepers.
fn keepersOf(gpa: Allocator, recs: []const records.Record, owner: records.Key) ![]const records.Key {
    var out: std.ArrayList(records.Key) = .empty;
    try out.append(gpa, owner);
    for (recs) |r| if (r.body == .meta) try out.appendSlice(gpa, r.body.meta.keepers);
    return out.items;
}

/// The next comb number for `signer`: above their own and anything covering them (web/hive.js nextN).
pub fn nextN(recs: []const records.Record, signer: records.Key) u64 {
    var n: u64 = 0;
    for (recs) |r| if (r.body == .comb) {
        const c = r.body.comb;
        if (std.mem.eql(u8, &c.signer, &signer)) n = @max(n, c.n);
        n = @max(n, c.coverOf(signer));
    };
    return n + 1;
}

/// The seq a new record for `name` needs to win (web/hive.js nextSeq): one
/// above any slot's, in `ref` lines and batches (HV-185).
fn nextSeq(recs: []const records.Record, name: []const u8) u64 {
    var seq: u64 = 0;
    for (recs) |r| switch (r.body) {
        .ref => |x| if (std.mem.eql(u8, x.name, name)) {
            seq = @max(seq, x.seq);
        },
        .refs => |x| if (findEntry(x.entries, name)) |e| {
            seq = @max(seq, e.seq);
        },
        else => {},
    };
    return seq + 1;
}

/// How many objects `tips` reach that `have` don't: commits, and a new tag
/// object on a commit the hive has (then there are no new commits).
pub fn newObjects(ctx: *Ctx, tips: []const []const u8, have: []const []const u8) !usize {
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.appendSlice(ctx.gpa, &.{ "rev-list", "--objects" });
    try argv.appendSlice(ctx.gpa, tips);
    for (have) |h| try argv.append(ctx.gpa, try std.fmt.allocPrint(ctx.gpa, "^{s}", .{h}));
    return std.mem.count(u8, try gitOut(ctx, argv.items), "\n");
}

/// A push's new objects, packed: the git bundle is `header` ‖ the pack, a file
/// in $GIT_DIR/hive/<remote> (HV-49: a push of a few GiB would otherwise be
/// in memory whole); the caller deletes it.
pub const Packed = struct {
    header: []const u8,
    pack_path: []const u8,
    pack_len: u64,

    /// the bundle's size
    pub fn len(p: Packed) u64 {
        return p.header.len + p.pack_len;
    }
};

pub const BundleRef = struct { name: []const u8, target: []const u8 };

fn bundleRefs(gpa: Allocator, updates: []const Update) ![]const BundleRef {
    var out: std.ArrayList(BundleRef) = .empty;
    for (updates) |u| if (u.err == null and u.src.len > 0) try out.append(gpa, .{ .name = u.dst, .target = u.new });
    return out.items;
}

/// Packs `tips` minus `have` as a git bundle (v2, or v3 for sha256) naming
/// `refs`: its header, and its pack streamed from git to a file. The pack is
/// self-contained (no deltas against objects outside it).
fn packPush(ctx: *Ctx, tips: []const []const u8, have: []const []const u8, refs: []const BundleRef) !Packed {
    return packInto(ctx, "push.pack", tips, have, refs);
}

/// `packPush` into the file `name` of $GIT_DIR/hive/<remote> (HV-116: a
/// compaction's pack is `compact.pack`, so a push at the same time, which
/// uses `push.pack`, doesn't write over it).
pub fn packInto(ctx: *Ctx, name: []const u8, tips: []const []const u8, have: []const []const u8, refs: []const BundleRef) !Packed {
    const gpa = ctx.gpa;
    const io = ctx.io;
    var rl: std.ArrayList([]const u8) = .empty;
    try rl.appendSlice(gpa, &.{ "rev-list", "--boundary" });
    try rl.appendSlice(gpa, tips);
    for (have) |h| try rl.append(gpa, try std.fmt.allocPrint(gpa, "^{s}", .{h}));
    var head: std.ArrayList(u8) = .empty;
    const sha256 = tips[0].len == 64;
    try head.appendSlice(gpa, if (sha256) "# v3 git bundle\n@object-format=sha256\n" else "# v2 git bundle\n");
    var lines = std.mem.tokenizeScalar(u8, try gitOut(ctx, rl.items), '\n');
    while (lines.next()) |l| if (l[0] == '-') try head.print(gpa, "{s}\n", .{l});
    // a tip on a commit the hive has (a tag on it, a lightweight tag pushed
    // with one): that commit is a prerequisite, as the walk above names only
    // boundaries of the commits it took
    // (nothing is a prerequisite without `have`: HV-116 packs a whole repository's tips that way)
    if (have.len > 0) for (tips) |t| {
        const commit = std.mem.trim(u8, (try gitTry(ctx, &.{ "rev-parse", "--verify", "-q", try std.fmt.allocPrint(gpa, "{s}^{{commit}}", .{t}) })) orelse continue, "\n");
        if (std.mem.indexOf(u8, head.items, commit) != null) continue;
        if (try newObjects(ctx, &.{commit}, have) == 0) try head.print(gpa, "-{s}\n", .{commit});
    };
    for (refs) |r| try head.print(gpa, "{s} {s}\n", .{ r.target, r.name });
    try head.appendSlice(gpa, "\n");

    var revs: std.ArrayList(u8) = .empty;
    for (tips) |t| try revs.print(gpa, "{s}\n", .{t});
    for (have) |h| try revs.print(gpa, "^{s}\n", .{h});
    const path = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ try cacheDir(ctx), name });
    // HV-114: a push big enough to be stored in chunks is laid out for reading in part
    if (try packLaidOut(ctx, path, revs.items, sha256)) |len| return .{ .header = head.items, .pack_path = path, .pack_len = len };
    const file = try Io.Dir.cwd().createFile(io, path, .{});
    defer file.close(io);
    var wbuf: [64 * 1024]u8 = undefined;
    var fw = file.writer(io, &wbuf);
    if (!try gitPipeTo(ctx, &.{ "pack-objects", "--revs", "--stdout", "--delta-base-offset", "-q" }, revs.items, &fw.interface)) {
        // (git said why above: an object this repository lacks, mostly. No half pack is left behind)
        Io.Dir.cwd().deleteFile(io, path) catch {};
        fatal("git pack-objects failed: this repository doesn't hold every object of what's being stored (git fsck says what). Nothing was stored", .{});
    }
    try fw.interface.flush();
    return .{ .header = head.items, .pack_path = path, .pack_len = try file.length(io) };
}

/// From this size on (what the objects take in this repository, which is
/// about what they take in a pack) a push is packed laid out: a push stored
/// in chunks is over `max_bundle`, and nothing is lost by laying out one a
/// little under it.
const layout_from = max_bundle / 2;

/// HV-114, the layout: packs the objects `revs` name (one per line, `^` for
/// what to leave out, as `git pack-objects --revs` takes them) into `path`
/// with every commit and tag first, then every tree, then the files, newest
/// commit's first: so a reader that wants history without files
/// (`--filter=blob:none`) or one commit's files (`--depth 1`) finds them in a
/// few chunks next to each other, not all through the pack. The same objects
/// and deltas as `pack-objects --revs` makes, in another order; any order is
/// a valid pack, so nothing in the manifest says so and older readers read
/// it as any push.
///
/// git writes a pack in the order it's given the objects, unless one of them
/// is a tag's target: then commits, trees and files are regrouped its own
/// way. So the list (`git rev-list --objects`, sorted by kind with `git
/// cat-file --batch-check`) is packed with a scratch GIT_DIR that has no
/// refs and this repository's objects.
///
/// The pack's length; null when the push is small (it will be a plain comb,
/// read whole: the caller packs it as before) or this way didn't work (a
/// partial clone lacking a file it must pack: the caller's way lets git
/// fetch it).
fn packLaidOut(ctx: *Ctx, path: []const u8, revs: []const u8, sha256: bool) !?u64 {
    const gpa = ctx.gpa;
    const io = ctx.io;
    const cwd = Io.Dir.cwd();
    if (ctx.env.get("HIVE_TEST_GIT_ORDER") != null) return null; // (tests and measurements: a push packed as before the layout)
    const list_path = try std.fmt.allocPrint(gpa, "{s}.objects", .{path});
    const order_path = try std.fmt.allocPrint(gpa, "{s}.order", .{path});
    const files_path = try std.fmt.allocPrint(gpa, "{s}.files", .{path});
    const scratch_dir = try std.fmt.allocPrint(gpa, "{s}.git", .{path});
    defer for ([_][]const u8{ list_path, order_path, files_path }) |p| cwd.deleteFile(io, p) catch {};
    defer cwd.deleteTree(io, scratch_dir) catch {};

    // every object, with the path it was found at (pack-objects groups deltas by it)
    {
        const f = try cwd.createFile(io, list_path, .{});
        defer f.close(io);
        var wbuf: [64 * 1024]u8 = undefined;
        var fw = f.writer(io, &wbuf);
        if (!try gitPipeTo(ctx, &.{ "rev-list", "--objects", "--stdin" }, revs, &fw.interface)) return null;
        try fw.interface.flush();
    }
    // by kind: commits, tags and trees to the order file as they come, files to another, added after
    var size: u64 = 0;
    {
        const in = try cwd.openFile(io, list_path, .{});
        defer in.close(io);
        const order = try cwd.createFile(io, order_path, .{});
        defer order.close(io);
        const files = try cwd.createFile(io, files_path, .{ .read = true });
        defer files.close(io);
        var obuf: [64 * 1024]u8 = undefined;
        var ow = order.writer(io, &obuf);
        var fbuf: [64 * 1024]u8 = undefined;
        var fw = files.writer(io, &fbuf);
        // (never fetching what a partial clone lacks, one object at a time: such a line reads "missing" and counts as a file)
        var child = try programs.spawn(io, .{ .argv = &.{ "git", "cat-file", "--batch-check=%(objecttype) %(objectsize:disk) %(objectname) %(rest)" }, .environ_map = try quietEnv(ctx), .stdin = .{ .file = in }, .stdout = .pipe, .stderr = .ignore });
        defer child.kill(io);
        const rbuf = try gpa.alloc(u8, 256 * 1024);
        var r = child.stdout.?.readerStreaming(io, rbuf);
        while (r.interface.takeDelimiter('\n') catch return null) |line| {
            var words = std.mem.splitScalar(u8, line, ' ');
            const kind = words.next().?;
            // "<id> missing": an object this (partial) clone lacks
            if ((kind.len == 40 or kind.len == 64) and std.mem.eql(u8, words.rest(), "missing")) {
                try fw.interface.print("{s}\n", .{kind});
                continue;
            }
            size += std.fmt.parseInt(u64, words.next() orelse return null, 10) catch return null;
            const rest = words.rest(); // "<id> <path>"
            try (if (std.mem.eql(u8, kind, "blob")) &fw.interface else &ow.interface).print("{s}\n", .{rest});
        }
        if (!(try child.wait(io)).success()) return null;
        if (size < layout_from) return null;
        try fw.interface.flush();
        var cbuf: [64 * 1024]u8 = undefined;
        var fr = files.reader(io, &cbuf);
        _ = fr.interface.streamRemaining(&ow.interface) catch return null;
        try ow.interface.flush();
    }

    // a GIT_DIR with no refs, and this repository's objects
    const objects = trimLine((try gitTry(ctx, &.{ "rev-parse", "--git-path", "objects" })) orelse return null);
    var senv = try ctx.env.clone(gpa);
    for ([_][]const u8{ "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_NAMESPACE" }) |key| _ = senv.orderedRemove(key);
    cwd.deleteTree(io, scratch_dir) catch {};
    {
        var ienv = try senv.clone(gpa);
        for ([_][]const u8{ "GIT_DIR", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES" }) |key| _ = ienv.orderedRemove(key);
        const init = try programs.run(gpa, io, .{ .argv = &.{ "git", "init", "-q", "--bare", if (sha256) "--object-format=sha256" else "--object-format=sha1", scratch_dir }, .environ_map = &ienv });
        if (!init.term.success()) return null;
    }
    try senv.put("GIT_DIR", scratch_dir);
    if (senv.get("GIT_OBJECT_DIRECTORY") == null) try senv.put("GIT_OBJECT_DIRECTORY", objects);
    const in = try cwd.openFile(io, order_path, .{});
    defer in.close(io);
    const out = try cwd.createFile(io, path, .{});
    defer out.close(io);
    var child = try programs.spawn(io, .{ .argv = &.{ "git", "pack-objects", "--stdout", "--delta-base-offset", "-q" }, .environ_map = &senv, .stdin = .{ .file = in }, .stdout = .{ .file = out }, .stderr = .ignore });
    defer child.kill(io);
    if (!(try child.wait(io)).success()) {
        cwd.deleteFile(io, path) catch {};
        return null;
    }
    progress("hive: the push is packed with its commits and folders first, so a clone that wants part of it reads part of it", .{});
    return try out.length(io);
}

/// Stores a packed push and gives the id of the comb to list: the bundle as
/// a comb when it fits one (`max_bundle`), as before HV-112; else its bytes
/// cut into chunks, behind a manifest comb (`storeChunked`).
fn storePush(ctx: *Ctx, scratch: *Scratch, pk: Packed) ![32]u8 {
    return (try storePushed(ctx, scratch, pk)).id;
}

/// A stored push: the comb to list, and for one stored in chunks how many
/// chunks and parity chunks it is (0 and 0: a plain comb).
pub const StoredPush = struct { id: [32]u8, chunks: usize = 0, parity: usize = 0 };

/// `storePush`, saying how it was stored.
pub fn storePushed(ctx: *Ctx, scratch: *Scratch, pk: Packed) !StoredPush {
    if (pk.len() > max_bundle) return storeChunked(ctx, scratch, pk);
    progress("hive: storing the push ({d} KiB)…", .{pk.len() >> 10});
    const sub = scratch.fresh();
    const pack = try Io.Dir.cwd().readFileAlloc(ctx.io, pk.pack_path, sub.gpa, .limited(max_bundle + 1));
    const state = try combState(sub.gpa, try std.mem.concat(sub.gpa, u8, &.{ pk.header, pack }));
    const id = freenet.types.blake3(&.{state});
    try sub.putComb(&id, state);
    return .{ .id = id };
}

/// The most a chunk of a push over `max_bundle` is: chunks.default_chunk
/// (HIVE_TEST_CHUNK, in bytes, for tests and measurements).
pub fn chunkSize(ctx: *Ctx) u64 {
    const text = ctx.env.get("HIVE_TEST_CHUNK") orelse return chunks.default_chunk;
    const n = std.fmt.parseInt(u64, text, 10) catch fatal("HIVE_TEST_CHUNK is a number of bytes, not {s}", .{text});
    if (n == 0 or n > chunks.max_chunk) fatal("HIVE_TEST_CHUNK is 1 to {d} bytes", .{chunks.max_chunk});
    return n;
}

fn pieceCount(total: u64, size: u64) u64 {
    return (total + size - 1) / size;
}

/// How a stream (the bundle, its index) is cut: evenly (`chunks.cut`), or,
/// for tests, as pushes were cut before that: every chunk `fixed` bytes, the
/// last what's left. A reader takes either: it goes by the manifest's lengths.
const StreamCut = struct {
    pieces: chunks.Pieces,
    fixed: u64 = 0,

    fn ofSize(total: u64, size: u64) StreamCut {
        return .{ .pieces = .{ .total = total, .count = @intCast(pieceCount(total, size)) }, .fixed = size };
    }

    fn len(c: StreamCut, i: usize) u64 {
        return if (c.fixed == 0) c.pieces.len(i) else @min(c.fixed, c.pieces.total - i * c.fixed);
    }

    fn longest(c: StreamCut) u64 {
        return c.len(0);
    }
};

/// HV-112: a push over a comb's size. The bundle (`pk.header` ‖ the pack) is
/// cut by bytes into chunks, each put as a `chunk` contract, then its pack
/// index (git's own, from `git index-pack`, which also checks every object)
/// the same way; the comb stored and listed is a manifest naming them all
/// (src/shared/chunks.zig). One chunk is in memory at a time (HV-49). Every
/// chunk is put, also one the node already has: a put refreshes it.
///
/// HV-115: every group of up to 8 of those chunks (the bundle's, then the
/// index's, as the manifest lists them) gets 2 parity chunks, put after the
/// group and named on the manifest's `parity` lines, so a reader rebuilds up
/// to 2 lost chunks of a group. The bundle and the index are cut into full
/// groups of chunks as equal as can be (`chunks.cut`, no chunk over 4 MiB),
/// so that is a quarter more to store and upload, a little over for a small
/// push; in memory, two more chunks (the running P and Q), whatever the
/// push's size.
fn storeChunked(ctx: *Ctx, scratch: *Scratch, pk: Packed) !StoredPush {
    const gpa = ctx.gpa;
    const io = ctx.io;
    const cwd = Io.Dir.cwd();
    progress("hive: the push is {d} MiB: indexing it, to store it in chunks…", .{pk.len() >> 20});
    const idx_path = try std.fmt.allocPrint(gpa, "{s}.idx", .{pk.pack_path});
    defer cwd.deleteFile(io, idx_path) catch {};
    // (no .rev file beside the index: git 2.41 and later would write one)
    const rev_path = try std.fmt.allocPrint(gpa, "{s}.rev", .{pk.pack_path});
    defer cwd.deleteFile(io, rev_path) catch {};
    try git(scratch.fresh(), &.{ "-c", "pack.writeReverseIndex=false", "index-pack", "-o", idx_path, pk.pack_path });
    const idx_len = blk: {
        const f = try cwd.openFile(io, idx_path, .{});
        defer f.close(io);
        break :blk try f.length(io);
    };

    // The cut (chunks.zig "The cut"): full groups of chunks as equal as can be, so parity
    // weighs a quarter. HIVE_TEST_NO_PARITY: a push as HV-112 made them, cut at a fixed size,
    // no parity; HIVE_TEST_FIXED_CUT: cut that way, with parity (as before the even cut).
    const with_parity = ctx.env.get("HIVE_TEST_NO_PARITY") == null;
    const size = chunkSize(ctx);
    const too_big = "the push is {d} GiB: one push holds {d} GiB at most. Push the history in steps (an older commit first)";
    const most_gib = (@as(u64, chunks.max_chunks) * chunks.max_chunk) >> 30;
    var bundle_cut: StreamCut = undefined;
    var index_cut: StreamCut = undefined;
    if (with_parity and ctx.env.get("HIVE_TEST_FIXED_CUT") == null) {
        const c = chunks.cut(pk.len(), idx_len, size) orelse fatal(too_big, .{ pk.len() >> 30, most_gib });
        bundle_cut = .{ .pieces = c.bundle };
        index_cut = .{ .pieces = c.index };
    } else {
        bundle_cut = .ofSize(pk.len(), size);
        index_cut = .ofSize(idx_len, size);
    }
    const count = bundle_cut.pieces.count + index_cut.pieces.count;
    if (count > chunks.max_chunks) fatal(too_big, .{ pk.len() >> 30, most_gib });

    var stored: u64 = 0;
    var pw: ?ParityWriter = if (with_parity) try .init(count, @intCast(@max(bundle_cut.longest(), index_cut.longest()))) else null;
    defer if (pw) |*w| w.deinit();
    const pwp: ?*ParityWriter = if (pw) |*w| w else null;
    const bundle = try storeStream(ctx, scratch, pk.header, cwd, pk.pack_path, bundle_cut, &stored, count, pwp);
    const index = try storeStream(ctx, scratch, "", cwd, idx_path, index_cut, &stored, count, pwp);
    const text = chunks.write(gpa, .{
        .bundle_len = pk.len(),
        .bundle_hash = bundle.hash,
        .index_len = idx_len,
        .index_hash = index.hash,
        .chunks = bundle.pieces,
        .ichunks = index.pieces,
        .parity = if (pw) |w| w.pieces.items else &.{},
        .header = pk.header,
    }) catch |err| switch (err) {
        error.OutOfMemory => return err,
        error.InvalidManifest => fatal("the push names over {d} KiB of branches, tags and earlier commits: push fewer branches or tags at once", .{chunks.max_header >> 10}),
    };
    progress("hive: storing the push's list of its {d} chunks…", .{count + if (pw) |w| w.pieces.items.len else 0});
    const sub = scratch.fresh();
    const state = try combState(sub.gpa, try chunks.manifestBundle(sub.gpa, text));
    const id = freenet.types.blake3(&.{state});
    try sub.putComb(&id, state);
    return .{ .id = id, .chunks = count, .parity = if (pw) |w| w.pieces.items.len else 0 };
}

const Stored = struct { hash: [32]u8, pieces: []const chunks.Piece };

/// HV-115: a push's parity chunks, made as its data chunks pass (`add`, in
/// the manifest's order): when a group is complete its P and Q are put and
/// listed. Two buffers of a chunk each, for the whole push.
const ParityWriter = struct {
    acc: parity.Acc,
    /// the push's data chunks in all, and how many have passed
    n: usize,
    next: usize = 0,
    /// the current group's longest chunk so far
    longest: usize = 0,
    pieces: std.ArrayList(chunks.Piece) = .empty,

    /// For `n` data chunks of `size` bytes at most.
    fn init(n: usize, size: usize) !ParityWriter {
        return .{ .acc = try .init(std.heap.page_allocator, size), .n = n };
    }

    fn deinit(w: *ParityWriter) void {
        w.acc.deinit(std.heap.page_allocator);
    }

    /// The next data chunk's bytes (used before this returns: it takes the scratch memory).
    fn add(w: *ParityWriter, ctx: *Ctx, scratch: *Scratch, bytes: []const u8) !void {
        const g = chunks.groupOf(w.n, w.next);
        const gr = chunks.group(w.n, g);
        w.acc.add(w.next - gr.first, bytes);
        w.longest = @max(w.longest, bytes.len);
        w.next += 1;
        if (w.next < gr.first + gr.len) return;
        const of = chunks.group_parity * chunks.groupCount(w.n);
        for ([_][]const u8{ w.acc.p[0..w.longest], w.acc.q[0..w.longest] }) |buf| {
            const sub = scratch.fresh();
            const state = try chunks.buildState(sub.gpa, buf);
            const id = freenet.types.blake3(&.{state});
            progress("hive: storing parity chunk {d} of {d} ({d} KiB)…", .{ w.pieces.items.len + 1, of, buf.len >> 10 });
            try sub.putChunk(&id, state);
            try w.pieces.append(ctx.gpa, .{ .id = id, .len = buf.len });
        }
        w.acc.reset();
        w.longest = 0;
    }
};

/// Cuts `prefix` ‖ the file at `path` (`cut.pieces.total` bytes together)
/// into chunks as `cut` says and puts each as it's read. The pieces, and
/// BLAKE3 of the whole. `pw` (HV-115) makes and puts the parity chunks as
/// the groups fill.
fn storeStream(ctx: *Ctx, scratch: *Scratch, prefix: []const u8, dir: Io.Dir, path: []const u8, cut: StreamCut, stored: *u64, count: u64, pw: ?*ParityWriter) !Stored {
    const io = ctx.io;
    const file = try dir.openFile(io, path, .{});
    defer file.close(io);
    var rbuf: [64 * 1024]u8 = undefined;
    var fr = file.reader(io, &rbuf);
    var hasher = std.crypto.hash.Blake3.init(.{});
    var pieces: std.ArrayList(chunks.Piece) = .empty;
    var pre = prefix;
    for (0..cut.pieces.count) |i| {
        const n: usize = @intCast(cut.len(i));
        const sub = scratch.fresh();
        const buf = try sub.gpa.alloc(u8, n);
        const k = @min(pre.len, n);
        @memcpy(buf[0..k], pre[0..k]);
        pre = pre[k..];
        fr.interface.readSliceAll(buf[k..]) catch |err| switch (err) {
            error.ReadFailed => return fr.err.?,
            error.EndOfStream => fatal("the push's pack changed while it was read: push again", .{}),
        };
        hasher.update(buf);
        const state = try chunks.buildState(sub.gpa, buf);
        const id = freenet.types.blake3(&.{state});
        stored.* += 1;
        progress("hive: storing chunk {d} of {d} ({d} KiB)…", .{ stored.*, count, n >> 10 });
        try sub.putChunk(&id, state);
        try pieces.append(ctx.gpa, .{ .id = id, .len = n });
        if (pw) |w| try w.add(ctx, scratch, buf);
    }
    var sum: [32]u8 = undefined;
    hasher.final(&sum);
    return .{ .hash = sum, .pieces = pieces.items };
}

/// A comb's state for `bundle_bytes` (comb.zig buildState), with its pack index.
fn combState(gpa: Allocator, bundle_bytes: []const u8) ![]u8 {
    const end = std.mem.indexOf(u8, bundle_bytes, "\n\n").?;
    const format: packindex.ObjectFormat = if (std.mem.startsWith(u8, bundle_bytes, "# v3")) .sha256 else .sha1;
    const pack = bundle_bytes[end + 2 ..];
    var known: packindex.Objects = .empty;
    const idx = packindex.indexPack(gpa, format, pack, &known) catch |err|
        fatal("internal error: git's pack doesn't index on its own ({t})", .{err});
    const xz = try archive.pack(gpa, &.{
        .{ .name = "index.html", .data = comb_page },
        .{ .name = "push.bundle", .data = bundle_bytes },
        .{ .name = "push.idx", .data = idx },
    });
    return freenet.webapp.buildState(gpa, "", xz);
}

// ---- quick-browse snapshots (HV-09, HV-31) --------------------------------------------

/// What goes in a snapshot, as the page's `snapshotIds` (web/git.js) has it.
const SnapLimits = struct {
    max_file: usize = 64 * 1024,
    budget: usize = 4 * 1024 * 1024,
    max_commits: usize = 500,
    commit_budget: usize = 256 * 1024,
    tag_budget: usize = 64 * 1024,
};

/// The tags a snapshot carries (HV-17): the pushed ones first, then the hive's.
fn snapshotTags(ctx: *Ctx, updates: []const Update, refs: []const hive.Effective) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    for (updates) |u| if (u.err == null and u.src.len > 0 and std.mem.startsWith(u8, u.dst, "refs/tags/")) try out.append(ctx.gpa, u.new);
    for (refs) |r| if (std.mem.startsWith(u8, r.name, "refs/tags/")) {
        const gone = for (updates) |u| {
            if (u.err == null and u.src.len == 0 and std.mem.eql(u8, u.dst, r.name)) break true;
        } else false;
        if (!gone) try out.append(ctx.gpa, r.target);
    };
    var uniq: std.ArrayList([]const u8) = .empty;
    for (out.items) |t| if (for (uniq.items) |x| {
        if (std.mem.eql(u8, x, t)) break false;
    } else true) try uniq.append(ctx.gpa, t);
    return uniq.items;
}

/// Stores a snapshot of `tip` (named `ref` in its bundle) as a comb; its id.
fn storeSnapshot(ctx: *Ctx, ref: []const u8, tip: []const u8, tags: []const []const u8) ![32]u8 {
    const gpa = ctx.gpa;
    const ids = try snapshotObjects(ctx, tip, tags, .{});
    var input: std.ArrayList(u8) = .empty;
    for (ids) |id| try input.print(gpa, "{s}\n", .{id});
    // only the listed objects, deltas among them alone: the pack is self-contained
    const pack = (try gitTryPipe(ctx, &.{ "pack-objects", "--stdout", "--delta-base-offset", "-q" }, input.items)) orelse return error.PackFailed;
    var bundle: std.ArrayList(u8) = .empty;
    try bundle.appendSlice(gpa, if (tip.len == 64) "# v3 git bundle\n@object-format=sha256\n" else "# v2 git bundle\n");
    try bundle.print(gpa, "{s} {s}\n\n", .{ tip, ref });
    try bundle.appendSlice(gpa, pack);
    const state = try combState(gpa, bundle.items);
    const id = freenet.types.blake3(&.{state});
    try ctx.putComb(&id, state);
    return id;
}

const ObjInfo = struct { kind: []const u8, size: usize };

/// Types and sizes of `ids` (one `git cat-file --batch-check`); missing ones are left out.
fn objectInfo(ctx: *Ctx, ids: []const []const u8) !std.StringHashMapUnmanaged(ObjInfo) {
    var input: std.ArrayList(u8) = .empty;
    for (ids) |id| try input.print(ctx.gpa, "{s}\n", .{id});
    var out: std.StringHashMapUnmanaged(ObjInfo) = .empty;
    const text = (try gitTryPipe(ctx, &.{ "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)" }, input.items)) orelse return error.CatFileFailed;
    var lines = std.mem.tokenizeScalar(u8, text, '\n');
    while (lines.next()) |l| {
        var w = std.mem.tokenizeScalar(u8, l, ' ');
        const id = w.next() orelse continue;
        const kind = w.next() orelse continue;
        const size = std.fmt.parseInt(usize, w.next() orelse continue, 10) catch continue; // "<id> missing"
        try out.put(ctx.gpa, id, .{ .kind = kind, .size = size });
    }
    return out;
}

/// A snapshot's objects, as `snapshotIds` picks them: the tip commit; its trees
/// root first, then breadth-first, within `budget`; recent commits (newest
/// first); the tags with the commits they name; then the root's README and
/// files up to `max_file`, breadth-first.
fn snapshotObjects(ctx: *Ctx, tip: []const u8, tags: []const []const u8, lim: SnapLimits) ![]const []const u8 {
    const gpa = ctx.gpa;
    const root = std.mem.trim(u8, (try gitTry(ctx, &.{ "rev-parse", try std.fmt.allocPrint(gpa, "{s}^{{tree}}", .{tip}) })) orelse return error.NoTree, "\n");

    const Entry = struct { tree: bool, id: []const u8, path: []const u8, parent: []const u8, depth: usize, index: usize };
    var entries: std.ArrayList(Entry) = .empty;
    const listing = (try gitTry(ctx, &.{ "ls-tree", "-r", "-t", "-z", tip })) orelse return error.NoTree;
    var recs = std.mem.tokenizeScalar(u8, listing, 0);
    while (recs.next()) |rec| {
        // "<mode> <type> <id>\t<path>"
        const tab = std.mem.indexOfScalar(u8, rec, '\t') orelse continue;
        var w = std.mem.tokenizeScalar(u8, rec[0..tab], ' ');
        _ = w.next();
        const kind = w.next() orelse continue;
        const id = w.next() orelse continue;
        if (!std.mem.eql(u8, kind, "tree") and !std.mem.eql(u8, kind, "blob")) continue; // a submodule
        const path = rec[tab + 1 ..];
        const slash = std.mem.lastIndexOfScalar(u8, path, '/');
        try entries.append(gpa, .{
            .tree = kind[0] == 't',
            .id = id,
            .path = path,
            .parent = if (slash) |i| path[0..i] else "",
            .depth = std.mem.count(u8, path, "/"),
            .index = entries.items.len,
        });
    }
    // depth-first in git's order, sorted stably by depth: breadth-first, as the page walks it
    std.mem.sort(Entry, entries.items, {}, struct {
        fn less(_: void, a: Entry, b: Entry) bool {
            return a.depth < b.depth or (a.depth == b.depth and a.index < b.index);
        }
    }.less);

    var history: std.ArrayList([]const u8) = .empty;
    const count = try std.fmt.allocPrint(gpa, "--max-count={d}", .{lim.max_commits});
    var hl = std.mem.tokenizeScalar(u8, (try gitTry(ctx, &.{ "rev-list", count, tip })) orelse "", '\n');
    while (hl.next()) |c| try history.append(gpa, c);

    var all: std.ArrayList([]const u8) = .empty;
    try all.appendSlice(gpa, &.{ tip, root });
    for (entries.items) |e| try all.append(gpa, e.id);
    try all.appendSlice(gpa, history.items);
    const info = try objectInfo(ctx, all.items);
    const sizeOf = struct {
        fn f(m: *const std.StringHashMapUnmanaged(ObjInfo), id: []const u8) ?usize {
            return if (m.get(id)) |x| x.size else null;
        }
    }.f;

    var ids: std.ArrayList([]const u8) = .empty;
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    var used: usize = sizeOf(&info, tip) orelse return error.NoCommit;
    try ids.append(gpa, tip);
    try seen.put(gpa, tip, {});

    // trees: a tree is read only if its parent was taken
    var taken: std.StringHashMapUnmanaged(void) = .empty;
    if (sizeOf(&info, root)) |sz| if (used + sz <= lim.budget) {
        used += sz;
        try ids.append(gpa, root);
        try seen.put(gpa, root, {});
        try taken.put(gpa, "", {});
    };
    const Blob = struct { id: []const u8, readme: bool };
    var blobs: std.ArrayList(Blob) = .empty;
    for (entries.items) |e| {
        if (!taken.contains(e.parent)) continue;
        if (!e.tree) {
            const name = e.path[if (std.mem.lastIndexOfScalar(u8, e.path, '/')) |i| i + 1 else 0..];
            try blobs.append(gpa, .{ .id = e.id, .readme = e.depth == 0 and isReadme(name) });
            continue;
        }
        const sz = sizeOf(&info, e.id) orelse continue;
        if (used + sz > lim.budget) continue;
        try taken.put(gpa, e.path, {});
        if ((try seen.fetchPut(gpa, e.id, {})) == null) {
            used += sz;
            try ids.append(gpa, e.id);
        }
    }

    // recent commits
    var commit_bytes: usize = 0;
    for (history.items) |c| {
        if (seen.contains(c)) continue;
        const sz = sizeOf(&info, c) orelse break;
        if (commit_bytes + sz > lim.commit_budget or used + sz > lim.budget) break;
        try ids.append(gpa, c);
        try seen.put(gpa, c, {});
        commit_bytes += sz;
        used += sz;
    }

    // tags: each tag object on the way and the commit it names, until one doesn't fit
    var tag_bytes: usize = 0;
    tags: for (tags) |t| {
        var cur = t;
        for (0..16) |_| {
            const kind = std.mem.trim(u8, (try gitTry(ctx, &.{ "cat-file", "-t", cur })) orelse break :tags, "\n");
            if (!std.mem.eql(u8, kind, "tag") and !std.mem.eql(u8, kind, "commit")) break;
            if (!seen.contains(cur)) {
                const sz = std.fmt.parseInt(usize, std.mem.trim(u8, (try gitTry(ctx, &.{ "cat-file", "-s", cur })) orelse break :tags, "\n"), 10) catch break :tags;
                if (tag_bytes + sz > lim.tag_budget or used + sz > lim.budget) break :tags;
                try ids.append(gpa, cur);
                try seen.put(gpa, cur, {});
                tag_bytes += sz;
                used += sz;
            }
            if (kind[0] == 'c') break;
            const body = (try gitTry(ctx, &.{ "cat-file", "tag", cur })) orelse break :tags;
            if (!std.mem.startsWith(u8, body, "object ")) break :tags;
            cur = body["object ".len .. std.mem.indexOfScalar(u8, body, '\n') orelse body.len];
        }
    }

    // files: the README first, then the rest, each that fits
    for ([_]bool{ true, false }) |readme| for (blobs.items) |b| {
        if (b.readme != readme or seen.contains(b.id)) continue;
        const sz = sizeOf(&info, b.id) orelse continue;
        if (sz > lim.max_file or used + sz > lim.budget) continue;
        try ids.append(gpa, b.id);
        try seen.put(gpa, b.id, {});
        used += sz;
    };
    return ids.items;
}

/// /^readme(\.|$)/i, as the page has it.
fn isReadme(name: []const u8) bool {
    if (name.len < 6 or !std.ascii.eqlIgnoreCase(name[0..6], "readme")) return false;
    return name.len == 6 or name[6] == '.';
}

// ---- signing: the user's key through the keeper, or the device key (HV-79) ----------------

/// What a branch move is checked against: the hive's tip of that ref now
/// (null: a new one), and whether this push checked it's a fast-forward.
pub const MoveCheck = struct { tip: ?[]const u8, checked: bool };

/// Who signs a push's records. Paired (`git hive pair`), the keeper on the
/// node signs with the user's own Hive key: this machine sends it requests
/// signed with its device key, and the keeper checks them as it checks the
/// page's (a branch move's proof, the seq, compactions). Otherwise the device
/// key signs itself, as before HV-79.
pub const Signer = struct {
    me: records.Key,
    kp: Ed25519.KeyPair,
    keeper: ?*Client = null,

    pub fn sign(s: Signer, ctx: *Ctx, body: records.Body, move: ?MoveCheck) ![]const u8 {
        const gpa = ctx.gpa;
        const c = s.keeper orelse return records.sign(gpa, s.kp, ctx.params, body);
        try records.checkBody(body);
        const head = try std.fmt.allocPrint(gpa, "hive\n{x}\n{s}", .{ ctx.params, try records.formatBody(gpa, body) });
        const deleting = body == .ref and std.mem.allEqual(u8, body.ref.target, '0');
        // a branch move goes with the commits from its new tip back to the hive's (HV-13)
        var req = try std.fmt.allocPrint(gpa, "sign\n{s}", .{head});
        if (body == .ref and !deleting) if (move) |m| if (m.tip) |tip| if (!std.mem.eql(u8, tip, body.ref.target)) {
            req = try std.fmt.allocPrint(gpa, "{s}\n{s}", .{ req, try branchProof(ctx, tip, body.ref.target) });
        };
        // a move this push checked is one the page would approve itself on a local node
        const approve: ?[]const u8 = if (body == .ref and !deleting and move != null and move.?.checked) "Move branch" else null;
        // HV-197: a ref move this push didn't check (a force-push), or a deletion: the keeper asks
        const q: Question = .{
            .what = if (body != .ref) "confirm Hive's question" else try confirmWhat(gpa, &.{try std.fmt.allocPrint(gpa, "{s} {s}", .{ if (deleting) "deleting" else "the force-push of", shortRef(body.ref.name) })}),
            .asks = body == .ref and approve == null,
            .approve = approve,
        };
        if (try keeperSign(c, ctx, s.kp, req, q)) |line| return line;
        // no answer: a node in local mode never hands the keeper the hive, so it
        // couldn't check; asked to ask instead, as the page does
        return try keeperSign(c, ctx, s.kp, try std.fmt.allocPrint(gpa, "sign-unchecked\n{s}", .{head}), .{ .what = q.what, .asks = false, .approve = approve }) orelse
            fatal("Hive's keeper on your node didn't sign {s}", .{@tagName(body)});
    }

    /// HV-185: a push's batch of refs. Paired, it goes with the commits of
    /// each branch it moves (one list, at most `max_proof` in all; "-" for a
    /// move with none), and the keeper checks each entry as it checks a ref.
    /// `checks`: the refs this push moves; the batch's other entries (a
    /// compaction's) are the signer's slots as they are.
    pub fn signRefs(s: Signer, ctx: *Ctx, body: records.Refs, checks: []const EntryCheck) ![]const u8 {
        const gpa = ctx.gpa;
        const c = s.keeper orelse return records.sign(gpa, s.kp, ctx.params, .{ .refs = body });
        try records.checkBody(.{ .refs = body });
        const head = try std.fmt.allocPrint(gpa, "hive\n{x}\n{s}", .{ ctx.params, try records.formatBody(gpa, .{ .refs = body }) });
        var proof: std.ArrayList(u8) = .empty;
        var commits: usize = 0;
        var incomplete = false;
        var all_checked = true; // what a local node's question may be answered with, below
        var asked: std.ArrayList([]const u8) = .empty; // HV-197: what the keeper asks about, named
        for (checks) |ch| {
            const e = findEntry(body.entries, ch.name).?;
            const deleting = std.mem.allEqual(u8, e.target, '0');
            if (!ch.checked or (deleting and ch.tip != null)) { // a force-push, or deleting a ref that's there
                all_checked = false;
                try asked.append(gpa, try std.fmt.allocPrint(gpa, "{s} {s}", .{ if (deleting) "deleting" else "the force-push of", shortRef(ch.name) }));
            }
            const tip = ch.tip orelse continue;
            if (deleting or std.mem.eql(u8, tip, e.target)) continue;
            const lines_ = try branchProof(ctx, tip, e.target);
            const n = if (std.mem.eql(u8, lines_, "-")) 0 else std.mem.count(u8, lines_, "\n") + 1;
            if (n == 0 or commits + n > max_proof) {
                incomplete = true;
                continue;
            }
            commits += n;
            try proof.print(gpa, "\n{s}", .{lines_});
        }
        if (incomplete) try proof.appendSlice(gpa, "\n-");
        const req = try std.fmt.allocPrint(gpa, "sign\n{s}{s}", .{ head, proof.items });
        // a local node never hands the keeper the hive: it asks about the batch, which this
        // push checked itself ("Sign" when the batch has deletions: its own, as they are)
        const zeros = for (body.entries) |e| {
            if (std.mem.allEqual(u8, e.target, '0')) break true;
        } else false;
        const approve: ?[]const u8 = if (!all_checked) null else if (zeros) "Sign" else "Move branch";
        // HV-197: a force-push or a deletion in the batch: the keeper asks
        const q: Question = .{ .what = try confirmWhat(gpa, asked.items), .asks = !all_checked, .approve = approve };
        if (try keeperSign(c, ctx, s.kp, req, q)) |line| return line;
        return try keeperSign(c, ctx, s.kp, try std.fmt.allocPrint(gpa, "sign-unchecked\n{s}", .{head}), .{ .what = q.what, .asks = false, .approve = approve }) orelse
            fatal("Hive's keeper on your node didn't sign the branches and tags", .{});
    }
};

/// HV-185: a ref a batch moves, as `MoveCheck` says for one ref: its tip in
/// the hive now (null: a new one), and whether this push checked the move
/// (a fast-forward, or nothing to check).
pub const EntryCheck = struct { name: []const u8, tip: ?[]const u8, checked: bool };

/// The signer for a push to a hive: the user's Hive key if this machine is
/// paired and that key is the owner or a maintainer, else the device key if
/// it is; null (after saying why) if neither. A dry run (HV-81) doesn't make
/// a device key: without one, no key of this machine is a maintainer, as a
/// real push would find with the key it made.
pub fn chooseSigner(ctx: *Ctx, recs: []const records.Record, dry_run: bool) !?Signer {
    const gpa = ctx.gpa;
    const kp = (if (dry_run) try existingDeviceKey(gpa, ctx.io, ctx.env) else try deviceKey(gpa, ctx.io, ctx.env)) orelse {
        warn("this machine has no device key yet, so it isn't a maintainer of this hive. Pair this machine with your Hive key (git hive pair) to push as yourself.", .{});
        return null;
    };
    const device = kp.public_key.toBytes();
    const user: ?records.Key = switch (ctx.source) {
        .node => |c| try pairedKey(c, gpa, kp),
        .dir => null,
    };
    if (user) |u| if (isKeeper(gpa, recs, ctx.owner, u)) return .{ .me = u, .kp = kp, .keeper = ctx.source.node };
    if (isKeeper(gpa, recs, ctx.owner, device)) return .{ .me = device, .kp = kp };
    var b58: [64]u8 = undefined;
    if (user) |u| {
        warn("neither your Hive key {s} nor this machine's device key is a maintainer of this hive. Its owner adds you in the hive's Settings.", .{freenet.types.encodeBase58(&b58, &u)});
        return null;
    }
    // HV-197: paired with an earlier release's keeper, which still holds the key: not "pair again"
    if (ctx.source == .node) if (try takeoverHint(ctx.source.node, gpa, kp)) |line| {
        warn("{s}", .{line});
        return null;
    };
    warn("this machine's device key {s} isn't a maintainer of this hive. Pair this machine with your Hive key (git hive pair) to push as yourself, or the owner adds the device key in the hive's Settings (git hive whoami prints it).", .{freenet.types.encodeBase58(&b58, &device)});
    return null;
}

/// The keeper on the user's node: the delegate Hive's page registers, keyed
/// by its code hash (this build's keeper) and its params, the app's id.
fn keeperDelegate() struct { key: freenet.types.DelegateKey, params: [32]u8 } {
    const params = base58Key(std.mem.trim(u8, app_id_txt, " \r\n")) catch @panic("app_id.txt isn't an app id");
    return .{ .key = .{ .key = freenet.types.blake3(&.{ &keeper_code.hash, &params }), .code_hash = keeper_code.hash }, .params = params };
}

/// What a device signs for a keeper request (keeper.zig `deviceMessage`).
fn deviceMessage(gpa: Allocator, keeper_params: []const u8, request: []const u8) ![]const u8 {
    return std.fmt.allocPrint(gpa, "hive-v1 device {x}\n{s}", .{ keeper_params, request });
}

/// A request to the keeper as this paired device: "device <key> <sig>\n<request>".
fn deviceRequest(gpa: Allocator, kp: Ed25519.KeyPair, keeper_params: []const u8, request: []const u8) ![]const u8 {
    const sig = try kp.sign(try deviceMessage(gpa, keeper_params, request), null);
    return std.fmt.allocPrint(gpa, "device {x} {x}\n{s}", .{ &kp.public_key.toBytes(), &sig.toBytes(), request });
}

pub const KeeperAnswer = union(enum) { reply: freenet.client.DelegateReply, refused: []const u8 };

fn askKeeper(c: *Client, gpa: Allocator, kp: Ed25519.KeyPair, request: []const u8) !KeeperAnswer {
    return keeperCall(c, gpa, kp, request) catch |err| switch (err) {
        error.Timeout => timeout.fail(),
        else => |e| return e,
    };
}

/// A request to the keeper as this paired device: its reply, or what the
/// node said refusing it. error.Timeout instead of ending the program, for
/// `git hive mcp` (HV-78), which answers on.
pub fn keeperCall(c: *Client, gpa: Allocator, kp: Ed25519.KeyPair, request: []const u8) !KeeperAnswer {
    return keeperCallAt(c, gpa, kp, keeper_code.hash, request);
}

/// `keeperCall` to the keeper with code `code`: this build's, or an earlier release's (HV-197).
fn keeperCallAt(c: *Client, gpa: Allocator, kp: Ed25519.KeyPair, code: [32]u8, request: []const u8) !KeeperAnswer {
    const params = keeperDelegate().params;
    const key: freenet.types.DelegateKey = .{ .key = freenet.types.blake3(&.{ &code, &params }), .code_hash = code };
    const payload = try deviceRequest(gpa, kp, &params, request);
    var waits: usize = 0;
    while (true) {
        const r = c.sendToDelegate(gpa, key, &params, payload) catch |err| switch (err) {
            error.NodeError => return .{ .refused = try gpa.dupe(u8, c.lastError()) },
            // HV-197: the node's backoff after a delegate's error on this connection (a question
            // closed unanswered is one: "not approved"): 100 ms, doubling to 30 s. Waited out.
            error.DelegateRateLimited => {
                waits += 1;
                if (waits > max_backoff_waits) return err;
                const ms: i64 = if (c.retryAfter()) |d| @min(d.toMilliseconds(), 30_000) else 1000;
                c.io.sleep(.fromMilliseconds(ms + 50), .awake) catch {};
                continue;
            },
            else => |e| return e,
        };
        return .{ .reply = r };
    }
}

/// HV-197: how many times a keeper request waits out the node's delegate backoff before failing.
const max_backoff_waits = 6;

/// The user's Hive key if this machine is paired with it, else null.
pub fn pairedKey(c: *Client, gpa: Allocator, kp: Ed25519.KeyPair) !?records.Key {
    return switch (try askKeeper(c, gpa, kp, "whoami")) {
        .refused => null, // not paired, or no keeper of this version on the node
        .reply => |r| if (r.payloads.len > 0) records.key32(r.payloads[0]) catch null else null,
    };
}

/// HV-197: how long an earlier keeper is asked `whoami`: one that isn't on the node is refused at once.
const earlier_keeper_s = 10;

/// HV-197: the user's Hive key as an earlier release's keeper on this node holds it for this
/// paired machine (release/hashes.txt's keeper lines, newest first), when this build's keeper
/// doesn't: a release with a new keeper starts it with empty secrets, until Hive's page carries
/// the key over ("Export my key"), and the paired devices with it. Null when none has it (this
/// machine isn't paired, or the node has no earlier keeper). A node that doesn't answer in time
/// reads as none: the connection is then left to the caller's next message, never used again.
pub fn earlierKeeperKey(c: *Client, gpa: Allocator, kp: Ed25519.KeyPair) !?records.Key {
    return earlierKeeperKeyIn(c, gpa, kp, hashes_txt);
}

fn earlierKeeperKeyIn(c: *Client, gpa: Allocator, kp: Ed25519.KeyPair, text: []const u8) !?records.Key {
    const was = c.timeout;
    c.timeout = .fromSeconds(earlier_keeper_s);
    defer c.timeout = was;
    for (try olderCodes(gpa, text, "keeper", keeper_code.hash)) |code| {
        const ans = keeperCallAt(c, gpa, kp, code, "whoami") catch |err| switch (err) {
            error.Timeout => return null,
            else => |e| return e,
        };
        switch (ans) {
            .refused => continue, // not on this node, or this machine isn't paired there either
            .reply => |r| if (r.payloads.len > 0) if (records.key32(r.payloads[0]) catch null) |k| return k,
        }
    }
    return null;
}

/// HV-197: what to do when this machine is paired with the user's key in an earlier keeper
/// (`earlierKeeperKey`) but not in this build's: not "pair again".
pub fn takeoverLine(gpa: Allocator, node: []const u8) ![]const u8 {
    return std.fmt.allocPrint(gpa, "your Hive key is still in the earlier version of Hive on your node: open Hive's page once ({s}) and confirm \"Export my key\" in your node's question, so this version takes it over. This machine stays paired: no need to pair again.", .{try pageUrl(gpa, node)});
}

/// HV-197: `takeoverLine` for this run's node, if an earlier keeper holds the key for this
/// machine; null otherwise (then "not paired" is right).
pub fn takeoverHint(c: *Client, gpa: Allocator, kp: Ed25519.KeyPair) !?[]const u8 {
    _ = try earlierKeeperKey(c, gpa, kp) orelse return null;
    return try takeoverLine(gpa, if (timeout.node.len > 0) timeout.node else "127.0.0.1:7509");
}

// ---- HV-197: a keeper's questions: where, how long, and asked again --------------------------

/// HV-197: how long a network node keeps a keeper's question open in its own window
/// (freenet-zig docs/delegates.md, "Asking the user": "waits for a click (60 s on current
/// nodes)"). It then closes it with an empty answer, which the keeper reads as "not approved",
/// as it reads Cancel: it can't tell them apart (telling them apart is a keeper change).
pub const node_question_s = 60;
/// HV-197: a "not approved" that comes this long after the question went out, or later, is the
/// node closing it unanswered: a person who chooses Cancel does it sooner.
pub const unanswered_after_s = node_question_s - 5;
/// HV-197: how many times in all a question nobody answered is asked.
pub const question_tries = 3;
/// HV-197: how long a request that may raise a question waits for its answer: the node's
/// window and some (the page's own wait is 90 s). Not `hive.timeout`'s two minutes less.
const question_wait_s = node_question_s + 30;

/// HV-197: what a "not approved" `elapsed_ms` after the request was.
pub const NotApproved = enum { declined, unanswered };

pub fn notApproved(elapsed_ms: i64) NotApproved {
    return if (elapsed_ms >= unanswered_after_s * std.time.ms_per_s) .unanswered else .declined;
}

/// HV-197: Hive's page on the user's node `node` (host:port): on a network node the keeper's
/// questions open over it.
pub fn pageUrl(gpa: Allocator, node: []const u8) ![]const u8 {
    return std.fmt.allocPrint(gpa, "http://{s}/v1/contract/web/{s}/", .{ node, std.mem.trim(u8, app_id_txt, " \r\n") });
}

/// HV-197: the line said before a keeper request that raises a question (`what`: "confirm the
/// compaction"), and again when the node closed it unanswered (`try_` 2 and 3): where it's
/// asked, and for how long. One wording for every question the helper waits on.
pub fn questionLine(gpa: Allocator, what: []const u8, node: []const u8, try_: usize) ![]const u8 {
    const url = try pageUrl(gpa, node);
    if (try_ <= 1) return std.fmt.allocPrint(gpa, "hive: {s} in your browser within {d} s: your Freenet node asks in its own window on Hive's page ({s}; open it if it isn't open). A node in local mode asks here instead.", .{ what, node_question_s, url });
    return std.fmt.allocPrint(gpa, "hive: nobody answered in {d} s, so your node closed the question. Asking again ({d} of {d}): {s} in your browser, on Hive's page ({s}).", .{ node_question_s, try_, question_tries, what, url });
}

/// HV-197: what's said when a question went unanswered every time.
pub fn unansweredLine(gpa: Allocator, what: []const u8) ![]const u8 {
    return std.fmt.allocPrint(gpa, "nobody answered your node's question ({s}) in {d} s, {d} times: nothing was signed. Run the command again when you're at your browser", .{ what, node_question_s, question_tries });
}

/// HV-197: `questionLine`, on the terminal, with the terminal's bell.
fn sayQuestion(gpa: Allocator, what: []const u8, try_: usize) void {
    if (builtin.is_test) return;
    const line = questionLine(gpa, what, if (timeout.node.len > 0) timeout.node else "127.0.0.1:7509", try_) catch return;
    std.debug.print("{s}\x07\n", .{line});
}

/// HV-197: a keeper request that may raise a question.
pub const Question = struct {
    /// what the user is asked to do: "confirm the compaction"
    what: []const u8,
    /// the keeper asks (a compaction, a force-push): say where and how long before sending.
    /// Without it nothing is said first; a question that closes unanswered is still asked again.
    asks: bool,
    /// a node in local mode hands the question back: the label this request answers it with
    /// (one the helper checked itself), else it's asked on the terminal
    approve: ?[]const u8 = null,
};

/// HV-197: a ref as a question names it: a branch by its name, a tag as "tag <name>".
pub fn shortRef(name: []const u8) []const u8 {
    if (std.mem.startsWith(u8, name, "refs/heads/")) return name["refs/heads/".len..];
    return name;
}

/// HV-197: "confirm the force-push of main", naming at most 3 of `items`, then how many more.
fn confirmWhat(gpa: Allocator, items: []const []const u8) ![]const u8 {
    if (items.len == 0) return "confirm Hive's question";
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(gpa, "confirm ");
    const shown = @min(items.len, 3);
    for (items[0..shown], 0..) |it, i| {
        if (i > 0) try out.appendSlice(gpa, if (i == shown - 1 and items.len == shown) " and " else ", ");
        try out.appendSlice(gpa, it);
    }
    if (items.len > shown) try out.print(gpa, " and {d} more", .{items.len - shown});
    return out.toOwnedSlice(gpa);
}

/// HV-197: how a keeper request that may raise a question ended.
pub const Asked = union(enum) {
    /// the keeper's reply: its payloads (a signature, "ok"), or none
    reply: freenet.client.DelegateReply,
    /// the user said no
    declined,
    /// nobody answered, `question_tries` times
    unanswered,
    /// refused for another reason (the keeper's words)
    refused: []const u8,
    /// the node didn't answer the request at all
    timed_out,
};

/// HV-197: sends `request` to the keeper as this paired device and waits for its question to be
/// answered: on a network node the node asks in its own window, and a question it closed
/// unanswered (a "not approved" after `unanswered_after_s`) is sent again, `question_tries` times
/// in all, saying so: nothing was stored twice for it (a push's or a compaction's pieces are
/// stored before the question). A node in local mode hands the question back: answered with
/// `q.approve`, or on the terminal.
pub fn keeperAsk(c: *Client, gpa: Allocator, io: Io, kp: Ed25519.KeyPair, request: []const u8, q: Question) !Asked {
    const was = c.timeout;
    c.timeout = .fromSeconds(@max(timeout.seconds, question_wait_s));
    defer c.timeout = was;
    var req = request;
    var try_: usize = 1;
    var local = false; // the question came back to be answered here: a "no" is a person's
    if (q.asks) sayQuestion(gpa, q.what, try_);
    while (true) {
        const start = Io.Timestamp.now(io, .awake).nanoseconds;
        const answer = keeperCall(c, gpa, kp, req) catch |err| switch (err) {
            error.Timeout => return .timed_out,
            else => |e| return e,
        };
        const elapsed_ms: i64 = @intCast(@divTrunc(Io.Timestamp.now(io, .awake).nanoseconds - start, std.time.ns_per_ms));
        switch (answer) {
            .refused => |why| {
                if (std.mem.indexOf(u8, why, "not approved") == null) return .{ .refused = why };
                if (local or notApproved(elapsed_ms) == .declined) return .declined;
                if (try_ >= question_tries) return .unanswered;
                try_ += 1;
                sayQuestion(gpa, q.what, try_);
                req = request;
            },
            .reply => |r| {
                if (r.payloads.len > 0 or r.prompts.len == 0) return .{ .reply = r };
                const p = r.prompts[0];
                const label = if (q.approve) |a| (for (p.labels) |l| {
                    if (std.mem.eql(u8, l, a)) break a;
                } else null) else null;
                const chosen = label orelse askTerminal(io, p.message, p.labels) orelse "";
                local = true;
                req = try std.fmt.allocPrint(gpa, "answer {d}\n{s}", .{ p.request_id, chosen });
            },
        }
    }
}

/// Sends a sign request; returns the signed line, or null if the keeper sent
/// nothing (it waits for a hive read a local node never answers). A question
/// the node handed back (local mode) is answered with `approve` when it
/// offers it, else asked in the terminal; one a network node closed
/// unanswered is asked again (HV-197).
pub fn keeperSign(c: *Client, ctx: *Ctx, kp: Ed25519.KeyPair, request: []const u8, q: Question) !?[]const u8 {
    return switch (try keeperAsk(c, ctx.gpa, ctx.io, kp, request, q)) {
        .reply => |r| if (r.payloads.len > 0) r.payloads[0] else null,
        .declined => fatal("cancelled: nothing was signed", .{}),
        .unanswered => fatal("{s}", .{try unansweredLine(ctx.gpa, q.what)}),
        .refused => |why| fatal("Hive's keeper on your node refused to sign: {s}", .{keeperWhy(why)}),
        .timed_out => timeout.fail(),
    };
}

/// HV-197: how a compaction's signing ended.
pub const CompactionSigned = union(enum) { line: []const u8, declined, unanswered };

/// HV-116 (`git hive compact`): signs a compaction's record, a comb with
/// covers, after the question a compaction always gets (HV-44). Paired, the
/// keeper asks: a network node in its own window for `node_question_s`
/// (HV-197: said before, and asked again when nobody answered, without
/// storing anything again), a local node hands the question back and it's
/// asked on the terminal. With the device key alone no keeper is involved,
/// so `question` is asked on the terminal here: without it a script could
/// compact where the keeper wouldn't let it.
pub fn signCompaction(s: Signer, ctx: *Ctx, body: records.Body, question: []const u8) !CompactionSigned {
    const gpa = ctx.gpa;
    const c = s.keeper orelse {
        const chosen = askTerminal(ctx.io, question, &.{ "Cancel", "Compact" }) orelse return .declined;
        return if (std.mem.eql(u8, chosen, "Compact")) .{ .line = try records.sign(gpa, s.kp, ctx.params, body) } else .declined;
    };
    try records.checkBody(body);
    const head = try std.fmt.allocPrint(gpa, "hive\n{x}\n{s}", .{ ctx.params, try records.formatBody(gpa, body) });
    const q: Question = .{ .what = "confirm the compaction", .asks = true };
    var asked = try keeperAsk(c, gpa, ctx.io, s.kp, try std.fmt.allocPrint(gpa, "sign\n{s}", .{head}), q);
    // no answer: a node in local mode never hands the keeper the hive (as `Signer.sign`)
    if (asked == .reply and asked.reply.payloads.len == 0)
        asked = try keeperAsk(c, gpa, ctx.io, s.kp, try std.fmt.allocPrint(gpa, "sign-unchecked\n{s}", .{head}), .{ .what = q.what, .asks = false });
    return switch (asked) {
        .reply => |r| if (r.payloads.len > 0) .{ .line = r.payloads[0] } else fatal("Hive's keeper on your node didn't sign the compaction", .{}),
        .declined => .declined,
        .unanswered => .unanswered,
        .refused => |why| fatal("Hive's keeper on your node refused to sign: {s}", .{keeperWhy(why)}),
        .timed_out => fatal("your node didn't answer the compaction's question in {d} s: nothing was signed. The new push is stored but nothing lists it; run the command again", .{@max(timeout.seconds, question_wait_s)}),
    };
}

/// The keeper's own message out of the node's error.
pub fn keeperWhy(err: []const u8) []const u8 {
    const prefix = "DelegateExecutionError: ";
    return if (std.mem.startsWith(u8, err, prefix)) err[prefix.len..] else err;
}

/// A keeper question on the terminal (git owns stdin and stdout): the chosen
/// label, or null for none (no terminal, or the safe first choice).
pub fn askTerminal(io: Io, question: []const u8, labels: []const []const u8) ?[]const u8 {
    if (builtin.os.tag == .windows) {
        // HV-172: the console, when the user sees it (src/helper/terminal.zig says why)
        switch (terminal.windowsPlace()) {
            .console => return terminal.askConsole(question, labels) catch {
                warn("Hive asks: {s} There's no terminal to answer in, so nothing is signed: run the command in a terminal, or answer in Hive's page on a network node.", .{question});
                return null;
            },
            .git_bash => warn("Hive asks: {s} Git Bash's window can't answer this helper, so nothing is signed: run the command in cmd, PowerShell or Windows Terminal, or answer in Hive's page on a network node.", .{question}),
            .none => warn("Hive asks: {s} There's no terminal to answer in, so nothing is signed: run the command in a terminal, or answer in Hive's page on a network node.", .{question}),
        }
        return null;
    }
    const tty = terminal.openTty(io) orelse {
        warn("Hive asks: {s} There's no terminal to answer in, so nothing is signed.", .{question});
        return null;
    };
    defer tty.close(io);
    return terminal.askTty(io, tty, question, labels);
}

/// At most this many commits go with a branch move, as the page sends (web/model.js MAX_PROOF).
const max_proof = 2000;

/// What goes with a branch move: the commits `new` has and `tip` doesn't
/// (`git rev-list new ^tip`), each its raw object in hex, one per line. The
/// keeper hashes them and follows their parents from `new`: reaching `tip`
/// keeps the branch's commits, not reaching it drops some ("Force-push"). A
/// move back to an older commit has none of its own: then `new` alone, which
/// doesn't reach `tip` either. "-" when there are more than `max_proof` or git
/// doesn't have `tip` (the keeper then asks, saying it couldn't check).
fn branchProof(ctx: *Ctx, tip: []const u8, new: []const u8) ![]const u8 {
    const gpa = ctx.gpa;
    if (try missingObjects(ctx, &.{tip}) > 0) return "-";
    const ids = try gitTry(ctx, &.{ "rev-list", try std.fmt.allocPrint(gpa, "--max-count={d}", .{max_proof + 1}), new, try std.fmt.allocPrint(gpa, "^{s}", .{tip}) }) orelse return "-";
    var list_: std.ArrayList([]const u8) = .empty;
    var it = std.mem.tokenizeAny(u8, ids, "\r\n");
    while (it.next()) |id| try list_.append(gpa, id);
    if (list_.items.len > max_proof) return "-";
    if (list_.items.len == 0) try list_.append(gpa, new);
    const input = try std.mem.join(gpa, "\n", list_.items);
    const objects = try gitTryPipe(ctx, &.{ "cat-file", "--batch" }, try std.fmt.allocPrint(gpa, "{s}\n", .{input})) orelse return "-";
    return commitsHex(gpa, objects) catch "-";
}

/// `git cat-file --batch` output ("<id> <type> <size>\n<object>\n" each) as lowercase hex lines.
fn commitsHex(gpa: Allocator, batch: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    var pos: usize = 0;
    while (pos < batch.len) {
        const nl = std.mem.indexOfScalarPos(u8, batch, pos, '\n') orelse return error.InvalidBatch;
        var head = std.mem.splitScalar(u8, batch[pos..nl], ' ');
        _ = head.next();
        if (!std.mem.eql(u8, head.next() orelse "", "commit")) return error.InvalidBatch;
        const size = std.fmt.parseInt(usize, head.next() orelse "", 10) catch return error.InvalidBatch;
        if (nl + 1 + size > batch.len) return error.InvalidBatch;
        if (out.items.len > 0) try out.append(gpa, '\n');
        try out.print(gpa, "{x}", .{batch[nl + 1 ..][0..size]});
        pos = nl + 1 + size + 1;
    }
    return out.items;
}

/// A ref's effective target in the hive now, or null.
pub fn tipOf(refs: []const hive.Effective, name: []const u8) ?[]const u8 {
    for (refs) |r| if (std.mem.eql(u8, r.name, name)) return r.target;
    return null;
}

// ---- the device key ------------------------------------------------------------------------

fn deviceKeyPath(gpa: Allocator, env: *std.process.Environ.Map) ![]const u8 {
    return keyPathFor(gpa, env, builtin.os.tag == .windows) catch |err| switch (err) {
        error.NoHome => fatal("{s} isn't set: set HIVE_DEVICE_KEY to where the device key lives", .{if (builtin.os.tag == .windows) "APPDATA" else "HOME"}),
        else => |e| return e,
    };
}

/// HIVE_DEVICE_KEY, else $XDG_CONFIG_HOME/hive/device.key, else
/// %APPDATA%\hive\device.key on Windows (not HOME: Git for Windows sets it
/// for its children, a folder Windows programs don't keep settings in) or
/// ~/.config/hive/device.key elsewhere.
fn keyPathFor(gpa: Allocator, env: *std.process.Environ.Map, windows: bool) error{ NoHome, OutOfMemory }![]const u8 {
    if (env.get("HIVE_DEVICE_KEY")) |p| return p;
    if (env.get("XDG_CONFIG_HOME")) |x| if (x.len > 0) return std.fmt.allocPrint(gpa, "{s}/hive/device.key", .{x});
    if (windows) {
        const appdata = env.get("APPDATA") orelse return error.NoHome;
        if (appdata.len == 0) return error.NoHome;
        return std.fmt.allocPrint(gpa, "{s}\\hive\\device.key", .{appdata});
    }
    const home = env.get("HOME") orelse return error.NoHome;
    return std.fmt.allocPrint(gpa, "{s}/.config/hive/device.key", .{home});
}

/// This machine's key: read, or made on first use (64 hex of the seed, readable by its owner only).
fn deviceKey(gpa: Allocator, io: Io, env: *std.process.Environ.Map) !Ed25519.KeyPair {
    if (try existingDeviceKey(gpa, io, env)) |kp| return kp;
    const path = try deviceKeyPath(gpa, env);
    const cwd = Io.Dir.cwd();
    var seed: [32]u8 = undefined;
    io.random(&seed);
    if (std.fs.path.dirname(path)) |dir| try cwd.createDirPath(io, dir);
    // readable by its owner only: 0600; on Windows, %APPDATA%'s inherited ACL
    // (the user, SYSTEM, Administrators) does that, and permissions are attributes
    const f = try cwd.createFile(io, path, .{ .exclusive = true, .permissions = if (builtin.os.tag == .windows) .default_file else @enumFromInt(0o600) });
    defer f.close(io);
    try f.writeStreamingAll(io, &(std.fmt.bytesToHex(seed, .lower) ++ "\n".*));
    warn("made a device key for this machine in {s}: back it up, keep it private", .{path});
    return Ed25519.KeyPair.generateDeterministic(seed) catch unreachable;
}

/// This machine's key if it has one (a dry run makes none, HV-81).
fn existingDeviceKey(gpa: Allocator, io: Io, env: *std.process.Environ.Map) !?Ed25519.KeyPair {
    return readDeviceKey(gpa, io, env) catch |err| switch (err) {
        error.BadDeviceKey => fatal("{s} isn't a device key (64 hex characters)", .{try deviceKeyPath(gpa, env)}),
        error.NoHome => fatal("{s} isn't set: set HIVE_DEVICE_KEY to where the device key lives", .{if (builtin.os.tag == .windows) "APPDATA" else "HOME"}),
        else => |e| return e,
    };
}

/// This machine's device key if it has one (null: none yet), never made
/// here; errors instead of ending the program, for `git hive mcp` (HV-78).
pub fn readDeviceKey(gpa: Allocator, io: Io, env: *std.process.Environ.Map) !?Ed25519.KeyPair {
    const path = try keyPathFor(gpa, env, builtin.os.tag == .windows);
    var seed: [32]u8 = undefined;
    const text = Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(1024)) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => |e| return e,
    };
    const hex = std.mem.trim(u8, text, " \n\r");
    if (hex.len != 64) return error.BadDeviceKey;
    _ = std.fmt.hexToBytes(&seed, hex) catch return error.BadDeviceKey;
    return Ed25519.KeyPair.generateDeterministic(seed) catch unreachable;
}

/// `git hive <command>`: whoami, pair, mcp, reseed, pr, source, compact, version, update.
fn hiveCommand(gpa: Allocator, io: Io, env: *std.process.Environ.Map, args: []const []const u8) !void {
    // HV-78: an MCP server on stdin and stdout (src/helper/mcp.zig), before the device key: it never makes one (posting reads it, refusing without a pairing)
    if (args.len == 1 and std.mem.eql(u8, args[0], "mcp")) return mcp.run(gpa, io, env);
    // HV-89: needs no key, so no device key is made
    if (args.len >= 1 and std.mem.eql(u8, args[0], "reseed")) return reseed.command(gpa, io, env, args[1..]);
    // HV-102: neither needs a key
    if (args.len == 1 and (std.mem.eql(u8, args[0], "version") or std.mem.eql(u8, args[0], "--version"))) return update.versionCommand(gpa, io);
    if (args.len >= 1 and std.mem.eql(u8, args[0], "update")) return update.command(gpa, io, env, args[1..]);
    // HV-110: reads only, so no device key is made
    if (args.len >= 1 and std.mem.eql(u8, args[0], "pr")) return pr.command(gpa, io, env, args[1..]);
    // HV-104: a tag's source archive; needs no key
    if (args.len >= 1 and std.mem.eql(u8, args[0], "source")) return source_cmd.command(gpa, io, env, args[1..]);
    // HV-116: a repository's pushes made one from this clone (its --dry-run makes no device key)
    if (args.len >= 1 and std.mem.eql(u8, args[0], "compact")) return compact.command(gpa, io, env, args[1..]);
    // HV-191 step 4: the merge policy's view of the branches, and a maintainer's approval
    if (args.len >= 1 and std.mem.eql(u8, args[0], "policy")) return guard.policyCommand(gpa, io, env, args[1..]);
    if (args.len >= 1 and std.mem.eql(u8, args[0], "approve")) return guard.approveCommand(gpa, io, env, args[1..]);
    // HV-101: issues and pull requests from GitHub or Forgejo, posted as the paired user (no device key made)
    if (args.len >= 1 and std.mem.eql(u8, args[0], "import")) return importer.command(gpa, io, env, args[1..]);
    // HV-166: commits signed with the Hive key; `sign` is git's signing program by hand (git hive sign -Y sign …)
    if (args.len >= 1 and std.mem.eql(u8, args[0], "signing")) return signing.command(gpa, io, env, args[1..]);
    if (args.len >= 2 and std.mem.eql(u8, args[0], "sign") and std.mem.eql(u8, args[1], "-Y")) return signing.sshProgram(gpa, io, env, args[1..]);
    const pair = args.len == 1 and std.mem.eql(u8, args[0], "pair");
    if (!(pair or (args.len == 1 and std.mem.eql(u8, args[0], "whoami")))) fatal("usage: git hive whoami | git hive pair | git hive mcp | git hive reseed [--dry-run] [<remote>] | git hive pr <id> [<remote>] [--rev <n>] | git hive source <tag> [<remote>] | git hive compact [--dry-run] [--full] [<remote>] | git hive policy [<branch>] [--seal] [<remote>] | git hive approve <branch> [<commit>] [<remote>] | git hive import github <owner>/<repo> [<remote>] [--dry-run] | git hive signing on [--global] [--force] | off [--global] | status | git hive version | git hive update [--force]", .{});
    const kp = try deviceKey(gpa, io, env);
    const pk = kp.public_key.toBytes();
    var b58: [64]u8 = undefined;
    var buf: [512]u8 = undefined;
    var w = Io.File.stdout().writerStreaming(io, &buf);
    // the node, if it's there: whether this machine is paired (HV-79)
    var client: ?Client = null;
    if (env.get("HIVE_STATES_DIR") == null) client = connectNodeQuiet(gpa, io);
    const user: ?records.Key = if (client) |*c| try pairedKey(c, gpa, kp) else null;
    // HV-197: not paired with this version's keeper, but with an earlier one that still holds the key
    const takeover: ?[]const u8 = if (user == null) if (client) |*c| try takeoverHint(c, gpa, kp) else null else null;
    if (!pair) {
        try w.interface.print("{s}\n", .{freenet.types.encodeBase58(&b58, &pk)});
        if (user) |u| try w.interface.print("{s}\n", .{freenet.types.encodeBase58(&b58, &u)});
        try w.interface.flush();
        std.debug.print("The first line is this machine's Hive device key ({s}).\n", .{try deviceKeyPath(gpa, env)});
        if (user != null) {
            std.debug.print("The second is your Hive key: this machine is paired with it, so git pushes as you.\n", .{});
        } else if (takeover) |line| {
            std.debug.print("This machine is paired, but {s}\n", .{line});
        } else std.debug.print("To push as yourself, pair this machine with your Hive key: git hive pair. Or a hive's owner adds the device key as a maintainer in the hive's Settings.\n", .{});
        return;
    }
    // pair: the key to add, and whether it already is
    try w.interface.print("{x}\n", .{&pk});
    try w.interface.flush();
    if (user) |u| {
        std.debug.print("This machine is paired: git signs as your Hive key {s}. To unpair it, remove it in Hive: Home, Devices tab.\n", .{freenet.types.encodeBase58(&b58, &u)});
        // HV-166: signing commits with that key too, offered once it's paired
        return signing.offer(gpa, io, env);
    }
    if (takeover) |line| {
        std.debug.print("This machine is paired, but {s}\n", .{line});
        return;
    }
    std.debug.print(
        \\The line above is this machine's device key. To pair it with your Hive key:
        \\  1. Open Hive on your Freenet node{s}, then Home's Devices tab.
        \\  2. Paste the key, name this machine, and choose Pair; your node asks you to confirm.
        \\  3. Run git hive pair again to check: from then on, git pushes as you.
        \\
    , .{if (client == null) " (it isn't running, or isn't at hive.node)" else ""});
}

/// `connectNode`, or null if the node isn't there (whoami and pair work without it).
fn connectNodeQuiet(gpa: Allocator, io: Io) ?Client {
    const node = (gitConfig(gpa, io, "hive.node") catch null) orelse "127.0.0.1:7509";
    const colon = std.mem.lastIndexOfScalar(u8, node, ':') orelse return null;
    const port = std.fmt.parseInt(u16, node[colon + 1 ..], 10) catch return null;
    timeout = .{ .node = node, .seconds = 10 };
    return Client.connectWith(gpa, io, node[0..colon], port, .{ .timeout = .fromSeconds(10), .empty_is_missing = true }) catch null;
}

test "push specs, and the numbers new records need" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const u = try parsePush(a, "+refs/heads/x:refs/heads/main");
    try std.testing.expect(u.force);
    try std.testing.expectEqualStrings("refs/heads/x", u.src);
    try std.testing.expectEqualStrings("refs/heads/main", u.dst);
    const del = try parsePush(a, ":refs/heads/old");
    try std.testing.expect(!del.force and del.src.len == 0);

    const owner = records.testKeyPair(1);
    const other = records.testKeyPair(2);
    const opk = owner.public_key.toBytes();
    const params = try records.hiveParams(a, opk, "x");
    const lines = [_][]const u8{
        try records.sign(a, owner, params, .{ .ref = .{ .name = "refs/heads/main", .signer = opk, .seq = 4, .target = records.repeat("a", 40) } }),
        try records.sign(a, other, params, .{ .ref = .{ .name = "refs/heads/main", .signer = other.public_key.toBytes(), .seq = 7, .target = records.repeat("b", 40) } }),
        try records.sign(a, owner, params, .{ .comb = .{ .signer = opk, .n = 2, .id = @splat(1) } }),
        try records.sign(a, other, params, .{ .comb = .{ .signer = other.public_key.toBytes(), .n = 9, .id = @splat(2), .covers = &.{.{ .key = opk, .n = 5 }} } }),
    };
    var recs: [lines.len]records.Record = undefined;
    for (lines, &recs) |l, *r| r.* = try records.parseLine(a, l);
    try std.testing.expectEqual(@as(u64, 8), nextSeq(&recs, "refs/heads/main"));
    try std.testing.expectEqual(@as(u64, 1), nextSeq(&recs, "refs/heads/new"));
    try std.testing.expectEqual(@as(u64, 6), nextN(&recs, opk)); // above the 5 a compaction covers
}

test "about: archived and moved_to, malformed ones ignored (HV-20)" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const owner = records.testKeyPair(1);
    const params = try records.hiveParams(a, owner.public_key.toBytes(), "x");
    const metaWith = struct {
        fn f(al: Allocator, kp: Ed25519.KeyPair, p: []const u8, json: []const u8) !records.Record {
            const b64 = try al.alloc(u8, std.base64.standard.Encoder.calcSize(json.len));
            _ = std.base64.standard.Encoder.encode(b64, json);
            return records.parseLine(al, try records.sign(al, kp, p, .{ .meta = .{ .version = 1, .about = b64 } }));
        }
    }.f;
    const to = records.repeat("ab", 32);
    const moved = try aboutOf(a, &.{try metaWith(a, owner, params, "{\"default_branch\":\"dev\",\"archived\":true,\"moved_to\":{\"owner\":\"" ++ to ++ "\",\"name\":\"new-name\"}}")});
    try std.testing.expect(moved.archived);
    try std.testing.expectEqualStrings("dev", moved.default_branch.?);
    try std.testing.expectEqualStrings("new-name", moved.moved_to.?.name);
    try std.testing.expectEqual(@as(u8, 0xab), moved.moved_to.?.owner[0]);
    for ([_][]const u8{
        "{\"archived\":\"yes\",\"moved_to\":{\"owner\":\"" ++ to ++ "\",\"name\":\"Bad Name\"}}",
        "{\"moved_to\":{\"owner\":\"abc\",\"name\":\"x\"}}",
        "{\"moved_to\":\"x/y\"}",
        "[1,2]",
    }) |json| {
        const ab = try aboutOf(a, &.{try metaWith(a, owner, params, json)});
        try std.testing.expect(!ab.archived and ab.moved_to == null);
    }
    try std.testing.expect((try aboutOf(a, &.{})).moved_to == null);
}

test "a push's lost records, and a rival that wins the tie (HV-14)" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const owner = records.testKeyPair(1);
    const me = owner.public_key.toBytes();
    const params = try records.hiveParams(a, me, "x");
    const t = records.repeat("c", 40);
    const ours = try records.sign(a, owner, params, .{ .ref = .{ .name = "refs/heads/main", .signer = me, .seq = 3, .target = t } });
    const rival = try rivalRefs(a, owner, params, try std.fmt.allocPrint(a, "{s}\n", .{ours}));
    const rr = try records.parseLine(a, std.mem.trimEnd(u8, rival, "\n"));
    try std.testing.expectEqual(@as(u64, 3), rr.body.ref.seq);
    try std.testing.expectEqualStrings(records.repeat("0", 39) ++ "1", rr.body.ref.target);
    try std.testing.expect(std.mem.order(u8, rr.line, ours) == .lt); // the smaller line wins a tie

    var updates = [_]Update{
        .{ .force = false, .src = "HEAD", .dst = "refs/heads/main", .new = t },
        .{ .force = false, .src = "HEAD", .dst = "refs/heads/kept", .new = t },
        .{ .force = false, .src = "x", .dst = "refs/heads/up-to-date", .new = t, .err = "" },
    };
    const comb_a: [32]u8 = @splat(1);
    const comb_b: [32]u8 = @splat(2);
    const now = [_]records.Record{
        rr,
        try records.parseLine(a, try records.sign(a, owner, params, .{ .ref = .{ .name = "refs/heads/kept", .signer = me, .seq = 1, .target = t } })),
        try records.parseLine(a, try records.sign(a, owner, params, .{ .comb = .{ .signer = me, .n = 4, .id = comb_a } })),
    };
    const lost = try lostRecords(a, &now, me, &.{ comb_a, comb_b }, &updates);
    try std.testing.expectEqual(@as(usize, 1), lost.combs.len);
    try std.testing.expectEqual(comb_b, lost.combs[0]);
    try std.testing.expectEqualSlices(usize, &.{0}, lost.refs);
}

test "README names, as the page matches them" {
    for ([_][]const u8{ "README", "readme.md", "ReadMe.txt", "README.rst" }) |n| try std.testing.expect(isReadme(n));
    for ([_][]const u8{ "READMEs", "read.me", "README_old", "x" }) |n| try std.testing.expect(!isReadme(n));
}

test "HV-154: a push is asked at the code that last answered; a hive still at the current code first" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = std.testing.io;
    answered = .{ .{}, .{} };
    defer answered = .{ .{}, .{} };
    const comb_now = freenet.types.codeHash(embedded.comb.get());
    const comb_old: [32]u8 = @splat(0x44);
    const text = try std.fmt.allocPrint(a, "previous comb {x} an earlier release\n", .{&comb_old});
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const put = struct {
        fn f(dir: Io.Dir, code: [32]u8, id: [32]u8, data: []const u8) !void {
            try dir.writeFile(std.testing.io, .{ .sub_path = &std.fmt.bytesToHex(freenet.types.blake3(&.{ &code, &id }), .lower), .data = data });
        }
    }.f;
    const old_push: [32]u8 = @splat(1);
    const new_push: [32]u8 = @splat(2);
    const both: [32]u8 = @splat(3);
    try put(tmp.dir, comb_old, old_push, "an old push");
    try put(tmp.dir, comb_now, new_push, "a new push");
    try put(tmp.dir, comb_old, both, "moved");
    try put(tmp.dir, comb_now, both, "moved");
    var env: std.process.Environ.Map = .init(a);
    var ctx: Ctx = .{ .gpa = a, .io = io, .env = &env, .remote = "origin", .params = "", .owner = @splat(0), .source = .{ .dir = tmp.dir }, .hashes = text };
    try std.testing.expect(answeredCode("comb") == null);
    const o = (try stateOf(&ctx, "comb", embedded.comb.get(), &old_push)).?;
    try std.testing.expectEqualStrings("an old push", o.state);
    try std.testing.expectEqual(comb_old, o.code.?);
    try std.testing.expectEqual(comb_old, answeredCode("comb").?); // learned: the older code goes first now
    const n = (try stateOf(&ctx, "comb", embedded.comb.get(), &new_push)).?;
    try std.testing.expectEqualStrings("a new push", n.state);
    try std.testing.expect(n.code == null);
    try std.testing.expectEqual(comb_now, answeredCode("comb").?);
    // a push at both codes (moved): the same bytes, from whichever answered last
    try std.testing.expectEqualStrings("moved", (try stateOf(&ctx, "comb", embedded.comb.get(), &both)).?.state);
    try std.testing.expect((try stateOf(&ctx, "comb", embedded.comb.get(), &@as([32]u8, @splat(9)))) == null);
    try std.testing.expect(answeredCode("chunk") == null and answeredCode("hive") == null);
}

test "earlier releases' code: current then previous, without this build's; a hive and a push found there (HV-31)" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = std.testing.io;
    const now: [32]u8 = freenet.types.codeHash(embedded.hive.get());
    const old1: [32]u8 = @splat(0x11);
    const old2: [32]u8 = @splat(0x22);
    const comb_old: [32]u8 = @splat(0x33);
    const text = try std.fmt.allocPrint(a,
        \\# a comment
        \\current hive {x}
        \\current comb {x}
        \\previous hive {x} an earlier keeper
        \\previous hive {x} the one before
        \\previous hive {x} listed twice
        \\previous keeper {x} not a hive
        \\previous hive nothex
        \\
    , .{ &now, &comb_old, &old1, &old2, &old1, &old2 });
    const codes = try olderCodes(a, text, "hive", now);
    try std.testing.expectEqual(@as(usize, 2), codes.len); // this build's own code is skipped
    try std.testing.expectEqual(old1, codes[0]);
    try std.testing.expectEqual(old2, codes[1]);
    try std.testing.expectEqual(@as(usize, 1), (try olderCodes(a, text, "comb", freenet.types.codeHash(embedded.comb.get()))).len);
    try std.testing.expectEqual(@as(usize, 0), (try olderCodes(a, "", "hive", now)).len);
    // HV-197: the helper's copy holds the earlier keepers, never this build's own
    try std.testing.expect(std.mem.indexOf(u8, hashes_txt, &std.fmt.bytesToHex(keeper_code.hash, .lower)) == null);
    for (try olderCodes(a, hashes_txt, "keeper", keeper_code.hash)) |code| try std.testing.expect(!std.mem.eql(u8, &code, &keeper_code.hash));

    // states named by contract id, as HIVE_STATES_DIR has them: the hive only at old2's address, a push at the old comb's
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const owner = records.testKeyPair(1);
    const params = try records.hiveParams(a, owner.public_key.toBytes(), "old");
    try tmp.dir.writeFile(io, .{ .sub_path = &std.fmt.bytesToHex(freenet.types.blake3(&.{ &old2, params }), .lower), .data = "the old hive" });
    const comb_id: [32]u8 = @splat(7);
    try tmp.dir.writeFile(io, .{ .sub_path = &std.fmt.bytesToHex(freenet.types.blake3(&.{ &comb_old, &comb_id }), .lower), .data = "an old push" });
    var env: std.process.Environ.Map = .init(a);
    var ctx: Ctx = .{ .gpa = a, .io = io, .env = &env, .remote = "origin", .params = params, .owner = owner.public_key.toBytes(), .source = .{ .dir = tmp.dir }, .hashes = text };
    const h = (try stateOf(&ctx, "hive", embedded.hive.get(), params)).?;
    try std.testing.expectEqualStrings("the old hive", h.state);
    try std.testing.expectEqual(old2, h.code.?);
    const c = (try stateOf(&ctx, "comb", embedded.comb.get(), &comb_id)).?;
    try std.testing.expectEqualStrings("an old push", c.state);
    try std.testing.expect((try stateOf(&ctx, "comb", embedded.comb.get(), &@as([32]u8, @splat(8)))) == null);
    // at the current address, it's the current one
    try tmp.dir.writeFile(io, .{ .sub_path = &std.fmt.bytesToHex(freenet.types.contractInstanceId(embedded.hive.get(), params), .lower), .data = "the hive" });
    const cur = (try stateOf(&ctx, "hive", embedded.hive.get(), params)).?;
    try std.testing.expectEqualStrings("the hive", cur.state);
    try std.testing.expect(cur.code == null);
}

test "HV-197: a keeper's question: where and how long, and a \"not approved\" after the node's window is unanswered" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try std.testing.expectEqual(60, node_question_s); // freenet-zig docs/delegates.md, "Asking the user"
    try std.testing.expectEqual(NotApproved.declined, notApproved(0));
    try std.testing.expectEqual(NotApproved.declined, notApproved(54_999));
    try std.testing.expectEqual(NotApproved.unanswered, notApproved(55_000));
    try std.testing.expectEqual(NotApproved.unanswered, notApproved(61_000));
    const app = std.mem.trim(u8, app_id_txt, " \r\n");
    const url = try std.fmt.allocPrint(a, "http://127.0.0.1:7510/v1/contract/web/{s}/", .{app});
    try std.testing.expectEqualStrings(url, try pageUrl(a, "127.0.0.1:7510"));
    try std.testing.expectEqualStrings(
        try std.fmt.allocPrint(a, "hive: confirm the compaction in your browser within 60 s: your Freenet node asks in its own window on Hive's page ({s}; open it if it isn't open). A node in local mode asks here instead.", .{url}),
        try questionLine(a, "confirm the compaction", "127.0.0.1:7510", 1),
    );
    try std.testing.expectEqualStrings(
        try std.fmt.allocPrint(a, "hive: nobody answered in 60 s, so your node closed the question. Asking again (2 of 3): confirm the compaction in your browser, on Hive's page ({s}).", .{url}),
        try questionLine(a, "confirm the compaction", "127.0.0.1:7510", 2),
    );
    try std.testing.expectEqualStrings(
        "nobody answered your node's question (confirm the compaction) in 60 s, 3 times: nothing was signed. Run the command again when you're at your browser",
        try unansweredLine(a, "confirm the compaction"),
    );
    try std.testing.expectEqualStrings("confirm the force-push of main", try confirmWhat(a, &.{"the force-push of main"}));
    try std.testing.expectEqualStrings("confirm the force-push of main and deleting refs/tags/v1", try confirmWhat(a, &.{ "the force-push of main", "deleting refs/tags/v1" }));
    try std.testing.expectEqualStrings("confirm deleting a, deleting b, deleting c and 2 more", try confirmWhat(a, &.{ "deleting a", "deleting b", "deleting c", "deleting d", "deleting e" }));
    try std.testing.expectEqualStrings("main", shortRef("refs/heads/main"));
    // the wait for a question's answer covers the node's window
    try std.testing.expect(question_wait_s > node_question_s and unanswered_after_s < node_question_s);
}

test "HV-197: an unmoved hive's state as the current contract keeps it: the first 32 snapshots, the rest as is (web/hive.js movableState)" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const sig: [128]u8 = @splat('0');
    const k: [64]u8 = @splat('1');
    const tip: [40]u8 = @splat('a');
    const line = try std.fmt.allocPrint(a, "ref refs/heads/main {s} 1 {s} {s}", .{ &k, &tip, &sig });
    var snaps: std.ArrayList(u8) = .empty;
    var kept: std.ArrayList(u8) = .empty;
    for (0..40) |i| {
        const snap = try std.fmt.allocPrint(a, "snap {s} {s} {x:0>64} {s}\n", .{ &k, &tip, i, &sig });
        try snaps.appendSlice(a, snap);
        if (i < hive.max_snaps) try kept.appendSlice(a, snap);
    }
    // as tests/web_test.js has it: a ref line, then 40 snapshots
    const text = try std.fmt.allocPrint(a, "hive-repo-v1\n{s}\n{s}", .{ line, snaps.items });
    try std.testing.expectEqualStrings(try std.fmt.allocPrint(a, "hive-repo-v1\n{s}\n{s}", .{ line, kept.items }), try movableState(a, text));
    // fewer: unchanged, byte for byte
    const small = try std.fmt.allocPrint(a, "hive-repo-v1\n{s}\nsnap {s} {s} {s} {s}\n", .{ line, &k, &tip, sig[0..64], &sig });
    try std.testing.expectEqualStrings(small, try movableState(a, small));
    try std.testing.expectEqualStrings("", try movableState(a, ""));
}

test "HV-197: the key still in an earlier keeper: what to do, not \"pair again\"" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const text = try takeoverLine(a, "127.0.0.1:7509");
    try std.testing.expect(std.mem.indexOf(u8, text, "your Hive key is still in the earlier version of Hive on your node: open Hive's page once (http://127.0.0.1:7509/v1/contract/web/") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "confirm \"Export my key\"") != null and std.mem.indexOf(u8, text, "no need to pair again") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "git hive pair") == null);
}

test "HV-186: a hive's codes raced: the current code first and winning, an older one after the grace, a silent ask canceled" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = std.testing.io;
    // each code: after `ms`, its answer (`silent`: none, until canceled)
    const Fake = struct {
        io: Io,
        plan: []const struct { ms: i64, got: HiveGot, silent: bool = false },
        canceled: std.atomic.Value(usize) = .init(0),

        fn ask(ptr: *anyopaque, k: usize) HiveAnswer {
            const f: *@This() = @ptrCast(@alignCast(ptr));
            const p = f.plan[k];
            f.io.sleep(.fromMilliseconds(if (p.silent) 60_000 else p.ms), .awake) catch {
                _ = f.canceled.fetchAdd(1, .monotonic);
                return .{ .got = .canceled };
            };
            if (p.got != .state) return .{ .got = p.got };
            return .{ .got = .state, .state = std.heap.smp_allocator.dupe(u8, if (k == 0) "current" else "older") catch unreachable };
        }
    };
    const Case = struct {
        fn run(al: Allocator, io_: Io, f: *Fake, grace_s: i64, learned: bool) !struct { r: HiveRace, ms: i64 } {
            const t0 = Io.Timestamp.now(io_, .awake).toMilliseconds();
            const waits: HiveWaits = .{ .head_start = 300, .grace = grace_s * 1000, .learned = learned };
            const r = (try raceHive(al, io_, .{ .ptr = f, .askFn = Fake.ask }, f.plan.len, waits)) orelse return error.SkipZigTest;
            return .{ .r = r, .ms = Io.Timestamp.now(io_, .awake).toMilliseconds() - t0 };
        }
    };

    // an unmoved hive on a network node: the current code's ask never answers; the older code's asked after the
    // head start (300 ms), its state taken after the grace (1 s), the current code's ask canceled
    var unmoved: Fake = .{ .io = io, .plan = &.{ .{ .ms = 0, .got = .missing, .silent = true }, .{ .ms = 20, .got = .state } } };
    const u = try Case.run(a, io, &unmoved, 1, false);
    try std.testing.expectEqual(@as(?usize, 1), u.r.winner);
    try std.testing.expectEqualStrings("older", u.r.state);
    try std.testing.expect(u.ms >= 1250 and u.ms < 5000);
    try std.testing.expectEqual(@as(usize, 1), unmoved.canceled.load(.monotonic));
    // learned: every code at once, no grace
    unmoved.canceled = .init(0);
    const l = try Case.run(a, io, &unmoved, 1, true);
    try std.testing.expectEqual(@as(?usize, 1), l.r.winner);
    try std.testing.expect(l.ms < 250);
    // a local node says "not found" for the current code at once: the older code asked then, its state with no grace
    var local: Fake = .{ .io = io, .plan = &.{ .{ .ms = 5, .got = .missing }, .{ .ms = 20, .got = .state } } };
    const lo = try Case.run(a, io, &local, 1, false);
    try std.testing.expectEqual(@as(?usize, 1), lo.r.winner);
    try std.testing.expect(lo.ms < 250);
    // a moved hive, its current copy slow: the older copy answers first, the current one within the grace wins
    var moved: Fake = .{ .io = io, .plan = &.{ .{ .ms = 600, .got = .state }, .{ .ms = 5, .got = .state } } };
    const m = try Case.run(a, io, &moved, 1, false);
    try std.testing.expectEqual(@as(?usize, 0), m.r.winner);
    try std.testing.expectEqualStrings("current", m.r.state);
    try std.testing.expect(m.ms < 900);
    // the current code within the head start: taken, the older code never asked
    var cur_first: Fake = .{ .io = io, .plan = &.{ .{ .ms = 5, .got = .state }, .{ .ms = 0, .got = .missing, .silent = true } } };
    const c = try Case.run(a, io, &cur_first, 1, false);
    try std.testing.expectEqual(@as(?usize, 0), c.r.winner);
    try std.testing.expect(c.ms < 250);
    try std.testing.expectEqual(HiveGot.canceled, c.r.answers[1].got);
    try std.testing.expectEqual(@as(usize, 0), cur_first.canceled.load(.monotonic));
    // nowhere: every ask's outcome
    var none: Fake = .{ .io = io, .plan = &.{ .{ .ms = 5, .got = .timed_out }, .{ .ms = 5, .got = .missing } } };
    const n = try Case.run(a, io, &none, 1, false);
    try std.testing.expectEqual(@as(?usize, null), n.r.winner);
    try std.testing.expectEqual(HiveGot.timed_out, n.r.answers[0].got);
    try std.testing.expectEqual(HiveGot.missing, n.r.answers[1].got);
}

test "Windows (HV-40): git-hive.exe, a URL's cache directory, CRLF from git config, the key's path" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const eq = std.testing.expectEqualStrings;

    try eq("git-hive", programName("git-hive"));
    try eq("C:\\Users\\me\\bin\\git-hive", programName("C:\\Users\\me\\bin\\git-hive.EXE"));
    try eq("git-remote-hive", programName("git-remote-hive.exe"));
    try eq("exe", programName("exe"));
    try std.testing.expect(!std.mem.endsWith(u8, programName("git-remote-hive.exe"), "git-hive"));

    // a configured remote as it was (earlier caches still found); a URL encoded, no `:` or `/` left
    for ([_][]const u8{ "origin", "hive", "my.remote_2", "50%" }) |n| try eq(n, try cacheName(a, n));
    try eq("hive%3A%2F%2FAbC%2Fmy-hive", try cacheName(a, "hive://AbC/my-hive"));
    try eq("team%2Fhive%25", try cacheName(a, "team/hive%"));
    try eq("a%5Cb", try cacheName(a, "a\\b"));

    try eq("8509", trimLine("8509\r\n"));
    try eq("127.0.0.1:7509", trimLine(" 127.0.0.1:7509\n"));
    try eq("", trimLine("\r\n"));

    var env: std.process.Environ.Map = .init(a);
    try std.testing.expectError(error.NoHome, keyPathFor(a, &env, true));
    try std.testing.expectError(error.NoHome, keyPathFor(a, &env, false));
    try env.put("HOME", "C:/Users/me"); // Git for Windows sets it: not where the key goes there
    try env.put("APPDATA", "C:\\Users\\me\\AppData\\Roaming");
    try eq("C:\\Users\\me\\AppData\\Roaming\\hive\\device.key", try keyPathFor(a, &env, true));
    try eq("C:/Users/me/.config/hive/device.key", try keyPathFor(a, &env, false));
    try env.put("XDG_CONFIG_HOME", "/x");
    try eq("/x/hive/device.key", try keyPathFor(a, &env, true));
    try env.put("HIVE_DEVICE_KEY", "/k");
    try eq("/k", try keyPathFor(a, &env, true));
    try eq("/k", try keyPathFor(a, &env, false));
}

test "HV-79: a device's keeper request, signed as keeper.zig checks it" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const kp = records.testKeyPair(0x5a);
    const params: [32]u8 = @splat(7);
    // the same bytes keeper.zig `deviceMessage` makes (its tests sign with that one)
    try std.testing.expectEqualStrings("hive-v1 device " ++ records.repeat("07", 32) ++ "\nwhoami", try deviceMessage(a, &params, "whoami"));
    const req = try deviceRequest(a, kp, &params, "sign\nhive\naa\ncomb x");
    const nl = std.mem.indexOfScalar(u8, req, '\n').?;
    var words = std.mem.splitScalar(u8, req[0..nl], ' ');
    try std.testing.expectEqualStrings("device", words.next().?);
    try std.testing.expectEqualStrings(&std.fmt.bytesToHex(kp.public_key.toBytes(), .lower), words.next().?);
    var sig: [64]u8 = undefined;
    _ = try std.fmt.hexToBytes(&sig, words.next().?);
    try std.testing.expectEqualStrings("sign\nhive\naa\ncomb x", req[nl + 1 ..]);
    try Ed25519.Signature.fromBytes(sig).verify(try deviceMessage(a, &params, req[nl + 1 ..]), kp.public_key);
    // the keeper this build talks to: its code hash and the app's id
    const k = keeperDelegate();
    try std.testing.expectEqualSlices(u8, &freenet.types.blake3(&.{ &keeper_code.hash, &k.params }), &k.key.key);
}

test "HV-79: a branch move's proof from cat-file --batch" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const batch = "aaaa commit 3\nab\n\nbbbb commit 1\nz\n";
    try std.testing.expectEqualStrings("61620a\n7a", try commitsHex(a, batch));
    try std.testing.expectError(error.InvalidBatch, commitsHex(a, "aaaa tree 3\nabc\n"));
    try std.testing.expectError(error.InvalidBatch, commitsHex(a, "aaaa commit 9\nabc\n"));
    try std.testing.expectEqualStrings("", try commitsHex(a, ""));
}

test {
    _ = mcp; // `git hive mcp`'s own tests (HV-78)
    _ = reseed; // `git hive reseed`'s (HV-89)
    _ = update; // `git hive version` and `update`'s (HV-102)
    _ = pr; // `git hive pr`'s (HV-110)
    _ = source_cmd; // `git hive source`'s (HV-104)
    _ = compact; // `git hive compact`'s (HV-116)
    _ = partial; // shallow and partial fetches (HV-114)
    _ = importer; // `git hive import`'s (HV-101)
    _ = signing; // `git hive signing` and git's signing program (HV-166)
    _ = chunk_cache; // the user's cache folder (HV-121)
    _ = programs; // programs started by absolute path (HV-173)
    _ = terminal; // keeper questions on the terminal, the console on Windows (HV-172)
    _ = guard; // what `list` advertises under a merge policy (HV-199)
}

test "HV-112: a bundle cut into chunks and put back together; a missing, a wrong and a swapped chunk" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var env: std.process.Environ.Map = .init(a);
    var ctx: Ctx = .{ .gpa = a, .io = io, .env = &env, .remote = "origin", .params = "", .owner = @splat(0), .source = .{ .dir = tmp.dir }, .hashes = "" };
    var scratch: Scratch = .init(&ctx);
    defer scratch.deinit();

    // a "pack" of 10,000 bytes after a header longer than a chunk, and an "index"
    const header = "# v2 git bundle\n-" ++ records.repeat("b", 40) ++ " an earlier commit\n" ++ records.repeat("a", 40) ++ " refs/heads/main\n\n";
    const pack = try a.alloc(u8, 10_000);
    for (pack, 0..) |*c, i| c.* = @truncate(i *% 31 +% (i >> 8));
    const index = "an index of the pack";
    try tmp.dir.writeFile(io, .{ .sub_path = "push.pack", .data = pack });
    try tmp.dir.writeFile(io, .{ .sub_path = "push.idx", .data = index });
    const total = header.len + pack.len;
    const size = 64; // the header spans two chunks; cut as before the even cut: a reader takes any
    var stored: u64 = 0;
    const count = pieceCount(total, size) + pieceCount(index.len, size);
    const b = try storeStream(&ctx, &scratch, header, tmp.dir, "push.pack", .ofSize(total, size), &stored, count, null);
    const x = try storeStream(&ctx, &scratch, "", tmp.dir, "push.idx", .ofSize(index.len, size), &stored, count, null);
    try std.testing.expectEqual(count, stored);
    try std.testing.expectEqual(pieceCount(total, size), b.pieces.len);
    try std.testing.expectEqual(@as(u64, total % size), b.pieces[b.pieces.len - 1].len);
    const whole = try std.mem.concat(a, u8, &.{ header, pack });
    try std.testing.expectEqual(freenet.types.blake3(&.{whole}), b.hash);
    try std.testing.expectEqual(freenet.types.blake3(&.{index}), x.hash);
    const m = try chunks.parse(a, try chunks.write(a, .{ .bundle_len = total, .bundle_hash = b.hash, .index_len = index.len, .index_hash = x.hash, .chunks = b.pieces, .ichunks = x.pieces, .header = header }));
    const pre = try m.prerequisites(a);
    try std.testing.expectEqualStrings(records.repeat("b", 40), pre[0]);

    // back together: the bundle's bytes
    const id: [32]u8 = @splat(5);
    try std.testing.expectEqual(Loaded.loaded, try loadChunks(&scratch, id, m, tmp.dir, "out.bundle", null, false));
    try std.testing.expectEqualSlices(u8, whole, try tmp.dir.readFileAlloc(io, "out.bundle", a, .limited(1 << 20)));

    // the manifest lists another total: refused, and no file is left
    var other = m;
    other.bundle_hash = @splat(1);
    try std.testing.expectEqual(Loaded.unreadable, try loadChunks(&scratch, id, other, tmp.dir, "out2.bundle", null, false));
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "out2.bundle", .{}));
    // another header than the chunks start with
    other = m;
    other.header = "# v2 git bundle\n" ++ records.repeat("c", 40) ++ " refs/heads/main\n\n";
    try std.testing.expectEqual(Loaded.unreadable, try loadChunks(&scratch, id, other, tmp.dir, "out2.bundle", null, false));

    // chunk 3 holds chunk 4's state: not the chunk the push lists
    const name3 = std.fmt.bytesToHex(freenet.types.contractInstanceId(embedded.chunk.get(), &m.chunks[2].id), .lower);
    const name4 = std.fmt.bytesToHex(freenet.types.contractInstanceId(embedded.chunk.get(), &m.chunks[3].id), .lower);
    const state3 = try tmp.dir.readFileAlloc(io, &name3, a, .limited(1 << 20));
    try tmp.dir.writeFile(io, .{ .sub_path = &name3, .data = try tmp.dir.readFileAlloc(io, &name4, a, .limited(1 << 20)) });
    try std.testing.expectEqual(Loaded.unreadable, try loadChunks(&scratch, id, m, tmp.dir, "out2.bundle", null, false));
    // chunk 3 isn't there: missing, by its place
    try tmp.dir.deleteFile(io, &name3);
    const got = try loadChunks(&scratch, id, m, tmp.dir, "out2.bundle", null, false);
    try std.testing.expectEqual(@as(usize, 3), got.missing.?.n);
    try std.testing.expectEqual(m.chunks.len, got.missing.?.of);
    try std.testing.expectEqual(m.chunks[2].id, got.missing.?.id);
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "out2.bundle", .{}));
    // and back
    try tmp.dir.writeFile(io, .{ .sub_path = &name3, .data = state3 });
    try std.testing.expectEqual(Loaded.loaded, try loadChunks(&scratch, id, m, tmp.dir, "out2.bundle", m.chunks[2].id, false));
}

test "HV-115: a push's parity chunks, and a clone that rebuilds one or two lost chunks of a group, not three" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var env: std.process.Environ.Map = .init(a);
    var ctx: Ctx = .{ .gpa = a, .io = io, .env = &env, .remote = "origin", .params = "", .owner = @splat(0), .source = .{ .dir = tmp.dir }, .hashes = "" };
    var scratch: Scratch = .init(&ctx);
    defer scratch.deinit();

    // a bundle of 10 chunks (the last one short) and an index of 2: 12 data chunks, groups of 6 and 6
    // (cut at a fixed size, as pushes were before the even cut: a reader repairs any cut)
    const header = "# v2 git bundle\n" ++ records.repeat("a", 40) ++ " refs/heads/main\n\n";
    const size = 512;
    const pack = try a.alloc(u8, 9 * size + 100 - header.len);
    for (pack, 0..) |*c, i| c.* = @truncate(i *% 131 +% (i >> 7));
    const index = try a.alloc(u8, size + 40);
    for (index, 0..) |*c, i| c.* = @truncate(i *% 17 +% 3);
    try tmp.dir.writeFile(io, .{ .sub_path = "push.pack", .data = pack });
    try tmp.dir.writeFile(io, .{ .sub_path = "push.idx", .data = index });
    const total = header.len + pack.len;
    var stored: u64 = 0;
    var pw: ParityWriter = try .init(12, size);
    defer pw.deinit();
    const b = try storeStream(&ctx, &scratch, header, tmp.dir, "push.pack", .ofSize(total, size), &stored, 12, &pw);
    try std.testing.expectEqual(@as(usize, 2), pw.pieces.items.len); // the first group's, put once its 6 chunks had passed
    const x = try storeStream(&ctx, &scratch, "", tmp.dir, "push.idx", .ofSize(index.len, size), &stored, 12, &pw);
    try std.testing.expectEqual(@as(usize, 10), b.pieces.len);
    try std.testing.expectEqual(@as(usize, 2), x.pieces.len);
    try std.testing.expectEqual(@as(usize, 4), pw.pieces.items.len);
    for (pw.pieces.items) |pc| try std.testing.expectEqual(@as(u64, size), pc.len);
    const m = try chunks.parse(a, try chunks.write(a, .{ .bundle_len = total, .bundle_hash = b.hash, .index_len = index.len, .index_hash = x.hash, .chunks = b.pieces, .ichunks = x.pieces, .parity = pw.pieces.items, .header = header }));
    const whole = try std.mem.concat(a, u8, &.{ header, pack });

    // the first group's P is the ⊕ of its chunks; every parity chunk is a chunk on the "node"
    const p0 = try chunks.checkState(a, (try stateOf(&ctx, "chunk", embedded.chunk.get(), &m.parity[0].id)).?.state);
    for (p0, 0..) |byte, j| {
        var want: u8 = 0;
        for (0..6) |i| want ^= whole[i * size + j];
        try std.testing.expectEqual(want, byte);
    }
    const nameOf = struct {
        fn f(pc: chunks.Piece) [64]u8 {
            return std.fmt.bytesToHex(freenet.types.contractInstanceId(embedded.chunk.get(), &pc.id), .lower);
        }
    }.f;
    const id: [32]u8 = @splat(5);
    try std.testing.expectEqual(Loaded.loaded, try loadChunks(&scratch, id, m, tmp.dir, "out.bundle", null, true));
    try std.testing.expectEqualSlices(u8, whole, try tmp.dir.readFileAlloc(io, "out.bundle", a, .limited(1 << 20)));

    // one chunk lost: a plain read names it and says parity can help; a repairing read is whole
    try tmp.dir.deleteFile(io, &nameOf(m.chunks[1]));
    var got = try loadChunks(&scratch, id, m, tmp.dir, "out.bundle", null, false);
    try std.testing.expectEqual(@as(usize, 2), got.missing.?.n);
    try std.testing.expect(got.missing.?.parity);
    try std.testing.expectEqual(Loaded.loaded, try loadChunks(&scratch, id, m, tmp.dir, "out.bundle", null, true));
    try std.testing.expectEqualSlices(u8, whole, try tmp.dir.readFileAlloc(io, "out.bundle", a, .limited(1 << 20)));
    // two of each group: in the second, the short last bundle chunk and an index chunk (which a clone never reads otherwise)
    try tmp.dir.deleteFile(io, &nameOf(m.chunks[4]));
    try tmp.dir.deleteFile(io, &nameOf(m.chunks[9]));
    try tmp.dir.deleteFile(io, &nameOf(m.ichunks[1]));
    try std.testing.expectEqual(Loaded.loaded, try loadChunks(&scratch, id, m, tmp.dir, "out.bundle", null, true));
    try std.testing.expectEqualSlices(u8, whole, try tmp.dir.readFileAlloc(io, "out.bundle", a, .limited(1 << 20)));
    // a data chunk and a parity chunk of a group (the first group's Q in place of chunk 5)
    try tmp.dir.writeFile(io, .{ .sub_path = &nameOf(m.chunks[4]), .data = try chunks.buildState(a, whole[4 * size ..][0..size]) });
    try tmp.dir.deleteFile(io, &nameOf(m.parity[1]));
    try std.testing.expectEqual(Loaded.loaded, try loadChunks(&scratch, id, m, tmp.dir, "out.bundle", null, true));
    try std.testing.expectEqualSlices(u8, whole, try tmp.dir.readFileAlloc(io, "out.bundle", a, .limited(1 << 20)));
    // a third of the first group: named, no file left, and the message says why
    try tmp.dir.deleteFile(io, &nameOf(m.chunks[3]));
    got = try loadChunks(&scratch, id, m, tmp.dir, "out.bundle", null, true);
    try std.testing.expectEqual(@as(usize, 2), got.missing.?.n);
    try std.testing.expectEqualStrings("chunk 2 of 10, chunk 4 of 10 and parity chunk 2 of 4", got.missing.?.lost);
    try std.testing.expect(!got.missing.?.parity);
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "out.bundle", .{}));
    var one: [32]u8 = @splat(0);
    one[0..3].* = .{ 0x7b, 0x92, 0x6c };
    try std.testing.expectEqualStrings(
        "the hive's pushes don't hold all of its branches' commits: push 7b926c000000 (its chunk 2 of 10, chunk 4 of 10 and parity chunk 2 of 4: parity rebuilds 2 chunks of a group, not more) wasn't found on your node or the network. Try again in a minute: the network may not have answered yet. If they stay missing, whoever pushed them (or anyone whose node has them) can put them back with git hive reseed, and a maintainer with a full clone can store the repository again with git hive compact --full",
        try fetchFailure(a, &.{.{ .id = one, .chunk = got.missing.? }}, 0, 0),
    );
    // parity chunks that aren't this push's: the rebuilt chunk doesn't hash to its id, so it's never used
    try tmp.dir.writeFile(io, .{ .sub_path = &nameOf(m.chunks[3]), .data = try chunks.buildState(a, whole[3 * size ..][0..size]) });
    var wrong = m;
    const swapped = try a.dupe(chunks.Piece, m.parity);
    swapped[0] = m.parity[2];
    wrong.parity = swapped;
    try std.testing.expectEqual(Loaded.unreadable, try loadChunks(&scratch, id, wrong, tmp.dir, "out.bundle", null, true));
    // a push without parity lines (HV-112's): nothing to rebuild from
    var plain = m;
    plain.parity = &.{};
    got = try loadChunks(&scratch, id, plain, tmp.dir, "out.bundle", null, true);
    try std.testing.expectEqual(@as(usize, 2), got.missing.?.n);
    try std.testing.expect(!got.missing.?.parity);
    try std.testing.expectEqualStrings("", got.missing.?.lost);
}

test "HV-179: a push's chunks read ahead a few at a time; one missing or stuck is rebuilt from parity at once, three aren't" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    defer chunk_cache.closeChunks();
    defer ahead_push = null;
    var env: std.process.Environ.Map = .init(a);
    var ctx: Ctx = .{ .gpa = a, .io = io, .env = &env, .remote = "origin", .params = "", .owner = @splat(0), .source = .{ .dir = tmp.dir }, .hashes = "" };
    var scratch: Scratch = .init(&ctx);
    defer scratch.deinit();

    // 20 bundle chunks and an index of 2: 22 data chunks, groups of 8, 7 and 7
    const header = "# v2 git bundle\n" ++ records.repeat("a", 40) ++ " refs/heads/main\n\n";
    const size = 512;
    const pack = try a.alloc(u8, 19 * size + 100 - header.len);
    for (pack, 0..) |*c, i| c.* = @truncate(i *% 131 +% (i >> 7));
    const index = try a.alloc(u8, size + 40);
    for (index, 0..) |*c, i| c.* = @truncate(i *% 17 +% 3);
    try tmp.dir.writeFile(io, .{ .sub_path = "push.pack", .data = pack });
    try tmp.dir.writeFile(io, .{ .sub_path = "push.idx", .data = index });
    const total = header.len + pack.len;
    var stored: u64 = 0;
    var pw: ParityWriter = try .init(22, size);
    defer pw.deinit();
    const b = try storeStream(&ctx, &scratch, header, tmp.dir, "push.pack", .ofSize(total, size), &stored, 22, &pw);
    const x = try storeStream(&ctx, &scratch, "", tmp.dir, "push.idx", .ofSize(index.len, size), &stored, 22, &pw);
    const m = try chunks.parse(a, try chunks.write(a, .{ .bundle_len = total, .bundle_hash = b.hash, .index_len = index.len, .index_hash = x.hash, .chunks = b.pieces, .ichunks = x.pieces, .parity = pw.pieces.items, .header = header }));
    try std.testing.expectEqual(@as(usize, 20), m.chunks.len);
    try std.testing.expectEqual(@as(usize, 3), chunks.groupCount(m.dataCount()));
    const whole = try std.mem.concat(a, u8, &.{ header, pack });
    const nameOf = struct {
        fn f(pc: chunks.Piece) [64]u8 {
            return std.fmt.bytesToHex(freenet.types.contractInstanceId(embedded.chunk.get(), &pc.id), .lower);
        }
    }.f;
    const cache_dir = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/chunks", .{&tmp.sub_path});
    const all = try a.alloc(usize, m.chunks.len);
    for (all, 0..) |*i, j| i.* = j;
    const id: [32]u8 = @splat(7);
    const fresh = struct {
        fn f(al: Allocator, i: Io, dir: []const u8) void {
            chunk_cache.closeChunks();
            Io.Dir.cwd().deleteTree(i, dir) catch {};
            chunk_cache.openChunksAt(al, i, dir);
        }
    }.f;

    // every chunk comes: all of the bundle's are kept, no parity is read, and the bundle is whole
    fresh(a, io, cache_dir);
    try readAhead(&scratch, id, m, all, true);
    for (m.chunks) |pc| try std.testing.expect(chunk_cache.has(io, pc));
    for (m.parity) |pc| try std.testing.expect(!chunk_cache.has(io, pc));
    try std.testing.expect(!chunk_cache.has(io, m.ichunks[0])); // a clone never reads the index
    try std.testing.expectEqual(Loaded.loaded, try loadChunks(&scratch, id, m, tmp.dir, "out.bundle", null, false));
    try std.testing.expectEqualSlices(u8, whole, try tmp.dir.readFileAlloc(io, "out.bundle", a, .limited(1 << 20)));

    // chunk 3 isn't on the node and chunk 12 never answers: each group's parity is read and rebuilds
    // it, so the plain read (no repair, which would ask for them again and again first) is whole
    const state3 = try tmp.dir.readFileAlloc(io, &nameOf(m.chunks[2]), a, .limited(1 << 20));
    try tmp.dir.deleteFile(io, &nameOf(m.chunks[2]));
    try tmp.dir.writeFile(io, .{ .sub_path = &(nameOf(m.chunks[11]) ++ ".stuck".*), .data = "" });
    fresh(a, io, cache_dir);
    try readAhead(&scratch, id, m, all, true);
    try std.testing.expect(chunk_cache.has(io, m.chunks[2]) and chunk_cache.has(io, m.chunks[11]));
    try std.testing.expect(chunk_cache.has(io, m.parity[0]) and chunk_cache.has(io, m.parity[3])); // groups 1 and 2's
    try std.testing.expect(!chunk_cache.has(io, m.parity[4])); // the third group lost nothing
    try tmp.dir.deleteFile(io, &nameOf(m.chunks[11])); // (the stuck one: not asked for again)
    try std.testing.expectEqual(Loaded.loaded, try loadChunks(&scratch, id, m, tmp.dir, "out.bundle", null, false));
    try std.testing.expectEqualSlices(u8, whole, try tmp.dir.readFileAlloc(io, "out.bundle", a, .limited(1 << 20)));

    // three of the first group gone: parity can't cover them, nothing of that group is rebuilt, and
    // the plain read stops at the first, as before (the fetch's rounds then ask for it in full)
    try tmp.dir.deleteFile(io, &nameOf(m.chunks[3]));
    try tmp.dir.deleteFile(io, &nameOf(m.chunks[4]));
    fresh(a, io, cache_dir);
    try readAhead(&scratch, id, m, all, true);
    try std.testing.expect(!chunk_cache.has(io, m.parity[0])); // not read: it couldn't help
    try std.testing.expect(chunk_cache.has(io, m.chunks[5]) and chunk_cache.has(io, m.chunks[19]));
    const got = try loadChunks(&scratch, id, m, tmp.dir, "out.bundle", null, false);
    try std.testing.expectEqual(@as(usize, 3), got.missing.?.n);
    try tmp.dir.writeFile(io, .{ .sub_path = &nameOf(m.chunks[2]), .data = state3 });

    // the cache off: nothing is read ahead (the plain read asks for each chunk itself, as before)
    chunk_cache.closeChunks();
    try readAhead(&scratch, id, m, all, true);
}

test "HV-115: the even cut: the same bytes in full groups of equal chunks, less parity, read and repaired alike" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var env: std.process.Environ.Map = .init(a);
    var ctx: Ctx = .{ .gpa = a, .io = io, .env = &env, .remote = "origin", .params = "", .owner = @splat(0), .source = .{ .dir = tmp.dir }, .hashes = "" };
    var scratch: Scratch = .init(&ctx);
    defer scratch.deinit();

    // the bytes of the test above (4,708 of a bundle, 552 of an index, 512 a chunk at most): cut at 512
    // they are 10 + 2 chunks and 4 parity chunks of 512; cut evenly, 14 + 2 and parity of 337, 337, 336, 336
    const header = "# v2 git bundle\n" ++ records.repeat("a", 40) ++ " refs/heads/main\n\n";
    const size = 512;
    const pack = try a.alloc(u8, 9 * size + 100 - header.len);
    for (pack, 0..) |*c, i| c.* = @truncate(i *% 131 +% (i >> 7));
    const index = try a.alloc(u8, size + 40);
    for (index, 0..) |*c, i| c.* = @truncate(i *% 17 +% 3);
    try tmp.dir.writeFile(io, .{ .sub_path = "push.pack", .data = pack });
    try tmp.dir.writeFile(io, .{ .sub_path = "push.idx", .data = index });
    const total = header.len + pack.len;
    const c = chunks.cut(total, index.len, size).?;
    try std.testing.expectEqual(@as(usize, 14), c.bundle.count);
    try std.testing.expectEqual(@as(usize, 2), c.index.count);
    var stored: u64 = 0;
    var pw: ParityWriter = try .init(c.count(), @intCast(c.longest()));
    defer pw.deinit();
    const b = try storeStream(&ctx, &scratch, header, tmp.dir, "push.pack", .{ .pieces = c.bundle }, &stored, c.count(), &pw);
    const x = try storeStream(&ctx, &scratch, "", tmp.dir, "push.idx", .{ .pieces = c.index }, &stored, c.count(), &pw);
    try std.testing.expectEqual(@as(u64, 16), stored);
    for (b.pieces, 0..) |pc, i| try std.testing.expectEqual(@as(u64, if (i < 4) 337 else 336), pc.len);
    for (x.pieces) |pc| try std.testing.expectEqual(@as(u64, 276), pc.len);
    try std.testing.expectEqual(@as(usize, 4), pw.pieces.items.len);
    for (pw.pieces.items, 0..) |pc, i| try std.testing.expectEqual(@as(u64, if (i < 2) 337 else 336), pc.len);
    const m = try chunks.parse(a, try chunks.write(a, .{ .bundle_len = total, .bundle_hash = b.hash, .index_len = index.len, .index_hash = x.hash, .chunks = b.pieces, .ichunks = x.pieces, .parity = pw.pieces.items, .header = header }));
    const whole = try std.mem.concat(a, u8, &.{ header, pack });
    try std.testing.expectEqual(freenet.types.blake3(&.{whole}), b.hash);

    const nameOf = struct {
        fn f(pc: chunks.Piece) [64]u8 {
            return std.fmt.bytesToHex(freenet.types.contractInstanceId(embedded.chunk.get(), &pc.id), .lower);
        }
    }.f;
    const id: [32]u8 = @splat(5);
    try std.testing.expectEqual(Loaded.loaded, try loadChunks(&scratch, id, m, tmp.dir, "out.bundle", null, true));
    try std.testing.expectEqualSlices(u8, whole, try tmp.dir.readFileAlloc(io, "out.bundle", a, .limited(1 << 20)));
    // two of each group gone (a longer and a shorter chunk; a bundle chunk and an index chunk): rebuilt
    for ([_]chunks.Piece{ m.chunks[0], m.chunks[7], m.chunks[13], m.ichunks[0] }) |pc| try tmp.dir.deleteFile(io, &nameOf(pc));
    try std.testing.expectEqual(Loaded.loaded, try loadChunks(&scratch, id, m, tmp.dir, "out.bundle", null, true));
    try std.testing.expectEqualSlices(u8, whole, try tmp.dir.readFileAlloc(io, "out.bundle", a, .limited(1 << 20)));
    // a third of the second group: named
    try tmp.dir.deleteFile(io, &nameOf(m.chunks[9]));
    const got = try loadChunks(&scratch, id, m, tmp.dir, "out.bundle", null, true);
    try std.testing.expectEqualStrings("chunk 10 of 14, chunk 14 of 14 and index chunk 1 of 2", got.missing.?.lost);
}

test "HV-91: refs/for/<branch>[/<topic>]: the longest branch it starts with, then the topic" {
    const t = std.testing;
    const k: records.Key = @splat(1);
    const refs = [_]hive.Effective{
        .{ .name = "refs/heads/main", .target = "a", .signer = k, .seq = 1 },
        .{ .name = "refs/heads/release", .target = "b", .signer = k, .seq = 1 },
        .{ .name = "refs/heads/release/1.x", .target = "c", .signer = k, .seq = 1 },
        .{ .name = "refs/tags/main", .target = "d", .signer = k, .seq = 1 },
    };
    const m = forTarget(&refs, "main").?;
    try t.expectEqualStrings("refs/heads/main", m.into);
    try t.expectEqualStrings("", m.topic);
    const mt = forTarget(&refs, "main/fix-typo").?;
    try t.expectEqualStrings("refs/heads/main", mt.into);
    try t.expectEqualStrings("fix-typo", mt.topic);
    const r = forTarget(&refs, "release/1.x/hotfix").?;
    try t.expectEqualStrings("refs/heads/release/1.x", r.into);
    try t.expectEqualStrings("hotfix", r.topic);
    try t.expectEqualStrings("2.x", forTarget(&refs, "release/2.x").?.topic);
    try t.expect(forTarget(&refs, "mainline") == null);
    try t.expect(forTarget(&refs, "dev") == null);
    try t.expect(forTarget(&.{}, "main") == null);
}

test "HV-91: a refs/for push's options, topic and description" {
    const t = std.testing;
    var arena: std.heap.ArenaAllocator = .init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const o = forOptions(&.{ "title=Fix it", "description=Why: x=y", "topic=a/b" }).ok;
    try t.expectEqualStrings("Fix it", o.title.?);
    try t.expectEqualStrings("Why: x=y", o.description.?);
    try t.expectEqualStrings("a/b", o.topic.?);
    try t.expect(forOptions(&.{"ci.skip"}) == .bad);
    try t.expect(forOptions(&.{"reviewer=ana"}) == .bad);
    try t.expect(try validTopic(a, ""));
    try t.expect(try validTopic(a, "fix-typo"));
    try t.expect(!try validTopic(a, "-x"));
    try t.expect(!try validTopic(a, "a..b"));
    try t.expect(!try validTopic(a, records.repeat("x", 65)));
    const body = try pushedBody(a, null, &.{ "abc1234 Fix the typo", "def5678 Add a test" }, 3, "refs/heads/main", "fix", "1.2.0");
    try t.expectEqualStrings("- abc1234 Fix the typo\n- def5678 Add a test\n- and 3 more\n\n---\n_Pushed with `git push <remote> HEAD:refs/for/main/fix`. Hive 1.2.0 or later shows its commits and merges it._\n", body);
    try t.expect(std.mem.startsWith(u8, try pushedBody(a, "Mine.", &.{"abc1234 x"}, 0, "refs/heads/dev", "", "1.2.0"), "Mine.\n---\n_Pushed with `git push <remote> HEAD:refs/for/dev`."));
}

test "HV-114: fetch options as git sends them" {
    const gpa = std.testing.allocator;
    const t = std.testing;
    try t.expectEqual(PushOption{ .depth = 1 }, try parseOption(gpa, "option depth 1"));
    try t.expectEqual(PushOption{ .depth = partial.unshallow_depth }, try parseOption(gpa, "option depth 2147483647")); // --unshallow
    try t.expectEqual(PushOption{ .depth = 0 }, try parseOption(gpa, "option depth 0")); // git's own, when it follows tags after a shallow fetch
    try t.expectEqual(PushOption.unsupported, try parseOption(gpa, "option depth many"));
    try t.expectEqual(PushOption{ .deepen_relative = true }, try parseOption(gpa, "option deepen-relative true"));
    try t.expectEqual(PushOption{ .deepen_relative = false }, try parseOption(gpa, "option deepen-relative false"));
    try t.expectEqual(PushOption.blobless, try parseOption(gpa, "option filter blob:none"));
    try t.expectEqual(PushOption.from_promisor, try parseOption(gpa, "option from-promisor 1"));
    // not built: "unsupported" to git (it fetches everything), with a word from the helper
    for ([_][]const u8{ "option filter tree:0", "option filter blob:limit=1m", "option deepen-since 1700000000", "option deepen-not refs/tags/v1" }) |line|
        try t.expect(try parseOption(gpa, line) == .not_built);
}

test "HV-114: a push in chunks read in part: the chunks an object lies in, kept for the next fetch, a lost one rebuilt" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = std.testing.io;
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var env: std.process.Environ.Map = .init(a);
    var ctx: Ctx = .{ .gpa = a, .io = io, .env = &env, .remote = "origin", .params = "", .owner = @splat(0), .source = .{ .dir = tmp.dir }, .hashes = "" };
    var scratch: Scratch = .init(&ctx);
    defer scratch.deinit();

    // three commits (partial.zig TestRepo) as one push in chunks of 96 bytes, with parity: entries lie across chunks
    const r = try partial.TestRepo.make(a);
    var known: packindex.Objects = .empty;
    const idx = try packindex.indexPack(a, .sha1, r.pack, &known);
    const header = try std.fmt.allocPrint(a, "# v2 git bundle\n{x} refs/heads/main\n\n", .{r.commits[2][0..20]});
    try tmp.dir.writeFile(io, .{ .sub_path = "push.pack", .data = r.pack });
    try tmp.dir.writeFile(io, .{ .sub_path = "push.idx", .data = idx });
    const total = header.len + r.pack.len;
    const size = 96;
    const count = pieceCount(total, size) + pieceCount(idx.len, size);
    var stored: u64 = 0;
    var pw: ParityWriter = try .init(@intCast(count), size);
    defer pw.deinit();
    const b = try storeStream(&ctx, &scratch, header, tmp.dir, "push.pack", .ofSize(total, size), &stored, count, &pw);
    const x = try storeStream(&ctx, &scratch, "", tmp.dir, "push.idx", .ofSize(idx.len, size), &stored, count, &pw);
    const text = try chunks.write(a, .{ .bundle_len = total, .bundle_hash = b.hash, .index_len = idx.len, .index_hash = x.hash, .chunks = b.pieces, .ichunks = x.pieces, .parity = pw.pieces.items, .header = header });
    const m = try chunks.parse(a, text);
    const state = try combState(a, try chunks.manifestBundle(a, text));
    const comb_id = freenet.types.blake3(&.{state});
    try ctx.putComb(&comb_id, state);
    const nameOf = struct {
        fn f(pc: chunks.Piece) [64]u8 {
            return std.fmt.bytesToHex(freenet.types.contractInstanceId(embedded.chunk.get(), &pc.id), .lower);
        }
    }.f;

    const tip = try partial.testSorted(a, &.{ r.commits[2], r.trees[2], r.subtrees[2], r.notes[2], r.files[2] });
    const clone = struct {
        /// A fetch of depth 1 into repository `name` (its cache is its own); the chunks it read from the "node".
        fn f(al: Allocator, c: *Ctx, sub: []const u8, name: []const u8, id: [32]u8, want: [32]u8, expect: []const [32]u8) !usize {
            const git_dir = try std.fmt.allocPrint(al, ".zig-cache/tmp/{s}/{s}", .{ sub, name });
            try c.env.put("GIT_DIR", git_dir);
            var store: partial.Store = try .init(c, &.{id}, 20);
            defer store.deinit();
            var have: partial.Have = .nothing(c, 20);
            const out = try std.fmt.allocPrint(al, "{s}/fetch.pack", .{git_dir});
            const got = try partial.gather(&store, &have, .{ .depth = 1 }, &.{want}, &.{}, out);
            try std.testing.expectEqual(expect.len, got.objects);
            try std.testing.expectEqualSlices([32]u8, expect, try partial.testIds(al, try Io.Dir.cwd().readFileAlloc(c.io, out, al, .limited(1 << 20))));
            try std.testing.expectEqualSlices([32]u8, &.{want}, got.shallow);
            return store.packs.items[0].lazy.?.fetched;
        }
    }.f;

    // the index's chunks, and of the bundle's only those the tip's five objects lie in
    const first = try clone(a, &ctx, &tmp.sub_path, "one.git", comb_id, r.commits[2], tip);
    errdefer std.debug.print("read {d} of {d} chunks ({d} of them the index's)\n", .{ first, m.dataCount(), m.ichunks.len });
    try t.expect(first > m.ichunks.len and first < m.dataCount() - 4);
    // again from the same repository: everything is in its sparse file, nothing is asked of the node
    try t.expectEqual(@as(usize, 0), try clone(a, &ctx, &tmp.sub_path, "one.git", comb_id, r.commits[2], tip));

    // a whole fetch (--unshallow) takes those chunks from the sparse file: the "node" loses one, and the bundle is whole
    var kept: ?usize = null;
    var not_kept: usize = 0;
    for (0..m.chunks.len) |i| {
        if (try partial.keptChunk(&ctx, a, comb_id, m, i) != null) kept = i else not_kept += 1;
    }
    try t.expect(kept != null);
    try t.expectEqual(m.dataCount() - first, not_kept);
    const saved = try tmp.dir.readFileAlloc(io, &nameOf(m.chunks[kept.?]), a, .limited(1 << 20));
    try tmp.dir.deleteFile(io, &nameOf(m.chunks[kept.?]));
    try t.expectEqual(Loaded.loaded, try loadChunks(&scratch, comb_id, m, tmp.dir, "out.bundle", null, false));
    try t.expectEqualSlices(u8, try std.mem.concat(a, u8, &.{ header, r.pack }), try tmp.dir.readFileAlloc(io, "out.bundle", a, .limited(1 << 20)));

    // another repository, with that chunk still lost and an index chunk too: both are rebuilt from parity
    try tmp.dir.deleteFile(io, &nameOf(m.ichunks[0]));
    _ = try clone(a, &ctx, &tmp.sub_path, "two.git", comb_id, r.commits[2], tip);
    try tmp.dir.writeFile(io, .{ .sub_path = &nameOf(m.chunks[kept.?]), .data = saved });
}
