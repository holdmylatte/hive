//! The keeper: the user's Hive identity, on their own node.
//!
//! Holds an Ed25519 key in secrets, signs Hive records with it, and keeps
//! the user's lists (their hives, the hives they tend, honey, ...). Answers
//! only Hive's own page (`d.requireApp()`), prompt answers that carry
//! the request id it saved, and the user's paired devices (HV-79, below).
//!
//! **This file is the user's identity.** A rebuilt keeper is a new delegate
//! with empty secrets, so every change here (or to freenet-zig, or the Zig
//! version) needs the key carried over with `export`/`import` (HV-04,
//! DESIGN.md "Identity"). So the keeper is generic and small: new record
//! kinds and new lists need no new keeper. It knows two contracts' code
//! hashes (hive, buzz), to read a hive (HV-13) and to keep repositories
//! online (HV-106, HV-107, below), so a new one of those is a new keeper too.
//!
//! Messages (text; the first line is the command):
//!
//!     whoami                     -> public key (64 hex), or "" if there is none yet
//!     create                     -> makes the key if there is none; the public key
//!     sign[ nokeep]\n<type>\n<params hex>\n<line>
//!                                -> "<line> <signature, 128 hex>"
//!     list <name>                -> items, one per line
//!     add <name> <item>          -> "ok"
//!     remove <name> <item>       -> "ok"
//!     export                     -> (after a prompt) the key and lists, see below
//!     import\n<export>           -> "ok" (after a prompt if it replaces a key)
//!     answer <request id>\n<label>
//!                                -> what the waiting request answers: the page's answer
//!                                to a prompt a node in local mode handed it (see Prompts)
//!     pair <device key> <label>  -> "ok" (after a prompt): the device may sign as the user
//!     unpair <device key>        -> "ok"
//!     devices                    -> "<device key> <label>", one per line
//!     kept                       -> "hive <params hex>" and "index <params hex>",
//!                                one per line: what this node keeps online (HV-107, HV-108)
//!     device <device key> <signature>\n<request>
//!                                -> a paired device's request (see Devices)
//!     git-sign <sha512 hex>      -> (a device; HV-166) the user's signature, 128 hex, over
//!                                git's SSH signing data for that hash (see Commit signing)
//!     git-grant                  -> (a device) "ok" once the user lets it sign commits
//!     git-granted                -> (a device) "yes" or "no"
//!     git-grants                 -> the devices that may sign commits, one key per line
//!     git-revoke <device key>    -> "ok": that device signs commits no more
//!
//! **Devices** (HV-79). A native program (the git helper) can't pass
//! `requireApp`: the node gives it no web-app origin. So the user pairs
//! the program's own Ed25519 key (`git hive whoami`) from the page, which
//! asks first ("Pair"), and the program wraps each request: `device <key>
//! <signature>\n<request>`, the signature by that key over "hive-v1 device
//! <this keeper's params, the app's id, hex>\n<request>", so it is bound to
//! the request and to Hive (another app's keeper has other params). The
//! origin isn't looked at: the signature and the paired list are what
//! count. A device may ask for `whoami`, `sign`, `sign-unchecked` (the same
//! checks and questions as the page's) and `answer` a question its own
//! request raised; nothing else (no export, import, lists or pairing). Its
//! questions say which device asks. A device's answer can't approve the
//! page's question, nor the page's a device's; the node's own answer (a
//! network node shows the question) approves either. A replayed request
//! signs the same line again, with the same signature (Ed25519 is
//! deterministic), so it gives nothing new.
//!
//! **Commit signing** (HV-166). git signs commits with SSH signatures
//! (`gpg.format = ssh`), and a Hive key is Ed25519 like an `ssh-ed25519`
//! key, so `git hive sign` (the helper, git's `gpg.ssh.program`) has the
//! keeper sign them as the user. The device sends only the sha512 of what
//! git signs; the keeper builds the rest itself and signs exactly
//!
//!     "SSHSIG" ‖ string("git") ‖ string("") ‖ string("sha512") ‖ string(<the 64 bytes>)
//!
//! (OpenSSH's PROTOCOL.sshsig, `string` a uint32 big-endian length and the
//! bytes), never bytes the device chose. It starts "SSHSIG", which no Hive
//! record's message does ("hive-v1 <type> …", below), and SSH signatures of
//! another namespace (a file, a login) can't be made with it. A device may do
//! this only with the user's grant: the first `git-sign` or `git-grant` from a
//! device asks once ("Allow commit signing"), and from then on it signs without
//! asking, for that device only, until the page withdraws it (`git-revoke`,
//! Home's Devices tab) or the device is unpaired. The grant changes nothing else
//! a device may ask. Grants go with an export to a new build, for the devices
//! that go with it.
//!
//! **Signing.** The signature covers "hive-v1 <type> <params hex>\n<line>":
//! the contract type ("hive", ...) and its parameters bind it to one contract,
//! so it can't be replayed in another, and a record's first field names its
//! kind. `type` and the kind are [a-z][a-z0-9-]{0,31}; `line` is fields of
//! printable ASCII separated by single spaces, at most 16 KiB in all (a
//! field may be as long as the line; a buzz post's text at most 8 KiB, as
//! the buzz keeps, HV-58). The keeper doesn't read records
//! beyond that: contracts check who signed what. It asks the user first
//! (`requestUserInput`) for what a page shouldn't do silently: in hive records,
//! any `meta` (settings: keepers, description) and a `ref` deleting a branch;
//! in buzz records, `mods` (moderators and bans); in meadow records, `list`
//! and `include` (a public listing under the user's key), `hide`, `ban` and
//! `mods` (moderating a meadow, HV-63). A `ref` moving a branch is
//! checked against the hive as this node holds it (see "branch moves" below):
//! it asks only for a move that drops commits ("Force-push"), one whose seq
//! skips ahead of the next one ("Skip ahead", HV-43), or one it couldn't
//! check. A hive ref's seq above 2^53 − 1 isn't signed at all. A hive `refs`
//! batch (HV-185) is checked entry by entry the same way, with one question
//! for the batch at most (see "batches of refs" below), may run to a hive's
//! 768 KiB of refs, and is signed under "hive-v2" instead (records.zig
//! `batch_domain`). A hive `comb`
//! with covers (a compaction, which drops the pushes it covers) always asks
//! ("Compact", HV-44), and isn't signed if it covers pushes nobody has made
//! yet (see "compactions" below).
//!
//! **Keeping it online** (HV-106, HV-107). Freenet keeps a contract while
//! someone subscribes to it; a page's subscription ends with its tab, the git
//! helper's when it exits. A delegate's never ends and comes back when the
//! node restarts, but the node renews about 40 subscriptions in any 2 minutes
//! for every app on it together, and a delegate can't unsubscribe yet
//! (#5600). So the keeper keeps few, and only repositories the user works on:
//! the second time it signs a push (`comb` record) for a hive, it subscribes
//! to that hive (freenet-zig `subscribeContract`), and from then on (HV-108)
//! to the first part of the hive's list of issues and pull requests
//! (buzz-index part 0, HV-73) when it signs a record there. Part 0's address
//! never changes: every repository page reads it first, and it holds the
//! first 448 threads and their status changes for good. Not the buzz (older
//! posts and the moderators, whose record every part copies), nor later
//! parts, nor the pushes or snapshots themselves: each is a contract more,
//! and none could be released again. At most `max_kept` (20) contracts in
//! all, two slots per repository;
//! once full, it adds nothing (first come, first kept). It subscribes again
//! to what it keeps on each signing for it (the node counts that once). It
//! works out each id itself (BLAKE3(code hash ‖ params)), never takes one
//! from the request, and only when the node holds the contract by then (for
//! one it doesn't, the node would fetch it first and hold the signature back,
//! up to about a minute): a push is signed after the hive was read, an index
//! record after its part was (a page that hasn't read part 0 asks `nokeep`). `sign nokeep` (and `sign-unchecked nokeep`)
//! neither counts nor subscribes: for signing records of pushes the node may
//! not hold (copying a hive). A page can only make the keeper keep less with
//! it. `kept` lists what's kept; an export carries it, and an import into a
//! keeper with no key takes it, so a new build keeps the same repositories.
//!
//! **Lists.** Names are [a-z][a-z0-9-]{0,31}, items 1 to 512 printable ASCII
//! bytes without spaces; at most 1000 items per list.
//!
//! **Export** (the format `import` takes):
//!
//!     hive-keeper-export-v1
//!     seed <64 hex>
//!     list <name> <item>         (one line per item)
//!     device <key> <label>       (one line per paired device)
//!     kept <hive|index> <params hex>  (what the keeper keeps online, HV-107, HV-108)
//!
//! An import takes the devices and kept lines only into a keeper that had no key (a new
//! build taking the key over, HV-04): into one that has it, a page could
//! otherwise pair a device without the question.
//!
//! **Prompts.** Only network nodes show them; a node in local mode hands them
//! to the page, which then asks the user itself (freenet.js `PromptNotShown`).
//! A pending action is saved with a random request id before asking; an answer
//! counts only with that id and the approving label, and every answer clears it.
//! Nodes from 0.2.155 refuse a `UserResponse` from a page (freenet-core
//! #6103), so the page answers with an `answer` message, which counts exactly
//! like the node's. A network node never hands the page the id, so there a
//! page can't approve anything this way.

const std = @import("std");
const freenet = @import("freenet");
const records = @import("records");
const ed25519 = @import("ed25519"); // a device's signature (HV-79)
/// The hive contract's code hash (build.zig, src/build/mkcodehash.zig): a hive's id is
/// BLAKE3(it ‖ params), so the keeper reads the hive itself, never one a page names.
const hive_code = @import("hive_code");
/// The buzz-index contract's code hash (build.zig): a kept repository's list
/// of issues (index part 0) is subscribed to by its id (HV-106–HV-108).
const kept_codes = @import("kept_codes");

const Ed25519 = std.crypto.sign.Ed25519;

comptime {
    freenet.exportDelegate(@This());
}

pub const domain = "hive-v1";
pub const export_header = "hive-keeper-export-v1";

const seed_secret = "seed";
/// "<request id hex> <action> <asker>\n<payload>" (see `Asker`).
const pending_secret = "pending";
/// A branch move (HV-13) or a compaction (HV-44) waiting for the hive's
/// state: "<nonce hex> <asker>\n<payload>".
const check_secret = "check";
/// Paired devices (HV-79): sorted lines "<key hex> <label>\n".
const devices_secret = "devices";
/// HV-166: the paired devices the user lets sign commits: sorted lines "<key hex>\n".
const git_grants_secret = "git-grants";
const max_devices = 32;
const max_label = 64;
/// A proof (commits linking a branch's tip to its new one) longer than this
/// isn't read: the keeper asks instead.
const max_proof = 20_000;
const list_prefix = "list:";
const max_list = 1000;
/// A list item (the keeper's own lists), not a record field.
const max_item = 512;
const max_name = 32;
/// The longest line the keeper signs: buzz's own limit on a record's unsigned
/// part (buzz.zig max_line), the longest any contract keeps. A record's fields
/// are bounded by the line alone (HV-58): a post's text, a meta's maintainers
/// or a mods' bans are one field each and run to kilobytes.
const max_line = 16 * 1024;
/// HV-185: the longest hive `refs` batch the keeper signs: a hive keeps at
/// most this many bytes of ref records (hive.zig `max_ref_bytes`), so a longer
/// batch could never be kept. A compaction of a repository's branches and
/// tags is one such line.
const max_batch_line = 768 * 1024;
/// HV-185: a question about a batch names this many branches and tags, then
/// says how many more.
const max_named = 3;
/// A buzz post's text field (buzz.zig max_post): the keeper doesn't sign a
/// post the buzz would refuse for its length (HV-58).
const max_post_text = 8 * 1024;
const max_params = 512;

/// What a prompt asks, and the label that approves it (the safe choice is first).
const Action = enum {
    sign,
    force_push,
    move,
    skip_ahead,
    compact,
    @"export",
    import,
    pair,
    git_sign,

    fn labels(a: Action) []const []const u8 {
        return switch (a) {
            .sign => &.{ "Cancel", "Sign" },
            .force_push => &.{ "Cancel", "Force-push" },
            .move => &.{ "Cancel", "Move branch" },
            .skip_ahead => &.{ "Cancel", "Skip ahead" },
            .compact => &.{ "Cancel", "Compact" },
            .@"export" => &.{ "Cancel", "Export my key" },
            .import => &.{ "Keep my key", "Replace it" },
            .pair => &.{ "Cancel", "Pair" },
            .git_sign => &.{ "Cancel", "Allow commit signing" },
        };
    }

    fn approve(a: Action) []const u8 {
        return a.labels()[1];
    }
};

pub fn handle(d: *freenet.Delegate, msg: freenet.Inbound) !void {
    switch (msg) {
        .application => |app| {
            // a paired device (HV-79): its signature counts, not the origin
            if (std.mem.startsWith(u8, app.payload, "device ")) return deviceRequest(d, app.payload);
            try d.requireApp();
            if (std.mem.startsWith(u8, app.payload, "answer ")) return pageAnswer(d, app.payload, .page);
            return request(d, app.payload, false, .page);
        },
        // Not from the page necessarily (a network node answers for its own
        // prompt UI); the saved request id is what makes it count.
        .user_response => |u| return answer(d, u.request_id, u.response, .node),
        // The hive's state, for a branch move waiting in check_secret. Not from
        // the node necessarily (an app can send it): the nonce is what counts.
        .contract_state => |c| return checked(d, c),
        .unsupported => {},
    }
}

/// Who a request came from: Hive's page, or a paired device (its key). Saved
/// with a waiting request, so only the same one (or the node's own prompt)
/// can approve it.
const Asker = union(enum) {
    page,
    device: [32]u8,

    fn text(a: Asker, gpa: std.mem.Allocator) ![]const u8 {
        return switch (a) {
            .page => "page",
            .device => |k| std.fmt.allocPrint(gpa, "{x}", .{&k}),
        };
    }

    fn parse(s: []const u8) ?Asker {
        if (std.mem.eql(u8, s, "page")) return .page;
        return .{ .device = records.key32(s) catch return null };
    }
};

/// Who answers a question: the node (its own prompt), the page, or a device.
const Answerer = union(enum) { node, page, device: [32]u8 };

/// One request from the page or a device; `approved` when the user already said yes to it.
fn request(d: *freenet.Delegate, payload: []const u8, approved: bool, asker: Asker) !void {
    const first_end = std.mem.indexOfScalar(u8, payload, '\n') orelse payload.len;
    const rest = if (first_end < payload.len) payload[first_end + 1 ..] else "";
    var words = std.mem.splitScalar(u8, payload[0..first_end], ' ');
    const command = words.next().?;

    if (std.mem.eql(u8, command, "whoami")) {
        const seed = try storedSeed(d) orelse return d.reply("");
        return d.replyFmt("{x}", .{&publicKey(seed)}); // reply() keeps the slice: no stack buffers
    }
    if (std.mem.eql(u8, command, "sign")) return sign(d, payload, rest, approved, false, asker);
    // the page's fallback when the node never answered the keeper's read
    // (local-mode nodes): the keeper asks instead of checking
    if (std.mem.eql(u8, command, "sign-unchecked")) return sign(d, payload, rest, approved, true, asker);
    // HV-166: commit signing, a device's alone
    if (std.mem.eql(u8, command, "git-sign") or std.mem.eql(u8, command, "git-grant") or std.mem.eql(u8, command, "git-granted"))
        return gitRequest(d, command, payload, words.rest(), approved, asker);
    // everything below is the page's alone (deviceRequest lets a device no further)
    if (asker != .page) return d.fail("a paired device may only ask whoami and for signatures");
    if (std.mem.eql(u8, command, "create")) {
        const seed = try storedSeed(d) orelse blk: {
            var fresh: [32]u8 = undefined;
            try freenet.random.bytes(&fresh);
            try d.secrets().set(seed_secret, &fresh);
            break :blk fresh;
        };
        return d.replyFmt("{x}", .{&publicKey(seed)});
    }
    if (std.mem.eql(u8, command, "pair")) {
        const key_hex = words.next() orelse return d.fail("pair: which device key?");
        const key = records.key32(key_hex) catch return d.fail("pair: a device key is 64 lowercase hex");
        const label = payload[@min(first_end, "pair ".len + key_hex.len + 1)..first_end];
        if (!validLabel(label)) return d.fail("pair: a device's name is 1 to 64 printable characters");
        if (try storedSeed(d)) |seed| if (std.mem.eql(u8, &publicKey(seed), &key)) return d.fail("pair: that is your Hive key, not a device's");
        if (!approved) {
            const question = try std.fmt.allocPrint(d.allocator, "Pair the device “{s}” ({s}) with your Hive key? It can then sign as you, pushing and posting in every repository you can, until you remove it.", .{ label, try keyFragment(d.allocator, key_hex) });
            return ask(d, .pair, payload, question, .page);
        }
        try changeDevice(d, key, label);
        return d.reply("ok");
    }
    if (std.mem.eql(u8, command, "unpair")) {
        const key = records.key32(words.next() orelse "") catch return d.fail("unpair: a device key is 64 lowercase hex");
        try changeDevice(d, key, null);
        try changeGrant(d, key, false); // HV-166: an unpaired device signs no commits either
        return d.reply("ok");
    }
    // HV-166: the devices that may sign commits, and withdrawing that
    if (std.mem.eql(u8, command, "git-grants")) return d.reply(try d.secrets().get(git_grants_secret) orelse "");
    if (std.mem.eql(u8, command, "git-revoke")) {
        const key = records.key32(words.next() orelse "") catch return d.fail("git-revoke: a device key is 64 lowercase hex");
        try changeGrant(d, key, false);
        return d.reply("ok");
    }
    if (std.mem.eql(u8, command, "devices")) return d.reply(try d.secrets().get(devices_secret) orelse "");
    // HV-107: the repositories this node keeps online for the user
    if (std.mem.eql(u8, command, "kept")) return d.reply(try d.secrets().get(kept_secret) orelse "");
    if (std.mem.eql(u8, command, "list") or std.mem.eql(u8, command, "add") or std.mem.eql(u8, command, "remove")) {
        const name = words.next() orelse return d.fail("which list?");
        if (!validName(name)) return d.fail("list names are [a-z][a-z0-9-]{0,31}");
        const key = try std.mem.concat(d.allocator, u8, &.{ list_prefix, name });
        if (std.mem.eql(u8, command, "list")) return d.reply(try d.secrets().get(key) orelse "");
        const item = words.next() orelse return d.fail("which item?");
        if (words.next() != null) return d.fail("one item at a time");
        if (!validItem(item)) return d.fail("items are 1 to 512 printable characters without spaces");
        try changeList(d, key, item, std.mem.eql(u8, command, "add"));
        return d.reply("ok");
    }
    if (std.mem.eql(u8, command, "export")) {
        const seed = try storedSeed(d) orelse return d.fail("there is no key to export");
        if (!approved) return ask(d, .@"export", payload, "Export your Hive key? Whoever gets it can sign as you, in every hive.", .page);
        return d.reply(try exportText(d, seed));
    }
    if (std.mem.eql(u8, command, "import")) return import(d, payload, rest, approved);
    return d.fail("unknown request");
}

// ---- the key ------------------------------------------------------------------------

fn storedSeed(d: *freenet.Delegate) !?[32]u8 {
    const stored = try d.secrets().get(seed_secret) orelse return null;
    if (stored.len != 32) return d.fail("the stored key is damaged");
    return stored[0..32].*;
}

fn keyPair(seed: [32]u8) Ed25519.KeyPair {
    // generateDeterministic fails only for an all-zero-scalar seed, which
    // can't come out of SHA-512 in practice
    return Ed25519.KeyPair.generateDeterministic(seed) catch unreachable;
}

fn publicKey(seed: [32]u8) [32]u8 {
    return keyPair(seed).public_key.toBytes();
}

// ---- signing ----------------------------------------------------------------------------

/// "sign\n<type>\n<params hex>\n<line>"
/// A sign request: "<type>\n<params hex>\n<line>", and for a hive ref that
/// moves a branch, optionally the proof: one line per commit (its raw object,
/// lowercase hex), from the new tip back to the branch's current one, or "-"
/// (the page has none, say too long).
const SignRequest = struct {
    contract: []const u8,
    params_hex: []const u8,
    line: []const u8,
    proof: []const u8,
};

fn parseSign(d: *freenet.Delegate, rest: []const u8) !SignRequest {
    var parts = std.mem.splitScalar(u8, rest, '\n');
    const kind_of_contract = parts.next() orelse "";
    const params_hex = parts.next() orelse return d.fail("sign: expected a type, params and a line");
    const line = parts.next() orelse return d.fail("sign: expected a type, params and a line");
    const has_proof = parts.index != null;
    const proof = parts.rest();
    if (!validName(kind_of_contract)) return d.fail("sign: bad contract type");
    if (params_hex.len == 0 or params_hex.len > 2 * max_params or params_hex.len % 2 != 0 or !lowerHex(params_hex)) return d.fail("sign: params are lowercase hex");
    // HV-185: a hive's `refs` batch may run to a hive's bytes of refs; every other line to max_line
    const batch = isBatch(kind_of_contract, line);
    if (!validLine(line, if (batch) max_batch_line else max_line)) return d.fail("sign: a line is fields of printable ASCII separated by single spaces, the first a kind");
    if (postText(kind_of_contract, line)) |text| if (text.len > max_post_text) return d.fail("sign: a post's text is at most 8 KiB (about 6,100 characters)");
    // the page reads numbers exactly only up to 2^53 − 1; the contract refuses more (HV-43)
    if (refSeq(kind_of_contract, line)) |seq| _ = records.int(seq) catch return d.fail("sign: a ref's seq is a number up to 9007199254740991");
    // a batch the hive would refuse (a seq or gen above 2^53 − 1 among them) isn't signed, nor asked about
    if (batch) _ = records.parseBody(d.allocator, line) catch return d.fail("sign: a batch of refs the hive would refuse");
    if (has_proof) {
        if (movedBranch(kind_of_contract, line) == null and !batch) return d.fail("sign: one line at a time");
        var lines = std.mem.splitScalar(u8, proof, '\n');
        while (lines.next()) |l| if (!std.mem.eql(u8, l, "-") and (l.len == 0 or l.len % 2 != 0 or !lowerHex(l))) return d.fail("sign: a proof line is a commit in lowercase hex, or -");
    }
    return .{ .contract = kind_of_contract, .params_hex = params_hex, .line = line, .proof = proof };
}

/// A hive ref record that moves a branch (not one deleting it): its name, seq and new target.
const Move = struct { name: []const u8, seq: u64, target: []const u8 };

fn movedBranch(contract: []const u8, line: []const u8) ?Move {
    if (!std.mem.eql(u8, contract, "hive")) return null;
    var fields = std.mem.splitScalar(u8, line, ' ');
    if (!std.mem.eql(u8, fields.next().?, "ref")) return null;
    const name = fields.next() orelse return null;
    _ = fields.next() orelse return null; // signer
    const seq = records.int(fields.next()) catch return null; // parseSign refuses a bad one first
    const target = fields.next() orelse return null;
    if (target.len == 0 or std.mem.allEqual(u8, target, '0')) return null;
    return .{ .name = name, .seq = seq, .target = target };
}

/// A hive ref record's seq field, or null for any other record.
fn refSeq(contract: []const u8, line: []const u8) ?[]const u8 {
    if (!std.mem.eql(u8, contract, "hive")) return null;
    var fields = std.mem.splitScalar(u8, line, ' ');
    if (!std.mem.eql(u8, fields.next().?, "ref")) return null;
    _ = fields.next() orelse return null; // name
    _ = fields.next() orelse return null; // signer
    return fields.next() orelse "";
}

fn sign(d: *freenet.Delegate, payload: []const u8, rest: []const u8, approved: bool, unchecked: bool, asker: Asker) !void {
    const r = try parseSign(d, rest);
    const keep = keeps(payload);
    const seed = try storedSeed(d) orelse return d.fail("there is no key yet");
    if (!approved) {
        if (try risky(d, r.contract, r.params_hex, r.line)) |question| return ask(d, .sign, payload, question, asker);
        if (try compaction(d, r.contract, r.line)) |_| {
            if (unchecked) return ask(d, .compact, payload, try compactQuestion(d, r.params_hex, null), asker);
            return startCheck(d, payload, r.params_hex, asker);
        }
        if (movedBranch(r.contract, r.line)) |m| {
            if (unchecked) return ask(d, .move, payload, try moveQuestion(d, r.params_hex, m, .unknown), asker);
            return startCheck(d, payload, r.params_hex, asker);
        }
        // HV-185: a batch of refs is checked entry by entry against the hive, as a `ref` is
        if (batchOf(d.allocator, r.contract, r.line)) |b| {
            if (unchecked) return checkedBatch(d, payload, r, b, null, asker);
            return startCheck(d, payload, r.params_hex, asker);
        }
    }
    return signLine(d, seed, r.contract, r.params_hex, r.line, keep);
}

/// Signs `line` under its domain: "hive-v1", or for a hive's `refs` batch
/// "hive-v2" (records.batch_domain, HV-185), which only a keeper that checks
/// a batch's entries makes.
fn signLine(d: *freenet.Delegate, seed: [32]u8, kind_of_contract: []const u8, params_hex: []const u8, line: []const u8, keep: bool) !void {
    const dom = if (isBatch(kind_of_contract, line)) records.batch_domain else domain;
    const message = try std.mem.concat(d.allocator, u8, &.{ dom, " ", kind_of_contract, " ", params_hex, "\n", line });
    const sig = keyPair(seed).sign(message, null) catch return d.fail("signing failed");
    try d.replyFmt("{s} {x}", .{ line, &sig.toBytes() });
    if (keep) try keepOnline(d, kind_of_contract, params_hex, line);
}

/// Whether a request's first line ("sign", "sign nokeep", ...) lets the
/// keeper count and keep what it signs (HV-106, HV-107).
fn keeps(payload: []const u8) bool {
    const first_end = std.mem.indexOfScalar(u8, payload, '\n') orelse payload.len;
    var words = std.mem.splitScalar(u8, payload[0..first_end], ' ');
    _ = words.next(); // the command
    while (words.next()) |w| if (std.mem.eql(u8, w, "nokeep")) return false;
    return true;
}

/// HV-107: keeps a repository online from this node once the user has pushed
/// to it twice (see "Keeping it online" at the top): its hive, and (HV-108)
/// its list of issues' part 0 from the first record signed there. Ids are worked out here from code
/// hashes, never taken from the request. A line the contract would refuse
/// counts and subscribes nothing.
fn keepOnline(d: *freenet.Delegate, kind_of_contract: []const u8, params_hex: []const u8, line: []const u8) !void {
    const params = try d.allocator.alloc(u8, params_hex.len / 2);
    _ = std.fmt.hexToBytes(params, params_hex) catch return; // parseSign checked it
    var kept = try Kept.read(d);
    if (std.mem.eql(u8, kind_of_contract, "hive")) {
        _ = records.checkParams(params) catch return;
        const body = records.parseBody(d.allocator, line) catch return;
        const hive_id = freenet.types.blake3(&.{ &hive_code.hash, params });
        // kept already: subscribe again (#5622; the node counts it once, delegate_subscriptions.rs:451)
        if (kept.hasHive(params_hex)) return d.subscribeContract(hive_id);
        if (body != .comb) return; // only a push counts: `meta` may plant a hive nobody has put yet
        const id_hex = std.fmt.bytesToHex(hive_id, .lower);
        if (!try pushedOnce(d, &id_hex)) return; // the first push: remembered, nothing kept
        if (kept.used() + slots_per_hive > max_kept) return; // full: nothing more until unsubscribe (#5600)
        try kept.add(d, "hive", params_hex);
        return d.subscribeContract(hive_id);
    }
    if (std.mem.eql(u8, kind_of_contract, "buzz-index")) {
        // an index part's params are its buzz's (the hive's, a difficulty and a series), then the part
        if (params.len < 4) return;
        if (params[params.len - 2] != 0 or params[params.len - 1] != 0) return; // part 0 only
        _ = records.checkParams(params[0 .. params.len - 4]) catch return;
        const hive_hex = params_hex[0 .. params_hex.len - 8];
        if (!kept.hasHive(hive_hex)) return;
        const index_id = freenet.types.blake3(&.{ &kept_codes.buzz_index, params });
        if (kept.hasIndex(params_hex)) return d.subscribeContract(index_id);
        // the hive's first index has its slot already; a moved buzz's (a new series) needs one more
        if (kept.indexesOf(hive_hex) > 0 and kept.used() + 1 > max_kept) return;
        try kept.add(d, "index", params_hex);
        return d.subscribeContract(index_id);
    }
}

/// HV-107: the most contracts the keeper subscribes to, every repository's
/// together. The node renews about 40 subscriptions in any 2 minutes for every
/// app and every relayed subscription on it (HV-107's step 1), and the keeper
/// can't unsubscribe (#5600): 20 leaves the rest to everyone else.
pub const max_kept = 20;
/// Each kept repository holds a slot for its hive and one for its list of
/// issues (index part 0), taken together, so the list never finds the total full.
const slots_per_hive = 2;
/// "hive <params hex>\n" and "index <params hex>\n" lines, oldest first: what
/// the keeper subscribed to. Never shortened (there is no unsubscribe).
const kept_secret = "kept";
/// Hives the user pushed to once and that aren't kept yet: "<hive id hex>\n"
/// lines, oldest first, at most `max_pushed_once`.
const pushed_secret = "pushed";
const max_pushed_once = 64;

const Kept = struct {
    text: []const u8,

    fn read(d: *freenet.Delegate) !Kept {
        return .{ .text = try d.secrets().get(kept_secret) orelse "" };
    }

    fn has(k: Kept, kind: []const u8, params_hex: []const u8) bool {
        var it = std.mem.splitScalar(u8, k.text, '\n');
        while (it.next()) |l| {
            if (l.len == kind.len + 1 + params_hex.len and std.mem.startsWith(u8, l, kind) and l[kind.len] == ' ' and std.mem.eql(u8, l[kind.len + 1 ..], params_hex)) return true;
        }
        return false;
    }

    fn hasHive(k: Kept, params_hex: []const u8) bool {
        return k.has("hive", params_hex);
    }

    fn hasIndex(k: Kept, params_hex: []const u8) bool {
        return k.has("index", params_hex);
    }

    /// The index lines of the hive `hive_hex` (an index part's params are the hive's and four bytes more).
    fn indexesOf(k: Kept, hive_hex: []const u8) usize {
        var n: usize = 0;
        var it = std.mem.splitScalar(u8, k.text, '\n');
        while (it.next()) |l| {
            if (std.mem.startsWith(u8, l, "index ") and l.len == "index ".len + hive_hex.len + 8 and std.mem.startsWith(u8, l["index ".len..], hive_hex)) n += 1;
        }
        return n;
    }

    /// Slots taken: two for each hive (its own and its first index's), one for each further index.
    fn used(k: Kept) usize {
        var hives: usize = 0;
        var indexes: usize = 0;
        var it = std.mem.splitScalar(u8, k.text, '\n');
        while (it.next()) |l| {
            if (std.mem.startsWith(u8, l, "hive ")) hives += 1;
            if (std.mem.startsWith(u8, l, "index ")) indexes += 1;
        }
        // a hive's first index is in its two slots; an index is only kept for a kept hive
        var first_indexes: usize = 0;
        var hit = std.mem.splitScalar(u8, k.text, '\n');
        while (hit.next()) |l| if (std.mem.startsWith(u8, l, "hive ") and k.indexesOf(l["hive ".len..]) > 0) {
            first_indexes += 1;
        };
        return hives * slots_per_hive + indexes - first_indexes;
    }

    fn add(k: *Kept, d: *freenet.Delegate, kind: []const u8, params_hex: []const u8) !void {
        k.text = try std.fmt.allocPrint(d.allocator, "{s}{s} {s}\n", .{ k.text, kind, params_hex });
        try d.secrets().set(kept_secret, k.text);
    }
};

/// Whether the hive `id_hex` was pushed to once before (and so this is the
/// second push: it's forgotten from the list). Otherwise it's remembered, the
/// oldest dropped past `max_pushed_once`.
fn pushedOnce(d: *freenet.Delegate, id_hex: []const u8) !bool {
    const s = d.secrets();
    const current = try s.get(pushed_secret) orelse "";
    var lines: std.ArrayList([]const u8) = .empty;
    var seen = false;
    var it = std.mem.splitScalar(u8, current, '\n');
    while (it.next()) |l| {
        if (l.len == 0) continue;
        if (std.mem.eql(u8, l, id_hex)) seen = true else try lines.append(d.allocator, l);
    }
    if (!seen) {
        try lines.append(d.allocator, id_hex);
        if (lines.items.len > max_pushed_once) _ = lines.orderedRemove(0);
    }
    var out: std.Io.Writer.Allocating = .init(d.allocator);
    for (lines.items) |l| try out.writer.print("{s}\n", .{l});
    if (out.written().len == 0) {
        _ = s.remove(pushed_secret);
    } else try s.set(pushed_secret, out.written());
    return seen;
}

/// The question to ask before signing `line`, or null. Hive records only
/// (records.zig): "meta ..." changes a hive's settings; "ref <name> <signer>
/// <seq> <target>" with an all-zero target deletes a branch.
fn risky(d: *freenet.Delegate, contract: []const u8, params_hex: []const u8, line: []const u8) !?[]const u8 {
    var fields = std.mem.splitScalar(u8, line, ' ');
    const kind = fields.next().?;
    // buzz (issues and pull requests, buzz.zig): the owner's record of who
    // moderates and who is banned; a ban drops every post of a key
    if (std.mem.eql(u8, contract, "buzz") and std.mem.eql(u8, kind, "mods")) {
        const hive = try hiveName(d, params_hex[0..params_hex.len -| 4]); // params end in difficulty, series
        return try std.fmt.allocPrint(d.allocator, "Change who moderates the issues and pull requests of the repository “{s}”, and who is banned from them?", .{hive});
    }
    // meadow (HV-16, HV-63, meadow.zig): listing a hive, including one in your
    // curated meadow, hiding a hive or banning a key, and naming a meadow's
    // moderators say something public with your key; putting back doesn't
    if (std.mem.eql(u8, contract, "meadow")) {
        if (std.mem.eql(u8, kind, "list") or std.mem.eql(u8, kind, "include")) {
            const name = try hiveName(d, fields.next() orelse "");
            return if (std.mem.eql(u8, kind, "list"))
                try std.fmt.allocPrint(d.allocator, "List the repository “{s}” in the public meadow, where anyone can find it?", .{name})
            else
                try std.fmt.allocPrint(d.allocator, "Add the repository “{s}” to your meadow, under your name?", .{name});
        }
        if (std.mem.eql(u8, kind, "hide")) {
            _ = fields.next(); // signer
            const name = try hiveName(d, fields.next() orelse "");
            return try std.fmt.allocPrint(d.allocator, "Hide the repository “{s}” from the meadow, for everyone who reads it?", .{name});
        }
        if (std.mem.eql(u8, kind, "ban")) {
            _ = fields.next(); // signer
            return try std.fmt.allocPrint(d.allocator, "Ban the key {s} from the meadow, hiding every repository it lists there, now and later?", .{try keyFragment(d.allocator, fields.next() orelse "")});
        }
        if (std.mem.eql(u8, kind, "mods")) return "Change who moderates the meadow, and which of former moderators' hides and bans stay?";
        return null;
    }
    if (!std.mem.eql(u8, contract, "hive")) return null;
    const hive = try hiveName(d, params_hex);
    if (std.mem.eql(u8, kind, "meta")) {
        return try std.fmt.allocPrint(d.allocator, "Change the settings of the repository “{s}” (its maintainers, description and default branch)?", .{hive});
    }
    if (std.mem.eql(u8, kind, "ref")) {
        const name = fields.next() orelse return null;
        _ = fields.next(); // signer
        _ = fields.next(); // seq
        const target = fields.next() orelse return null;
        if (target.len > 0 and std.mem.allEqual(u8, target, '0')) {
            return try std.fmt.allocPrint(d.allocator, "Delete {s} in the repository “{s}”?", .{ name[0..@min(name.len, 200)], hive });
        }
    }
    return null;
}

// ---- branch moves (HV-13) ----------------------------------------------------------
//
// A ref record that moves a branch is signed only if it keeps the branch's
// commits: the new tip must descend from the branch's current one, as the hive
// contract on this node holds it (not as the page says). And its seq must be
// the next one (at most the highest any slot holds for the branch, plus one,
// as honest clients pick it): a seq far ahead, up to the 2^53 − 1 the
// contract allows, can keep the branch in this key's slot from ever moving
// again (HV-43), so the keeper asks ("Skip ahead"). The keeper asks the
// node for the hive's state (`getContract`, keyed by the hive's code hash and
// params), and on the answer follows the page's proof: commit objects it
// hashes itself, whose parents lead from the new tip to the current one. A
// move it can't confirm is a question: "Force-push" when the chain doesn't
// link up, "Move branch" when it couldn't read the hive. Nodes in local mode
// never answer the read; the page then sends `sign-unchecked`, which asks.

/// Saves the request under a random nonce and asks the node for the hive's state.
fn startCheck(d: *freenet.Delegate, payload: []const u8, params_hex: []const u8, asker: Asker) !void {
    var nonce: [16]u8 = undefined;
    try freenet.random.bytes(&nonce);
    const nonce_hex = try std.fmt.allocPrint(d.allocator, "{x}", .{&nonce});
    try d.secrets().set(check_secret, try std.mem.concat(d.allocator, u8, &.{ nonce_hex, " ", try asker.text(d.allocator), "\n", payload }));
    const params = try d.allocator.alloc(u8, params_hex.len / 2);
    _ = std.fmt.hexToBytes(params, params_hex) catch return d.fail("sign: params are lowercase hex");
    try d.getContract(freenet.types.blake3(&.{ &hive_code.hash, params }), nonce_hex);
}

/// The hive's state arrived: sign the waiting move, or ask.
fn checked(d: *freenet.Delegate, c: freenet.ContractState) !void {
    const saved = try d.secrets().get(check_secret) orelse return d.fail("nothing is waiting for a hive");
    _ = d.secrets().remove(check_secret);
    const nl = std.mem.indexOfScalar(u8, saved, '\n') orelse return d.fail("nothing is waiting for a hive");
    const space = std.mem.indexOfScalar(u8, saved[0..nl], ' ') orelse return d.fail("nothing is waiting for a hive");
    if (!std.mem.eql(u8, c.context, saved[0..space])) return d.fail("that hive is for another request");
    const asker = Asker.parse(saved[space + 1 .. nl]) orelse return d.fail("nothing is waiting for a hive");
    if (asker == .device and try deviceLabel(d, asker.device) == null) return d.fail("this device isn't paired with your Hive key");
    const payload = saved[nl + 1 ..];
    const first_end = std.mem.indexOfScalar(u8, payload, '\n') orelse return d.fail("nothing is waiting for a hive");
    const r = try parseSign(d, payload[first_end + 1 ..]);
    if (try compaction(d, r.contract, r.line)) |comb| return checkedCompaction(d, payload, r.params_hex, comb, c.state, asker);
    if (batchOf(d.allocator, r.contract, r.line)) |b| return checkedBatch(d, payload, r, b, c.state, asker);
    const m = movedBranch(r.contract, r.line) orelse return d.fail("nothing is waiting for a hive");
    const seed = try storedSeed(d) orelse return d.fail("there is no key yet");
    const verdict = try history(d.allocator, c.state, m, r.proof);
    if (highestSeq(d.allocator, c.state, m.name)) |top| if (m.seq > top + 1)
        return ask(d, .skip_ahead, payload, try skipQuestion(d, r.params_hex, m, top + 1, verdict), asker);
    switch (verdict) {
        .keeps => return signLine(d, seed, r.contract, r.params_hex, r.line, keeps(payload)),
        .drops => return ask(d, .force_push, payload, try moveQuestion(d, r.params_hex, m, .drops), asker),
        .unknown => return ask(d, .move, payload, try moveQuestion(d, r.params_hex, m, .unknown), asker),
    }
}

const Verdict = enum { keeps, drops, unknown };

/// Whether moving `m` keeps the branch's commits, given the hive's state.
fn history(gpa: std.mem.Allocator, state: ?[]const u8, m: Move, proof: []const u8) !Verdict {
    const st = state orelse return .unknown;
    const now = currentTip(gpa, st, m.name) catch return .unknown;
    const tip = now orelse return .keeps; // a new branch (or a deleted one)
    if (std.mem.eql(u8, tip, m.target)) return .keeps;
    if (std.mem.eql(u8, proof, "-")) return .unknown; // the page has no proof (too long)
    const p = try readProof(gpa, proof, m.target.len) orelse return .unknown; // past max_proof: not read
    return if (try reaches(gpa, p, m.target, tip)) .keeps else .drops;
}

/// One entry of a ref record in a hive state (a `ref` line's, gen 0, or a
/// `refs` batch's): what hive.zig's rule 3 orders.
const RefEntry = struct { signer: records.Key, name: []const u8, seq: u64, gen: u64, target: []const u8, line: []const u8 };

/// The ref entries of a hive state's records, each passed to `f(ctx, entry)`.
/// error.InvalidState if it isn't a hive state; a line it can't read is skipped.
fn eachEntry(gpa: std.mem.Allocator, state: []const u8, ctx: anytype, comptime f: fn (@TypeOf(ctx), RefEntry) anyerror!void) !void {
    if (!std.mem.startsWith(u8, state, records.header ++ "\n")) return error.InvalidState;
    var lines = std.mem.splitScalar(u8, state[records.header.len + 1 ..], '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        if (!std.mem.startsWith(u8, line, "ref")) continue; // `ref` and `refs` only: skip parsing the rest
        const rec = records.parseLine(gpa, line) catch continue;
        switch (rec.body) {
            .ref => |x| try f(ctx, .{ .signer = x.signer, .name = x.name, .seq = x.seq, .gen = 0, .target = x.target, .line = line }),
            .refs => |x| for (x.entries) |e| try f(ctx, .{ .signer = x.signer, .name = e.name, .seq = e.seq, .gen = x.gen, .target = e.target, .line = line }),
            else => {},
        }
    }
}

/// Whether `a` comes before `b` as a ref's effective entry: the highest seq,
/// then the smaller key (hive.zig `effectiveRefs`), then within one key's slot
/// its winner: the higher gen, then the smaller line. The first entry of a
/// name in this order is the slots' winners' effective one.
fn aheadOf(a: RefEntry, b: RefEntry) bool {
    if (a.seq != b.seq) return a.seq > b.seq;
    if (!std.mem.eql(u8, &a.signer, &b.signer)) return records.lessKey(a.signer, b.signer);
    if (a.gen != b.gen) return a.gen > b.gen;
    return std.mem.order(u8, a.line, b.line) == .lt;
}

/// The branch's effective target in a hive state (hive.zig effectiveRefs):
/// the highest seq across slots, ties to the smaller key; null if none or
/// deleted. Batches (HV-185) included.
fn currentTip(gpa: std.mem.Allocator, state: []const u8, name: []const u8) !?[]const u8 {
    const Best = struct {
        name: []const u8,
        best: ?RefEntry = null,
        fn take(s: *@This(), e: RefEntry) anyerror!void {
            if (!std.mem.eql(u8, e.name, s.name)) return;
            if (s.best == null or aheadOf(e, s.best.?)) s.best = e;
        }
    };
    var b: Best = .{ .name = name };
    try eachEntry(gpa, state, &b, Best.take);
    const e = b.best orelse return null;
    return if (std.mem.allEqual(u8, e.target, '0')) null else e.target;
}

/// The highest seq any slot holds for ref `name` in a hive state, deleted
/// slots included (web/hive.js nextSeq); 0 if none, null without a state.
fn highestSeq(gpa: std.mem.Allocator, state: ?[]const u8, name: []const u8) ?u64 {
    const st = state orelse return null;
    const Top = struct {
        name: []const u8,
        top: u64 = 0,
        fn take(s: *@This(), e: RefEntry) anyerror!void {
            if (std.mem.eql(u8, e.name, s.name)) s.top = @max(s.top, e.seq);
        }
    };
    var t_: Top = .{ .name = name };
    eachEntry(gpa, st, &t_, Top.take) catch return null;
    return t_.top;
}

/// Whether `from` reaches `to` through the parents of the proof's commits,
/// each hashed here (SHA-1 or SHA-256 git object ids, by the targets' length).
fn descends(gpa: std.mem.Allocator, from: []const u8, to: []const u8, proof: []const u8) !bool {
    const p = try readProof(gpa, proof, from.len) orelse return false;
    return reaches(gpa, p, from, to);
}

/// A proof's commits: each one's parents, by its id (hashed here, `hex_len`
/// 40 or 64). `partial`: a "-" line said some move has none (too long for the
/// page or the helper): a move that doesn't link up is then one Hive couldn't
/// check, not one that drops commits. Null past `max_proof` commits or for
/// another `hex_len`.
const Proof = struct { parents: std.StringHashMapUnmanaged([]const []const u8), partial: bool, hex_len: usize };

fn readProof(gpa: std.mem.Allocator, proof: []const u8, hex_len: usize) !?Proof {
    if (hex_len != 40 and hex_len != 64) return null;
    var out: Proof = .{ .parents = .empty, .partial = false, .hex_len = hex_len };
    var lines = std.mem.splitScalar(u8, proof, '\n');
    var n: usize = 0;
    while (lines.next()) |l| {
        if (l.len == 0) continue;
        if (std.mem.eql(u8, l, "-")) {
            out.partial = true;
            continue;
        }
        n += 1;
        if (n > max_proof) return null;
        const body = try gpa.alloc(u8, l.len / 2);
        _ = std.fmt.hexToBytes(body, l) catch return null;
        const id = try commitId(gpa, body, hex_len);
        try out.parents.put(gpa, id, try commitParents(gpa, body));
    }
    return out;
}

/// Whether `from` reaches `to` through the proof's commits.
fn reaches(gpa: std.mem.Allocator, p: Proof, from: []const u8, to: []const u8) !bool {
    if (from.len != p.hex_len or to.len != p.hex_len) return false;
    var stack: std.ArrayList([]const u8) = .empty;
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    try stack.append(gpa, from);
    while (stack.pop()) |id| {
        if (std.mem.eql(u8, id, to)) return true;
        if ((try seen.getOrPut(gpa, id)).found_existing) continue;
        for (p.parents.get(id) orelse continue) |parent| try stack.append(gpa, parent);
    }
    return false;
}

/// A commit object's git id: the hash of "commit <len>\0" ‖ body, in lowercase hex.
fn commitId(gpa: std.mem.Allocator, body: []const u8, hex_len: usize) ![]const u8 {
    const head = try std.fmt.allocPrint(gpa, "commit {d}\x00", .{body.len});
    if (hex_len == 40) {
        var h = std.crypto.hash.Sha1.init(.{});
        h.update(head);
        h.update(body);
        var out: [20]u8 = undefined;
        h.final(&out);
        return std.fmt.allocPrint(gpa, "{x}", .{&out});
    }
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update(head);
    h.update(body);
    var out: [32]u8 = undefined;
    h.final(&out);
    return std.fmt.allocPrint(gpa, "{x}", .{&out});
}

/// The "parent <id>" lines of a commit's header (up to the first blank line).
fn commitParents(gpa: std.mem.Allocator, body: []const u8) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    var lines = std.mem.splitScalar(u8, body, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) break;
        if (std.mem.startsWith(u8, line, "parent ")) try out.append(gpa, line["parent ".len..]);
    }
    return out.items;
}

fn moveQuestion(d: *freenet.Delegate, params_hex: []const u8, m: Move, verdict: Verdict) ![]const u8 {
    const hive = try hiveName(d, params_hex);
    const full = m.name[0..@min(m.name.len, 200)];
    const branch = if (std.mem.startsWith(u8, full, "refs/heads/")) full["refs/heads/".len..] else full;
    const short = m.target[0..@min(m.target.len, 7)];
    return switch (verdict) {
        .drops => std.fmt.allocPrint(d.allocator, "Force-push {s} in the repository “{s}” to {s}? This drops commits that {s} has now.", .{ branch, hive, short, branch }),
        else => std.fmt.allocPrint(d.allocator, "Move {s} in the repository “{s}” to {s}? Hive couldn't check that this keeps the commits {s} has now.", .{ branch, hive, short, branch }),
    };
}

/// One question for both checks: approving it signs, so it says what the history check found too.
fn skipQuestion(d: *freenet.Delegate, params_hex: []const u8, m: Move, next: u64, verdict: Verdict) ![]const u8 {
    const hive = try hiveName(d, params_hex);
    const full = m.name[0..@min(m.name.len, 200)];
    const branch = if (std.mem.startsWith(u8, full, "refs/heads/")) full["refs/heads/".len..] else full;
    return std.fmt.allocPrint(d.allocator, "Set {s} in the repository “{s}” to update number {d}? The next one is {d}: a number this far ahead can keep {s} from ever moving again.{s}", .{
        branch, hive, m.seq, next, branch,
        switch (verdict) {
            .keeps => "",
            .drops => " It also drops commits that the branch has now.",
            .unknown => " And Hive couldn't check that it keeps the commits the branch has now.",
        },
    });
}

// ---- batches of refs (HV-185) --------------------------------------------------------
//
// A `refs` batch moves many refs under one signature (records.zig), signed
// under records.batch_domain. Each entry is checked as a `ref` line is
// (above): a move must keep its branch's commits (the proof: the commits of
// every moved entry in one list, "-" for a move that has none), its seq must
// be at most the next one, and deleting a branch or tag that exists asks. An
// entry that repeats the winning entry of its signer's slot (the same seq and
// target) changes nothing and is never asked about: so a compaction of a
// key's refs (one batch of its slots' winners, seqs kept, a higher gen,
// hive.zig rule 3) is signed without a question. A batch gets one question
// at most, saying what each kind of entry in it does; approving it signs the
// whole batch. Without the hive (a local node; `sign-unchecked`), every move
// is one Hive couldn't check.

fn isBatch(contract: []const u8, line: []const u8) bool {
    return std.mem.eql(u8, contract, records.contract_type) and std.mem.startsWith(u8, line, "refs ");
}

/// A hive `refs` batch's body; null for any other record (parseSign refused a bad batch).
fn batchOf(gpa: std.mem.Allocator, contract: []const u8, line: []const u8) ?records.Refs {
    if (!isBatch(contract, line)) return null;
    const body = records.parseBody(gpa, line) catch return null;
    return body.refs;
}

/// A hive state's refs as a batch's checks read them: per name its effective
/// entry and the highest seq any slot holds, and the winner of `signer`'s slot.
const RefView = struct {
    effective: std.StringHashMapUnmanaged(RefEntry) = .empty,
    top: std.StringHashMapUnmanaged(u64) = .empty,
    mine: std.StringHashMapUnmanaged(RefEntry) = .empty,
    signer: records.Key,
    gpa: std.mem.Allocator,

    fn read(gpa: std.mem.Allocator, state: []const u8, signer: records.Key) !RefView {
        var v: RefView = .{ .signer = signer, .gpa = gpa };
        try eachEntry(gpa, state, &v, take);
        return v;
    }

    fn take(v: *RefView, e: RefEntry) anyerror!void {
        const eff = try v.effective.getOrPut(v.gpa, e.name);
        if (!eff.found_existing or aheadOf(e, eff.value_ptr.*)) eff.value_ptr.* = e;
        const top = try v.top.getOrPut(v.gpa, e.name);
        top.value_ptr.* = if (top.found_existing) @max(top.value_ptr.*, e.seq) else e.seq;
        if (!std.mem.eql(u8, &e.signer, &v.signer)) return;
        const mine = try v.mine.getOrPut(v.gpa, e.name);
        if (!mine.found_existing or aheadOf(e, mine.value_ptr.*)) mine.value_ptr.* = e;
    }

    /// The ref's effective target, or null for none or deleted.
    fn tip(v: RefView, name: []const u8) ?[]const u8 {
        const e = v.effective.get(name) orelse return null;
        return if (std.mem.allEqual(u8, e.target, '0')) null else e.target;
    }
};

/// A batch entry whose seq skips ahead: the next one is `next`.
const Skip = struct { name: []const u8, seq: u64, next: u64 };

/// What a batch's entries do that the user is asked about, each list in the
/// batch's order (by name).
const BatchConcerns = struct {
    skips: std.ArrayList(Skip) = .empty,
    drops: std.ArrayList([]const u8) = .empty,
    unknown: std.ArrayList([]const u8) = .empty,
    deletes: std.ArrayList([]const u8) = .empty,
    /// the first entry's target in `drops` and in `unknown`: a question about one move names it
    drop_to: []const u8 = "",
    unknown_to: []const u8 = "",
};

/// Each entry of `b` checked against `state` (null: no hive to check against)
/// with the batch's `proof`.
fn batchConcerns(gpa: std.mem.Allocator, state: ?[]const u8, b: records.Refs, proof: []const u8) !BatchConcerns {
    var c: BatchConcerns = .{};
    const view: ?RefView = if (state) |st| RefView.read(gpa, st, b.signer) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => null,
    } else null;
    var p: ?Proof = null;
    var p_read = false;
    for (b.entries) |e| {
        const deleting = std.mem.allEqual(u8, e.target, '0');
        const v = view orelse {
            if (!deleting and c.unknown.items.len == 0) c.unknown_to = e.target;
            try (if (deleting) &c.deletes else &c.unknown).append(gpa, e.name);
            continue;
        };
        // the slot's winner again (a compaction): nothing changes
        if (v.mine.get(e.name)) |w| if (w.seq == e.seq and std.mem.eql(u8, w.target, e.target)) continue;
        const top = v.top.get(e.name) orelse 0;
        if (e.seq > top + 1) try c.skips.append(gpa, .{ .name = e.name, .seq = e.seq, .next = top + 1 });
        if (deleting) {
            if (v.tip(e.name) != null) try c.deletes.append(gpa, e.name);
            continue;
        }
        const now = v.tip(e.name) orelse continue; // a new branch or tag (or one deleted before)
        if (std.mem.eql(u8, now, e.target)) continue;
        // an empty list is a proof of nothing: a move that doesn't link up drops commits
        if (!p_read) {
            p = try readProof(gpa, proof, e.target.len);
            p_read = true;
        }
        const pr = p orelse {
            if (c.unknown.items.len == 0) c.unknown_to = e.target;
            try c.unknown.append(gpa, e.name);
            continue;
        };
        if (try reaches(gpa, pr, e.target, now)) continue;
        const list = if (pr.partial) &c.unknown else &c.drops;
        if (list.items.len == 0) (if (pr.partial) c.unknown_to else c.drop_to) = e.target;
        try list.append(gpa, e.name);
    }
    return c;
}

/// The question a batch asks, and the label that approves it; null when it asks nothing.
const BatchQuestion = struct { action: Action, text: []const u8 };

fn batchQuestion(d: *freenet.Delegate, params_hex: []const u8, c: BatchConcerns) !?BatchQuestion {
    const gpa = d.allocator;
    const hive = try hiveName(d, params_hex);
    var out: std.ArrayList(u8) = .empty;
    var action: ?Action = null;
    // the most serious first, as a question; the rest after it, "It also …"
    if (c.skips.items.len > 0) {
        action = .skip_ahead;
        const names = try nameList(gpa, skipNames: {
            var l: std.ArrayList([]const u8) = .empty;
            for (c.skips.items) |s| try l.append(gpa, s.name);
            break :skipNames l.items;
        });
        if (c.skips.items.len == 1) {
            const s = c.skips.items[0];
            try out.print(gpa, "Set {s} in the repository “{s}” to update number {d}? The next one is {d}: a number this far ahead can keep {s} from ever moving again.", .{ names, hive, s.seq, s.next, names });
        } else try out.print(gpa, "Set {s} in the repository “{s}” to update numbers far ahead of the next ones? Numbers this far ahead can keep them from ever moving again.", .{ names, hive });
    }
    if (c.drops.items.len > 0) {
        const names = try nameList(gpa, c.drops.items);
        const has = if (c.drops.items.len == 1) "it has" else "they have";
        if (action == null) {
            action = .force_push;
            if (c.drops.items.len == 1)
                try out.print(gpa, "Force-push {s} in the repository “{s}” to {s}? This drops commits that {s} has now.", .{ names, hive, c.drop_to[0..@min(c.drop_to.len, 7)], names })
            else
                try out.print(gpa, "Force-push {s} in the repository “{s}”? This drops commits that they have now.", .{ names, hive });
        } else try out.print(gpa, " It also force-pushes {s}, dropping commits {s} now.", .{ names, has });
    }
    // a deletion before an unchecked move: its label ("Sign") is the one a client that checked
    // the moves itself answers a local node's question with
    if (c.deletes.items.len > 0) {
        const names = try nameList(gpa, c.deletes.items);
        if (action == null) {
            action = .sign;
            try out.print(gpa, "Delete {s} in the repository “{s}”?", .{ names, hive });
        } else try out.print(gpa, " It also deletes {s}.", .{names});
    }
    if (c.unknown.items.len > 0) {
        const names = try nameList(gpa, c.unknown.items);
        const has = if (c.unknown.items.len == 1) "it has" else "they have";
        if (action == null) {
            action = .move;
            if (c.unknown.items.len == 1)
                try out.print(gpa, "Move {s} in the repository “{s}” to {s}? Hive couldn't check that this keeps the commits {s} has now.", .{ names, hive, c.unknown_to[0..@min(c.unknown_to.len, 7)], names })
            else
                try out.print(gpa, "Move {s} in the repository “{s}”? Hive couldn't check that this keeps the commits {s} now.", .{ names, hive, has });
        } else try out.print(gpa, " It also moves {s}, and Hive couldn't check that this keeps the commits {s} now.", .{ names, has });
    }
    return .{ .action = action orelse return null, .text = out.items };
}

/// "main", "main and dev", "main, dev and refs/tags/v1", "main, dev, v2 and 4
/// more": branches without "refs/heads/", each cut at 200 bytes.
fn nameList(gpa: std.mem.Allocator, names: []const []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    const shown = if (names.len > max_named + 1) max_named else names.len;
    for (names[0..shown], 0..) |full_name, i| {
        const full = full_name[0..@min(full_name.len, 200)];
        const short = if (std.mem.startsWith(u8, full, "refs/heads/")) full["refs/heads/".len..] else full;
        const sep = if (i == 0) "" else if (i == shown - 1 and shown == names.len) " and " else ", ";
        try out.print(gpa, "{s}{s}", .{ sep, short });
    }
    if (shown < names.len) try out.print(gpa, " and {d} more", .{names.len - shown});
    return out.items;
}

/// The hive's state arrived for a waiting batch (or there is none: `state`
/// null): sign it, or ask once.
fn checkedBatch(d: *freenet.Delegate, payload: []const u8, r: SignRequest, b: records.Refs, state: ?[]const u8, asker: Asker) !void {
    const seed = try storedSeed(d) orelse return d.fail("there is no key yet");
    const c = try batchConcerns(d.allocator, state, b, r.proof);
    if (try batchQuestion(d, r.params_hex, c)) |q| return ask(d, q.action, payload, q.text, asker);
    return signLine(d, seed, r.contract, r.params_hex, r.line, keeps(payload));
}

// ---- compactions (HV-44) -----------------------------------------------------------
//
// A comb with covers replaces the pushes it covers: the hive contract drops
// them (hive.zig, rule 4), and can't check that the new push holds their
// commits. Signed silently, a hostile page could drop every push in the
// repository, so the keeper always asks ("Compact"). With the hive as this
// node holds it (the same read as a branch move), it counts the pushes the
// compaction replaces for the question, and refuses covers above the highest
// push number each key has made: those would also drop pushes made later.
// Without the hive (a local node never answers the read; the page then sends
// `sign-unchecked`) it asks, and says it couldn't check.

/// A hive comb record with covers (a compaction): its body. Null for any
/// other record; a comb with covers the hive would refuse isn't signed.
fn compaction(d: *freenet.Delegate, contract: []const u8, line: []const u8) !?records.Comb {
    if (!std.mem.eql(u8, contract, "hive")) return null;
    var fields = std.mem.splitScalar(u8, line, ' ');
    if (!std.mem.eql(u8, fields.next().?, "comb")) return null;
    for (0..3) |_| _ = fields.next() orelse return null; // signer, n, id
    const covers = fields.next() orelse return null;
    if (std.mem.eql(u8, covers, "-")) return null;
    const body = records.parseBody(d.allocator, line) catch return d.fail("sign: a comb record the hive would refuse");
    return body.comb;
}

/// The hive's state arrived for a waiting compaction: refuse it, or ask.
fn checkedCompaction(d: *freenet.Delegate, payload: []const u8, params_hex: []const u8, comb: records.Comb, state: ?[]const u8, asker: Asker) !void {
    const st = state orelse return ask(d, .compact, payload, try compactQuestion(d, params_hex, null), asker);
    const count = replaced(d.allocator, st, comb) catch |e| switch (e) {
        error.InvalidState => return ask(d, .compact, payload, try compactQuestion(d, params_hex, null), asker),
        error.Unpushed => return d.fail("sign: this compaction covers pushes nobody has made yet"),
        else => |other| return other,
    };
    return ask(d, .compact, payload, try compactQuestion(d, params_hex, count), asker);
}

/// What a compaction replaces, as the question says it: the pushes it
/// covers, each once (a push can have two records, HV-116), and whether it
/// keeps a listed push in place (HV-136: its record names a push the hive
/// lists already, the big one `git hive compact` and the page leave where it
/// is). The kept push isn't counted.
const Replaced = struct { pushes: usize, kept: ?[32]u8 = null };

/// The pushes in a hive state `comb` covers (the hive contract's rule:
/// covers[x.signer] >= x.n and covers >= x.covers for every key), each id
/// once, its own id (a push kept in place, HV-136) not counted.
/// error.Unpushed if a cover is above the highest push number its key has
/// made: the highest n of its pushes, or a cover of a compaction, which
/// stands for pushes the hive no longer lists.
fn replaced(gpa: std.mem.Allocator, state: []const u8, comb: records.Comb) !Replaced {
    if (!std.mem.startsWith(u8, state, records.header ++ "\n")) return error.InvalidState;
    var combs: std.ArrayList(records.Comb) = .empty;
    var lines = std.mem.splitScalar(u8, state[records.header.len + 1 ..], '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const rec = records.parseLine(gpa, line) catch continue;
        if (rec.body == .comb) try combs.append(gpa, rec.body.comb);
    }
    for (comb.covers) |e| {
        var top: u64 = 0;
        for (combs.items) |x| {
            if (std.mem.eql(u8, &x.signer, &e.key)) top = @max(top, x.n);
            top = @max(top, x.coverOf(e.key));
        }
        if (e.n > top) return error.Unpushed;
    }
    var out: Replaced = .{ .pushes = 0 };
    var seen: std.ArrayList([32]u8) = .empty;
    for (combs.items) |x| {
        if (std.mem.eql(u8, &x.id, &comb.id)) {
            out.kept = comb.id; // listed already: it stays where it is
            continue;
        }
        if (comb.coverOf(x.signer) < x.n) continue;
        const all = for (x.covers) |e| {
            if (comb.coverOf(e.key) < e.n) break false;
        } else true;
        if (!all) continue;
        const again = for (seen.items) |id| {
            if (std.mem.eql(u8, &id, &x.id)) break true;
        } else false;
        if (again) continue;
        try seen.append(gpa, x.id);
        out.pushes += 1;
    }
    return out;
}

/// `count`: the pushes it replaces, or null when the keeper couldn't read the hive.
/// None of the pushes listed now (all covered already): "earlier pushes".
/// HV-136: a push kept in place is named, by its id's first 12 hex digits as
/// `git hive compact` and the page show it ("push 1a2b3c4d5e6f…").
fn compactQuestion(d: *freenet.Delegate, params_hex: []const u8, count: ?Replaced) ![]const u8 {
    const hive = try hiveName(d, params_hex);
    const n = if (count) |c| c.pushes else 0;
    const what = if (n == 1) "1 push" else if (n > 1) try std.fmt.allocPrint(d.allocator, "{d} pushes", .{n}) else "earlier pushes";
    if (count) |c| if (c.kept) |id| {
        return std.fmt.allocPrint(d.allocator, "Replace {s} in the repository “{s}”{s}, keeping push {x}… in place? The pushes it replaces are removed from the repository.", .{
            what, hive, if (n > 0) " with one combined push" else "", id[0..6],
        });
    };
    return std.fmt.allocPrint(d.allocator, "Replace {s} in the repository “{s}” with one combined push? The pushes it replaces are removed from the repository.{s}", .{
        what, hive, if (count == null) " Hive couldn't check which pushes these are." else "",
    });
}

/// A key's first 6 base58 characters and "…", as the page shows a person
/// without a profile; "?" for what isn't a key.
fn keyFragment(gpa: std.mem.Allocator, hex: []const u8) ![]const u8 {
    const key = records.key32(hex) catch return "?";
    var buf: [64]u8 = undefined;
    const b58 = freenet.types.encodeBase58(&buf, &key);
    return std.fmt.allocPrint(gpa, "{s}…", .{b58[0..@min(b58.len, 6)]});
}

/// A hive's name from its params (owner key ‖ name) for prompts; never fails.
fn hiveName(d: *freenet.Delegate, params_hex: []const u8) ![]const u8 {
    if (params_hex.len <= 64) return "?";
    const name = try d.allocator.alloc(u8, (params_hex.len - 64) / 2);
    _ = std.fmt.hexToBytes(name, params_hex[64..]) catch return "?";
    return if (records.validName(name)) name else "?";
}

// ---- prompts -----------------------------------------------------------------------------

/// Saves `payload` as pending under a fresh random id and asks the user. A
/// device's question says which device asks.
fn ask(d: *freenet.Delegate, action: Action, payload: []const u8, question: []const u8, asker: Asker) !void {
    const id = try freenet.random.int(u32);
    const saved = try std.fmt.allocPrint(d.allocator, "{x:0>8} {t} {s}\n{s}", .{ id, action, try asker.text(d.allocator), payload });
    try d.secrets().set(pending_secret, saved);
    const shown = switch (asker) {
        .page => question,
        .device => |k| try std.fmt.allocPrint(d.allocator, "Your device “{s}” asks: {s}", .{ try deviceLabel(d, k) orelse "?", question }),
    };
    try d.requestUserInput(id, shown, action.labels());
}

/// A prompt's answer: carries out the saved request if `id` is its id,
/// `response` the approving label and `by` may answer it (the node always;
/// the page its own questions; a device its own). The pending request is
/// cleared either way.
fn answer(d: *freenet.Delegate, id: u32, response: []const u8, by: Answerer) !void {
    const saved = try d.secrets().get(pending_secret) orelse return d.fail("nothing is waiting for an answer");
    _ = d.secrets().remove(pending_secret);
    const nl = std.mem.indexOfScalar(u8, saved, '\n') orelse return d.fail("nothing is waiting for an answer");
    var head = std.mem.splitScalar(u8, saved[0..nl], ' ');
    const saved_id = std.fmt.parseInt(u32, head.next().?, 16) catch return d.fail("nothing is waiting for an answer");
    const action = std.meta.stringToEnum(Action, head.next() orelse "") orelse return d.fail("nothing is waiting for an answer");
    const asker = Asker.parse(head.next() orelse "") orelse return d.fail("nothing is waiting for an answer");
    if (saved_id != id) return d.fail("that answer is for another question");
    const allowed = switch (by) {
        .node => true,
        .page => asker == .page,
        .device => |k| asker == .device and std.mem.eql(u8, &asker.device, &k),
    };
    if (!allowed) return d.fail("that answer is for another question");
    if (!std.mem.eql(u8, response, action.approve())) return d.fail("not approved");
    // a device removed while its question waited gets nothing
    if (asker == .device and try deviceLabel(d, asker.device) == null) return d.fail("this device isn't paired with your Hive key");
    return request(d, saved[nl + 1 ..], true, asker);
}

/// "answer <request id>\n<label>": the page's (or a device's) answer to a
/// prompt a node in local mode handed it. A malformed id is a wrong answer,
/// which ends the prompt like any answer.
fn pageAnswer(d: *freenet.Delegate, payload: []const u8, by: Answerer) !void {
    const nl = std.mem.indexOfScalar(u8, payload, '\n') orelse payload.len;
    const id = std.fmt.parseInt(u32, payload["answer ".len..nl], 10) catch 0;
    return answer(d, id, if (nl < payload.len) payload[nl + 1 ..] else "", by);
}

// ---- commit signing (HV-166) -----------------------------------------------------------

/// What the keeper signs for git: OpenSSH's SSH signature data (PROTOCOL.sshsig) in
/// namespace "git" with sha512, around the hash a device sent. Only this form:
/// it starts "SSHSIG", which no Hive record's message ("hive-v1 …") does.
pub fn gitSignedData(gpa: std.mem.Allocator, hash: *const [64]u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(gpa, "SSHSIG");
    for ([_][]const u8{ "git", "", "sha512", hash }) |field| {
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, @intCast(field.len), .big);
        try out.appendSlice(gpa, &len);
        try out.appendSlice(gpa, field);
    }
    return out.items;
}

/// "git-sign <sha512 hex>", "git-grant", "git-granted" from a paired device.
fn gitRequest(d: *freenet.Delegate, command: []const u8, payload: []const u8, args: []const u8, approved: bool, asker: Asker) !void {
    const device = switch (asker) {
        .device => |k| k,
        .page => return d.fail("commit signing is for a paired device (git hive sign)"),
    };
    if (std.mem.eql(u8, command, "git-granted")) return d.reply(if (try granted(d, device)) "yes" else "no");
    var hash: [64]u8 = undefined;
    if (std.mem.eql(u8, command, "git-sign")) {
        if (args.len != 128 or !lowerHex(args)) return d.fail("git-sign: a sha512 hash is 128 lowercase hex");
        _ = std.fmt.hexToBytes(&hash, args) catch unreachable;
    } else if (args.len != 0) return d.fail("git-grant: nothing goes with it");
    const seed = try storedSeed(d) orelse return d.fail("there is no key yet");
    if (!try granted(d, device)) {
        if (!approved) return ask(d, .git_sign, payload, "Sign git commits and tags with your Hive key from now on, without asking each time? Hive shows what it signs as Verified, made by you. You can withdraw this in Home's Devices tab.", asker);
        try changeGrant(d, device, true);
    }
    if (std.mem.eql(u8, command, "git-grant")) return d.reply("ok");
    const sig = keyPair(seed).sign(try gitSignedData(d.allocator, &hash), null) catch return d.fail("signing failed");
    return d.replyFmt("{x}", .{&sig.toBytes()});
}

fn granted(d: *freenet.Delegate, device: [32]u8) !bool {
    const list = try d.secrets().get(git_grants_secret) orelse return false;
    const hex = try std.fmt.allocPrint(d.allocator, "{x}", .{&device});
    var lines = std.mem.splitScalar(u8, list, '\n');
    while (lines.next()) |line| if (std.mem.eql(u8, line, hex)) return true;
    return false;
}

/// Lets `device` sign commits (`on`), or not.
fn changeGrant(d: *freenet.Delegate, device: [32]u8, on: bool) !void {
    const s = d.secrets();
    const current = try s.get(git_grants_secret) orelse "";
    const hex = try std.fmt.allocPrint(d.allocator, "{x}", .{&device});
    var lines: std.ArrayList([]const u8) = .empty;
    var it = std.mem.splitScalar(u8, current, '\n');
    while (it.next()) |line| if (line.len > 0 and !std.mem.eql(u8, line, hex)) try lines.append(d.allocator, line);
    if (on) try lines.append(d.allocator, hex);
    std.mem.sort([]const u8, lines.items, {}, lessString);
    var out: std.Io.Writer.Allocating = .init(d.allocator);
    for (lines.items) |line| try out.writer.print("{s}\n", .{line});
    if (out.written().len == 0) {
        _ = s.remove(git_grants_secret);
    } else try s.set(git_grants_secret, out.written());
}

// ---- devices (HV-79) --------------------------------------------------------------------

/// The message a device signs for `request`: bound to this keeper's params
/// (the app's id), so it counts nowhere else.
pub fn deviceMessage(gpa: std.mem.Allocator, keeper_params: []const u8, req_text: []const u8) ![]const u8 {
    return std.fmt.allocPrint(gpa, "{s} device {x}\n{s}", .{ domain, keeper_params, req_text });
}

/// "device <key hex> <signature hex>\n<request>": a paired device's request.
fn deviceRequest(d: *freenet.Delegate, payload: []const u8) !void {
    const nl = std.mem.indexOfScalar(u8, payload, '\n') orelse return d.fail("device: expected a key, a signature and a request");
    var words = std.mem.splitScalar(u8, payload[0..nl], ' ');
    _ = words.next(); // "device"
    const key = deviceKey(words.next() orelse "") orelse return d.fail("device: a device key is 64 lowercase hex");
    const sig_hex = words.next() orelse "";
    var sig: [64]u8 = undefined;
    if (sig_hex.len != 128 or !lowerHex(sig_hex) or words.next() != null) return d.fail("device: a signature is 128 lowercase hex");
    _ = std.fmt.hexToBytes(&sig, sig_hex) catch unreachable;
    const inner = payload[nl + 1 ..];
    ed25519.verifyStrict(sig, key, &.{try deviceMessage(d.allocator, d.parameters, inner)}) catch return d.fail("device: bad signature");
    if (try deviceLabel(d, key) == null) return d.fail("this device isn't paired with your Hive key");

    const end = std.mem.indexOfAny(u8, inner, " \n") orelse inner.len;
    const command = inner[0..end];
    if (std.mem.eql(u8, command, "answer")) return pageAnswer(d, inner, .{ .device = key });
    if (std.mem.eql(u8, command, "whoami") or std.mem.eql(u8, command, "sign") or std.mem.eql(u8, command, "sign-unchecked") or
        std.mem.eql(u8, command, "git-sign") or std.mem.eql(u8, command, "git-grant") or std.mem.eql(u8, command, "git-granted"))
        return request(d, inner, false, .{ .device = key });
    return d.fail("a paired device may only ask whoami and for signatures");
}

fn deviceKey(hex: []const u8) ?[32]u8 {
    if (hex.len != 64 or !lowerHex(hex)) return null;
    return records.key32(hex) catch null;
}

/// A paired device's label, or null if it isn't paired.
fn deviceLabel(d: *freenet.Delegate, key: [32]u8) !?[]const u8 {
    const list = try d.secrets().get(devices_secret) orelse return null;
    const hex = try std.fmt.allocPrint(d.allocator, "{x}", .{&key});
    var lines = std.mem.splitScalar(u8, list, '\n');
    while (lines.next()) |line| {
        if (line.len > 65 and std.mem.startsWith(u8, line, hex) and line[64] == ' ') return line[65..];
    }
    return null;
}

/// Pairs `key` with `label` (replacing an earlier label), or unpairs it (null).
fn changeDevice(d: *freenet.Delegate, key: [32]u8, label: ?[]const u8) !void {
    const s = d.secrets();
    const current = try s.get(devices_secret) orelse "";
    const hex = try std.fmt.allocPrint(d.allocator, "{x}", .{&key});
    var lines: std.ArrayList([]const u8) = .empty;
    var it = std.mem.splitScalar(u8, current, '\n');
    while (it.next()) |line| if (line.len > 0 and !std.mem.startsWith(u8, line, hex)) try lines.append(d.allocator, line);
    if (label) |l| {
        if (lines.items.len >= max_devices) return d.fail("pair: at most 32 devices; remove one first");
        try lines.append(d.allocator, try std.fmt.allocPrint(d.allocator, "{s} {s}", .{ hex, l }));
    }
    std.mem.sort([]const u8, lines.items, {}, lessString);
    var out: std.Io.Writer.Allocating = .init(d.allocator);
    for (lines.items) |line| try out.writer.print("{s}\n", .{line});
    if (out.written().len == 0) {
        _ = s.remove(devices_secret);
    } else try s.set(devices_secret, out.written());
}

/// A device's name: 1 to 64 printable ASCII characters, single spaces between words.
fn validLabel(s: []const u8) bool {
    if (s.len == 0 or s.len > max_label or s[0] == ' ' or s[s.len - 1] == ' ') return false;
    for (s, 0..) |ch, i| {
        if (ch < 0x20 or ch > 0x7e) return false;
        if (ch == ' ' and s[i - 1] == ' ') return false;
    }
    return true;
}

// ---- export and import ------------------------------------------------------------------

fn exportText(d: *freenet.Delegate, seed: [32]u8) ![]const u8 {
    var out: std.Io.Writer.Allocating = .init(d.allocator);
    try out.writer.print("{s}\nseed {x}\n", .{ export_header, &seed });
    const keys = try d.allocator.dupe([]const u8, try d.secrets().list(list_prefix));
    std.mem.sort([]const u8, keys, {}, lessString);
    for (keys) |key| {
        const items = try d.secrets().get(key) orelse continue;
        var it = std.mem.splitScalar(u8, items, '\n');
        while (it.next()) |item| if (item.len > 0) try out.writer.print("list {s} {s}\n", .{ key[list_prefix.len..], item });
    }
    const devices = try d.secrets().get(devices_secret) orelse "";
    var it = std.mem.splitScalar(u8, devices, '\n');
    while (it.next()) |line| if (line.len > 0) try out.writer.print("device {s}\n", .{line});
    // HV-166: the devices that may sign commits
    const grants = try d.secrets().get(git_grants_secret) orelse "";
    var git = std.mem.splitScalar(u8, grants, '\n');
    while (git.next()) |line| if (line.len > 0) try out.writer.print("git-grant {s}\n", .{line});
    // HV-107: what this keeper subscribed to, so a keeper taking the key over
    // keeps the same repositories instead of others besides
    const kept = (try Kept.read(d)).text;
    var kit = std.mem.splitScalar(u8, kept, '\n');
    while (kit.next()) |line| if (line.len > 0) try out.writer.print("kept {s}\n", .{line});
    return out.written();
}

const Imported = struct { seed: [32]u8, lists: []const [2][]const u8, devices: []const Device, kept: []const [2][]const u8, git_grants: []const [32]u8 };
const Device = struct { key: [32]u8, label: []const u8 };

fn parseExport(d: *freenet.Delegate, text: []const u8) !Imported {
    var lines = std.mem.splitScalar(u8, text, '\n');
    if (!std.mem.eql(u8, lines.next().?, export_header)) return d.fail("import: not a Hive key export");
    var seed: ?[32]u8 = null;
    var lists: std.ArrayList([2][]const u8) = .empty;
    var devices: std.ArrayList(Device) = .empty;
    var kept: std.ArrayList([2][]const u8) = .empty;
    var git_grants: std.ArrayList([32]u8) = .empty;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        var f = std.mem.splitScalar(u8, line, ' ');
        const what = f.next().?;
        if (std.mem.eql(u8, what, "seed")) {
            const hex = f.next() orelse "";
            var s: [32]u8 = undefined;
            if (seed != null or hex.len != 64 or !lowerHex(hex) or f.next() != null) return d.fail("import: bad seed line");
            _ = std.fmt.hexToBytes(&s, hex) catch unreachable;
            seed = s;
        } else if (std.mem.eql(u8, what, "list")) {
            const name = f.next() orelse "";
            const item = f.next() orelse "";
            if (!validName(name) or !validItem(item) or f.next() != null) return d.fail("import: bad list line");
            try lists.append(d.allocator, .{ name, item });
        } else if (std.mem.eql(u8, what, "device")) {
            const key = deviceKey(f.next() orelse "") orelse return d.fail("import: bad device line");
            const label = f.rest();
            if (!validLabel(label)) return d.fail("import: bad device line");
            try devices.append(d.allocator, .{ .key = key, .label = label });
        } else if (std.mem.eql(u8, what, "kept")) {
            const kind = f.next() orelse "";
            const hex = f.next() orelse "";
            if (!(std.mem.eql(u8, kind, "hive") or std.mem.eql(u8, kind, "index") or std.mem.eql(u8, kind, "buzz")) or hex.len == 0 or hex.len > 2 * max_params or hex.len % 2 != 0 or !lowerHex(hex) or f.next() != null) return d.fail("import: bad kept line");
            // a development build of HV-107 kept buzzes: no longer (HV-108), so skipped
            if (!std.mem.eql(u8, kind, "buzz")) try kept.append(d.allocator, .{ kind, hex });
        } else if (std.mem.eql(u8, what, "git-grant")) {
            const key = deviceKey(f.next() orelse "") orelse return d.fail("import: bad git-grant line");
            if (f.next() != null) return d.fail("import: bad git-grant line");
            try git_grants.append(d.allocator, key);
        } else return d.fail("import: unknown line");
    }
    return .{ .seed = seed orelse return d.fail("import: no seed"), .lists = lists.items, .devices = devices.items, .kept = kept.items, .git_grants = git_grants.items };
}

/// "import\n<export>": takes the key (asking first if it replaces another)
/// and adds the lists' items to this keeper's.
fn import(d: *freenet.Delegate, payload: []const u8, text: []const u8, approved: bool) !void {
    const in = try parseExport(d, text);
    const before = try storedSeed(d);
    if (before) |current| {
        if (!std.mem.eql(u8, &current, &in.seed) and !approved) {
            return ask(d, .import, payload, "Replace your Hive key with the one being imported? Unless you backed it up, your current key is lost, and with it every hive it owns.", .page);
        }
        // devices paired with the key this replaces don't sign as the new one
        if (!std.mem.eql(u8, &current, &in.seed)) {
            _ = d.secrets().remove(devices_secret);
            _ = d.secrets().remove(git_grants_secret);
        }
    }
    try d.secrets().set(seed_secret, &in.seed);
    for (in.lists) |entry| {
        const key = try std.mem.concat(d.allocator, u8, &.{ list_prefix, entry[0] });
        changeList(d, key, entry[1], true) catch |err| switch (err) {
            error.DelegateFailed => {}, // a full list keeps what it has
            else => |e| return e,
        };
    }
    // devices only into a keeper that had no key: a new build taking the key
    // over (HV-04). Into one that has a key, they would be pairs nobody was asked about.
    if (before == null) for (in.devices) |dev| {
        changeDevice(d, dev.key, dev.label) catch |err| switch (err) {
            error.DelegateFailed => {}, // full
            else => |e| return e,
        };
    };
    // HV-166: commit-signing grants, likewise, for the devices that came with them
    if (before == null) for (in.git_grants) |key| {
        if (try deviceLabel(d, key) != null) try changeGrant(d, key, true);
    };
    // HV-107: the repositories the earlier keeper kept, likewise only into a
    // keeper that had no key, within the same total. They're subscribed again
    // when the keeper next signs for them (the earlier keeper's subscriptions
    // stay on this node meanwhile: the same contracts, so nothing more to renew).
    if (before == null) {
        var kept = try Kept.read(d);
        for (in.kept) |entry| {
            const kind, const hex = entry;
            if (kept.has(kind, hex)) continue;
            if (std.mem.eql(u8, kind, "hive")) {
                if (kept.used() + slots_per_hive > max_kept) continue;
            } else {
                if (hex.len < 8 or !std.mem.endsWith(u8, hex, "0000") or !kept.hasHive(hex[0 .. hex.len - 8])) continue;
                if (kept.indexesOf(hex[0 .. hex.len - 8]) > 0 and kept.used() + 1 > max_kept) continue;
            }
            try kept.add(d, kind, hex);
        }
    }
    try d.reply("ok");
}

// ---- lists ---------------------------------------------------------------------------------

/// Lists are sorted, unique, newline-terminated lines.
fn changeList(d: *freenet.Delegate, key: []const u8, item: []const u8, add: bool) !void {
    const s = d.secrets();
    const current = try s.get(key) orelse "";
    var items: std.ArrayList([]const u8) = .empty;
    var it = std.mem.splitScalar(u8, current, '\n');
    while (it.next()) |line| if (line.len > 0 and !std.mem.eql(u8, line, item)) try items.append(d.allocator, line);
    if (add) {
        if (items.items.len >= max_list) return d.fail("the list is full");
        try items.append(d.allocator, item);
    }
    std.mem.sort([]const u8, items.items, {}, lessString);
    var out: std.Io.Writer.Allocating = .init(d.allocator);
    for (items.items) |line| try out.writer.print("{s}\n", .{line});
    try s.set(key, out.written());
}

// ---- syntax --------------------------------------------------------------------------------

fn lessString(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

/// [a-z][a-z0-9-]{0,31}: contract types, record kinds, list names.
fn validName(s: []const u8) bool {
    if (s.len == 0 or s.len > max_name or !(s[0] >= 'a' and s[0] <= 'z')) return false;
    for (s) |ch| if (!((ch >= 'a' and ch <= 'z') or std.ascii.isDigit(ch) or ch == '-')) return false;
    return true;
}

fn validItem(s: []const u8) bool {
    if (s.len == 0 or s.len > max_item) return false;
    for (s) |ch| if (ch < 0x21 or ch > 0x7e) return false;
    return true;
}

/// Fields of printable ASCII separated by single spaces, the first a kind;
/// at most `limit` bytes in all (`max_line`; a batch of refs, `max_batch_line`),
/// with no limit per field (HV-58).
fn validLine(line: []const u8, limit: usize) bool {
    if (line.len == 0 or line.len > limit) return false;
    var fields = std.mem.splitScalar(u8, line, ' ');
    if (!validName(fields.next().?)) return false;
    while (fields.next()) |f| {
        if (f.len == 0) return false;
        for (f) |ch| if (ch < 0x21 or ch > 0x7e) return false;
    }
    return true;
}

/// A buzz post's text field: `post <author> <time> <kind> <thread> <target> <nonce> <text>`.
fn postText(contract: []const u8, line: []const u8) ?[]const u8 {
    if (!std.mem.eql(u8, contract, "buzz") or !std.mem.startsWith(u8, line, "post ")) return null;
    var fields = std.mem.splitScalar(u8, line, ' ');
    for (0..7) |_| _ = fields.next() orelse return null;
    return fields.next();
}

fn lowerHex(s: []const u8) bool {
    for (s) |ch| if (!std.ascii.isDigit(ch) and !(ch >= 'a' and ch <= 'f')) return false;
    return true;
}

// ---- tests ------------------------------------------------------------------------
// (Test-only imports: nothing above uses Hive's other files.)

const t = freenet.testing;
const testing = std.testing;
/// The test harness's default origin is the web app 7×32; a real build sets
/// the parameters to the app's id.
const app_id: [32]u8 = @splat(7);
const opts: t.SendOptions = .{ .parameters = &app_id };

fn req(payload: []const u8) ![]const u8 {
    return (try t.ask(@This(), payload, opts))[0];
}

fn askErr(payload: []const u8) ![]const u8 {
    return (try t.send(@This(), .{ .application = .{ .payload = payload } }, opts)).err;
}

/// Sends `payload`, which must make the keeper read a hive (and reply nothing
/// yet), and answers the read with `state` as the node would (HV-13).
fn withHive(payload: []const u8, state: ?[]const u8) !t.Result {
    const first = try t.send(@This(), .{ .application = .{ .payload = payload } }, opts);
    if (first == .err) return first;
    try testing.expectEqual(@as(usize, 0), first.ok.len);
    const asked = t.contractRequests();
    try testing.expectEqual(@as(usize, 1), asked.len);
    return t.contractState(@This(), asked[0], state, opts);
}

/// Sends `payload`, which must prompt; returns the prompt.
fn prompted(payload: []const u8) !freenet.UserInputRequest {
    const r = try t.send(@This(), .{ .application = .{ .payload = payload } }, opts);
    try testing.expectEqual(@as(usize, 0), r.ok.len); // no reply until the answer
    try testing.expectEqual(@as(usize, 1), t.prompts().len);
    return t.prompts()[0];
}

fn myKey() !records.Key {
    var k: records.Key = undefined;
    _ = try std.fmt.hexToBytes(&k, try req("create"));
    return k;
}

test "no key until create; then it is kept" {
    t.reset();
    try testing.expectEqualStrings("", try req("whoami"));
    try testing.expect(t.secret("seed") == null);
    const made = try req("create");
    try testing.expectEqual(@as(usize, 64), made.len);
    try testing.expectEqualStrings(made, try req("whoami"));
    try testing.expectEqualStrings(made, try req("create")); // once only

    t.reset();
    try testing.expectEqualStrings("there is no key yet", try askErr("sign\nhive\n" ++ records.repeat("11", 33) ++ "\ncomb x"));
    try testing.expectEqualStrings("there is no key to export", try askErr("export"));
}

test "signs hive records the hive accepts, the same bytes records.zig signs" {
    t.reset();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const me = try myKey();
    const params = try records.hiveParams(a, me, "hive");
    const params_hex = try std.fmt.allocPrint(a, "{x}", .{params});

    const bodies = [_]records.Body{
        .{ .ref = .{ .name = "refs/heads/main", .signer = me, .seq = 1, .target = "563842c21154856dbef8b0b1f08f5c4dbc168695" } },
        .{ .comb = .{ .signer = me, .n = 1, .id = @splat(9) } },
    };
    var delta: std.ArrayList(u8) = .empty;
    for (bodies) |body| {
        const unsigned = try records.formatBody(a, body);
        const payload = try std.fmt.allocPrint(a, "sign\nhive\n{s}\n{s}", .{ params_hex, unsigned });
        // a new branch: the keeper reads the hive (empty) and signs
        const line = if (body == .ref) (try withHive(payload, records.header ++ "\n")).ok[0] else try req(payload);
        const rec = try records.parseLine(a, line);
        try testing.expect(try records.verify(a, params, rec, me));
        try delta.print(a, "{s}\n", .{line});
    }
    const hive = @import("hive");
    const res = try t.update(hive, params, "", &.{.{ .delta = delta.items }});
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(hive, params, res.ok.new_state, .{})).ok);
}

test "signatures are bound to the contract type and params" {
    t.reset();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const me = try myKey();
    const params = try records.hiveParams(a, me, "hive");
    const line = try req(try std.fmt.allocPrint(a, "sign\nbuzz\n{x}\npost hello", .{params}));
    var sig: [64]u8 = undefined;
    _ = try std.fmt.hexToBytes(&sig, line[line.len - 128 ..]);
    const pk = try Ed25519.PublicKey.fromBytes(me);
    const s = Ed25519.Signature.fromBytes(sig);
    try s.verify(try std.fmt.allocPrint(a, "hive-v1 buzz {x}\npost hello", .{params}), pk);
    try testing.expectError(error.SignatureVerificationFailed, s.verify(try std.fmt.allocPrint(a, "hive-v1 hive {x}\npost hello", .{params}), pk));
}

/// The ids `keepOnline` should subscribe to (HV-106, HV-107), worked out here
/// as the node does: BLAKE3(code hash ‖ params).
fn hiveId(params: []const u8) [32]u8 {
    return freenet.types.blake3(&.{ &hive_code.hash, params });
}
fn indexId(params: []const u8) [32]u8 {
    return freenet.types.blake3(&.{ &kept_codes.buzz_index, params });
}

/// Signs a record in the index part `params` (the hive's, two bytes of buzz settings, two of part).
fn signIndex(a: std.mem.Allocator, params: []const u8, line: []const u8) ![]const [32]u8 {
    _ = try req(try std.fmt.allocPrint(a, "sign\nbuzz-index\n{x}\n{s}", .{ params, line }));
    return t.subscriptions();
}

/// Signs push number `n` (a `comb` record) in the hive `params`; the keeper's subscriptions for it.
fn signPush(a: std.mem.Allocator, me: records.Key, params: []const u8, n: u64) ![]const [32]u8 {
    _ = try req(try std.fmt.allocPrint(a, "sign\nhive\n{x}\ncomb {x} {d} {x} -", .{ params, &me, n, &@as([32]u8, @splat(@intCast(n % 251))) }));
    return t.subscriptions();
}

test "HV-107, HV-108: a repository is kept from the second push: its hive, then its list of issues" {
    t.reset();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const me = try myKey();
    const params = try records.hiveParams(a, me, "hive");
    const p = try std.fmt.allocPrint(a, "{x}", .{params});
    const bp = try std.mem.concat(a, u8, &.{ params, &.{ 3, 1 } });
    const ip = try std.mem.concat(a, u8, &.{ bp, &.{ 0, 0 } });

    // the first push: remembered, nothing kept; nor the list of a hive not kept
    try testing.expectEqual(@as(usize, 0), (try signPush(a, me, params, 1)).len);
    try testing.expectEqual(@as(usize, 0), (try signIndex(a, ip, "head hello")).len);
    try testing.expectEqualStrings("", try req("kept"));
    // the second: the hive, and never the pushes themselves
    try testing.expectEqualSlices([32]u8, &.{hiveId(params)}, try signPush(a, me, params, 2));
    try testing.expectEqualStrings(try std.fmt.allocPrint(a, "hive {s}\n", .{p}), try req("kept"));
    // kept: every signing for it subscribes to the hive again (#5622), a snapshot too, not its comb
    try testing.expectEqualSlices([32]u8, &.{hiveId(params)}, try signPush(a, me, params, 3));
    _ = try req(try std.fmt.allocPrint(a, "sign\nhive\n{s}\nsnap {x} {s} {x}", .{ p, &me, records.repeat("a", 40), &@as([32]u8, @splat(4)) }));
    try testing.expectEqualSlices([32]u8, &.{hiveId(params)}, t.subscriptions());
    const q = try prompted(try std.fmt.allocPrint(a, "sign\nhive\n{s}\nmeta 2 - - -", .{p}));
    try testing.expectEqual(@as(usize, 0), t.subscriptions().len); // not while asking
    _ = (try t.respond(@This(), q.request_id, "Sign", opts)).ok;
    try testing.expectEqualSlices([32]u8, &.{hiveId(params)}, t.subscriptions());
    // a branch move, once the keeper has read the hive (HV-13)
    const move = try std.fmt.allocPrint(a, "sign\nhive\n{s}\nref refs/heads/main {x} 1 {s}", .{ p, &me, records.repeat("a", 40) });
    const first = try t.send(@This(), .{ .application = .{ .payload = move } }, opts);
    try testing.expectEqual(@as(usize, 0), first.ok.len);
    try testing.expectEqual(@as(usize, 0), t.subscriptions().len); // not while reading
    _ = (try t.contractState(@This(), t.contractRequests()[0], records.header ++ "\n", opts)).ok;
    try testing.expectEqualSlices([32]u8, &.{hiveId(params)}, t.subscriptions());

    // HV-108: not its buzz (older posts, the moderators), nor a later part of its list
    _ = try req(try std.fmt.allocPrint(a, "sign\nbuzz\n{x}\npost hello", .{bp}));
    try testing.expectEqual(@as(usize, 0), t.subscriptions().len);
    try testing.expectEqual(@as(usize, 0), (try signIndex(a, try std.mem.concat(a, u8, &.{ bp, &.{ 0, 1 } }), "head hello")).len);
    // its list's part 0, from the first record signed there; again on the next, counted once
    try testing.expectEqualSlices([32]u8, &.{indexId(ip)}, try signIndex(a, ip, "head hello"));
    try testing.expectEqualSlices([32]u8, &.{indexId(ip)}, try signIndex(a, ip, "head again"));
    try testing.expectEqualStrings(try std.fmt.allocPrint(a, "hive {s}\nindex {x}\n", .{ p, ip }), try req("kept"));
    // someone else's repository the user pushes to as a maintainer: kept the same way
    const theirs = try records.hiveParams(a, @splat(0x22), "theirs");
    _ = try signPush(a, me, theirs, 1);
    try testing.expectEqualSlices([32]u8, &.{hiveId(theirs)}, try signPush(a, me, theirs, 2));
    // a device can't read the list (only whoami and signatures)
    try testing.expectEqualStrings("a paired device may only ask whoami and for signatures", blk: {
        const kp = records.testKeyPair(0x31);
        try pairDevice(a, kp, "laptop");
        break :blk try devErr(a, kp, "kept");
    });
}

test "HV-107: at most 20 contracts, two slots a repository, first come first kept" {
    t.reset();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const me = try myKey();
    var hives: [11][]const u8 = undefined;
    for (&hives, 0..) |*h, i| h.* = try records.hiveParams(a, me, try std.fmt.allocPrint(a, "repo{d}", .{i}));
    // nine repositories: 18 slots
    for (hives[0..9]) |h| {
        _ = try signPush(a, me, h, 1);
        try testing.expectEqualSlices([32]u8, &.{hiveId(h)}, try signPush(a, me, h, 2));
    }
    // repo0's list is in its two slots; a moved buzz's (another series) takes a 19th
    const b0 = try std.mem.concat(a, u8, &.{ hives[0], &.{ 0, 0, 0, 0 } });
    const b1 = try std.mem.concat(a, u8, &.{ hives[0], &.{ 0, 1, 0, 0 } });
    try testing.expectEqualSlices([32]u8, &.{indexId(b0)}, try signIndex(a, b0, "head hi"));
    try testing.expectEqualSlices([32]u8, &.{indexId(b1)}, try signIndex(a, b1, "head hi"));
    // a tenth repository would need 2 more (21): not kept
    _ = try signPush(a, me, hives[9], 1);
    try testing.expectEqual(@as(usize, 0), (try signPush(a, me, hives[9], 2)).len);
    // but a kept one's first list still fits (its slot was taken with the hive)
    const b8 = try std.mem.concat(a, u8, &.{ hives[8], &.{ 0, 0, 0, 0 } });
    try testing.expectEqualSlices([32]u8, &.{indexId(b8)}, try signIndex(a, b8, "head hi"));
    // 19 used: a further moved buzz's list fits once (20), then nothing more
    const b8b = try std.mem.concat(a, u8, &.{ hives[8], &.{ 0, 1, 0, 0 } });
    const b8c = try std.mem.concat(a, u8, &.{ hives[8], &.{ 0, 2, 0, 0 } });
    try testing.expectEqualSlices([32]u8, &.{indexId(b8b)}, try signIndex(a, b8b, "head hi"));
    try testing.expectEqual(@as(usize, 0), (try signIndex(a, b8c, "head hi")).len);
    // what's kept is still subscribed again on each signing
    try testing.expectEqualSlices([32]u8, &.{hiveId(hives[0])}, try signPush(a, me, hives[0], 3));
    // 9 hives + 4 lists in the list, 20 slots in all
    var lines: usize = 0;
    var it = std.mem.splitScalar(u8, try req("kept"), '\n');
    while (it.next()) |l| if (l.len > 0) {
        lines += 1;
    };
    try testing.expectEqual(@as(usize, 13), lines);
    try testing.expectEqual(@as(usize, max_kept), (Kept{ .text = try req("kept") }).used());
}

test "HV-107: a first push is remembered for the last 64 repositories" {
    t.reset();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const me = try myKey();
    var hives: [max_pushed_once + 1][]const u8 = undefined;
    for (&hives, 0..) |*h, i| {
        h.* = try records.hiveParams(a, me, try std.fmt.allocPrint(a, "r{d}", .{i}));
        _ = try signPush(a, me, h.*, 1);
    }
    // the oldest was forgotten: its second push counts as a first again (and drops hives[1])
    try testing.expectEqual(@as(usize, 0), (try signPush(a, me, hives[0], 2)).len);
    try testing.expectEqualSlices([32]u8, &.{hiveId(hives[2])}, try signPush(a, me, hives[2], 2));
    try testing.expectEqualSlices([32]u8, &.{hiveId(hives[0])}, try signPush(a, me, hives[0], 3));
}

test "HV-107: nokeep, a bad line and other contracts neither count nor keep" {
    t.reset();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const me = try myKey();
    const params = try records.hiveParams(a, me, "hive");
    const p = try std.fmt.allocPrint(a, "{x}", .{params});

    // nokeep (copying a hive: pushes the node may not hold): signed, not counted
    const comb = try std.fmt.allocPrint(a, "hive\n{s}\ncomb {x} 1 {x} -", .{ p, &me, &@as([32]u8, @splat(9)) });
    const line = try req(try std.fmt.allocPrint(a, "sign nokeep\n{s}", .{comb}));
    _ = try req(try std.fmt.allocPrint(a, "sign nokeep\n{s}", .{comb}));
    try testing.expectEqual(@as(usize, 0), t.subscriptions().len);
    try testing.expectEqualStrings(line, try req(try std.fmt.allocPrint(a, "sign\n{s}", .{comb}))); // the same signature; the first push counted
    try testing.expectEqual(@as(usize, 0), t.subscriptions().len);
    // a line the hive would refuse (a bad comb record): signed, not counted
    _ = try req(try std.fmt.allocPrint(a, "sign\nhive\n{s}\ncomb x", .{p}));
    try testing.expectEqual(@as(usize, 0), t.subscriptions().len);
    // settings and branch moves don't count as pushes
    const q = try prompted(try std.fmt.allocPrint(a, "sign\nhive\n{s}\nmeta 1 - - -", .{p}));
    _ = (try t.respond(@This(), q.request_id, "Sign", opts)).ok;
    try testing.expectEqual(@as(usize, 0), t.subscriptions().len);
    _ = try withHive(try std.fmt.allocPrint(a, "sign\nhive\n{s}\nref refs/heads/main {x} 1 {s}", .{ p, &me, records.repeat("a", 40) }), records.header ++ "\n");
    try testing.expectEqual(@as(usize, 0), t.subscriptions().len);
    // nokeep on a kept repository: nothing either
    try testing.expectEqualSlices([32]u8, &.{hiveId(params)}, try signPush(a, me, params, 2));
    _ = try req(try std.fmt.allocPrint(a, "sign nokeep\nhive\n{s}\ncomb {x} 3 {x} -", .{ p, &me, &@as([32]u8, @splat(3)) }));
    try testing.expectEqual(@as(usize, 0), t.subscriptions().len);
    // profiles and meadows: never kept
    _ = try req(try std.fmt.allocPrint(a, "sign\nprofile\n{x}\nname ann", .{&me}));
    try testing.expectEqual(@as(usize, 0), t.subscriptions().len);
}

test "HV-107: a paired device's pushes count too" {
    t.reset();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const me = try myKey();
    const kp = records.testKeyPair(0x31);
    try pairDevice(a, kp, "laptop");
    const params = try records.hiveParams(a, me, "hive");
    _ = try devOk(a, kp, try std.fmt.allocPrint(a, "sign\nhive\n{x}\ncomb {x} 1 {x} -", .{ params, &me, &@as([32]u8, @splat(6)) }));
    try testing.expectEqual(@as(usize, 0), t.subscriptions().len);
    _ = try devOk(a, kp, try std.fmt.allocPrint(a, "sign\nhive\n{x}\ncomb {x} 2 {x} -", .{ params, &me, &@as([32]u8, @splat(7)) }));
    try testing.expectEqualSlices([32]u8, &.{hiveId(params)}, t.subscriptions());
}

test "HV-107: what's kept goes with an export to a new build, within the total" {
    t.reset();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const me = try myKey();
    const params = try records.hiveParams(a, me, "hive");
    const ip = try std.mem.concat(a, u8, &.{ params, &.{ 0, 0, 0, 0 } });
    _ = try signPush(a, me, params, 1);
    _ = try signPush(a, me, params, 2);
    _ = try signIndex(a, ip, "head hi");
    const kept = try a.dupe(u8, try req("kept"));
    const q = try prompted("export");
    const exported = try a.dupe(u8, (try t.respond(@This(), q.request_id, "Export my key", opts)).ok[0]);
    try testing.expect(std.mem.endsWith(u8, exported, try std.fmt.allocPrint(a, "kept hive {x}\nkept index {x}\n", .{ params, ip })));
    const msg = try std.mem.concat(a, u8, &.{ "import\n", exported });

    // a new build: no key yet, so the list comes too; nothing is subscribed until it signs
    t.reset();
    try testing.expectEqualStrings("ok", try req(msg));
    try testing.expectEqual(@as(usize, 0), t.subscriptions().len);
    try testing.expectEqualStrings(kept, try req("kept"));
    try testing.expectEqualSlices([32]u8, &.{hiveId(params)}, try signPush(a, me, params, 3));

    // into a keeper that has a key already: not taken
    t.reset();
    try t.putSecret("seed", &@as([32]u8, @splat(9)));
    const q2 = try prompted(msg);
    _ = try t.respond(@This(), q2.request_id, "Replace it", opts);
    try testing.expectEqualStrings("", try req("kept"));

    // a bad kept line is refused; an HV-107 development build's buzz line is skipped
    try testing.expectEqualStrings("import: bad kept line", try askErr(try std.mem.concat(a, u8, &.{ msg, "kept comb 00\n" })));
    t.reset();
    try testing.expectEqualStrings("ok", try req(try std.fmt.allocPrint(a, "{s}kept buzz {x}0000\n", .{ msg, params })));
    try testing.expectEqualStrings(kept, try req("kept"));
}

test "HV-90: a zero-length hive state is a question, never an empty hive" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const m: Move = .{ .name = "main", .target = "1111111111111111111111111111111111111111", .seq = 1 };
    // an empty hive (its header alone) has no main yet: the move keeps everything
    try std.testing.expectEqual(Verdict.keeps, try history(a, records.header ++ "\n", m, "-"));
    // zero bytes isn't that hive: nothing is known, so the keeper asks
    try std.testing.expectEqual(Verdict.unknown, try history(a, "", m, "-"));
    try std.testing.expect(highestSeq(a, "", "main") == null);
    try std.testing.expectError(error.InvalidState, replaced(a, "", .{ .signer = @splat(0), .n = 1, .id = @splat(0) }));
}

test "refuses malformed requests" {
    t.reset();
    _ = try myKey();
    const p = records.repeat("11", 33);
    const cases = [_]struct { payload: []const u8, err: []const u8 }{
        .{ .payload = "sign\nhive\n" ++ p ++ "\nComb x", .err = "sign: a line is fields of printable ASCII separated by single spaces, the first a kind" },
        .{ .payload = "sign\nhive\n" ++ p ++ "\ncomb  x", .err = "sign: a line is fields of printable ASCII separated by single spaces, the first a kind" },
        .{ .payload = "sign\nhive\n" ++ p ++ "\ncomb x\nref y", .err = "sign: one line at a time" },
        .{ .payload = "sign\nhive\n" ++ p ++ "\nrefs " ++ records.repeat("22", 32) ++ " 0 refs/heads/main:1:" ++ records.repeat("ab", 20), .err = "sign: a batch of refs the hive would refuse" }, // HV-185: gen 0
        .{ .payload = "sign\nhive\n" ++ p ++ "\nrefs " ++ records.repeat("22", 32) ++ " 1 refs/heads/main:9007199254740992:" ++ records.repeat("ab", 20), .err = "sign: a batch of refs the hive would refuse" },
        .{ .payload = "sign\nhive\n" ++ p ++ "\nrefs " ++ records.repeat("22", 32) ++ " 1 refs/heads/b:1:" ++ records.repeat("ab", 20) ++ ",refs/heads/a:1:" ++ records.repeat("ab", 20), .err = "sign: a batch of refs the hive would refuse" }, // unsorted
        .{ .payload = "sign\nHive\n" ++ p ++ "\ncomb x", .err = "sign: bad contract type" },
        .{ .payload = "sign\nhive\nzz\ncomb x", .err = "sign: params are lowercase hex" },
        .{ .payload = "sign\nhive\n" ++ p, .err = "sign: expected a type, params and a line" },
        .{ .payload = "steal the key", .err = "unknown request" },
        .{ .payload = "list Secrets", .err = "list names are [a-z][a-z0-9-]{0,31}" },
        .{ .payload = "add hives a b", .err = "one item at a time" },
        .{ .payload = "import\nhello", .err = "import: not a Hive key export" },
    };
    for (cases) |case| try testing.expectEqualStrings(case.err, try askErr(case.payload));
}

test "other sites are refused" {
    t.reset();
    const r = try t.send(@This(), .{ .application = .{ .payload = "create" } }, .{ .parameters = &app_id, .origin = .{ .web_app = @splat(8) } });
    try testing.expectEqualStrings("this delegate only answers its own web app", r.err);
    try testing.expect(t.secret("seed") == null);
}

test "lists" {
    t.reset();
    const h1 = records.repeat("11", 33);
    const h2 = records.repeat("22", 40);
    try testing.expectEqualStrings("", try req("list hives"));
    try testing.expectEqualStrings("ok", try req("add hives " ++ h2));
    try testing.expectEqualStrings("ok", try req("add hives " ++ h1));
    try testing.expectEqualStrings("ok", try req("add hives " ++ h1)); // once only
    try testing.expectEqualStrings(h1 ++ "\n" ++ h2 ++ "\n", try req("list hives"));
    try testing.expectEqualStrings("ok", try req("remove hives " ++ h1));
    try testing.expectEqualStrings(h2 ++ "\n", try req("list hives"));
    try testing.expectEqualStrings("", try req("list honey")); // separate lists
    try testing.expectEqualStrings("ok", try req("add follows mira")); // any list, any item
    try testing.expectEqualStrings("items are 1 to 512 printable characters without spaces", try askErr("add hives " ++ records.repeat("x", 513)));
}

test "settings changes and branch deletions ask first" {
    t.reset();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const me = try myKey();
    const p = try std.fmt.allocPrint(a, "{x}", .{try records.hiveParams(a, me, "hive")});
    const meta = try std.fmt.allocPrint(a, "sign\nhive\n{s}\nmeta 2 - - -", .{p});
    const delete = try std.fmt.allocPrint(a, "sign\nhive\n{s}\nref refs/heads/old {x} 3 {s}", .{ p, &me, records.repeat("0", 40) });
    const push = try std.fmt.allocPrint(a, "sign\nhive\n{s}\nref refs/heads/main {x} 1 {s}", .{ p, &me, records.repeat("a", 40) });

    // approved: signed
    var q = try prompted(meta);
    try testing.expectEqualStrings("Change the settings of the repository “hive” (its maintainers, description and default branch)?", q.message);
    try testing.expectEqualStrings("Cancel", q.responses[0]); // the safe choice first
    const signed = (try t.respond(@This(), q.request_id, "Sign", opts)).ok;
    try testing.expectEqual(@as(usize, 1), signed.len);
    try testing.expect(std.mem.startsWith(u8, signed[0], "meta 2 - - - "));

    // refused, timed out, the wrong id, a repeated answer: nothing signed
    q = try prompted(delete);
    try testing.expectEqualStrings("Delete refs/heads/old in the repository “hive”?", q.message);
    try testing.expectEqualStrings("not approved", (try t.respond(@This(), q.request_id, "Cancel", opts)).err);
    q = try prompted(delete);
    try testing.expectEqualStrings("not approved", (try t.respond(@This(), q.request_id, "", opts)).err);
    q = try prompted(delete);
    try testing.expectEqualStrings("that answer is for another question", (try t.respond(@This(), q.request_id +% 1, "Sign", opts)).err);
    try testing.expectEqualStrings("nothing is waiting for an answer", (try t.respond(@This(), q.request_id, "Sign", opts)).err); // the guess cost the request
    q = try prompted(meta);
    _ = try t.respond(@This(), q.request_id, "Sign", opts);
    try testing.expectEqualStrings("nothing is waiting for an answer", (try t.respond(@This(), q.request_id, "Sign", opts)).err);

    // the page's answer as a message (a local node hands it the prompt, and from
    // 0.2.155 refuses its UserResponse): counts exactly like the node's
    q = try prompted(meta);
    var buf: [64]u8 = undefined;
    try testing.expect(std.mem.startsWith(u8, try req(try std.fmt.bufPrint(&buf, "answer {d}\nSign", .{q.request_id})), "meta 2 - - - "));
    q = try prompted(delete);
    try testing.expectEqualStrings("not approved", try askErr(try std.fmt.bufPrint(&buf, "answer {d}\nCancel", .{q.request_id})));
    try testing.expectEqualStrings("nothing is waiting for an answer", try askErr(try std.fmt.bufPrint(&buf, "answer {d}\nSign", .{q.request_id})));
    q = try prompted(delete);
    try testing.expectEqualStrings("that answer is for another question", try askErr(try std.fmt.bufPrint(&buf, "answer {d}\nSign", .{q.request_id +% 1})));
    q = try prompted(delete);
    try testing.expectEqualStrings("that answer is for another question", try askErr("answer x\nSign"));
    try testing.expectEqualStrings("nothing is waiting for an answer", try askErr(try std.fmt.bufPrint(&buf, "answer {d}\nSign", .{q.request_id})));

    // an ordinary push (a new branch here) signs without a question, after reading the hive
    try testing.expect(std.mem.startsWith(u8, (try withHive(push, records.header ++ "\n")).ok[0], "ref refs/heads/main "));
    try testing.expectEqual(@as(usize, 0), t.prompts().len);
}

/// A commit object (its body) with `parents`, and its git id.
const TestCommit = struct { body: []const u8, id: []const u8, hex: []const u8 };

fn testCommit(a: std.mem.Allocator, parents: []const []const u8, msg: []const u8, hex_len: usize) !TestCommit {
    var b: std.ArrayList(u8) = .empty;
    try b.appendSlice(a, "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n");
    for (parents) |p| try b.print(a, "parent {s}\n", .{p});
    try b.print(a, "author A <a@b> 0 +0000\ncommitter A <a@b> 0 +0000\n\n{s}\n", .{msg});
    return .{ .body = b.items, .id = try commitId(a, b.items, hex_len), .hex = try std.fmt.allocPrint(a, "{x}", .{b.items}) };
}

test "commit ids are git's (SHA-1 and SHA-256)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // `git hash-object -t commit` of the same body, in a SHA-1 and in a SHA-256 repository
    try testing.expectEqualStrings("cfe258e596ae478f05508755d7b1559681b5833a", (try testCommit(a, &.{}, "first", 40)).id);
    try testing.expectEqualStrings("0269f35cf41e5fe3f3566a4e41517a8286f8f3aa0046ac02d51437af2cccaab1", (try testCommit(a, &.{}, "first", 64)).id);
}

test "branch moves: the keeper reads the hive and checks the page's proof" {
    t.reset();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const me = try myKey();
    const params = try records.hiveParams(a, me, "hive");
    const p = try std.fmt.allocPrint(a, "{x}", .{params});

    const c1 = try testCommit(a, &.{}, "first", 40);
    const c2 = try testCommit(a, &.{c1.id}, "second", 40);
    const c3 = try testCommit(a, &.{c2.id}, "third", 40);
    const other = try testCommit(a, &.{}, "unrelated", 40);
    const merge = try testCommit(a, &.{ other.id, c1.id }, "merge", 40); // reaches c1 by its second parent

    // the hive: main at c1 (theo's slot, seq 2) over an older slot of mine
    const theo: records.Key = @splat(0xee);
    const sig = records.repeat("5", records.sig_hex_len);
    const state = try std.fmt.allocPrint(a, "{s}\n{s} {s}\n{s} {s}\n", .{
        records.header,
        try records.formatBody(a, .{ .ref = .{ .name = "refs/heads/main", .signer = me, .seq = 1, .target = other.id } }), sig,
        try records.formatBody(a, .{ .ref = .{ .name = "refs/heads/main", .signer = theo, .seq = 2, .target = c1.id } }), sig,
    });
    const move = struct {
        fn f(al: std.mem.Allocator, ph: []const u8, k: records.Key, target: []const u8, proof: []const []const u8) ![]const u8 {
            var out: std.ArrayList(u8) = .empty;
            try out.print(al, "sign\nhive\n{s}\nref refs/heads/main {x} 3 {s}", .{ ph, &k, target });
            for (proof) |l| try out.print(al, "\n{s}", .{l});
            return out.items;
        }
    }.f;

    // it reads this hive: BLAKE3(the hive contract's code hash ‖ params)
    _ = try t.send(@This(), .{ .application = .{ .payload = try move(a, p, me, c3.id, &.{ c3.hex, c2.hex }) } }, opts);
    try testing.expectEqual(freenet.types.blake3(&.{ &hive_code.hash, params }), t.contractRequests()[0].contract_id);

    // a fast-forward (c1 -> c2 -> c3): signed without a question
    var res = try withHive(try move(a, p, me, c3.id, &.{ c3.hex, c2.hex }), state);
    try testing.expect(std.mem.startsWith(u8, res.ok[0], "ref refs/heads/main "));
    try testing.expectEqual(@as(usize, 0), t.prompts().len);
    // through a merge's second parent; and to the tip it has now
    try testing.expect(std.mem.startsWith(u8, (try withHive(try move(a, p, me, merge.id, &.{merge.hex}), state)).ok[0], "ref "));
    try testing.expect(std.mem.startsWith(u8, (try withHive(try move(a, p, me, c1.id, &.{}), state)).ok[0], "ref "));

    // a rewrite asks: "Force-push"; approved signs, cancelled doesn't
    res = try withHive(try move(a, p, me, other.id, &.{other.hex}), state);
    try testing.expectEqual(@as(usize, 0), res.ok.len);
    var q = t.prompts()[0];
    try testing.expectEqualStrings(try std.fmt.allocPrint(a, "Force-push main in the repository “hive” to {s}? This drops commits that main has now.", .{other.id[0..7]}), q.message);
    try testing.expectEqualStrings("Cancel", q.responses[0]);
    try testing.expect(std.mem.startsWith(u8, (try t.respond(@This(), q.request_id, "Force-push", opts)).ok[0], "ref refs/heads/main "));
    _ = try withHive(try move(a, p, me, other.id, &.{other.hex}), state);
    q = t.prompts()[0];
    try testing.expectEqualStrings("not approved", (try t.respond(@This(), q.request_id, "Cancel", opts)).err);

    // a proof that doesn't link up is a rewrite: c3 without c2, or a commit
    // that only claims to be the new tip (its hash is something else)
    _ = try withHive(try move(a, p, me, c3.id, &.{c3.hex}), state);
    try testing.expectEqualStrings("Force-push", t.prompts()[0].responses[1]);
    _ = try withHive(try move(a, p, me, c3.id, &.{c2.hex}), state);
    try testing.expectEqualStrings("Force-push", t.prompts()[0].responses[1]);

    // no hive state, or no proof ("-"): it can't check, so it asks "Move branch"
    _ = try withHive(try move(a, p, me, c3.id, &.{ c3.hex, c2.hex }), null);
    q = t.prompts()[0];
    try testing.expectEqualStrings(try std.fmt.allocPrint(a, "Move main in the repository “hive” to {s}? Hive couldn't check that this keeps the commits main has now.", .{c3.id[0..7]}), q.message);
    try testing.expect(std.mem.startsWith(u8, (try t.respond(@This(), q.request_id, "Move branch", opts)).ok[0], "ref "));
    _ = try withHive(try move(a, p, me, c3.id, &.{"-"}), state);
    try testing.expectEqualStrings("Move branch", t.prompts()[0].responses[1]);

    // sign-unchecked (the page's fallback on a local node, which never answers the read): asks
    const unchecked = try std.fmt.allocPrint(a, "sign-unchecked{s}", .{(try move(a, p, me, c3.id, &.{}))["sign".len..]});
    q = try prompted(unchecked);
    try testing.expectEqualStrings("Move branch", q.responses[1]);
    try testing.expectEqual(@as(usize, 0), t.contractRequests().len);
    try testing.expect(std.mem.startsWith(u8, (try t.respond(@This(), q.request_id, "Move branch", opts)).ok[0], "ref "));

    // a forged answer (an app can send one): only the keeper's nonce counts, and it costs the request
    _ = try t.send(@This(), .{ .application = .{ .payload = try move(a, p, me, other.id, &.{other.hex}) } }, opts);
    const real = t.contractRequests()[0];
    const forged = try t.contractState(@This(), .{ .contract_id = real.contract_id, .context = "00" }, state, opts);
    try testing.expectEqualStrings("that hive is for another request", forged.err);
    try testing.expectEqualStrings("nothing is waiting for a hive", (try t.contractState(@This(), real, state, opts)).err);

    // the seq (HV-43): the next one (highest any slot holds, 2 here, plus one)
    // signs; a lower one too (it loses, nothing more); one further ahead asks
    // "Skip ahead", since it can keep the branch in my slot from ever moving
    const moveSeq = struct {
        fn f(al: std.mem.Allocator, ph: []const u8, k: records.Key, seq: []const u8, target: []const u8, proof: []const []const u8) ![]const u8 {
            var out: std.ArrayList(u8) = .empty;
            try out.print(al, "sign\nhive\n{s}\nref refs/heads/main {x} {s} {s}", .{ ph, &k, seq, target });
            for (proof) |l| try out.print(al, "\n{s}", .{l});
            return out.items;
        }
    }.f;
    for ([_][]const u8{ "1", "2", "3" }) |seq| {
        res = try withHive(try moveSeq(a, p, me, seq, c3.id, &.{ c3.hex, c2.hex }), state);
        try testing.expect(std.mem.startsWith(u8, res.ok[0], "ref refs/heads/main "));
        try testing.expectEqual(@as(usize, 0), t.prompts().len);
    }
    for ([_][]const u8{ "4", "9007199254740991" }) |seq| {
        // even to the tip main has now (which kept history, so signed silently before)
        for ([_][]const u8{ c3.id, c1.id }) |target| {
            res = try withHive(try moveSeq(a, p, me, seq, target, if (target.ptr == c3.id.ptr) &.{ c3.hex, c2.hex } else &.{}), state);
            try testing.expectEqual(@as(usize, 0), res.ok.len);
            q = t.prompts()[0];
            try testing.expectEqualStrings(try std.fmt.allocPrint(a, "Set main in the repository “hive” to update number {s}? The next one is 3: a number this far ahead can keep main from ever moving again.", .{seq}), q.message);
            try testing.expectEqualStrings("Cancel", q.responses[0]);
            try testing.expectEqualStrings("Skip ahead", q.responses[1]);
        }
        try testing.expectEqualStrings("not approved", (try t.respond(@This(), q.request_id, "Cancel", opts)).err);
    }
    // approved: signed
    _ = try withHive(try moveSeq(a, p, me, "4", c3.id, &.{ c3.hex, c2.hex }), state);
    try testing.expect(std.mem.startsWith(u8, (try t.respond(@This(), t.prompts()[0].request_id, "Skip ahead", opts)).ok[0], "ref refs/heads/main "));
    // the page's "Move branch" doesn't approve it (a local node's page answers that one itself)
    _ = try withHive(try moveSeq(a, p, me, "4", c3.id, &.{ c3.hex, c2.hex }), state);
    try testing.expectEqualStrings("not approved", (try t.respond(@This(), t.prompts()[0].request_id, "Move branch", opts)).err);
    // far ahead and a rewrite: one question says both
    _ = try withHive(try moveSeq(a, p, me, "40", other.id, &.{other.hex}), state);
    try testing.expectEqualStrings("Set main in the repository “hive” to update number 40? The next one is 3: a number this far ahead can keep main from ever moving again. It also drops commits that the branch has now.", t.prompts()[0].message);
    _ = try withHive(try moveSeq(a, p, me, "40", c3.id, &.{"-"}), state); // no proof
    try testing.expectEqualStrings("Set main in the repository “hive” to update number 40? The next one is 3: a number this far ahead can keep main from ever moving again. And Hive couldn't check that it keeps the commits the branch has now.", t.prompts()[0].message);
    // a seq the contract would refuse (above 2^53 − 1) isn't signed at all, nor asked about
    for ([_][]const u8{ "9007199254740992", "18446744073709551615", "99999999999999999999" }) |seq| {
        try testing.expectEqualStrings("sign: a ref's seq is a number up to 9007199254740991", try askErr(try moveSeq(a, p, me, seq, c1.id, &.{})));
        try testing.expectEqualStrings("sign: a ref's seq is a number up to 9007199254740991", try askErr(try std.fmt.allocPrint(a, "sign\nhive\n{s}\nref refs/heads/main {x} {s} {s}", .{ p, &me, seq, records.repeat("0", 40) })));
    }

    // proof lines only for a branch move, and only hex or "-"
    try testing.expectEqualStrings("sign: one line at a time", try askErr(try std.fmt.allocPrint(a, "sign\nhive\n{s}\nmeta 2 - - -\n{s}", .{ p, c1.hex })));
    try testing.expectEqualStrings("sign: a proof line is a commit in lowercase hex, or -", try askErr(try move(a, p, me, c3.id, &.{"xyz"})));
}

test "HV-185: a batch of refs: each entry checked as a ref is, one question at most, signed under hive-v2" {
    t.reset();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const me = try myKey();
    const params = try records.hiveParams(a, me, "hive");
    const p = try std.fmt.allocPrint(a, "{x}", .{params});

    const c1 = try testCommit(a, &.{}, "first", 40);
    const c2 = try testCommit(a, &.{c1.id}, "second", 40);
    const c3 = try testCommit(a, &.{c2.id}, "third", 40);
    const other = try testCommit(a, &.{}, "unrelated", 40);
    const zeros = records.repeat("0", 40);

    // the hive: main at c1 (theo's slot, seq 2) over an older slot of mine (other, seq 1);
    // my batch (gen 1) holds refs/tags/v1 at c1 and refs/tags/old, deleted
    const theo: records.Key = @splat(0xee);
    const sig = records.repeat("5", records.sig_hex_len);
    const state = try std.fmt.allocPrint(a, "{s}\n{s} {s}\n{s} {s}\n{s} {s}\n", .{
        records.header,
        try records.formatBody(a, .{ .ref = .{ .name = "refs/heads/main", .signer = me, .seq = 1, .target = other.id } }), sig,
        try records.formatBody(a, .{ .ref = .{ .name = "refs/heads/main", .signer = theo, .seq = 2, .target = c1.id } }), sig,
        try records.formatBody(a, .{ .refs = .{ .signer = me, .gen = 1, .entries = &.{
            .{ .name = "refs/tags/old", .seq = 2, .target = zeros },
            .{ .name = "refs/tags/v1", .seq = 1, .target = c1.id },
        } } }), sig,
    });
    try testing.expectEqualStrings(c1.id, (try currentTip(a, state, "refs/heads/main")).?);
    try testing.expectEqualStrings(c1.id, (try currentTip(a, state, "refs/tags/v1")).?);
    try testing.expect(try currentTip(a, state, "refs/tags/old") == null);
    try testing.expectEqual(@as(?u64, 2), highestSeq(a, state, "refs/tags/old"));

    const batch = struct {
        fn f(al: std.mem.Allocator, ph: []const u8, k: records.Key, gen: u64, entries: []const records.Entry, proof: []const []const u8) ![]const u8 {
            var out: std.ArrayList(u8) = .empty;
            try out.print(al, "sign\nhive\n{s}\n{s}", .{ ph, try records.formatBody(al, .{ .refs = .{ .signer = k, .gen = gen, .entries = entries } }) });
            for (proof) |l| try out.print(al, "\n{s}", .{l});
            return out.items;
        }
    }.f;

    // new tags and a fast-forward of main (c1 -> c2 -> c3): signed without a question,
    // under hive-v2, and the hive takes it
    var res = try withHive(try batch(a, p, me, 2, &.{
        .{ .name = "refs/heads/main", .seq = 3, .target = c3.id },
        .{ .name = "refs/tags/v2", .seq = 1, .target = c2.id },
        .{ .name = "refs/tags/v3", .seq = 1, .target = c3.id },
    }, &.{ c3.hex, c2.hex }), state);
    try testing.expectEqual(@as(usize, 0), t.prompts().len);
    const line = res.ok[0];
    try testing.expect(std.mem.startsWith(u8, line, "refs "));
    const rec = try records.parseLine(a, line);
    try testing.expect(try records.verify(a, params, rec, me));
    {
        const hive = @import("hive");
        const up = try t.update(hive, params, "", &.{.{ .delta = try std.fmt.allocPrint(a, "{s}\n", .{line}) }});
        try testing.expectEqual(@as(usize, 3), (try hive.effectiveRefs(a, try hive.parseState(a, up.ok.new_state))).len);
    }

    // a compaction of my refs: my slots' winners again (main's is mine at seq 1, under theo's),
    // a higher gen: nothing changes, so no question
    res = try withHive(try batch(a, p, me, 2, &.{
        .{ .name = "refs/heads/main", .seq = 1, .target = other.id },
        .{ .name = "refs/tags/old", .seq = 2, .target = zeros },
        .{ .name = "refs/tags/v1", .seq = 1, .target = c1.id },
    }, &.{}), state);
    try testing.expect(std.mem.startsWith(u8, res.ok[0], "refs "));
    try testing.expectEqual(@as(usize, 0), t.prompts().len);
    // deleting what's deleted already, or a ref nobody has: no question either
    res = try withHive(try batch(a, p, me, 2, &.{
        .{ .name = "refs/tags/never", .seq = 1, .target = zeros },
        .{ .name = "refs/tags/old", .seq = 3, .target = zeros },
    }, &.{}), state);
    try testing.expect(std.mem.startsWith(u8, res.ok[0], "refs "));

    // one question for the batch: the most serious first, the rest after it
    _ = try withHive(try batch(a, p, me, 2, &.{
        .{ .name = "refs/heads/main", .seq = 3, .target = other.id },
        .{ .name = "refs/tags/v1", .seq = 2, .target = zeros },
        .{ .name = "refs/tags/v2", .seq = 1, .target = c2.id },
    }, &.{other.hex}), state);
    var q = t.prompts()[0];
    try testing.expectEqualStrings(try std.fmt.allocPrint(a, "Force-push main in the repository “hive” to {s}? This drops commits that main has now. It also deletes refs/tags/v1.", .{other.id[0..7]}), q.message);
    try testing.expectEqualStrings("Force-push", q.responses[1]);
    const forced = (try t.respond(@This(), q.request_id, "Force-push", opts)).ok[0];
    try testing.expect(try records.verify(a, params, try records.parseLine(a, forced), me));
    // a deletion alone asks "Sign", as a ref's does
    _ = try withHive(try batch(a, p, me, 2, &.{.{ .name = "refs/tags/v1", .seq = 2, .target = zeros }}, &.{}), state);
    q = t.prompts()[0];
    try testing.expectEqualStrings("Delete refs/tags/v1 in the repository “hive”?", q.message);
    try testing.expectEqualStrings("Sign", q.responses[1]);
    try testing.expectEqualStrings("not approved", (try t.respond(@This(), q.request_id, "Cancel", opts)).err);
    // a seq far ahead (HV-43), per entry
    _ = try withHive(try batch(a, p, me, 2, &.{
        .{ .name = "refs/heads/main", .seq = 9, .target = c3.id },
        .{ .name = "refs/tags/v2", .seq = 1, .target = c2.id },
    }, &.{ c3.hex, c2.hex }), state);
    q = t.prompts()[0];
    try testing.expectEqualStrings("Set main in the repository “hive” to update number 9? The next one is 3: a number this far ahead can keep main from ever moving again.", q.message);
    try testing.expectEqualStrings("Skip ahead", q.responses[1]);
    // a move with no proof of its own ("-") among others that link up: Hive couldn't check it
    const dev_moves = [_]records.Entry{
        .{ .name = "refs/heads/main", .seq = 3, .target = c3.id },
        .{ .name = "refs/tags/v1", .seq = 2, .target = other.id },
    };
    _ = try withHive(try batch(a, p, me, 2, &dev_moves, &.{ c3.hex, c2.hex, "-" }), state);
    q = t.prompts()[0];
    try testing.expectEqualStrings(try std.fmt.allocPrint(a, "Move refs/tags/v1 in the repository “hive” to {s}? Hive couldn't check that this keeps the commits refs/tags/v1 has now.", .{other.id[0..7]}), q.message);
    try testing.expectEqualStrings("Move branch", q.responses[1]);
    // an empty list proves nothing: a rewrite with no commits sent drops them (as a ref's does)
    _ = try withHive(try batch(a, p, me, 2, &.{.{ .name = "refs/heads/main", .seq = 3, .target = other.id }}, &.{}), state);
    q = t.prompts()[0];
    try testing.expectEqualStrings(try std.fmt.allocPrint(a, "Force-push main in the repository “hive” to {s}? This drops commits that main has now.", .{other.id[0..7]}), q.message);
    try testing.expectEqualStrings("not approved", (try t.respond(@This(), q.request_id, "Cancel", opts)).err);
    // without the "-", the same move drops commits
    _ = try withHive(try batch(a, p, me, 2, &dev_moves, &.{ c3.hex, c2.hex }), state);
    try testing.expectEqualStrings("Force-push", t.prompts()[0].responses[1]);

    // no hive (a local node: sign-unchecked): every move is one it couldn't check
    const unchecked = try std.fmt.allocPrint(a, "sign-unchecked{s}", .{(try batch(a, p, me, 2, &.{
        .{ .name = "refs/tags/a", .seq = 1, .target = c1.id },
        .{ .name = "refs/tags/b", .seq = 1, .target = c1.id },
        .{ .name = "refs/tags/c", .seq = 1, .target = c1.id },
        .{ .name = "refs/tags/d", .seq = 1, .target = c1.id },
        .{ .name = "refs/tags/e", .seq = 1, .target = c1.id },
    }, &.{}))["sign".len..]});
    q = try prompted(unchecked);
    try testing.expectEqualStrings("Move refs/tags/a, refs/tags/b, refs/tags/c and 2 more in the repository “hive”? Hive couldn't check that this keeps the commits they have now.", q.message);
    try testing.expectEqual(@as(usize, 0), t.contractRequests().len);
    try testing.expect(std.mem.startsWith(u8, (try t.respond(@This(), q.request_id, "Move branch", opts)).ok[0], "refs "));
    // with a deletion in it, the deletion leads: "Sign", the label a client that checked the moves answers with
    const zero = "0000000000000000000000000000000000000000";
    const with_delete = try std.fmt.allocPrint(a, "sign-unchecked{s}", .{(try batch(a, p, me, 2, &.{
        .{ .name = "refs/tags/a", .seq = 1, .target = c1.id },
        .{ .name = "refs/tags/gone", .seq = 2, .target = zero },
    }, &.{}))["sign".len..]});
    q = try prompted(with_delete);
    try testing.expectEqualStrings("Delete refs/tags/gone in the repository “hive”? It also moves refs/tags/a, and Hive couldn't check that this keeps the commits it has now.", q.message);
    try testing.expectEqualStrings("Sign", q.responses[1]);
    try testing.expect(std.mem.startsWith(u8, (try t.respond(@This(), q.request_id, "Sign", opts)).ok[0], "refs "));

    // a batch may run past a line's 16 KiB, up to a hive's bytes of refs
    var many: std.ArrayList(records.Entry) = .empty;
    for (0..600) |i| try many.append(a, .{ .name = try std.fmt.allocPrint(a, "refs/tags/v0.{d:0>4}", .{i}), .seq = 1, .target = c1.id });
    res = try withHive(try batch(a, p, me, 2, many.items, &.{}), state);
    try testing.expect(res.ok[0].len > max_line);
    try testing.expectEqual(@as(usize, 0), t.prompts().len);
}

test "compactions ask (Compact); covers above the pushes made are refused (HV-44)" {
    t.reset();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const me = try myKey();
    const p = try std.fmt.allocPrint(a, "{x}", .{try records.hiveParams(a, me, "hive")});
    const theo: records.Key = @splat(0xee);
    const Push = struct { signer: records.Key, n: u64, covers: []const records.Cover = &.{}, id: ?[32]u8 = null };
    const helpers = struct {
        /// each push its own id (HV-136: an id the hive lists already is a push kept in place)
        fn idOf(x: Push) [32]u8 {
            if (x.id) |id| return id;
            var id: [32]u8 = @splat(0x9a);
            id[0] = x.signer[0];
            id[1] = @truncate(x.n);
            return id;
        }
        fn comb(al: std.mem.Allocator, x: Push) ![]const u8 {
            const covers = try al.dupe(records.Cover, x.covers);
            std.mem.sort(records.Cover, covers, {}, struct {
                fn f(_: void, l: records.Cover, r: records.Cover) bool {
                    return records.lessKey(l.key, r.key);
                }
            }.f);
            return records.formatBody(al, .{ .comb = .{ .signer = x.signer, .n = x.n, .id = idOf(x), .covers = covers } });
        }
        fn state(al: std.mem.Allocator, pushes: []const Push) ![]const u8 {
            var out: std.ArrayList(u8) = .empty;
            try out.print(al, "{s}\n", .{records.header});
            for (pushes) |x| try out.print(al, "{s} {s}\n", .{ try comb(al, x), records.repeat("5", records.sig_hex_len) });
            return out.items;
        }
        fn sign(al: std.mem.Allocator, ph: []const u8, x: Push) ![]const u8 {
            return std.fmt.allocPrint(al, "sign\nhive\n{s}\n{s}", .{ ph, try comb(al, x) });
        }
    };
    const four = try helpers.state(a, &.{ .{ .signer = me, .n = 1 }, .{ .signer = me, .n = 2 }, .{ .signer = theo, .n = 1 }, .{ .signer = theo, .n = 2 } });

    // a push without covers is signed without a question or a read
    try testing.expect(std.mem.startsWith(u8, try req(try helpers.sign(a, p, .{ .signer = me, .n = 3 })), "comb "));
    try testing.expectEqual(@as(usize, 0), t.contractRequests().len);
    try testing.expectEqual(@as(usize, 0), t.prompts().len);

    // a compaction reads the hive and asks, counting the pushes it replaces
    const all = try helpers.sign(a, p, .{ .signer = me, .n = 3, .covers = &.{ .{ .key = me, .n = 2 }, .{ .key = theo, .n = 2 } } });
    var res = try withHive(all, four);
    try testing.expectEqual(@as(usize, 0), res.ok.len);
    var q = t.prompts()[0];
    try testing.expectEqualStrings("Replace 4 pushes in the repository “hive” with one combined push? The pushes it replaces are removed from the repository.", q.message);
    try testing.expectEqualStrings("Cancel", q.responses[0]);
    try testing.expectEqualStrings("Compact", q.responses[1]);
    const line = (try t.respond(@This(), q.request_id, "Compact", opts)).ok[0];
    try testing.expect(std.mem.startsWith(u8, line, try helpers.comb(a, .{ .signer = me, .n = 3, .covers = &.{ .{ .key = me, .n = 2 }, .{ .key = theo, .n = 2 } } })));
    // cancelled, or another question's label (the page answers "Move branch" itself on a local node): not signed
    for ([_][]const u8{ "Cancel", "Move branch", "Sign" }) |label| {
        _ = try withHive(all, four);
        try testing.expectEqualStrings("not approved", (try t.respond(@This(), t.prompts()[0].request_id, label, opts)).err);
    }
    // only my pushes: 2 of them; one push
    _ = try withHive(try helpers.sign(a, p, .{ .signer = me, .n = 3, .covers = &.{.{ .key = me, .n = 2 }} }), four);
    try testing.expectEqualStrings("Replace 2 pushes in the repository “hive” with one combined push? The pushes it replaces are removed from the repository.", t.prompts()[0].message);
    _ = try withHive(try helpers.sign(a, p, .{ .signer = me, .n = 3, .covers = &.{.{ .key = me, .n = 1 }} }), four);
    try testing.expectEqualStrings("Replace 1 push in the repository “hive” with one combined push? The pushes it replaces are removed from the repository.", t.prompts()[0].message);

    // covers above the pushes a key has made would also drop pushes made later: refused
    const ahead = [_][]const records.Cover{
        &.{ .{ .key = me, .n = 2 }, .{ .key = theo, .n = 3 } },
        &.{ .{ .key = me, .n = 2 }, .{ .key = theo, .n = 9007199254740991 } },
        &.{ .{ .key = me, .n = 2 }, .{ .key = @splat(0xaa), .n = 1 } }, // a key with no pushes
    };
    for (ahead) |covers| {
        res = try withHive(try helpers.sign(a, p, .{ .signer = me, .n = 9007199254740991, .covers = covers }), four);
        try testing.expectEqualStrings("sign: this compaction covers pushes nobody has made yet", res.err);
        try testing.expectEqual(@as(usize, 0), t.prompts().len);
    }
    // my own next number: covering it (n − 1 = 3 here, while my pushes stop at 2) is refused too
    res = try withHive(try helpers.sign(a, p, .{ .signer = me, .n = 4, .covers = &.{.{ .key = me, .n = 3 }} }), four);
    try testing.expectEqualStrings("sign: this compaction covers pushes nobody has made yet", res.err);

    // after a compaction: the pushes it covers aren't listed, its covers stand for them
    const compacted = try helpers.state(a, &.{
        .{ .signer = me, .n = 5, .covers = &.{ .{ .key = me, .n = 4 }, .{ .key = theo, .n = 7 } } },
        .{ .signer = theo, .n = 8 },
    });
    _ = try withHive(try helpers.sign(a, p, .{ .signer = me, .n = 6, .covers = &.{ .{ .key = me, .n = 5 }, .{ .key = theo, .n = 8 } } }), compacted);
    try testing.expectEqualStrings("Replace 2 pushes in the repository “hive” with one combined push? The pushes it replaces are removed from the repository.", t.prompts()[0].message);
    _ = try withHive(try helpers.sign(a, p, .{ .signer = me, .n = 6, .covers = &.{.{ .key = theo, .n = 7 }} }), compacted);
    try testing.expectEqualStrings("Replace earlier pushes in the repository “hive” with one combined push? The pushes it replaces are removed from the repository.", t.prompts()[0].message);
    res = try withHive(try helpers.sign(a, p, .{ .signer = me, .n = 6, .covers = &.{ .{ .key = me, .n = 5 }, .{ .key = theo, .n = 9 } } }), compacted);
    try testing.expectEqualStrings("sign: this compaction covers pushes nobody has made yet", res.err);

    // HV-136: a compaction that names a push the hive lists keeps it in place: counted apart, and named
    const big = helpers.idOf(.{ .signer = me, .n = 1 });
    const kept_q = try std.fmt.allocPrint(a, "Replace 3 pushes in the repository “hive” with one combined push, keeping push {x}… in place? The pushes it replaces are removed from the repository.", .{big[0..6]});
    _ = try withHive(try helpers.sign(a, p, .{ .signer = me, .n = 3, .id = big, .covers = &.{ .{ .key = me, .n = 2 }, .{ .key = theo, .n = 2 } } }), four);
    try testing.expectEqualStrings(kept_q, t.prompts()[0].message);
    // a push listed twice (two maintainers kept it in place at once) is one push; the kept one alone: no combined push
    const doubled = try helpers.state(a, &.{
        .{ .signer = me, .n = 1 },
        .{ .signer = me, .n = 2, .id = big, .covers = &.{.{ .key = me, .n = 1 }} },
        .{ .signer = theo, .n = 1, .id = helpers.idOf(.{ .signer = me, .n = 9 }) },
        .{ .signer = theo, .n = 2, .id = helpers.idOf(.{ .signer = me, .n = 9 }) },
    });
    _ = try withHive(try helpers.sign(a, p, .{ .signer = me, .n = 3, .covers = &.{ .{ .key = me, .n = 2 }, .{ .key = theo, .n = 2 } } }), doubled);
    try testing.expectEqualStrings("Replace 2 pushes in the repository “hive” with one combined push? The pushes it replaces are removed from the repository.", t.prompts()[0].message);
    const only_big = try helpers.state(a, &.{ .{ .signer = me, .n = 1, .id = big }, .{ .signer = me, .n = 2, .id = big, .covers = &.{.{ .key = me, .n = 1 }} } });
    _ = try withHive(try helpers.sign(a, p, .{ .signer = me, .n = 3, .id = big, .covers = &.{.{ .key = me, .n = 2 }} }), only_big);
    try testing.expectEqualStrings(try std.fmt.allocPrint(a, "Replace earlier pushes in the repository “hive”, keeping push {x}… in place? The pushes it replaces are removed from the repository.", .{big[0..6]}), t.prompts()[0].message);

    // no hive state: it asks, and says it couldn't check
    const couldnt = "Replace earlier pushes in the repository “hive” with one combined push? The pushes it replaces are removed from the repository. Hive couldn't check which pushes these are.";
    _ = try withHive(all, null);
    try testing.expectEqualStrings(couldnt, t.prompts()[0].message);
    _ = try withHive(all, "not a hive");
    try testing.expectEqualStrings(couldnt, t.prompts()[0].message);
    // sign-unchecked (a local node never answers the read): asks the same, without a read
    q = try prompted(try std.fmt.allocPrint(a, "sign-unchecked{s}", .{all["sign".len..]}));
    try testing.expectEqualStrings(couldnt, q.message);
    try testing.expectEqual(@as(usize, 0), t.contractRequests().len);
    try testing.expect(std.mem.startsWith(u8, (try t.respond(@This(), q.request_id, "Compact", opts)).ok[0], "comb "));

    // covers the hive would refuse aren't signed or read
    try testing.expectEqualStrings("sign: a comb record the hive would refuse", try askErr(try std.fmt.allocPrint(a, "sign\nhive\n{s}\ncomb {x} 3 {s} zz", .{ p, &me, records.repeat("9a", 32) })));
    try testing.expectEqualStrings("sign: a comb record the hive would refuse", try askErr(try std.fmt.allocPrint(a, "sign\nhive\n{s}\ncomb {x} 3 {s} {x}:3", .{ p, &me, records.repeat("9a", 32), &me })));
    try testing.expectEqual(@as(usize, 0), t.contractRequests().len);
}

test "SHA-256 hives: the proof is hashed with SHA-256" {
    t.reset();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const me = try myKey();
    const p = try std.fmt.allocPrint(a, "{x}", .{try records.hiveParams(a, me, "hive")});
    const c1 = try testCommit(a, &.{}, "first", 64);
    const c2 = try testCommit(a, &.{c1.id}, "second", 64);
    const sig = records.repeat("5", records.sig_hex_len);
    const state = try std.fmt.allocPrint(a, "{s}\n{s} {s}\n", .{ records.header, try records.formatBody(a, .{ .ref = .{ .name = "refs/heads/main", .signer = me, .seq = 1, .target = c1.id } }), sig });
    const payload = try std.fmt.allocPrint(a, "sign\nhive\n{s}\nref refs/heads/main {x} 2 {s}\n{s}", .{ p, &me, c2.id, c2.hex });
    try testing.expect(std.mem.startsWith(u8, (try withHive(payload, state)).ok[0], "ref refs/heads/main "));
}

test "bans in a buzz ask first" {
    t.reset();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const me = try myKey();
    const p = try std.fmt.allocPrint(a, "{x}0000", .{try records.hiveParams(a, me, "hive")}); // buzz params: hive params, difficulty, series
    const q = try prompted(try std.fmt.allocPrint(a, "sign\nbuzz\n{s}\nmods 1 - {x}", .{ p, &@as([32]u8, @splat(3)) }));
    try testing.expectEqualStrings("Change who moderates the issues and pull requests of the repository “hive”, and who is banned from them?", q.message);
    try testing.expect(std.mem.startsWith(u8, (try t.respond(@This(), q.request_id, "Sign", opts)).ok[0], "mods 1 - "));
}

fn filled(a: std.mem.Allocator, ch: u8, n: usize) ![]u8 {
    const out = try a.alloc(u8, n);
    @memset(out, ch);
    return out;
}

test "long fields: a post's text up to the buzz's 8 KiB, maintainers and bans in full (HV-58)" {
    t.reset();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const buzz = @import("buzz");
    const hive = @import("hive");
    // the keeper's limits are the contracts' own
    try testing.expectEqual(buzz.max_post, max_post_text);
    try testing.expectEqual(buzz.max_line, max_line);

    const me = try myKey();
    const hp = try records.hiveParams(a, me, "hive");
    const bp = try buzz.buzzParams(a, hp, 0, 0);
    const bp_hex = try std.fmt.allocPrint(a, "{x}", .{bp});

    // a post with the most text the buzz keeps is signed, and the buzz keeps it
    const full = try buzz.formatBody(a, .{ .post = .{ .author = me, .time = 1, .kind = .issue, .text = try filled(a, 'A', buzz.max_post) } });
    const line = try req(try std.fmt.allocPrint(a, "sign\nbuzz\n{s}\n{s}", .{ bp_hex, full }));
    const kept = try t.update(buzz, bp, "", &.{.{ .delta = try std.fmt.allocPrint(a, "{s}\n", .{line}) }});
    try testing.expect(std.mem.indexOf(u8, kept.ok.new_state, line) != null);
    // four more characters (base64 comes in fours) and neither signs it
    const over = try buzz.formatBody(a, .{ .post = .{ .author = me, .time = 1, .kind = .issue, .text = try filled(a, 'A', buzz.max_post + 4) } });
    try testing.expectEqualStrings("sign: a post's text is at most 8 KiB (about 6,100 characters)", try askErr(try std.fmt.allocPrint(a, "sign\nbuzz\n{s}\n{s}", .{ bp_hex, over })));
    // the limit is a post's text only: another contract's long field is the line's to bound
    try testing.expect(std.mem.startsWith(u8, try req(try std.fmt.allocPrint(a, "sign\nhive\n{x}\npost a b c d e f {s}", .{ hp, try filled(a, 'A', buzz.max_post + 4) })), "post "));

    // every maintainer a hive may have: one field of 2,079 characters
    var keepers: [records.max_keepers]records.Key = undefined;
    for (&keepers, 0..) |*k, i| k.* = @splat(@intCast(i + 1));
    const meta = try records.formatBody(a, .{ .meta = .{ .version = 1, .keepers = &keepers } });
    const q = try prompted(try std.fmt.allocPrint(a, "sign\nhive\n{x}\n{s}", .{ hp, meta }));
    const meta_line = (try t.respond(@This(), q.request_id, "Sign", opts)).ok[0];
    const res = try t.update(hive, hp, "", &.{.{ .delta = try std.fmt.allocPrint(a, "{s}\n", .{meta_line}) }});
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(hive, hp, res.ok.new_state, .{})).ok);

    // every ban a buzz may hold: one field of 12,479 characters, under the 16 KiB line
    var banned: [buzz.max_banned]records.Key = undefined;
    for (&banned, 0..) |*k, i| {
        k.* = @splat(0);
        k[0] = @intCast(i / 256 + 1);
        k[1] = @intCast(i % 256);
    }
    const mods = try buzz.formatBody(a, .{ .mods = .{ .version = 1, .banned = &banned } });
    const mq = try prompted(try std.fmt.allocPrint(a, "sign\nbuzz\n{s}\n{s}", .{ bp_hex, mods }));
    const mods_line = (try t.respond(@This(), mq.request_id, "Sign", opts)).ok[0];
    const mres = try t.update(buzz, bp, "", &.{.{ .delta = try std.fmt.allocPrint(a, "{s}\n", .{mods_line}) }});
    try testing.expect(std.mem.indexOf(u8, mres.ok.new_state, mods_line) != null);

    // the line itself stays bounded; list items keep their 512
    try testing.expectEqualStrings("sign: a line is fields of printable ASCII separated by single spaces, the first a kind", try askErr(try std.fmt.allocPrint(a, "sign\nhive\n{x}\ncomb {s}", .{ hp, try filled(a, 'x', max_line) })));
    try testing.expectEqualStrings("items are 1 to 512 printable characters without spaces", try askErr("add hives " ++ records.repeat("x", 513)));
}

test "listing in a meadow asks first; unlisting doesn't" {
    t.reset();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const me = try myKey();
    const hive = try std.fmt.allocPrint(a, "{x}", .{try records.hiveParams(a, me, "hive")});
    const q = try prompted(try std.fmt.allocPrint(a, "sign\nmeadow\n02{x}00\nlist {s} 1 7 e30=", .{ &me, hive }));
    try testing.expectEqualStrings("List the repository “hive” in the public meadow, where anyone can find it?", q.message);
    try testing.expect(std.mem.startsWith(u8, (try t.respond(@This(), q.request_id, "Sign", opts)).ok[0], "list "));
    const c = try prompted(try std.fmt.allocPrint(a, "sign\nmeadow\n01{x}\ninclude {s} 1 e30=", .{ &me, hive }));
    try testing.expectEqualStrings("Add the repository “hive” to your meadow, under your name?", c.message);
    try testing.expect(std.mem.startsWith(u8, try req(try std.fmt.allocPrint(a, "sign\nmeadow\n02{x}00\nunlist {s} 2 9", .{ &me, hive })), "unlist "));
    try testing.expect(std.mem.startsWith(u8, try req(try std.fmt.allocPrint(a, "sign\nmeadow\n01{x}\nexclude {s} 2", .{ &me, hive })), "exclude "));
}

test "moderating a meadow asks first (hide, ban, mods); putting back doesn't (HV-63)" {
    t.reset();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const me = try myKey();
    const hive = try std.fmt.allocPrint(a, "{x}", .{try records.hiveParams(a, @splat(0xab), "junk")});
    const params = try std.fmt.allocPrint(a, "02{x}00", .{&me});
    const spam: records.Key = @splat(0xcd);
    var b58: [64]u8 = undefined;
    const frag = freenet.types.encodeBase58(&b58, &spam)[0..6];

    const h = try prompted(try std.fmt.allocPrint(a, "sign\nmeadow\n{s}\nhide {x} {s} 1", .{ params, &me, hive }));
    try testing.expectEqualStrings("Hide the repository “junk” from the meadow, for everyone who reads it?", h.message);
    try testing.expect(std.mem.startsWith(u8, (try t.respond(@This(), h.request_id, "Sign", opts)).ok[0], "hide "));
    const b = try prompted(try std.fmt.allocPrint(a, "sign\nmeadow\n{s}\nban {x} {x} 1", .{ params, &me, &spam }));
    try testing.expectEqualStrings(try std.fmt.allocPrint(a, "Ban the key {s}… from the meadow, hiding every repository it lists there, now and later?", .{frag}), b.message);
    const m = try prompted(try std.fmt.allocPrint(a, "sign\nmeadow\n{s}\nmods 1 {x} -", .{ params, &spam }));
    try testing.expectEqualStrings("Change who moderates the meadow, and which of former moderators' hides and bans stay?", m.message);
    try testing.expect(std.mem.startsWith(u8, try req(try std.fmt.allocPrint(a, "sign\nmeadow\n{s}\nunhide {x} {s} 2", .{ params, &me, hive })), "unhide "));
    try testing.expect(std.mem.startsWith(u8, try req(try std.fmt.allocPrint(a, "sign\nmeadow\n{s}\nunban {x} {x} 2", .{ params, &me, &spam })), "unban "));
}

test "a new build takes the key over: export, then import" {
    // build A: a key and lists
    t.reset();
    const before = try myKey();
    _ = try req("add hives " ++ records.repeat("11", 33));
    _ = try req("add honey " ++ records.repeat("22", 33));
    const q = try prompted("export");
    try testing.expectEqualStrings("Cancel", q.responses[0]);
    try testing.expectEqualStrings("not approved", (try t.respond(@This(), q.request_id, "", opts)).err); // no answer, no key
    const q2 = try prompted("export");
    const exported = (try t.respond(@This(), q2.request_id, "Export my key", opts)).ok[0];
    try testing.expect(std.mem.startsWith(u8, exported, export_header ++ "\nseed "));
    const exported_copy = try testing.allocator.dupe(u8, exported);
    defer testing.allocator.free(exported_copy);

    // build B: a new delegate, empty secrets; it has no key, so import needs no prompt
    t.reset();
    try testing.expectEqualStrings("", try req("whoami"));
    const msg = try std.mem.concat(testing.allocator, u8, &.{ "import\n", exported_copy });
    defer testing.allocator.free(msg);
    try testing.expectEqualStrings("ok", try req(msg));
    var after: records.Key = undefined;
    _ = try std.fmt.hexToBytes(&after, try req("whoami"));
    try testing.expectEqualSlices(u8, &before, &after);
    try testing.expectEqualStrings(records.repeat("11", 33) ++ "\n", try req("list hives"));
    try testing.expectEqualStrings(records.repeat("22", 33) ++ "\n", try req("list honey"));

    // importing the same key again: no prompt; another key: asks first
    try testing.expectEqualStrings("ok", try req(msg));
    t.reset();
    try t.putSecret("seed", &@as([32]u8, @splat(9))); // a key of its own (the fake node's randomness repeats after reset)
    const q3 = try prompted(msg);
    try testing.expectEqualStrings("Keep my key", q3.responses[0]);
    try testing.expectEqualStrings("not approved", (try t.respond(@This(), q3.request_id, "Keep my key", opts)).err);
    try testing.expect(!std.mem.eql(u8, &before, &try myKey()));
    const q4 = try prompted(msg);
    try testing.expectEqualStrings("ok", (try t.respond(@This(), q4.request_id, "Replace it", opts)).ok[0]);
    _ = try std.fmt.hexToBytes(&after, try req("whoami"));
    try testing.expectEqualSlices(u8, &before, &after);
}

// ---- devices (HV-79) ----

fn devHex(a: std.mem.Allocator, kp: Ed25519.KeyPair) ![]const u8 {
    return std.fmt.allocPrint(a, "{x}", .{&kp.public_key.toBytes()});
}

/// A device's request, signed by `kp` for a keeper with `params`, sent with
/// no web-app origin, as a native program's is.
fn devSend(a: std.mem.Allocator, kp: Ed25519.KeyPair, params: []const u8, inner: []const u8) !t.Result {
    const sig = try kp.sign(try deviceMessage(a, params, inner), null);
    const payload = try std.fmt.allocPrint(a, "device {s} {x}\n{s}", .{ try devHex(a, kp), &sig.toBytes(), inner });
    return t.send(@This(), .{ .application = .{ .payload = payload } }, .{ .parameters = &app_id, .origin = .none });
}

fn devErr(a: std.mem.Allocator, kp: Ed25519.KeyPair, inner: []const u8) ![]const u8 {
    return (try devSend(a, kp, &app_id, inner)).err;
}

fn devOk(a: std.mem.Allocator, kp: Ed25519.KeyPair, inner: []const u8) ![]const []const u8 {
    const r = try devSend(a, kp, &app_id, inner);
    if (r == .err) {
        std.debug.print("device request failed: {s}\n", .{r.err});
        return error.DelegateReturnedError;
    }
    return r.ok;
}

/// Pairs `kp` from the page, answering the keeper's question.
fn pairDevice(a: std.mem.Allocator, kp: Ed25519.KeyPair, label: []const u8) !void {
    const q = try prompted(try std.fmt.allocPrint(a, "pair {s} {s}", .{ try devHex(a, kp), label }));
    try testing.expectEqualStrings("Pair", q.responses[1]);
    try testing.expectEqualStrings("ok", (try t.respond(@This(), q.request_id, "Pair", opts)).ok[0]);
}

test "devices: paired from the page (asked first), they sign as the user; nothing else" {
    t.reset();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const dev_kp = records.testKeyPair(0x5a);
    const me = try myKey();
    const dh = try devHex(a, dev_kp);

    // not paired: refused, whatever it asks
    try testing.expectEqualStrings("this device isn't paired with your Hive key", try devErr(a, dev_kp, "whoami"));

    // pairing asks; cancelled, nothing changes
    const q = try prompted(try std.fmt.allocPrint(a, "pair {s} MacBook git", .{dh}));
    try testing.expect(std.mem.startsWith(u8, q.message, "Pair the device “MacBook git” ("));
    try testing.expectEqualStrings("Cancel", q.responses[0]);
    try testing.expectEqualStrings("not approved", (try t.respond(@This(), q.request_id, "Cancel", opts)).err);
    try testing.expectEqualStrings("", try req("devices"));
    try pairDevice(a, dev_kp, "MacBook git");
    try testing.expectEqualStrings(try std.fmt.allocPrint(a, "{s} MacBook git\n", .{dh}), try req("devices"));

    // whoami: the user's key; a signature: the same line and signature the page gets
    try testing.expectEqualStrings(try std.fmt.allocPrint(a, "{x}", .{&me}), (try devOk(a, dev_kp, "whoami"))[0]);
    const params = try std.fmt.allocPrint(a, "{x}", .{try records.hiveParams(a, me, "hive")});
    const comb = try std.fmt.allocPrint(a, "sign\nhive\n{s}\ncomb {x} 1 {s} -", .{ params, &me, records.repeat("ab", 32) });
    try testing.expectEqualStrings(try req(comb), (try devOk(a, dev_kp, comb))[0]);
    // a branch move reads the hive and checks the proof, as for the page
    const move = try std.fmt.allocPrint(a, "sign\nhive\n{s}\nref refs/heads/main {x} 1 {s}", .{ params, &me, records.repeat("a", 40) });
    try testing.expectEqual(@as(usize, 0), (try devOk(a, dev_kp, move)).len);
    const asked = t.contractRequests();
    try testing.expectEqual(@as(usize, 1), asked.len);
    const line = (try t.contractState(@This(), asked[0], records.header ++ "\n", .{ .parameters = &app_id, .origin = .none })).ok[0];
    try testing.expect(std.mem.startsWith(u8, line, "ref refs/heads/main "));

    // the page's own requests: never from a device
    for ([_][]const u8{ "export", "create", "list hives", "add hives x", "devices", "unpair " ++ records.repeat("11", 32), "import\nx", "steal" }) |inner| {
        try testing.expectEqualStrings("a paired device may only ask whoami and for signatures", try devErr(a, dev_kp, inner));
    }
    try testing.expectEqualStrings("a paired device may only ask whoami and for signatures", try devErr(a, dev_kp, try std.fmt.allocPrint(a, "pair {s} x", .{dh})));

    // the signature: over this request, by this key, for this keeper (the app's id)
    const sig = try dev_kp.sign(try deviceMessage(a, &app_id, "whoami"), null);
    const forged = try std.fmt.allocPrint(a, "device {s} {x}\nexport", .{ dh, &sig.toBytes() });
    try testing.expectEqualStrings("device: bad signature", (try t.send(@This(), .{ .application = .{ .payload = forged } }, .{ .parameters = &app_id, .origin = .none })).err);
    const other_app: [32]u8 = @splat(8);
    try testing.expectEqualStrings("device: bad signature", (try devSend(a, dev_kp, &other_app, "whoami")).err);
    const other_kp = records.testKeyPair(0x5b); // signs for itself, claims the paired key
    const theirs = try other_kp.sign(try deviceMessage(a, &app_id, "whoami"), null);
    try testing.expectEqualStrings("device: bad signature", (try t.send(@This(), .{ .application = .{ .payload = try std.fmt.allocPrint(a, "device {s} {x}\nwhoami", .{ dh, &theirs.toBytes() }) } }, .{ .parameters = &app_id, .origin = .none })).err);
    try testing.expectEqualStrings("this device isn't paired with your Hive key", try devErr(a, other_kp, "whoami"));
    try testing.expectEqualStrings("device: a device key is 64 lowercase hex", (try t.send(@This(), .{ .application = .{ .payload = "device ABC 00\nwhoami" } }, .{ .parameters = &app_id, .origin = .none })).err);

    // pairing refuses the user's own key and bad names; unpairing ends it
    try testing.expectEqualStrings("pair: that is your Hive key, not a device's", try askErr(try std.fmt.allocPrint(a, "pair {x} me", .{&me})));
    try testing.expectEqualStrings("pair: a device's name is 1 to 64 printable characters", try askErr(try std.fmt.allocPrint(a, "pair {s}", .{dh})));
    try testing.expectEqualStrings("pair: a device's name is 1 to 64 printable characters", try askErr(try std.fmt.allocPrint(a, "pair {s} two  spaces", .{dh})));
    try testing.expectEqualStrings("ok", try req(try std.fmt.allocPrint(a, "unpair {s}", .{dh})));
    try testing.expectEqualStrings("", try req("devices"));
    try testing.expectEqualStrings("this device isn't paired with your Hive key", try devErr(a, dev_kp, "whoami"));
    try testing.expect(t.secret("devices") == null);
}

test "devices: a device's question names it; only it, or the node, can approve it" {
    t.reset();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const dev_kp = records.testKeyPair(0x5a);
    const me = try myKey();
    try pairDevice(a, dev_kp, "laptop");
    const params = try std.fmt.allocPrint(a, "{x}", .{try records.hiveParams(a, me, "hive")});
    const delete = try std.fmt.allocPrint(a, "sign\nhive\n{s}\nref refs/heads/old {x} 3 {s}", .{ params, &me, records.repeat("0", 40) });

    // the device asks: the question says so
    try testing.expectEqual(@as(usize, 0), (try devOk(a, dev_kp, delete)).len);
    var q = t.prompts()[0];
    try testing.expectEqualStrings("Your device “laptop” asks: Delete refs/heads/old in the repository “hive”?", q.message);
    // the page can't approve it (and its try costs the request)
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("that answer is for another question", try askErr(try std.fmt.bufPrint(&buf, "answer {d}\nSign", .{q.request_id})));
    try testing.expectEqualStrings("nothing is waiting for an answer", try devErr(a, dev_kp, try std.fmt.bufPrint(&buf, "answer {d}\nSign", .{q.request_id})));
    // the device itself can (a local node hands it the question)
    _ = try devOk(a, dev_kp, delete);
    q = t.prompts()[0];
    try testing.expect(std.mem.startsWith(u8, (try devOk(a, dev_kp, try std.fmt.bufPrint(&buf, "answer {d}\nSign", .{q.request_id})))[0], "ref refs/heads/old "));
    // and so can the node (a network node shows it)
    _ = try devOk(a, dev_kp, delete);
    q = t.prompts()[0];
    try testing.expect(std.mem.startsWith(u8, (try t.respond(@This(), q.request_id, "Sign", .{ .parameters = &app_id, .origin = .none })).ok[0], "ref refs/heads/old "));

    // the page's question: another device's answer, or this one's, doesn't count
    q = try prompted(delete);
    try testing.expectEqualStrings("Delete refs/heads/old in the repository “hive”?", q.message);
    try testing.expectEqualStrings("that answer is for another question", try devErr(a, dev_kp, try std.fmt.bufPrint(&buf, "answer {d}\nSign", .{q.request_id})));
    try testing.expectEqualStrings("nothing is waiting for an answer", try askErr(try std.fmt.bufPrint(&buf, "answer {d}\nSign", .{q.request_id})));

    // removed while its question waits: approving it signs nothing
    _ = try devOk(a, dev_kp, delete);
    q = t.prompts()[0];
    _ = try req(try std.fmt.allocPrint(a, "unpair {s}", .{try devHex(a, dev_kp)}));
    try testing.expectEqualStrings("this device isn't paired with your Hive key", (try t.respond(@This(), q.request_id, "Sign", opts)).err);
}

test "devices: carried to a new build's keeper, not into one that has a key" {
    t.reset();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const dev_kp = records.testKeyPair(0x5a);
    _ = try myKey();
    try pairDevice(a, dev_kp, "laptop");
    const q = try prompted("export");
    const exported = try a.dupe(u8, (try t.respond(@This(), q.request_id, "Export my key", opts)).ok[0]);
    const line = try std.fmt.allocPrint(a, "device {s} laptop\n", .{try devHex(a, dev_kp)});
    try testing.expect(std.mem.endsWith(u8, exported, line));
    const msg = try std.mem.concat(a, u8, &.{ "import\n", exported });

    // a new build: no key yet, so the devices come too
    t.reset();
    try testing.expectEqualStrings("ok", try req(msg));
    try testing.expectEqualStrings(line[7..], try req("devices"));
    _ = try devOk(a, dev_kp, "whoami");

    // the same key with a device it doesn't have: the device isn't paired silently
    _ = try req(try std.fmt.allocPrint(a, "unpair {s}", .{try devHex(a, dev_kp)}));
    try testing.expectEqualStrings("ok", try req(msg));
    try testing.expectEqualStrings("", try req("devices"));

    // another key replaces this one: its devices go with it
    t.reset();
    try t.putSecret("seed", &@as([32]u8, @splat(9)));
    try pairDevice(a, dev_kp, "laptop");
    const q2 = try prompted(msg);
    _ = try t.respond(@This(), q2.request_id, "Replace it", opts);
    try testing.expectEqualStrings("", try req("devices"));
    try testing.expectEqualStrings("this device isn't paired with your Hive key", try devErr(a, dev_kp, "whoami"));
}

test "HV-166: commit signing: asked once per device, then signed; only git's SSH signing data" {
    t.reset();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const dev_kp = records.testKeyPair(0x5a);
    const other_kp = records.testKeyPair(0x5c);
    const me = try myKey();
    const pk = try Ed25519.PublicKey.fromBytes(me);
    try pairDevice(a, dev_kp, "laptop");
    try pairDevice(a, other_kp, "desktop");
    const dh = try devHex(a, dev_kp);
    var hash: [64]u8 = undefined;
    std.crypto.hash.sha2.Sha512.hash("tree t\n\nm\n", &hash, .{});
    const sign_req = try std.fmt.allocPrint(a, "git-sign {x}", .{&hash});

    // the data: "SSHSIG", then git's namespace, no reserved, sha512 and the hash, as OpenSSH frames them
    const data = try gitSignedData(a, &hash);
    try testing.expectEqualSlices(u8, "SSHSIG\x00\x00\x00\x03git\x00\x00\x00\x00\x00\x00\x00\x06sha512\x00\x00\x00\x40", data[0 .. 6 + 7 + 4 + 10 + 4]);
    try testing.expectEqualSlices(u8, &hash, data[data.len - 64 ..]);
    // no Hive record's message starts like it: every one is "hive-v1 …"
    try testing.expect(!std.mem.startsWith(u8, data, domain));

    // not granted: the first request asks, naming the device; Cancel signs nothing
    try testing.expectEqualStrings("no", (try devOk(a, dev_kp, "git-granted"))[0]);
    try testing.expectEqual(@as(usize, 0), (try devOk(a, dev_kp, sign_req)).len);
    var q = t.prompts()[0];
    try testing.expect(std.mem.startsWith(u8, q.message, "Your device “laptop” asks: Sign git commits and tags with your Hive key from now on"));
    try testing.expectEqualStrings("Allow commit signing", q.responses[1]);
    try testing.expectEqualStrings("not approved", (try t.respond(@This(), q.request_id, "Cancel", opts)).err);
    try testing.expectEqualStrings("no", (try devOk(a, dev_kp, "git-granted"))[0]);
    try testing.expectEqualStrings("", try req("git-grants"));

    // allowed (the node's own answer): the signature comes, and the grant stays
    _ = try devOk(a, dev_kp, sign_req);
    q = t.prompts()[0];
    const first = (try t.respond(@This(), q.request_id, "Allow commit signing", .{ .parameters = &app_id, .origin = .none })).ok[0];
    var sig: [64]u8 = undefined;
    _ = try std.fmt.hexToBytes(&sig, first);
    try Ed25519.Signature.fromBytes(sig).verify(data, pk);
    try testing.expectEqualStrings(try std.fmt.allocPrint(a, "{s}\n", .{dh}), try req("git-grants"));
    // from then on, no question
    const again = try devOk(a, dev_kp, sign_req);
    try testing.expectEqualStrings(first, again[0]);
    try testing.expectEqual(@as(usize, 0), t.prompts().len);
    try testing.expectEqualStrings("ok", (try devOk(a, dev_kp, "git-grant"))[0]);

    // the grant is this device's only; the other still gets asked
    try testing.expectEqualStrings("no", (try devOk(a, other_kp, "git-granted"))[0]);
    try testing.expectEqual(@as(usize, 0), (try devOk(a, other_kp, sign_req)).len);
    try testing.expectEqual(@as(usize, 1), t.prompts().len);

    // it widens nothing else a device may ask
    for ([_][]const u8{ "export", "devices", "git-grants", "git-revoke " ++ records.repeat("11", 32), "list hives" }) |inner| {
        try testing.expectEqualStrings("a paired device may only ask whoami and for signatures", try devErr(a, dev_kp, inner));
    }
    // only a hash, in lowercase hex, nothing else
    for ([_][]const u8{ "git-sign", "git-sign abc", try std.fmt.allocPrint(a, "git-sign {X}", .{&hash}), try std.fmt.allocPrint(a, "git-sign {x} x", .{&hash}), "git-sign hive-v1 hive 00\nref x" }) |inner| {
        try testing.expectEqualStrings("git-sign: a sha512 hash is 128 lowercase hex", try devErr(a, dev_kp, inner));
    }
    try testing.expectEqualStrings("git-grant: nothing goes with it", try devErr(a, dev_kp, "git-grant x"));
    // the page doesn't sign commits
    try testing.expectEqualStrings("commit signing is for a paired device (git hive sign)", try askErr(sign_req));

    // withdrawn from the page: asked again at once
    try testing.expectEqualStrings("ok", try req(try std.fmt.allocPrint(a, "git-revoke {s}", .{dh})));
    try testing.expectEqualStrings("no", (try devOk(a, dev_kp, "git-granted"))[0]);
    try testing.expectEqual(@as(usize, 0), (try devOk(a, dev_kp, sign_req)).len);
    try testing.expectEqual(@as(usize, 1), t.prompts().len);
    // a grant ends with the pairing
    q = t.prompts()[0];
    _ = try t.respond(@This(), q.request_id, "Allow commit signing", .{ .parameters = &app_id, .origin = .none });
    try testing.expectEqualStrings("yes", (try devOk(a, dev_kp, "git-granted"))[0]);
    _ = try req(try std.fmt.allocPrint(a, "unpair {s}", .{dh}));
    try testing.expectEqualStrings("", try req("git-grants"));
    try testing.expectEqualStrings("this device isn't paired with your Hive key", try devErr(a, dev_kp, sign_req));
}

test "HV-166: grants go with an export to a new build, for the devices that go with it" {
    t.reset();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const dev_kp = records.testKeyPair(0x5a);
    _ = try myKey();
    try pairDevice(a, dev_kp, "laptop");
    _ = try devOk(a, dev_kp, "git-grant");
    const gq = t.prompts()[0];
    _ = try t.respond(@This(), gq.request_id, "Allow commit signing", .{ .parameters = &app_id, .origin = .none });
    const eq = try prompted("export");
    const text = (try t.respond(@This(), eq.request_id, "Export my key", opts)).ok[0];
    const dh = try devHex(a, dev_kp);
    try testing.expect(std.mem.indexOf(u8, text, try std.fmt.allocPrint(a, "git-grant {s}\n", .{dh})) != null);
    // a new build's keeper (no key) takes it
    t.reset();
    try testing.expectEqualStrings("ok", try req(try std.fmt.allocPrint(a, "import\n{s}", .{text})));
    try testing.expectEqualStrings("yes", (try devOk(a, dev_kp, "git-granted"))[0]);
    // a grant for a device that didn't come along isn't taken
    t.reset();
    const stray = try std.fmt.allocPrint(a, "{s}git-grant {s}\n", .{ text, records.repeat("12", 32) });
    try testing.expectEqualStrings("ok", try req(try std.fmt.allocPrint(a, "import\n{s}", .{stray})));
    try testing.expectEqualStrings(try std.fmt.allocPrint(a, "{s}\n", .{dh}), try req("git-grants"));
}
