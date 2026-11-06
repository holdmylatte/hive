//! The keeper: the user's Beehive identity, on their own node.
//!
//! Holds an Ed25519 key in secrets, signs Beehive records with it, and keeps
//! the user's lists (their hives, the hives they tend, honey, ...). Answers
//! only Beehive's own page (`d.requireApp()`), and prompt answers that carry
//! the request id it saved.
//!
//! **This file is the user's identity.** A rebuilt keeper is a new delegate
//! with empty secrets, so every change here (or to freenet-zig, or the Zig
//! version) needs the key carried over with `export`/`import` (BH-04,
//! DESIGN.md "Identity"). So the keeper is generic and small, and imports
//! nothing of Beehive's: new record kinds and new lists need no new keeper.
//!
//! Messages (text; the first line is the command):
//!
//!     whoami                     -> public key (64 hex), or "" if there is none yet
//!     create                     -> makes the key if there is none; the public key
//!     sign\n<type>\n<params hex>\n<line>
//!                                -> "<line> <signature, 128 hex>"
//!     list <name>                -> items, one per line
//!     add <name> <item>          -> "ok"
//!     remove <name> <item>       -> "ok"
//!     export                     -> (after a prompt) the key and lists, see below
//!     import\n<export>           -> "ok" (after a prompt if it replaces a key)
//!     answer <request id>\n<label>
//!                                -> what the waiting request answers: the page's answer
//!                                to a prompt a node in local mode handed it (see Prompts)
//!
//! **Signing.** The signature covers "beehive-v1 <type> <params hex>\n<line>":
//! the contract type ("hive", ...) and its parameters bind it to one contract,
//! so it can't be replayed in another, and a record's first field names its
//! kind. `type` and the kind are [a-z][a-z0-9-]{0,31}; `line` is fields of
//! printable ASCII separated by single spaces. The keeper doesn't read records
//! beyond that: contracts check who signed what. It asks the user first
//! (`requestUserInput`) for what a page shouldn't do silently, in hive records:
//! any `meta` (settings: keepers, description) and a `ref` deleting a branch.
//!
//! **Lists.** Names are [a-z][a-z0-9-]{0,31}, items 1 to 512 printable ASCII
//! bytes without spaces; at most 1000 items per list.
//!
//! **Export** (the format `import` takes):
//!
//!     beehive-keeper-export-v1
//!     seed <64 hex>
//!     list <name> <item>         (one line per item)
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

const Ed25519 = std.crypto.sign.Ed25519;

comptime {
    freenet.exportDelegate(@This());
}

pub const domain = "beehive-v1";
pub const export_header = "beehive-keeper-export-v1";

const seed_secret = "seed";
const pending_secret = "pending";
const list_prefix = "list:";
const max_list = 1000;
const max_item = 512;
const max_name = 32;
const max_line = 16 * 1024;
const max_params = 512;

/// What a prompt asks, and the label that approves it (the safe choice is first).
const Action = enum {
    sign,
    @"export",
    import,

    fn labels(a: Action) []const []const u8 {
        return switch (a) {
            .sign => &.{ "Cancel", "Sign" },
            .@"export" => &.{ "Cancel", "Export my key" },
            .import => &.{ "Keep my key", "Replace it" },
        };
    }

    fn approve(a: Action) []const u8 {
        return a.labels()[1];
    }
};

pub fn handle(d: *freenet.Delegate, msg: freenet.Inbound) !void {
    switch (msg) {
        .application => |app| {
            try d.requireApp();
            if (std.mem.startsWith(u8, app.payload, "answer ")) return pageAnswer(d, app.payload);
            return request(d, app.payload, false);
        },
        // Not from the page necessarily (a network node answers for its own
        // prompt UI); the saved request id is what makes it count.
        .user_response => |u| return answer(d, u.request_id, u.response),
        .unsupported => {},
    }
}

/// One request from the page; `approved` when the user already said yes to it.
fn request(d: *freenet.Delegate, payload: []const u8, approved: bool) !void {
    const first_end = std.mem.indexOfScalar(u8, payload, '\n') orelse payload.len;
    const rest = if (first_end < payload.len) payload[first_end + 1 ..] else "";
    var words = std.mem.splitScalar(u8, payload[0..first_end], ' ');
    const command = words.next().?;

    if (std.mem.eql(u8, command, "whoami")) {
        const seed = try storedSeed(d) orelse return d.reply("");
        return d.replyFmt("{x}", .{&publicKey(seed)}); // reply() keeps the slice: no stack buffers
    }
    if (std.mem.eql(u8, command, "create")) {
        const seed = try storedSeed(d) orelse blk: {
            var fresh: [32]u8 = undefined;
            try freenet.random.bytes(&fresh);
            try d.secrets().set(seed_secret, &fresh);
            break :blk fresh;
        };
        return d.replyFmt("{x}", .{&publicKey(seed)});
    }
    if (std.mem.eql(u8, command, "sign")) return sign(d, payload, rest, approved);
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
        if (!approved) return ask(d, .@"export", payload, "Export your Beehive key? Whoever gets it can sign as you, in every hive.");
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
fn sign(d: *freenet.Delegate, payload: []const u8, rest: []const u8, approved: bool) !void {
    var parts = std.mem.splitScalar(u8, rest, '\n');
    const kind_of_contract = parts.next() orelse "";
    const params_hex = parts.next() orelse return d.fail("sign: expected a type, params and a line");
    const line = parts.next() orelse return d.fail("sign: expected a type, params and a line");
    if (parts.next() != null) return d.fail("sign: one line at a time");
    if (!validName(kind_of_contract)) return d.fail("sign: bad contract type");
    if (params_hex.len == 0 or params_hex.len > 2 * max_params or params_hex.len % 2 != 0 or !lowerHex(params_hex)) return d.fail("sign: params are lowercase hex");
    if (!validLine(line)) return d.fail("sign: a line is fields of printable ASCII separated by single spaces, the first a kind");

    const seed = try storedSeed(d) orelse return d.fail("there is no key yet");
    if (!approved) {
        if (try risky(d, kind_of_contract, params_hex, line)) |question| return ask(d, .sign, payload, question);
    }
    const message = try std.mem.concat(d.allocator, u8, &.{ domain, " ", kind_of_contract, " ", params_hex, "\n", line });
    const sig = keyPair(seed).sign(message, null) catch return d.fail("signing failed");
    try d.replyFmt("{s} {x}", .{ line, &sig.toBytes() });
}

/// The question to ask before signing `line`, or null. Hive records only
/// (records.zig): "meta ..." changes a hive's settings; "ref <name> <signer>
/// <seq> <target>" with an all-zero target deletes a branch.
fn risky(d: *freenet.Delegate, contract: []const u8, params_hex: []const u8, line: []const u8) !?[]const u8 {
    if (!std.mem.eql(u8, contract, "hive")) return null;
    const hive = try hiveName(d, params_hex);
    var fields = std.mem.splitScalar(u8, line, ' ');
    const kind = fields.next().?;
    if (std.mem.eql(u8, kind, "meta")) {
        return try std.fmt.allocPrint(d.allocator, "Change the settings of the hive “{s}” (its keepers, description and default branch)?", .{hive});
    }
    if (std.mem.eql(u8, kind, "ref")) {
        const name = fields.next() orelse return null;
        _ = fields.next(); // signer
        _ = fields.next(); // seq
        const target = fields.next() orelse return null;
        if (target.len > 0 and std.mem.allEqual(u8, target, '0')) {
            return try std.fmt.allocPrint(d.allocator, "Delete {s} in the hive “{s}”?", .{ name[0..@min(name.len, 200)], hive });
        }
    }
    return null;
}

/// A hive's name from its params (owner key ‖ name) for prompts; never fails.
fn hiveName(d: *freenet.Delegate, params_hex: []const u8) ![]const u8 {
    if (params_hex.len <= 64) return "?";
    const name = try d.allocator.alloc(u8, (params_hex.len - 64) / 2);
    _ = std.fmt.hexToBytes(name, params_hex[64..]) catch return "?";
    for (name) |ch| if (!(std.ascii.isAlphanumeric(ch) or ch == '.' or ch == '_' or ch == '-')) return "?";
    return name;
}

// ---- prompts -----------------------------------------------------------------------------

/// Saves `payload` as pending under a fresh random id and asks the user.
fn ask(d: *freenet.Delegate, action: Action, payload: []const u8, question: []const u8) !void {
    const id = try freenet.random.int(u32);
    const saved = try std.fmt.allocPrint(d.allocator, "{x:0>8} {t}\n{s}", .{ id, action, payload });
    try d.secrets().set(pending_secret, saved);
    try d.requestUserInput(id, question, action.labels());
}

/// A prompt's answer: carries out the saved request if `id` is its id and
/// `response` the approving label. The pending request is cleared either way.
fn answer(d: *freenet.Delegate, id: u32, response: []const u8) !void {
    const saved = try d.secrets().get(pending_secret) orelse return d.fail("nothing is waiting for an answer");
    _ = d.secrets().remove(pending_secret);
    const nl = std.mem.indexOfScalar(u8, saved, '\n') orelse return d.fail("nothing is waiting for an answer");
    var head = std.mem.splitScalar(u8, saved[0..nl], ' ');
    const saved_id = std.fmt.parseInt(u32, head.next().?, 16) catch return d.fail("nothing is waiting for an answer");
    const action = std.meta.stringToEnum(Action, head.next() orelse "") orelse return d.fail("nothing is waiting for an answer");
    if (saved_id != id) return d.fail("that answer is for another question");
    if (!std.mem.eql(u8, response, action.approve())) return d.fail("not approved");
    return request(d, saved[nl + 1 ..], true);
}

/// "answer <request id>\n<label>": the page's answer to a prompt a node in
/// local mode handed it. A malformed id is a wrong answer, which ends the
/// prompt like any answer.
fn pageAnswer(d: *freenet.Delegate, payload: []const u8) !void {
    const nl = std.mem.indexOfScalar(u8, payload, '\n') orelse payload.len;
    const id = std.fmt.parseInt(u32, payload["answer ".len..nl], 10) catch 0;
    return answer(d, id, if (nl < payload.len) payload[nl + 1 ..] else "");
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
    return out.written();
}

const Imported = struct { seed: [32]u8, lists: []const [2][]const u8 };

fn parseExport(d: *freenet.Delegate, text: []const u8) !Imported {
    var lines = std.mem.splitScalar(u8, text, '\n');
    if (!std.mem.eql(u8, lines.next().?, export_header)) return d.fail("import: not a Beehive key export");
    var seed: ?[32]u8 = null;
    var lists: std.ArrayList([2][]const u8) = .empty;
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
        } else return d.fail("import: unknown line");
    }
    return .{ .seed = seed orelse return d.fail("import: no seed"), .lists = lists.items };
}

/// "import\n<export>": takes the key (asking first if it replaces another)
/// and adds the lists' items to this keeper's.
fn import(d: *freenet.Delegate, payload: []const u8, text: []const u8, approved: bool) !void {
    const in = try parseExport(d, text);
    if (try storedSeed(d)) |current| {
        if (!std.mem.eql(u8, &current, &in.seed) and !approved) {
            return ask(d, .import, payload, "Replace your Beehive key with the one being imported? Unless you backed it up, your current key is lost, and with it every hive it owns.");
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

/// Fields of printable ASCII separated by single spaces, the first a kind.
fn validLine(line: []const u8) bool {
    if (line.len == 0 or line.len > max_line) return false;
    var fields = std.mem.splitScalar(u8, line, ' ');
    if (!validName(fields.next().?)) return false;
    while (fields.next()) |f| if (!validItem(f)) return false;
    return true;
}

fn lowerHex(s: []const u8) bool {
    for (s) |ch| if (!std.ascii.isDigit(ch) and !(ch >= 'a' and ch <= 'f')) return false;
    return true;
}

// ---- tests ------------------------------------------------------------------------
// (Test-only imports: nothing above uses Beehive's other files.)

const t = freenet.testing;
const testing = std.testing;
const records = @import("records.zig");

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
    const params = try records.hiveParams(a, me, "beehive");
    const params_hex = try std.fmt.allocPrint(a, "{x}", .{params});

    const bodies = [_]records.Body{
        .{ .ref = .{ .name = "refs/heads/main", .signer = me, .seq = 1, .target = "563842c21154856dbef8b0b1f08f5c4dbc168695" } },
        .{ .comb = .{ .signer = me, .n = 1, .id = @splat(9) } },
    };
    var delta: std.ArrayList(u8) = .empty;
    for (bodies) |body| {
        const unsigned = try records.formatBody(a, body);
        const line = try req(try std.fmt.allocPrint(a, "sign\nhive\n{s}\n{s}", .{ params_hex, unsigned }));
        const rec = try records.parseLine(a, line);
        try testing.expect(try records.verify(a, params, rec, me));
        try delta.print(a, "{s}\n", .{line});
    }
    const hive = @import("hive.zig");
    const res = try t.update(hive, params, "", &.{.{ .delta = delta.items }});
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(hive, params, res.ok.new_state, .{})).ok);
}

test "signatures are bound to the contract type and params" {
    t.reset();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const me = try myKey();
    const params = try records.hiveParams(a, me, "beehive");
    const line = try req(try std.fmt.allocPrint(a, "sign\nbuzz\n{x}\npost hello", .{params}));
    var sig: [64]u8 = undefined;
    _ = try std.fmt.hexToBytes(&sig, line[line.len - 128 ..]);
    const pk = try Ed25519.PublicKey.fromBytes(me);
    const s = Ed25519.Signature.fromBytes(sig);
    try s.verify(try std.fmt.allocPrint(a, "beehive-v1 buzz {x}\npost hello", .{params}), pk);
    try testing.expectError(error.SignatureVerificationFailed, s.verify(try std.fmt.allocPrint(a, "beehive-v1 hive {x}\npost hello", .{params}), pk));
}

test "refuses malformed requests" {
    t.reset();
    _ = try myKey();
    const p = records.repeat("11", 33);
    const cases = [_]struct { payload: []const u8, err: []const u8 }{
        .{ .payload = "sign\nhive\n" ++ p ++ "\nComb x", .err = "sign: a line is fields of printable ASCII separated by single spaces, the first a kind" },
        .{ .payload = "sign\nhive\n" ++ p ++ "\ncomb  x", .err = "sign: a line is fields of printable ASCII separated by single spaces, the first a kind" },
        .{ .payload = "sign\nhive\n" ++ p ++ "\ncomb x\nref y", .err = "sign: one line at a time" },
        .{ .payload = "sign\nHive\n" ++ p ++ "\ncomb x", .err = "sign: bad contract type" },
        .{ .payload = "sign\nhive\nzz\ncomb x", .err = "sign: params are lowercase hex" },
        .{ .payload = "sign\nhive\n" ++ p, .err = "sign: expected a type, params and a line" },
        .{ .payload = "steal the key", .err = "unknown request" },
        .{ .payload = "list Secrets", .err = "list names are [a-z][a-z0-9-]{0,31}" },
        .{ .payload = "add hives a b", .err = "one item at a time" },
        .{ .payload = "import\nhello", .err = "import: not a Beehive key export" },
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
    const p = try std.fmt.allocPrint(a, "{x}", .{try records.hiveParams(a, me, "beehive")});
    const meta = try std.fmt.allocPrint(a, "sign\nhive\n{s}\nmeta 2 - - -", .{p});
    const delete = try std.fmt.allocPrint(a, "sign\nhive\n{s}\nref refs/heads/old {x} 3 {s}", .{ p, &me, records.repeat("0", 40) });
    const push = try std.fmt.allocPrint(a, "sign\nhive\n{s}\nref refs/heads/main {x} 3 {s}", .{ p, &me, records.repeat("a", 40) });

    // approved: signed
    var q = try prompted(meta);
    try testing.expectEqualStrings("Change the settings of the hive “beehive” (its keepers, description and default branch)?", q.message);
    try testing.expectEqualStrings("Cancel", q.responses[0]); // the safe choice first
    const signed = (try t.respond(@This(), q.request_id, "Sign", opts)).ok;
    try testing.expectEqual(@as(usize, 1), signed.len);
    try testing.expect(std.mem.startsWith(u8, signed[0], "meta 2 - - - "));

    // refused, timed out, the wrong id, a repeated answer: nothing signed
    q = try prompted(delete);
    try testing.expectEqualStrings("Delete refs/heads/old in the hive “beehive”?", q.message);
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

    // an ordinary push signs at once
    try testing.expect(std.mem.startsWith(u8, try req(push), "ref refs/heads/main "));
    try testing.expectEqual(@as(usize, 0), t.prompts().len);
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
