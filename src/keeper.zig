//! The keeper: the user's Beehive identity, on their own node.
//!
//! Holds an Ed25519 key (made on first use, kept in secrets) and signs hive
//! records with it, and keeps the user's lists (their hives, the hives they
//! tend, honey). Answers only Beehive's own page (`d.requireApp()`).
//!
//! It signs typed records only. The page sends the unsigned record; the
//! keeper parses and checks it (records.parseBody), checks that it is the
//! record's signer (or, for meta, the hive's owner), and signs the canonical
//! message for that record. It never signs bytes it can't read as a record.
//!
//! Messages (text; the first line is the command):
//!
//!     whoami                          -> public key, 64 hex
//!     sign\n<params hex>\n<unsigned>  -> the signed record line
//!     list <name>                     -> items, one per line
//!     add <name> <item>               -> "ok"
//!     remove <name> <item>            -> "ok"
//!
//! List names: hives, tended, honey. Items are hive params in hex.
//!
//! Keep this file's code stable: a rebuilt keeper is a new delegate with
//! empty secrets, which means a new identity. Releases must carry the key
//! over (DESIGN.md, "Identity").

const std = @import("std");
const freenet = @import("freenet");
const records = @import("records.zig");

const Ed25519 = std.crypto.sign.Ed25519;

comptime {
    freenet.exportDelegate(@This());
}

const seed_secret = "seed";
const list_names = [_][]const u8{ "hives", "tended", "honey" };
const max_list = 1000;

pub fn handle(d: *freenet.Delegate, msg: freenet.Inbound) !void {
    const app = switch (msg) {
        .application => |a| a,
        else => return,
    };
    try d.requireApp();

    const payload = app.payload;
    const first_end = std.mem.indexOfScalar(u8, payload, '\n') orelse payload.len;
    var words = std.mem.splitScalar(u8, payload[0..first_end], ' ');
    const command = words.next().?;

    if (std.mem.eql(u8, command, "whoami")) {
        const kp = try keyPair(d);
        return d.replyFmt("{x}", .{&kp.public_key.toBytes()}); // reply() keeps the slice: no stack buffers
    }
    if (std.mem.eql(u8, command, "sign")) {
        if (first_end == payload.len) return d.fail("sign: expected params and a record");
        return sign(d, payload[first_end + 1 ..]);
    }
    if (std.mem.eql(u8, command, "list") or std.mem.eql(u8, command, "add") or std.mem.eql(u8, command, "remove")) {
        const name = words.next() orelse return d.fail("which list?");
        if (!knownList(name)) return d.fail("unknown list");
        if (std.mem.eql(u8, command, "list")) {
            const items = try d.secrets().get(listKey(name)) orelse "";
            return d.reply(items);
        }
        const item = words.next() orelse return d.fail("which item?");
        if (words.next() != null) return d.fail("one item at a time");
        if (!validItem(item)) return d.fail("items are hive params in hex");
        try changeList(d, name, item, std.mem.eql(u8, command, "add"));
        return d.reply("ok");
    }
    return d.fail("unknown request");
}

/// The key pair, made on first use.
fn keyPair(d: *freenet.Delegate) !Ed25519.KeyPair {
    const s = d.secrets();
    const seed: [32]u8 = if (try s.get(seed_secret)) |stored| blk: {
        if (stored.len != 32) return d.fail("the stored key is damaged");
        break :blk stored[0..32].*;
    } else blk: {
        var fresh: [32]u8 = undefined;
        try freenet.random.bytes(&fresh);
        try s.set(seed_secret, &fresh);
        break :blk fresh;
    };
    return Ed25519.KeyPair.generateDeterministic(seed) catch d.fail("the stored key is damaged");
}

/// "<params hex>\n<unsigned record>"
fn sign(d: *freenet.Delegate, rest: []const u8) !void {
    const nl = std.mem.indexOfScalar(u8, rest, '\n') orelse return d.fail("sign: expected params and a record");
    const params_hex = rest[0..nl];
    const unsigned = rest[nl + 1 ..];
    if (params_hex.len % 2 != 0 or params_hex.len > 2 * (32 + records.max_name)) return d.fail("bad params");
    const params = try d.allocator.alloc(u8, params_hex.len / 2);
    _ = std.fmt.hexToBytes(params, params_hex) catch return d.fail("bad params");
    const owner = records.checkParams(params) catch return d.fail("bad params");

    const body = records.parseBody(d.allocator, unsigned) catch |err| switch (err) {
        error.OutOfMemory => return err,
        error.InvalidRecord => return d.fail("not a valid record"),
    };
    const kp = try keyPair(d);
    const me = kp.public_key.toBytes();
    const required: records.Key = switch (body) {
        .meta => owner,
        .ref => |r| r.signer,
        .comb => |c| c.signer,
    };
    if (!std.mem.eql(u8, &required, &me)) {
        return d.fail(if (body == .meta) "only the hive's owner signs its settings" else "the record names another signer");
    }
    try d.reply(try records.sign(d.allocator, kp, params, body));
}

fn knownList(name: []const u8) bool {
    for (list_names) |n| if (std.mem.eql(u8, n, name)) return true;
    return false;
}

fn listKey(name: []const u8) []const u8 {
    // Only the names above get here, so a comptime switch would also do.
    inline for (list_names) |n| if (std.mem.eql(u8, n, name)) return "list:" ++ n;
    unreachable;
}

fn validItem(item: []const u8) bool {
    if (item.len < 66 or item.len > 2 * (32 + records.max_name) or item.len % 2 != 0) return false;
    for (item) |ch| if (!std.ascii.isDigit(ch) and !(ch >= 'a' and ch <= 'f')) return false;
    return true;
}

/// Lists are sorted, unique, newline-terminated lines.
fn changeList(d: *freenet.Delegate, name: []const u8, item: []const u8, add: bool) !void {
    const s = d.secrets();
    const current = try s.get(listKey(name)) orelse "";
    var items: std.ArrayList([]const u8) = .empty;
    var it = std.mem.splitScalar(u8, current, '\n');
    while (it.next()) |line| if (line.len > 0 and !std.mem.eql(u8, line, item)) try items.append(d.allocator, line);
    if (add) {
        if (items.items.len >= max_list) return d.fail("the list is full");
        try items.append(d.allocator, item);
    }
    std.mem.sort([]const u8, items.items, {}, struct {
        fn lt(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.lt);
    var out: std.Io.Writer.Allocating = .init(d.allocator);
    for (items.items) |line| try out.writer.print("{s}\n", .{line});
    try s.set(listKey(name), out.written());
}

// ---- tests ------------------------------------------------------------------------

const t = freenet.testing;
const testing = std.testing;

/// The test harness's default origin is the web app 7×32; a real build sets
/// the parameters to the app's id.
const app_id: [32]u8 = @splat(7);
const opts: t.SendOptions = .{ .parameters = &app_id };

fn ask(payload: []const u8) ![]const u8 {
    return (try t.ask(@This(), payload, opts))[0];
}

fn askErr(payload: []const u8) ![]const u8 {
    return (try t.send(@This(), .{ .application = .{ .payload = payload } }, opts)).err;
}

fn myKey() !records.Key {
    var k: records.Key = undefined;
    _ = try std.fmt.hexToBytes(&k, try ask("whoami"));
    return k;
}

test "the key is made once and kept" {
    t.reset();
    const first = try ask("whoami");
    try testing.expectEqual(@as(usize, 64), first.len);
    try testing.expectEqualStrings(first, try ask("whoami"));
    try testing.expectEqual(@as(usize, 32), t.secret("seed").?.len);
}

test "signs its own records, which the hive accepts" {
    t.reset();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const me = try myKey();
    const params = try records.hiveParams(a, me, "beehive");
    const params_hex = try std.fmt.allocPrint(a, "{x}", .{params});

    const bodies = [_]records.Body{
        .{ .meta = .{ .version = 1 } },
        .{ .ref = .{ .name = "refs/heads/main", .signer = me, .seq = 1, .target = "563842c21154856dbef8b0b1f08f5c4dbc168695" } },
        .{ .comb = .{ .signer = me, .n = 1, .id = @splat(9) } },
    };
    var delta: std.ArrayList(u8) = .empty;
    for (bodies) |body| {
        const unsigned = try records.formatBody(a, body);
        const line = try ask(try std.fmt.allocPrint(a, "sign\n{s}\n{s}", .{ params_hex, unsigned }));
        const rec = try records.parseLine(a, line);
        try testing.expect(try records.verify(a, params, rec, me));
        try delta.print(a, "{s}\n", .{line});
    }
    // the hive contract takes them
    const hive = @import("hive.zig");
    const res = try t.update(hive, params, "", &.{.{ .delta = delta.items }});
    const state = res.ok.new_state;
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(hive, params, state, .{})).ok);
}

test "refuses what isn't its to sign" {
    t.reset();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const me = try myKey();
    const someone: records.Key = @splat(5);
    const theirs = try std.fmt.allocPrint(a, "{x}", .{try records.hiveParams(a, someone, "theirs")});
    const mine = try std.fmt.allocPrint(a, "{x}", .{try records.hiveParams(a, me, "mine")});

    const cases = [_]struct { payload: []const u8, err: []const u8 }{
        .{ .payload = try std.fmt.allocPrint(a, "sign\n{s}\nmeta 1 - - -", .{theirs}), .err = "only the hive's owner signs its settings" },
        .{ .payload = try std.fmt.allocPrint(a, "sign\n{s}\nref refs/heads/main {x} 1 {s}", .{ mine, &someone, "563842c21154856dbef8b0b1f08f5c4dbc168695" }), .err = "the record names another signer" },
        .{ .payload = try std.fmt.allocPrint(a, "sign\n{s}\nmeta 1 - - - extra", .{mine}), .err = "not a valid record" },
        .{ .payload = try std.fmt.allocPrint(a, "sign\n{s}\nhello world", .{mine}), .err = "not a valid record" },
        .{ .payload = "sign\nzz\nmeta 1 - - -", .err = "bad params" },
        .{ .payload = "sign", .err = "sign: expected params and a record" },
        .{ .payload = "steal the key", .err = "unknown request" },
    };
    for (cases) |case| try testing.expectEqualStrings(case.err, try askErr(case.payload));
}

test "other sites are refused" {
    t.reset();
    const r = try t.send(@This(), .{ .application = .{ .payload = "whoami" } }, .{ .parameters = &app_id, .origin = .{ .web_app = @splat(8) } });
    try testing.expectEqualStrings("this delegate only answers its own web app", r.err);
    try testing.expect(t.secret("seed") == null); // no key made for them
}

test "lists" {
    t.reset();
    const h1 = records.repeat("11", 33);
    const h2 = records.repeat("22", 40);
    try testing.expectEqualStrings("", try ask("list hives"));
    try testing.expectEqualStrings("ok", try ask("add hives " ++ h2));
    try testing.expectEqualStrings("ok", try ask("add hives " ++ h1));
    try testing.expectEqualStrings("ok", try ask("add hives " ++ h1)); // once only
    try testing.expectEqualStrings(h1 ++ "\n" ++ h2 ++ "\n", try ask("list hives"));
    try testing.expectEqualStrings("ok", try ask("remove hives " ++ h1));
    try testing.expectEqualStrings(h2 ++ "\n", try ask("list hives"));
    try testing.expectEqualStrings("", try ask("list honey")); // separate lists
    try testing.expectEqualStrings("unknown list", try askErr("list secrets"));
    try testing.expectEqualStrings("items are hive params in hex", try askErr("add hives xyz"));
}
