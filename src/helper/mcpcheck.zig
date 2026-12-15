//! `zig build mcp-check -- <dir>` (HV-78): reads the issue fixtures in
//! <dir>/fixtures.json as `git hive mcp` does (src/shared/views.zig) and writes what
//! it read to <dir>/zig.json. tests/mcp_threads_test.js wrote the fixtures and
//! what the page's own functions read from them; run again, it checks that
//! zig.json says the same (tests/run-jsc.sh, `zig build test-web`).
//!
//! fixtures.json: {"cases": [{"name", "owner" (hex), "keepers" (hex), "about"
//! (base64, "" for none), "buzz" (a state, or null), "index" (states, part
//! 0 on), "threads" ([[thread id, [states]]], the parts read, in order),
//! "missing" (thread ids)}]}. zig.json: {"<name>": [thread...]}, each thread
//! as the test writes the page's.
//!
//! HV-78 step 2: <dir>/posts.json, if there, has posting cases (inputs: a
//! post's text, its buzz params, author, time, kind, thread, part, an index
//! title and tags, a thread and an index part as they are); zig-posts.json
//! gets what src/helper/posting.zig makes of them, as the test writes the page's.

const std = @import("std");
const views = @import("views");
const posting = @import("posting.zig");
const buzz = @import("buzz");
const thread_c = @import("thread");
const index_c = @import("index");
const L = @import("buzzlines");

pub fn main(init: std.process.Init) !void {
    const gpa = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(gpa);
    if (args.len != 2) {
        std.debug.print("usage: mcp-check <fixture dir>\n", .{});
        std.process.exit(2);
    }
    const dir = args[1];
    const cwd = std.Io.Dir.cwd();
    const text = try cwd.readFileAlloc(io, try std.fmt.allocPrint(gpa, "{s}/fixtures.json", .{dir}), gpa, .limited(256 << 20));
    const root = try std.json.parseFromSliceLeaky(std.json.Value, gpa, text, .{});

    var out: std.Io.Writer.Allocating = .init(gpa);
    var s: std.json.Stringify = .{ .writer = &out.writer };
    try s.beginObject();
    for (root.object.get("cases").?.array.items) |c| {
        const o = c.object;
        try s.objectField(o.get("name").?.string);
        const about = try views.decodeAbout(gpa, o.get("about").?.string);
        var keepers: std.ArrayList(views.Key) = .empty;
        for (o.get("keepers").?.array.items) |k| try keepers.append(gpa, try key(k.string));
        var h: views.Issues = .{ .ctx = .{ .owner = try key(o.get("owner").?.string), .keepers = keepers.items, .labels = about.labelsOf() } };
        if (o.get("buzz").? == .string) h.buzz = try views.readBuzz(gpa, o.get("buzz").?.string);
        var index: std.ArrayList(views.IndexPart) = .empty;
        for (o.get("index").?.array.items, 0..) |p, i| try index.append(gpa, try views.readIndexPart(gpa, p.string, @intCast(i)));
        h.index = index.items;
        var tps: std.ArrayList(views.ThreadParts) = .empty;
        for (o.get("threads").?.array.items) |t| {
            var parts: std.ArrayList(views.PostPart) = .empty;
            for (t.array.items[1].array.items) |p| try parts.append(gpa, try views.readThreadPart(gpa, p.string));
            try tps.append(gpa, .{ .id = try key(t.array.items[0].string), .parts = parts.items });
        }
        h.thread_parts = tps.items;
        var missing: std.ArrayList(views.Id) = .empty;
        for (o.get("missing").?.array.items) |m| try missing.append(gpa, try key(m.string));
        h.missing = missing.items;
        try s.beginArray();
        for (try views.list(gpa, h)) |t| try writeThread(&s, t);
        try s.endArray();
    }
    try s.endObject();
    try cwd.writeFile(io, .{ .sub_path = try std.fmt.allocPrint(gpa, "{s}/zig.json", .{dir}), .data = out.written() });

    const posts_text = cwd.readFileAlloc(io, try std.fmt.allocPrint(gpa, "{s}/posts.json", .{dir}), gpa, .limited(256 << 20)) catch |err| switch (err) {
        error.FileNotFound => return,
        else => |e| return e,
    };
    const posts_root = try std.json.parseFromSliceLeaky(std.json.Value, gpa, posts_text, .{});
    var pout: std.Io.Writer.Allocating = .init(gpa);
    var ps: std.json.Stringify = .{ .writer = &pout.writer };
    try ps.beginObject();
    for (posts_root.object.get("cases").?.array.items) |c| {
        try ps.objectField(c.object.get("name").?.string);
        try postCase(gpa, &ps, c.object);
    }
    try ps.endObject();
    try cwd.writeFile(io, .{ .sub_path = try std.fmt.allocPrint(gpa, "{s}/zig-posts.json", .{dir}), .data = pout.written() });
}

const sig: [128]u8 = @splat('7');

fn str(v: ?std.json.Value) ?[]const u8 {
    const x = v orelse return null;
    return if (x == .string) x.string else null;
}

fn textOf(gpa: std.mem.Allocator, v: std.json.Value) !?posting.Text {
    if (v != .object) return null;
    const o = v.object;
    var t: posting.Text = .{ .title = str(o.get("title")), .body = str(o.get("body")), .into = str(o.get("into")) };
    if (o.get("from")) |f| if (f.object.get("combs")) |cs| {
        var combs: std.ArrayList([]const u8) = .empty;
        for (cs.array.items) |x| try combs.append(gpa, x.string);
        t.pushed = .{ .combs = combs.items, .tip = str(f.object.get("tip")).?, .topic = str(f.object.get("topic")) orelse "" };
    } else {
        t.from = .{ .owner = str(f.object.get("owner")).?, .name = str(f.object.get("name")).?, .ref = str(f.object.get("ref")).?, .target = str(f.object.get("target")).? };
    };
    if (o.get("labels")) |ls| {
        var ids: std.ArrayList(u16) = .empty;
        for (ls.array.items) |x| try ids.append(gpa, @intCast(x.integer));
        t.labels = ids.items;
    }
    if (o.get("decision")) |d| t.decision = (try views.decisionFrom(gpa, d.object)).?; // HV-192
    return t;
}

fn postCase(gpa: std.mem.Allocator, s: *std.json.Stringify, c: std.json.ObjectMap) !void {
    const bp = try gpa.alloc(u8, str(c.get("params")).?.len / 2);
    _ = try std.fmt.hexToBytes(bp, str(c.get("params")).?);
    const author = try key(str(c.get("author")).?);
    const time: u64 = @intCast(c.get("time").?.integer);
    const kind_name = str(c.get("type")).?;
    const thread: ?[32]u8 = if (str(c.get("thread"))) |t| try key(t) else null;
    const target: ?[32]u8 = if (str(c.get("target"))) |t| try key(t) else null;
    const part: u16 = @intCast(c.get("part").?.integer);
    try s.beginObject();
    var field: []const u8 = "";
    if (try textOf(gpa, c.get("text").?)) |t| {
        field = posting.encodeText(gpa, t) catch |err| switch (err) {
            error.TooLong => {
                try s.objectField("text");
                try s.write(null);
                try s.objectField("error");
                try s.write((try posting.tooLong(gpa, (try posting.textJson(gpa, t)).len)).?);
                try s.endObject();
                return;
            },
            else => |e| return e,
        };
        try s.objectField("text");
        try s.write(field);
    }
    const b = try posting.buzzPost(gpa, bp, .{ .author = author, .time = time, .kind = std.meta.stringToEnum(buzz.Kind, kind_name).?, .thread = thread, .target = target, .text = field });
    try s.objectField("buzz");
    try s.write(b.unsigned);
    const kind = std.meta.stringToEnum(L.Kind, kind_name).?;
    var tags: std.ArrayList(u16) = .empty;
    for (c.get("tags").?.array.items) |x| try tags.append(gpa, @intCast(x.integer));
    const owner: [32]u8 = @splat(0x0a); // the fixtures' OWNER
    if (thread == null) {
        const o = try posting.openingPost(gpa, bp, .{ .author = author, .time = time, .kind = kind, .text = field });
        try s.objectField("opening");
        try s.write(o.unsigned);
        try s.objectField("opening_id");
        try s.write(&hexOf(o.id));
        const ip = try index_c.indexParams(gpa, bp, part);
        const open = try posting.indexOpen(gpa, ip, .{ .author = author, .time = time, .kind = std.meta.stringToEnum(index_c.Kind, kind_name).?, .thread = o.id, .tags = try posting.tagsFor(gpa, tags.items), .title = try posting.encodeTitle(gpa, str(c.get("title")).?) });
        try s.objectField("open");
        try s.write(open);
        const head = try posting.indexHead(gpa, .{ .signer = author, .thread = o.id, .seq = @intCast(c.get("seq").?.integer), .status = std.meta.stringToEnum(index_c.Status, str(c.get("status")).?).?, .tags = try posting.tagsFor(gpa, tags.items) });
        try s.objectField("head");
        try s.write(head);
        if (str(c.get("index_state"))) |st| {
            var lines: std.ArrayList([]const u8) = .empty;
            try lines.appendSlice(gpa, try posting.stateLines(gpa, st));
            try lines.append(gpa, try std.fmt.allocPrint(gpa, "{s} {s}", .{ open, &sig }));
            try lines.append(gpa, try std.fmt.allocPrint(gpa, "{s} {s}", .{ head, &sig }));
            try s.objectField("index_put");
            try s.write(try posting.canonicalIndex(gpa, owner, lines.items));
        }
    } else {
        const tp = try thread_c.threadParams(gpa, bp, thread.?, @intCast(part));
        const p = try posting.threadPost(gpa, tp, .{ .author = author, .time = time, .kind = kind, .thread = thread, .target = target, .text = field });
        try s.objectField("thread_post");
        try s.write(p.unsigned);
        if (str(c.get("thread_state"))) |st| {
            var lines: std.ArrayList([]const u8) = .empty;
            try lines.appendSlice(gpa, try posting.stateLines(gpa, st));
            try lines.append(gpa, try std.fmt.allocPrint(gpa, "{s} {s}", .{ p.unsigned, &sig }));
            try s.objectField("thread_put");
            try s.write(try posting.canonicalThread(gpa, owner, lines.items));
        }
    }
    try s.endObject();
}

fn key(hex: []const u8) ![32]u8 {
    var k: [32]u8 = undefined;
    if (hex.len != 64) return error.BadKey;
    _ = try std.fmt.hexToBytes(&k, hex);
    return k;
}

fn hexOf(k: [32]u8) [64]u8 {
    return std.fmt.bytesToHex(k, .lower);
}

fn writeThread(s: *std.json.Stringify, t: views.Thread) !void {
    try s.beginObject();
    try s.objectField("id");
    try s.write(&hexOf(t.id));
    try s.objectField("kind");
    try s.write(@tagName(t.kind));
    try s.objectField("author");
    try s.write(&hexOf(t.author));
    try s.objectField("time");
    try s.write(t.time);
    try s.objectField("title");
    try s.write(views.shownTitle(t));
    try s.objectField("body");
    try s.write(t.text.body);
    try s.objectField("edited");
    try s.write(t.edited);
    try s.objectField("status");
    try s.write(@tagName(t.status));
    try s.objectField("statusBy");
    if (t.status_by) |k| try s.write(&hexOf(k)) else try s.write(null);
    try s.objectField("labels");
    try s.write(t.labels);
    try s.objectField("comments");
    try s.write(t.posts.len);
    try s.objectField("old");
    try s.write(t.old);
    try s.objectField("indexOnly");
    try s.write(t.index_only);
    try s.objectField("missing");
    try s.write(t.missing);
    try s.objectField("claimed");
    try s.write(t.claimed);
    try s.objectField("draft");
    try s.write(t.draft);
    try s.objectField("retitledBy"); // HV-180
    if (t.retitled_by) |k| try s.write(&hexOf(k)) else try s.write(null);
    // HV-92 revisions (HV-110 reads them for `git hive pr --rev`)
    try s.objectField("revisions");
    try s.beginArray();
    for (t.revisions) |r| {
        try s.beginObject();
        try s.objectField("n");
        try s.write(r.n);
        try s.objectField("tip");
        try s.write(r.tip);
        try s.objectField("author");
        try s.write(&hexOf(r.author));
        try s.objectField("combs");
        if (r.pushed) |p| try s.write(p.combs) else try s.write(null);
        try s.endObject();
    }
    try s.endArray();
    // HV-123 CI approvals (hive-runner reads them, HV-124)
    try s.objectField("approvals");
    try s.beginArray();
    for (t.approvals) |ap| {
        try s.beginObject();
        try s.objectField("commit");
        try s.write(ap.commit);
        try s.objectField("author");
        try s.write(&hexOf(ap.author));
        try s.objectField("time");
        try s.write(ap.time);
        try s.objectField("id");
        try s.write(&hexOf(ap.id));
        try s.endObject();
    }
    try s.endArray();
    try s.objectField("from");
    if (t.text.from) |f| {
        try s.beginObject();
        try s.objectField("owner");
        try s.write(f.owner);
        try s.objectField("name");
        try s.write(f.name);
        try s.objectField("ref");
        try s.write(f.ref);
        try s.objectField("target");
        try s.write(f.target);
        try s.endObject();
    } else if (t.text.pushed) |p| {
        try s.beginObject();
        try s.objectField("combs");
        try s.write(p.combs);
        try s.objectField("tip");
        try s.write(p.tip);
        try s.objectField("topic");
        try s.write(p.topic);
        try s.endObject();
    } else try s.write(null);
    try s.objectField("into");
    try s.write(t.text.into);
    try s.objectField("posts");
    try s.beginArray();
    for (t.posts) |p| {
        try s.beginObject();
        try s.objectField("id");
        try s.write(&hexOf(p.id));
        try s.objectField("author");
        try s.write(&hexOf(p.author));
        try s.objectField("time");
        try s.write(p.time);
        try s.objectField("body");
        try s.write(p.text.body);
        try s.objectField("edited");
        try s.write(p.edited);
        try s.objectField("imported");
        try writeImported(s, p.text.imported);
        try s.endObject();
    }
    try s.endArray();
    try s.objectField("events");
    try s.beginArray();
    for (t.events) |e| {
        try s.beginObject();
        try s.objectField("id");
        try s.write(&hexOf(e.id));
        try s.objectField("type");
        try s.write(@tagName(e.kind));
        try s.objectField("author");
        try s.write(&hexOf(e.author));
        try s.objectField("time");
        try s.write(e.time);
        try s.objectField("body");
        try s.write(e.body);
        try s.objectField("commit");
        try s.write(e.commit);
        try s.objectField("added");
        try s.write(e.added);
        try s.objectField("removed");
        try s.write(e.removed);
        try s.objectField("imported");
        try writeImported(s, e.imported);
        try s.objectField("choice"); // HV-192
        try writeChoice(s, e.choice);
        try s.objectField("replaced");
        try s.write(e.replaced);
        try s.endObject();
    }
    try s.endArray();
    try s.objectField("imported");
    try writeImported(s, t.text.imported);
    try s.objectField("decision"); // HV-192
    if (t.decision) |d| {
        try s.beginObject();
        try s.objectField("options");
        try s.write(d.asked.options);
        try s.objectField("recommended");
        try s.write(d.asked.recommended);
        try s.objectField("impact");
        try s.write(@tagName(d.asked.impact));
        try s.objectField("accepted");
        try s.write(d.accepted);
        try s.objectField("acceptedBy");
        if (d.accepted_by) |k| try s.write(&hexOf(k)) else try s.write(null);
        try s.objectField("answer");
        if (d.answer) |a| {
            try s.beginObject();
            try s.objectField("choice");
            try writeChoice(s, a.choice);
            try s.objectField("author");
            try s.write(&hexOf(a.author));
            try s.objectField("time");
            try s.write(a.time);
            try s.objectField("id");
            try s.write(&hexOf(a.id));
            try s.objectField("body");
            try s.write(a.body);
            try s.endObject();
        } else try s.write(null);
        try s.endObject();
    } else try s.write(null);
    try s.endObject();
}

/// HV-192: an answer as the page keeps it: the option's index, or "other".
fn writeChoice(s: *std.json.Stringify, x: ?views.Choice) !void {
    const c = x orelse return s.write(null);
    switch (c) {
        .option => |i| try s.write(i),
        .other => try s.write("other"),
    }
}

/// HV-101: as the test's importedView writes the page's.
fn writeImported(s: *std.json.Stringify, x: ?views.Imported) !void {
    const im = x orelse return s.write(null);
    try s.beginObject();
    try s.objectField("from");
    try s.write(im.from);
    try s.objectField("url");
    try s.write(im.url);
    try s.objectField("login");
    try s.write(im.login);
    try s.objectField("number");
    try s.write(im.number);
    try s.objectField("time");
    try s.write(im.time);
    try s.objectField("pull");
    if (im.pull) |p| {
        try s.beginObject();
        try s.objectField("state");
        try s.write(p.state);
        try s.objectField("base");
        try s.write(p.base);
        try s.objectField("head");
        try s.write(p.head);
        try s.objectField("commit");
        try s.write(p.commit);
        try s.endObject();
    } else try s.write(null);
    try s.endObject();
}
