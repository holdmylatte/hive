//! `zig build mcp-check -- <dir>` (HV-78): reads the issue fixtures in
//! <dir>/fixtures.json as `git hive mcp` does (src/views.zig) and writes what
//! it read to <dir>/zig.json. tests/mcp_threads_test.js wrote the fixtures and
//! what the page's own functions read from them; run again, it checks that
//! zig.json says the same (tests/run-jsc.sh, `zig build test-web`).
//!
//! fixtures.json: {"cases": [{"name", "owner" (hex), "keepers" (hex), "about"
//! (base64, "" for none), "buzz" (a state, or null), "index" (states, part
//! 0 on), "threads" ([[thread id, [states]]], the parts read, in order),
//! "missing" (thread ids)}]}. zig.json: {"<name>": [thread...]}, each thread
//! as the test writes the page's.

const std = @import("std");
const views = @import("views.zig");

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
    try s.write(t.text.title);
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
        try s.endObject();
    }
    try s.endArray();
    try s.endObject();
}
