//! The buzz-index contract: a list of a hive's threads past the buzz's
//! limit, 448 per part, with each thread's status and tags (HV-73;
//! DESIGN.md, "Issues past the buzz's limit"). The threads themselves are
//! buzz-thread contracts (src/contracts/thread.zig).
//!
//! Parameters: buzz params (hive params ‖ difficulty ‖ series, buzz.zig) ‖
//! part (2 bytes, big-endian). Cutting the last 2 bytes off gives the buzz
//! params, so the owner, the instance and its difficulty.
//!
//! State: "hive-buzz-index-v1\n" followed by record lines, each ending in
//! '\n', sorted bytewise, after `normalize`:
//!
//!     open <author> <time> <kind> <thread> <nonce> <tags> <title> <sig>
//!     head <signer> <thread> <seq> <status> <tags> <sig>
//!     title <signer> <thread> <seq> <title> <sig>
//!     link <signer> <time> <from> <thread> <to> <rel> <nonce> <sig>
//!     hide <signer> <reason> <ids> <sig>
//!     mods <version> <mods> <banned> <sig>
//!     <kind> <signer> <fields…> <sig>
//!
//! open    by a thread's author when opening it: `kind` issue or pollen,
//!         `thread` its opening post's id in its buzz-thread (64 hex),
//!         `nonce` the proof of work, `tags` HV-72's tag ids (1 to 9999,
//!         ascending, comma-separated, at most 24) or "-", `title` base64
//!         (standard) of UTF-8, 1 to 256 bytes. The contract can't check
//!         that the thread exists; the page shows an open only with its
//!         thread's opening post by the same author.
//! head    a thread's status (open, closed, merged) and tags, with a `seq`
//!         (1 to 2^53 − 1): by the author of the thread's open in this part,
//!         the owner or a mod. Kept: one per thread. An owner's or mod's head
//!         beats any author's, whatever its seq (a thread a maintainer
//!         closed stays closed for its author); among the owner's
//!         and mods' heads, or among the author's, the highest seq (ties: the
//!         smaller line). So an author can't outbid a moderator with a huge
//!         seq, and a moderator's head is never dropped for an author's. A
//!         thread with no open in this part (an old buzz thread whose buzz is
//!         full) has an orphan head, by the owner or a mod only.
//! title   HV-160: a thread's title as edited (an issue's opening post
//!         retitled), for lists that read only the index: `title` base64 as an
//!         open's, `seq` 1 to 2^53 − 1. By the author of the thread's open in
//!         this part, the owner or a mod, as heads are: one per thread, an
//!         owner's or mod's beats any author's, then the highest seq (ties: the
//!         smaller line). Only for a thread with an open in this part (an old
//!         buzz thread's edits are in the buzz). Readers take a thread's title
//!         from it when there is one, else from the earliest open.
//! link    HV-167: thread `thread` of repository `from` mentions this
//!         repository's thread `to` (64 hex each; `from` is `-` for this
//!         repository, else `<owner hex>/<name>`), written by whoever posted
//!         the mention, so a thread's Related list needs only the index.
//!         `rel` is `-` (a mention) or a later relation word ([a-z], 1 to 16
//!         letters, kept as written); `time` the signer's claim; `nonce` the
//!         proof of work, as an open's. A thread doesn't link to itself, and
//!         `from` never names this repository (HV-174: refused; it's `-`). By
//!         anyone not banned; the contract can't check that `thread` mentions
//!         `to` (readers show a same-repository link only for a thread they
//!         know). Each signer's link is their own (HV-174): the same link by
//!         two keys is two records, which readers show once.
//! hide    by the owner or a mod: ids of opens, heads, titles, links and other
//!         records (BLAKE3 of their unsigned part), dropped for good; a hidden
//!         open's thread keeps only an owner's or mod's head, as an orphan.
//!         HV-174: an id that is a key drops every link that key signed in
//!         this part (one hide of 64 ids covers 64 flooding keys).
//! mods    the buzz's own record, signed by the owner for the buzz params
//!         ("hive-v1 buzz <buzz params hex>\n…"), as in buzz-thread.
//! other   HV-160: any other kind ([a-z], 1 to 16 letters) with a signer and
//!         fields of printable ASCII, the unsigned part at most 1 KiB: kept
//!         when the owner or a mod signed it, at most 16 (HV-174), the owner's
//!         first, then by line. Readers skip kinds they don't know (and must
//!         skip, not refuse, a malformed line of a kind they come to know), so
//!         a later kind the owner and mods write needs no new code here; a
//!         later kind anyone may write still needs a new contract.
//!
//! Records are signed for "hive-v1 buzz-index <params hex>\n" followed by
//! the unsigned part; an open's or a link's work hash is BLAKE3 of that message.
//!
//! normalize keeps, and never refuses for being over a cap (HV-73 step 3b:
//! past one it keeps a fixed choice, so peers holding the same records hold
//! the same state):
//!
//! 1. mods: the owner's record with the highest version (ties: smallest line).
//! 2. hides signed by the owner or a mod; one per distinct unsigned part; at
//!    most 32, the owner's first, then by line.
//! 3. opens not hidden, not by a banned key, one per distinct unsigned part;
//!    at most 32 per author (the owner and mods: no limit), the earliest by
//!    (time, line); then at most 448 in all: the owner's and mods' first,
//!    then everyone's, each by (time, line). `time` is the author's claim,
//!    so a spammer can date opens early and push others' out, never a
//!    keeper's; a ban takes theirs out, and a page whose open fell out puts
//!    it in the next part.
//! 4. heads not hidden, not by a banned key, by an allowed signer: per
//!    thread one, as above; orphan heads at most 64 (the smallest lines).
//! 5. titles the same way, for threads with an open here only (no orphans);
//!    at most 96 (HV-174): the owner's and mods' first, then by line.
//! 6. other kinds by the owner or a mod, not hidden, one per unsigned part
//!    (over every line): at most 16, as above.
//! 7. links (HV-167, HV-174) not hidden (by id, or a hide naming the
//!    signer's key), not by a banned key; one per (signer, from, thread, to,
//!    rel), the earliest by (time, line); per signer the earliest 32 (the
//!    owner and mods: no limit); then at most 128 by rank, each by (time,
//!    line): the owner's and mods', then a link from one of this
//!    repository's threads by the author of that thread's open in this part,
//!    then everyone's. As with opens, a spammer can date links early and push
//!    strangers' out, never a keeper's or an author's from their own thread;
//!    the work, a hide naming the key or a ban takes theirs out. Pages treat
//!    a part holding 128 links as full for links: new ones go to the next
//!    part, which readers read too.
//!
//! It merges in any order of arrival for a fixed set of records, with the
//! buzz's caveat (buzz.zig): a record dropped because the state it met
//! didn't allow it yet (a mod's hide before the mods record, an author's
//! head before their open, an open pushed out before a hide made room)
//! comes back only with a sync from a peer that kept it, so the page sends
//! an open and its first head together and re-puts its own when they're
//! missing. Two opens naming one thread (two authors claiming it): only the
//! owner's and mods' heads count for it.
//!
//! At every cap that's at most 1233 lines (signatures, HV-174: lowered from
//! 1953 to keep the 5x rule) and about 1.0 MB, so 1280 KiB is never reached
//! (a test checks the longest state); validateState refuses more lines and
//! any state that isn't canonical before checking a signature, and an update
//! past a state's size is refused unread. Measured on slow cores (HV-73,
//! HV-174, `zig build mkthreads`): see DESIGN.md.

const std = @import("std");
const freenet = @import("freenet");
const records = @import("records");
const L = @import("buzzlines");

const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
const Key = L.Key;
const Sig = L.Sig;
const Id = L.Id;
const sig_hex_len = L.sig_hex_len;

comptime {
    freenet.exportContract(@This());
}

pub const header = "hive-buzz-index-v1";
pub const contract_type = "buzz-index";

pub const max_opens = 448;
pub const max_author_opens = 32;
pub const max_orphans = 64;
pub const max_hides = 32;
/// HV-160: other kinds kept (the owner's and mods'), and the longest one's unsigned part.
/// HV-174: edited titles kept in a part (one per thread at most): the owner's
/// and mods' first, then by line.
pub const max_titles = 96;
pub const max_others = 16;
pub const max_other_line = 1024;
/// HV-167: links kept, and from one signer (the owner and mods: no limit).
pub const max_links = 128;
pub const max_signer_links = 32;
/// HV-160: 768 KiB until 1.3.2; titles (one per open), other kinds and links take more.
pub const max_state = 1280 * 1024;
/// The most lines a canonical state holds: mods, hides, opens, a head each,
/// orphans, a title each, other kinds, links.
pub const max_lines = 1 + max_hides + max_opens + max_opens + max_orphans + max_titles + max_others + max_links;
/// The most bytes one update (a state or a delta) may carry: a state's.
pub const max_update = max_state + 1024;
pub const max_tags = 24;
pub const max_tag_id = 9999; // web/hive.js MAX_LABEL_ID (HV-72)
pub const max_title = 256; // bytes of UTF-8, before base64

pub const Kind = enum { issue, pollen };
pub const Status = enum { open, closed, merged };
pub const Hide = L.Hide;
pub const Mods = L.Mods;

pub const Open = struct {
    author: Key,
    time: u64,
    kind: Kind,
    thread: Id,
    nonce: u64 = 0,
    /// Ascending tag ids.
    tags: []const u16 = &.{},
    /// Base64 of UTF-8.
    title: []const u8,
};

pub const Head = struct {
    signer: Key,
    thread: Id,
    seq: u64,
    status: Status,
    tags: []const u16 = &.{},
};

/// HV-160: a thread's edited title.
pub const Title = struct {
    signer: Key,
    thread: Id,
    seq: u64,
    /// Base64 of UTF-8.
    title: []const u8,
};

/// HV-167: thread `thread` of repository `from` (null: this one) mentions this
/// repository's thread `to`.
pub const Link = struct {
    signer: Key,
    time: u64,
    from: ?From = null,
    thread: Id,
    to: Id,
    /// A later relation word ([a-z], 1 to 16 letters), "" for a mention (written "-").
    rel: []const u8 = "",
    nonce: u64 = 0,
};

/// HV-167: another repository, as a link names it.
pub const From = struct {
    owner: Key,
    name: []const u8,
};

pub const max_rel = 16;

/// HV-160: a kind this code doesn't know: kept as written when the owner or
/// a mod signed it, for a later release's readers.
pub const Other = struct {
    kind: []const u8,
    signer: Key,
    /// The fields after the signer, as written ("" for none).
    rest: []const u8,
};

pub const Body = union(enum) { open: Open, head: Head, title: Title, link: Link, hide: Hide, mods: Mods, other: Other };

/// The kinds this code reads; any other is an `other` (HV-160).
const known_kinds = [_][]const u8{ "open", "head", "title", "link", "hide", "mods" };

pub const Record = struct {
    body: Body,
    sig: Sig,
    /// The whole line, without '\n'.
    line: []const u8,

    pub fn unsigned(r: Record) []const u8 {
        return r.line[0 .. r.line.len - 1 - sig_hex_len];
    }

    pub fn signer(r: Record, owner: Key) Key {
        return switch (r.body) {
            .open => |o| o.author,
            .head => |h| h.signer,
            .title => |x| x.signer,
            .link => |x| x.signer,
            .hide => |h| h.signer,
            .mods => owner,
            .other => |x| x.signer,
        };
    }

    /// What hides name: BLAKE3 of the unsigned part.
    pub fn id(r: Record) Id {
        return L.recordId(r.unsigned());
    }
};

pub const recordId = L.recordId;

// ---- parameters ------------------------------------------------------------------

pub const Params = struct {
    buzz: L.BuzzParams,
    /// The buzz params, as bytes: what a `mods` record is signed for.
    buzz_raw: []const u8,
    part: u16,
};

pub fn checkParams(params: []const u8) error{InvalidParams}!Params {
    if (params.len < 2) return error.InvalidParams;
    const buzz_raw = params[0 .. params.len - 2];
    return .{
        .buzz = try L.checkBuzzParams(buzz_raw),
        .buzz_raw = buzz_raw,
        .part = std.mem.readInt(u16, params[params.len - 2 ..][0..2], .big),
    };
}

pub fn indexParams(gpa: Allocator, buzz_params: []const u8, part: u16) ![]u8 {
    var p_bytes: [2]u8 = undefined;
    std.mem.writeInt(u16, &p_bytes, part, .big);
    const p = try std.mem.concat(gpa, u8, &.{ buzz_params, &p_bytes });
    _ = try checkParams(p);
    return p;
}

// ---- formatting and signing ----------------------------------------------------------

pub fn formatBody(gpa: Allocator, body: Body) Allocator.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    writeBody(&out.writer, body) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

fn writeBody(w: *std.Io.Writer, body: Body) std.Io.Writer.Error!void {
    switch (body) {
        .open => |o| {
            try w.print("open {x} {d} {t} {x} {d} ", .{ &o.author, o.time, o.kind, &o.thread, o.nonce });
            try writeTags(w, o.tags);
            try w.print(" {s}", .{o.title});
        },
        .head => |h| {
            try w.print("head {x} {x} {d} {t} ", .{ &h.signer, &h.thread, h.seq, h.status });
            try writeTags(w, h.tags);
        },
        .title => |x| try w.print("title {x} {x} {d} {s}", .{ &x.signer, &x.thread, x.seq, x.title }),
        .link => |x| {
            try w.print("link {x} {d} ", .{ &x.signer, x.time });
            if (x.from) |f| try w.print("{x}/{s}", .{ &f.owner, f.name }) else try w.writeByte('-');
            try w.print(" {x} {x} {s} {d}", .{ &x.thread, &x.to, if (x.rel.len == 0) "-" else x.rel, x.nonce });
        },
        .hide => |h| try L.writeHide(w, h),
        .mods => |m| try L.writeMods(w, m),
        .other => |x| {
            try w.print("{s} {x}", .{ x.kind, &x.signer });
            if (x.rest.len > 0) try w.print(" {s}", .{x.rest});
        },
    }
}

fn writeTags(w: *std.Io.Writer, tags: []const u16) std.Io.Writer.Error!void {
    if (tags.len == 0) try w.writeByte('-');
    for (tags, 0..) |x, i| try w.print("{s}{d}", .{ if (i > 0) "," else "", x });
}

/// What a record is signed as: a `mods` record as the buzz's, for the buzz
/// params; everything else for this contract's params.
pub fn signedMessage(gpa: Allocator, params: []const u8, body_kind: std.meta.Tag(Body), unsigned_part: []const u8) ![]u8 {
    if (body_kind == .mods) return L.signedMessage(gpa, L.buzz_type, (try checkParams(params)).buzz_raw, unsigned_part);
    return L.signedMessage(gpa, contract_type, params, unsigned_part);
}

/// Checks `body` and returns its signed line. An open must already carry
/// enough work for the params' difficulty (`stamp`).
pub fn sign(gpa: Allocator, key_pair: Ed25519.KeyPair, params: []const u8, body: Body) ![]u8 {
    try checkBody(body);
    const unsigned_part = try formatBody(gpa, body);
    const sig = try key_pair.sign(try signedMessage(gpa, params, body, unsigned_part), null);
    return std.fmt.allocPrint(gpa, "{s} {x}", .{ unsigned_part, &sig.toBytes() });
}

/// `open` with the first nonce (from 0) whose work hash in `params` has the
/// params' difficulty in zero bits.
pub fn stamp(gpa: Allocator, params: []const u8, open: Open) !Open {
    return (try stampBody(gpa, params, .{ .open = open })).open;
}

/// HV-167: `link` stamped as an open is.
pub fn stampLink(gpa: Allocator, params: []const u8, link: Link) !Link {
    return (try stampBody(gpa, params, .{ .link = link })).link;
}

fn stampBody(gpa: Allocator, params: []const u8, body: Body) !Body {
    const difficulty = (try checkParams(params)).buzz.difficulty;
    var b = body;
    const nonce: *u64 = switch (b) {
        .open => |*o| &o.nonce,
        .link => |*x| &x.nonce,
        else => unreachable,
    };
    nonce.* = 0;
    while (true) : (nonce.* += 1) {
        const text = try formatBody(gpa, b);
        defer gpa.free(text);
        if (L.work(L.workId(contract_type, params, text)) >= difficulty) return b;
    }
}

/// Whether a record carries proof of work: opens and links (HV-167).
fn worked(body: Body) bool {
    return body == .open or body == .link;
}

pub const VerifyError = error{ BadSignature, NotEnoughWork, NamesItself, OutOfMemory };

/// HV-174: a link whose `from` names this very repository (it's written "-").
fn namesItself(params: Params, body: Body) bool {
    const f = (if (body == .link) body.link.from else null) orelse return false;
    return std.mem.eql(u8, &f.owner, &params.buzz.owner) and std.mem.eql(u8, f.name, params.buzz.hive[32..]);
}

/// The signature, and an open's or a link's work.
pub fn verify(gpa: Allocator, params: Params, raw_params: []const u8, rec: Record) VerifyError!void {
    if (namesItself(params, rec.body)) return error.NamesItself;
    if (worked(rec.body) and L.work(L.workId(contract_type, raw_params, rec.unsigned())) < params.buzz.difficulty) return error.NotEnoughWork;
    if (rec.body == .mods)
        try L.verifySig(gpa, L.buzz_type, params.buzz_raw, rec.unsigned(), rec.sig, params.buzz.owner)
    else
        try L.verifySig(gpa, contract_type, raw_params, rec.unsigned(), rec.sig, rec.signer(params.buzz.owner));
}

// ---- parsing ---------------------------------------------------------------------------

pub const ParseError = L.ParseError;

pub fn parseLine(gpa: Allocator, line: []const u8) ParseError!Record {
    const s = try L.splitSigned(line);
    return .{ .body = try parseBody(gpa, s.unsigned), .sig = s.sig, .line = line };
}

/// The unsigned part of a line; only the canonical encoding parses.
pub fn parseBody(gpa: Allocator, text: []const u8) ParseError!Body {
    if (text.len > L.max_line) return error.InvalidRecord; // before any work; checkBody has the exact limits
    var it = std.mem.splitScalar(u8, text, ' ');
    const kind = it.next().?;
    const body: Body = if (std.mem.eql(u8, kind, "open")) .{ .open = .{
        .author = try records.key32(it.next()),
        .time = try records.int(it.next()),
        .kind = std.meta.stringToEnum(Kind, it.next() orelse return error.InvalidRecord) orelse return error.InvalidRecord,
        .thread = try records.key32(it.next()),
        .nonce = try records.int(it.next()),
        .tags = try tagList(gpa, it.next()),
        .title = it.next() orelse return error.InvalidRecord,
    } } else if (std.mem.eql(u8, kind, "head")) .{ .head = .{
        .signer = try records.key32(it.next()),
        .thread = try records.key32(it.next()),
        .seq = try records.int(it.next()),
        .status = std.meta.stringToEnum(Status, it.next() orelse return error.InvalidRecord) orelse return error.InvalidRecord,
        .tags = try tagList(gpa, it.next()),
    } } else if (std.mem.eql(u8, kind, "title")) .{ .title = .{
        .signer = try records.key32(it.next()),
        .thread = try records.key32(it.next()),
        .seq = try records.int(it.next()),
        .title = it.next() orelse return error.InvalidRecord,
    } } else if (std.mem.eql(u8, kind, "link")) .{ .link = .{
        .signer = try records.key32(it.next()),
        .time = try records.int(it.next()),
        .from = try fromField(it.next()),
        .thread = try records.key32(it.next()),
        .to = try records.key32(it.next()),
        .rel = try relField(it.next()),
        .nonce = try records.int(it.next()),
    } } else if (std.mem.eql(u8, kind, "hide"))
        .{ .hide = try L.parseHide(gpa, &it) }
    else if (std.mem.eql(u8, kind, "mods"))
        .{ .mods = try L.parseMods(gpa, &it) }
    else other: {
        // HV-160: a kind for a later release: its signer, then its fields as written
        const signer = try records.key32(it.next());
        const rest = it.rest();
        while (it.next()) |_| {}
        break :other .{ .other = .{ .kind = kind, .signer = signer, .rest = rest } };
    };
    if (it.next() != null) return error.InvalidRecord;

    checkBody(body) catch return error.InvalidRecord;
    const again = try formatBody(gpa, body);
    defer gpa.free(again);
    if (!std.mem.eql(u8, again, text)) return error.InvalidRecord;
    return body;
}

/// HV-167: "-" (this repository) or "<owner hex>/<name>".
fn fromField(s: ?[]const u8) ParseError!?From {
    const str = s orelse return error.InvalidRecord;
    if (std.mem.eql(u8, str, "-")) return null;
    if (str.len < 66 or str[64] != '/') return error.InvalidRecord;
    return .{ .owner = try records.key32(str[0..64]), .name = str[65..] };
}

/// HV-167: "-" (a mention) or a relation word (checkBody has the rules).
fn relField(s: ?[]const u8) ParseError![]const u8 {
    const str = s orelse return error.InvalidRecord;
    return if (std.mem.eql(u8, str, "-")) "" else str;
}

/// "-" or comma-separated decimal tag ids (checkTags has the rules).
fn tagList(gpa: Allocator, s: ?[]const u8) ParseError![]const u16 {
    const str = s orelse return error.InvalidRecord;
    if (std.mem.eql(u8, str, "-")) return &.{};
    var out: std.ArrayList(u16) = .empty;
    var it = std.mem.splitScalar(u8, str, ',');
    while (it.next()) |x| {
        if (out.items.len == max_tags or x.len == 0 or x.len > 4) return error.InvalidRecord;
        for (x) |ch| if (!std.ascii.isDigit(ch)) return error.InvalidRecord;
        try out.append(gpa, std.fmt.parseInt(u16, x, 10) catch return error.InvalidRecord);
    }
    return out.items;
}

fn checkTags(tags: []const u16) error{InvalidRecord}!void {
    if (tags.len > max_tags) return error.InvalidRecord;
    for (tags, 0..) |x, i| {
        if (x == 0 or x > max_tag_id) return error.InvalidRecord;
        if (i > 0 and tags[i - 1] >= x) return error.InvalidRecord;
    }
}

pub fn checkBody(body: Body) error{InvalidRecord}!void {
    switch (body) {
        .open => |o| {
            if (o.time > records.max_int or o.nonce > records.max_int) return error.InvalidRecord;
            try checkTags(o.tags);
            if (o.title.len == 0 or !L.validBase64(o.title, max_title)) return error.InvalidRecord;
        },
        .head => |h| {
            if (h.seq == 0 or h.seq > records.max_int) return error.InvalidRecord;
            try checkTags(h.tags);
        },
        .title => |x| {
            if (x.seq == 0 or x.seq > records.max_int) return error.InvalidRecord;
            if (x.title.len == 0 or !L.validBase64(x.title, max_title)) return error.InvalidRecord;
        },
        .link => |x| {
            if (x.time > records.max_int or x.nonce > records.max_int) return error.InvalidRecord;
            if (x.from) |f| {
                if (!records.validName(f.name)) return error.InvalidRecord;
            } else if (std.mem.eql(u8, &x.thread, &x.to)) return error.InvalidRecord; // a thread doesn't link to itself
            if (x.rel.len > max_rel) return error.InvalidRecord;
            for (x.rel) |ch| if (ch < 'a' or ch > 'z') return error.InvalidRecord;
        },
        .hide => |h| try L.checkHide(h),
        .mods => |m| try L.checkMods(m),
        .other => |x| try checkOther(x),
    }
}

/// HV-160: an other kind: [a-z], 1 to 16 letters, none this code reads; its
/// fields printable ASCII between single spaces; the unsigned part at most
/// `max_other_line`.
fn checkOther(x: Other) error{InvalidRecord}!void {
    if (x.kind.len == 0 or x.kind.len > 16) return error.InvalidRecord;
    for (x.kind) |ch| if (ch < 'a' or ch > 'z') return error.InvalidRecord;
    for (known_kinds) |k| if (std.mem.eql(u8, k, x.kind)) return error.InvalidRecord;
    if (x.kind.len + 1 + 64 + (if (x.rest.len > 0) 1 + x.rest.len else 0) > max_other_line) return error.InvalidRecord;
    var it = std.mem.splitScalar(u8, x.rest, ' ');
    if (x.rest.len > 0) while (it.next()) |field| {
        if (field.len == 0) return error.InvalidRecord;
        for (field) |ch| if (ch < 0x21 or ch > 0x7e) return error.InvalidRecord;
    };
}

// ---- the contract functions --------------------------------------------------------------

const empty_state = header ++ "\n";

pub fn validateState(c: *freenet.Contract, state: []const u8, _: freenet.RelatedContracts) !freenet.ValidateResult {
    const params = try paramsOf(c);
    if (state.len > max_update) return .invalid;
    // more lines than a canonical state holds: refused before any signature
    if (std.mem.count(u8, state, "\n") > max_lines + 1) return .invalid;
    const recs = parseState(c.allocator, state) catch return .invalid;
    // HV-174: canonical first, so a state that can't be valid costs no signature
    const canonical = try serialize(c.allocator, try normalize(c.allocator, params.buzz.owner, recs));
    if (!std.mem.eql(u8, canonical, state)) return .invalid;
    for (recs) |r| verify(c.allocator, params, c.parameters, r) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .invalid,
    };
    return .valid;
}

/// What one updateState call may bring in all its parts together (a merge
/// sends one part; the HV-77 review found the guards were per part): at most
/// two parts' bytes (a state and a delta), and a full state's worth of records
/// not known yet, in count and in bytes, counted before each one's signature.
const CallBudget = struct {
    bytes: usize = 0,
    new_lines: usize = 0,
    new_bytes: usize = 0,

    /// A part of `n` bytes: false past two parts' worth in the call.
    fn part(b: *CallBudget, n: usize) bool {
        b.bytes += n;
        return b.bytes <= 2 * max_update;
    }

    /// A record not known yet: false past a full state's worth in the call.
    fn admit(b: *CallBudget, line: []const u8) bool {
        b.new_lines += 1;
        b.new_bytes += line.len;
        return b.new_lines <= max_lines and b.new_bytes <= max_update;
    }
};

pub fn updateState(c: *freenet.Contract, state: []const u8, updates: *freenet.Updates) !freenet.UpdateResult {
    const params = try paramsOf(c);
    const gpa = c.allocator;

    var all: std.ArrayList(Record) = .empty;
    try all.appendSlice(gpa, try parseState(gpa, if (state.len == 0) empty_state else state));
    var known: std.StringHashMapUnmanaged(void) = .empty;
    for (all.items) |r| try known.put(gpa, r.line, {});

    var call: CallBudget = .{};
    while (try updates.next()) |u| {
        const is_delta = u == .delta;
        const size: usize = switch (u) {
            .state => |s| s.len,
            .delta => |d| d.len,
            .state_and_delta => |x| x.state.len + x.delta.len,
            else => 0,
        };
        if (!call.part(size)) return if (is_delta) error.InvalidDelta else error.InvalidUpdate;
        // each part at most a full state's bytes and lines, before any signature
        const incoming = switch (u) {
            .state => |s| if (s.len > max_update) return error.InvalidUpdate else parseState(gpa, s) catch return error.InvalidUpdate,
            .delta => |d| if (d.len > max_update) return error.InvalidDelta else parseLines(gpa, d) catch return error.InvalidDelta,
            .state_and_delta => |x| if (x.state.len > max_update or x.delta.len > max_update) return error.InvalidUpdate else try std.mem.concat(gpa, Record, &.{
                parseState(gpa, x.state) catch return error.InvalidUpdate,
                parseLines(gpa, x.delta) catch return error.InvalidDelta,
            }),
            else => return c.fail("buzz-index has no related contracts"),
        };
        for (incoming) |r| {
            if (known.contains(r.line)) continue;
            if (!call.admit(r.line)) return if (is_delta) error.InvalidDelta else error.InvalidUpdate;
            verify(gpa, params, c.parameters, r) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.BadSignature => return c.fail("bad signature"),
                error.NotEnoughWork => return c.fail(if (r.body == .link) "a link without enough proof of work" else "an open without enough proof of work"),
                error.NamesItself => return c.fail("a link naming this repository by name (it's written \"-\")"),
            };
            try known.put(gpa, r.line, {});
            try all.append(gpa, r);
        }
    }
    return .{ .new_state = try serialize(gpa, try normalize(gpa, params.buzz.owner, all.items)) };
}

pub fn summarizeState(c: *freenet.Contract, state: []const u8) ![]const u8 {
    return L.summarize(c.allocator, try L.stateLines(c.allocator, if (state.len == 0) empty_state else state, header));
}

pub fn getStateDelta(c: *freenet.Contract, state: []const u8, summary: []const u8) ![]const u8 {
    if (summary.len % 8 != 0) return c.fail("a summary is a list of 8-byte hashes");
    return L.delta(c.allocator, try L.stateLines(c.allocator, if (state.len == 0) empty_state else state, header), summary);
}

fn paramsOf(c: *freenet.Contract) error{ContractFailed}!Params {
    return checkParams(c.parameters) catch c.fail("parameters must be a buzz's (a hive's owner key and name, a difficulty of 0 to 32, a series byte) and a part (2 bytes)");
}

// ---- state -----------------------------------------------------------------------------------

pub fn parseState(gpa: Allocator, state: []const u8) ![]Record {
    if (!std.mem.startsWith(u8, state, empty_state)) return error.InvalidState;
    return parseLines(gpa, state[empty_state.len..]) catch |err| switch (err) {
        error.InvalidRecord => error.InvalidState,
        else => |e| e,
    };
}

pub fn parseLines(gpa: Allocator, text: []const u8) ![]Record {
    const lines = try L.splitLines(gpa, text, max_lines);
    const out = try gpa.alloc(Record, lines.len);
    for (lines, out) |l, *r| r.* = try parseLine(gpa, l);
    return out;
}

pub fn serialize(gpa: Allocator, recs: []const Record) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    try out.writer.writeAll(empty_state);
    for (recs) |r| try out.writer.print("{s}\n", .{r.line});
    return out.toOwnedSlice();
}

fn lessLine(_: void, a: Record, b: Record) bool {
    return std.mem.order(u8, a.line, b.line) == .lt;
}

fn sameUnsigned(a: Record, b: Record) bool {
    return std.meta.activeTag(a.body) == std.meta.activeTag(b.body) and std.mem.eql(u8, a.unsigned(), b.unsigned());
}

const IdSet = std.AutoHashMapUnmanaged(Id, void);

/// The earliest first: (time, line).
fn earlier(_: void, a: Record, b: Record) bool {
    const ta = a.body.open.time;
    const tb = b.body.open.time;
    if (ta != tb) return ta < tb;
    return std.mem.order(u8, a.line, b.line) == .lt;
}

/// HV-167: links by what they say, (from, thread, to, rel), whoever signed them.
fn orderLinkKey(a: Link, b: Link) std.math.Order {
    if ((a.from == null) != (b.from == null)) return if (a.from == null) .lt else .gt;
    if (a.from) |fa| {
        const fb = b.from.?;
        const o = std.mem.order(u8, &fa.owner, &fb.owner);
        if (o != .eq) return o;
        const n = std.mem.order(u8, fa.name, fb.name);
        if (n != .eq) return n;
    }
    inline for (.{ "thread", "to" }) |field| {
        const o = std.mem.order(u8, &@field(a, field), &@field(b, field));
        if (o != .eq) return o;
    }
    return std.mem.order(u8, a.rel, b.rel);
}

/// HV-167, HV-174: the orders links are sorted in: by signer and what they say
/// (the earliest first among the same), by signer (the earliest first), or by
/// rank, then the earliest; the earliest by (time, line). The rank: the owner's
/// and mods' links, then a link from one of this repository's threads by the
/// author of that thread's open in this part, then everyone else's.
const LinkOrder = struct {
    owner: Key,
    mods: []const Key,
    authors: *const std.AutoHashMapUnmanaged(Id, Key),
    by: enum { signer_what, signer, rank },

    fn rank(k: LinkOrder, x: Link) u2 {
        if (L.isMod(k.owner, k.mods, x.signer)) return 0;
        if (x.from == null) if (k.authors.get(x.thread)) |a| if (std.mem.eql(u8, &a, &x.signer)) return 1;
        return 2;
    }

    fn lt(k: LinkOrder, a: Record, b: Record) bool {
        const x = a.body.link;
        const y = b.body.link;
        if (k.by == .rank) {
            const rx = k.rank(x);
            const ry = k.rank(y);
            if (rx != ry) return rx < ry;
            return earlierLink(a, b);
        }
        switch (std.mem.order(u8, &x.signer, &y.signer)) {
            .lt => return true,
            .gt => return false,
            .eq => {},
        }
        if (k.by == .signer_what) switch (orderLinkKey(x, y)) {
            .lt => return true,
            .gt => return false,
            .eq => {},
        };
        return earlierLink(a, b);
    }
};

fn earlierLink(a: Record, b: Record) bool {
    if (a.body.link.time != b.body.link.time) return a.body.link.time < b.body.link.time;
    return std.mem.order(u8, a.line, b.line) == .lt;
}

/// Checked records (any order, duplicates allowed) -> the canonical record
/// list, sorted by line. See the file comment for the rules.
pub fn normalize(gpa: Allocator, owner: Key, recs: []const Record) ![]Record {
    const sorted = try gpa.dupe(Record, recs);
    std.mem.sort(Record, sorted, {}, lessLine);

    // 1. mods
    var mods: ?Record = null;
    for (sorted) |r| if (r.body == .mods) {
        const m = r.body.mods;
        if (L.contains(m.mods, owner) or L.contains(m.banned, owner)) continue;
        if (mods == null or m.version > mods.?.body.mods.version) mods = r; // sorted: ties keep the smaller line
    };
    const mod_keys: []const Key = if (mods) |m| m.body.mods.mods else &.{};
    const banned: []const Key = if (mods) |m| m.body.mods.banned else &.{};

    var out: std.ArrayList(Record) = .empty;
    if (mods) |m| try out.append(gpa, m);

    // 2. hides: at most 32, the owner's first, then by line
    var hides: std.ArrayList(Record) = .empty;
    for (sorted, 0..) |r, j| {
        if (r.body != .hide or !L.isMod(owner, mod_keys, r.body.hide.signer)) continue;
        if (j > 0 and sameUnsigned(sorted[j - 1], r)) continue;
        try hides.append(gpa, r);
    }
    std.mem.sort(Record, hides.items, owner, struct {
        fn lt(o: Key, a: Record, b: Record) bool {
            const ao = std.mem.eql(u8, &a.body.hide.signer, &o);
            const bo = std.mem.eql(u8, &b.body.hide.signer, &o);
            if (ao != bo) return ao;
            return std.mem.order(u8, a.line, b.line) == .lt;
        }
    }.lt);
    var hidden: IdSet = .empty;
    for (hides.items[0..@min(hides.items.len, max_hides)]) |r| {
        for (r.body.hide.ids) |x| try hidden.put(gpa, x, {});
        try out.append(gpa, r);
    }

    // 3. opens: per author the earliest 32 (owner and mods: all), then 448:
    //    the owner's and mods' first, each by (time, line)
    var opens: std.ArrayList(Record) = .empty;
    for (sorted, 0..) |r, j| {
        if (r.body != .open) continue;
        if (L.contains(banned, r.body.open.author) or hidden.contains(r.id())) continue;
        if (j > 0 and sameUnsigned(sorted[j - 1], r)) continue;
        try opens.append(gpa, r);
    }
    std.mem.sort(Record, opens.items, {}, struct {
        fn lt(_: void, a: Record, b: Record) bool {
            switch (std.mem.order(u8, &a.body.open.author, &b.body.open.author)) {
                .lt => return true,
                .gt => return false,
                .eq => return earlier({}, a, b),
            }
        }
    }.lt);
    var per_author: std.ArrayList(Record) = .empty;
    var count: usize = 0;
    var prev: ?Key = null;
    for (opens.items) |r| {
        const author = r.body.open.author;
        if (prev == null or !std.mem.eql(u8, &prev.?, &author)) count = 0;
        prev = author;
        count += 1;
        if (count > max_author_opens and !L.isMod(owner, mod_keys, author)) continue;
        try per_author.append(gpa, r);
    }
    const Rank = struct { owner: Key, mods: []const Key };
    std.mem.sort(Record, per_author.items, Rank{ .owner = owner, .mods = mod_keys }, struct {
        fn lt(k: Rank, a: Record, b: Record) bool {
            const am = L.isMod(k.owner, k.mods, a.body.open.author);
            const bm = L.isMod(k.owner, k.mods, b.body.open.author);
            if (am != bm) return am;
            return earlier({}, a, b);
        }
    }.lt);
    const kept_opens = per_author.items[0..@min(per_author.items.len, max_opens)];
    // a thread's open in this part: its author may write its head
    var authors: std.AutoHashMapUnmanaged(Id, Key) = .empty;
    for (kept_opens) |r| {
        const gop = try authors.getOrPut(gpa, r.body.open.thread);
        // two opens of one thread (two authors claiming it): neither author writes its head
        if (gop.found_existing and !std.mem.eql(u8, gop.value_ptr, &r.body.open.author)) gop.value_ptr.* = owner else if (!gop.found_existing) gop.value_ptr.* = r.body.open.author;
        try out.append(gpa, r);
    }

    // 4. heads: per thread one. The owner's and mods' beat the author's,
    //    whatever the seq; within each, the highest seq (ties: the smaller line)
    var by_mods: std.AutoArrayHashMapUnmanaged(Id, Record) = .empty;
    var by_author: std.AutoArrayHashMapUnmanaged(Id, Record) = .empty;
    for (sorted) |r| {
        if (r.body != .head) continue;
        const h = r.body.head;
        if (L.contains(banned, h.signer) or hidden.contains(r.id())) continue;
        const map = if (L.isMod(owner, mod_keys, h.signer))
            &by_mods
        else if (if (authors.get(h.thread)) |a| std.mem.eql(u8, &a, &h.signer) else false)
            &by_author
        else
            continue;
        const gop = try map.getOrPut(gpa, h.thread);
        if (!gop.found_existing or h.seq > gop.value_ptr.body.head.seq) gop.value_ptr.* = r; // sorted: ties keep the smaller line
    }
    var orphans: std.ArrayList(Record) = .empty;
    for (by_mods.values()) |r| {
        if (authors.contains(r.body.head.thread)) try out.append(gpa, r) else try orphans.append(gpa, r);
    }
    for (by_author.values()) |r| if (!by_mods.contains(r.body.head.thread)) try out.append(gpa, r);
    std.mem.sort(Record, orphans.items, {}, lessLine);
    try out.appendSlice(gpa, orphans.items[0..@min(orphans.items.len, max_orphans)]);

    // 5. titles (HV-160): as heads, one per thread, for threads with an open here only
    var titles_mods: std.AutoArrayHashMapUnmanaged(Id, Record) = .empty;
    var titles_author: std.AutoArrayHashMapUnmanaged(Id, Record) = .empty;
    for (sorted) |r| {
        if (r.body != .title) continue;
        const x = r.body.title;
        if (L.contains(banned, x.signer) or hidden.contains(r.id())) continue;
        const author = authors.get(x.thread) orelse continue;
        const map = if (L.isMod(owner, mod_keys, x.signer))
            &titles_mods
        else if (std.mem.eql(u8, &author, &x.signer))
            &titles_author
        else
            continue;
        const gop = try map.getOrPut(gpa, x.thread);
        if (!gop.found_existing or x.seq > gop.value_ptr.body.title.seq) gop.value_ptr.* = r; // sorted: ties keep the smaller line
    }
    // HV-174: at most 128, the owner's and mods' first, then by line
    var titles: std.ArrayList(Record) = .empty;
    try titles.appendSlice(gpa, titles_mods.values());
    for (titles_author.values()) |r| if (!titles_mods.contains(r.body.title.thread)) try titles.append(gpa, r);
    // the heap sort (every order here is total on distinct lines): no second block sort to carry
    std.sort.heap(Record, titles.items, Rank{ .owner = owner, .mods = mod_keys }, struct {
        fn lt(k: Rank, a: Record, b: Record) bool {
            const am = L.isMod(k.owner, k.mods, a.body.title.signer);
            const bm = L.isMod(k.owner, k.mods, b.body.title.signer);
            if (am != bm) return am;
            return std.mem.order(u8, a.line, b.line) == .lt;
        }
    }.lt);
    try out.appendSlice(gpa, titles.items[0..@min(titles.items.len, max_titles)]);

    // 6. other kinds (HV-160): the owner's and mods', not hidden, one per unsigned
    //    part (the smallest line; HV-174: over every line, not only the one
    //    before: a longer line of the same kind can sort between two copies);
    //    at most 32, the owner's first, then by line
    var others: std.ArrayList(Record) = .empty;
    var seen_other: std.StringHashMapUnmanaged(void) = .empty;
    for (sorted) |r| {
        if (r.body != .other) continue;
        const signer = r.body.other.signer;
        if (!L.isMod(owner, mod_keys, signer) or L.contains(banned, signer) or hidden.contains(r.id())) continue;
        if ((try seen_other.getOrPut(gpa, r.unsigned())).found_existing) continue;
        try others.append(gpa, r);
    }
    std.mem.sort(Record, others.items, owner, struct {
        fn lt(o: Key, x: Record, y: Record) bool {
            const xo = std.mem.eql(u8, &x.body.other.signer, &o);
            const yo = std.mem.eql(u8, &y.body.other.signer, &o);
            if (xo != yo) return xo;
            return std.mem.order(u8, x.line, y.line) == .lt;
        }
    }.lt);
    try out.appendSlice(gpa, others.items[0..@min(others.items.len, max_others)]);

    // 7. links (HV-167, HV-174): not hidden (by id, or a hide naming the
    //    signer's key), not by a banned key; one per (signer, from, thread, to,
    //    rel), the earliest, so one key's copies never stand in for another's;
    //    per signer the earliest 32 (owner and mods: all); then 192 by rank
    //    (keepers', a thread's author's from it, everyone's), each by (time,
    //    line). One comparator and the heap sort (unstable, but every order
    //    here is total on distinct lines), for the size of the helpers that
    //    carry it
    var links: std.ArrayList(Record) = .empty;
    for (sorted) |r| {
        if (r.body != .link) continue;
        const signer = r.body.link.signer;
        if (L.contains(banned, signer) or hidden.contains(r.id()) or hidden.contains(signer)) continue;
        try links.append(gpa, r);
    }
    var ctx: LinkOrder = .{ .owner = owner, .mods = mod_keys, .authors = &authors, .by = .signer_what };
    std.sort.heap(Record, links.items, ctx, LinkOrder.lt);
    var n_links: usize = 0;
    var kept_n: usize = 0;
    for (links.items, 0..) |r, j| {
        if (j > 0 and std.mem.eql(u8, &links.items[j - 1].body.link.signer, &r.body.link.signer) and orderLinkKey(links.items[j - 1].body.link, r.body.link) == .eq) continue;
        links.items[kept_n] = r;
        kept_n += 1;
    }
    const distinct = links.items[0..kept_n];
    ctx.by = .signer;
    std.sort.heap(Record, distinct, ctx, LinkOrder.lt);
    kept_n = 0;
    for (distinct, 0..) |r, j| {
        const signer = r.body.link.signer;
        if (j == 0 or !std.mem.eql(u8, &distinct[j - 1].body.link.signer, &signer)) n_links = 0;
        n_links += 1;
        if (n_links > max_signer_links and !L.isMod(owner, mod_keys, signer)) continue;
        distinct[kept_n] = r;
        kept_n += 1;
    }
    ctx.by = .rank;
    std.sort.heap(Record, distinct[0..kept_n], ctx, LinkOrder.lt);
    try out.appendSlice(gpa, distinct[0..@min(kept_n, max_links)]);
    // at most max_lines lines, every one at its longest under 1280 KiB (a
    // test), so there's no byte cap to apply

    std.mem.sort(Record, out.items, {}, lessLine);
    return out.items;
}

// ---- tests ---------------------------------------------------------------------------------

const t = freenet.testing;
const testing = std.testing;
const repeat = records.repeat;
const Self = @This();

const b64_title = "QnVncw=="; // Bugs
const b64_other = "SWRlYQ=="; // Idea

const Fixture = struct {
    arena: std.heap.ArenaAllocator,
    owner: Ed25519.KeyPair,
    theo: Ed25519.KeyPair, // becomes a mod
    juno: Ed25519.KeyPair, // anyone
    spam: Ed25519.KeyPair,
    buzz: []const u8,
    params: []const u8,
    clock: u64 = 1_700_000_000,
    threads: u8 = 0,

    fn init(difficulty: u8) !*Fixture {
        const f = try testing.allocator.create(Fixture);
        f.* = .{
            .arena = .init(testing.allocator),
            .owner = records.testKeyPair(1),
            .theo = records.testKeyPair(2),
            .juno = records.testKeyPair(3),
            .spam = records.testKeyPair(4),
            .buzz = undefined,
            .params = undefined,
        };
        const a = f.arena.allocator();
        f.buzz = try L.buzzParams(a, try records.hiveParams(a, pk(f.owner), "hive"), difficulty, 0);
        f.params = try indexParams(a, f.buzz, 0);
        return f;
    }

    fn deinit(f: *Fixture) void {
        f.arena.deinit();
        testing.allocator.destroy(f);
    }

    fn pk(kp: Ed25519.KeyPair) Key {
        return kp.public_key.toBytes();
    }

    fn line(f: *Fixture, kp: Ed25519.KeyPair, body: Body) ![]const u8 {
        const a = f.arena.allocator();
        return std.fmt.allocPrint(a, "{s}\n", .{try sign(a, kp, f.params, body)});
    }

    const Opened = struct { line: []const u8, id: Id, thread: Id };

    /// An open of a new thread (stamped), its line, id and thread.
    fn open(f: *Fixture, kp: Ed25519.KeyPair, tags: []const u16) !Opened {
        return f.openAt(kp, tags, null);
    }

    fn openAt(f: *Fixture, kp: Ed25519.KeyPair, tags: []const u16, time: ?u64) !Opened {
        const a = f.arena.allocator();
        f.clock += 60;
        f.threads +%= 1;
        var thread: Id = freenet.types.blake3(&.{ "thread", &.{f.threads}, std.mem.asBytes(&f.clock) });
        thread[0] = f.threads;
        const o = try stamp(a, f.params, .{ .author = pk(kp), .time = time orelse f.clock, .kind = .issue, .thread = thread, .tags = tags, .title = b64_title });
        const l = try f.line(kp, .{ .open = o });
        return .{ .line = l, .id = recordId(l[0 .. l.len - 2 - sig_hex_len]), .thread = thread };
    }

    fn head(f: *Fixture, kp: Ed25519.KeyPair, thread: Id, seq: u64, status: Status, tags: []const u16) ![]const u8 {
        return f.line(kp, .{ .head = .{ .signer = pk(kp), .thread = thread, .seq = seq, .status = status, .tags = tags } });
    }

    fn title(f: *Fixture, kp: Ed25519.KeyPair, thread: Id, seq: u64, b64: []const u8) ![]const u8 {
        return f.line(kp, .{ .title = .{ .signer = pk(kp), .thread = thread, .seq = seq, .title = b64 } });
    }

    /// HV-167: a link (stamped) from thread `from_thread` (of this repository, or `from`) to `to`.
    fn link(f: *Fixture, kp: Ed25519.KeyPair, from: ?From, from_thread: Id, to: Id, time: u64) ![]const u8 {
        const x = try stampLink(f.arena.allocator(), f.params, .{ .signer = pk(kp), .time = time, .from = from, .thread = from_thread, .to = to });
        return f.line(kp, .{ .link = x });
    }

    /// HV-167: the links kept, as "<signer key byte>:<from thread's first byte>><to's first byte>", by line.
    fn linksOf(f: *Fixture, state: []const u8) ![]const u8 {
        var out: std.ArrayList(u8) = .empty;
        for (try f.records_(state, .link)) |r| {
            const x = r.body.link;
            try out.print(f.arena.allocator(), "{s}{d}:{d}>{d}", .{ if (out.items.len > 0) " " else "", f.keyByte(x.signer), x.thread[0], x.to[0] });
        }
        return out.items;
    }

    fn other(f: *Fixture, kp: Ed25519.KeyPair, kind: []const u8, rest: []const u8) ![]const u8 {
        return f.line(kp, .{ .other = .{ .kind = kind, .signer = pk(kp), .rest = rest } });
    }

    /// The title kept for `thread`, as "<base64> by <key byte> seq <n>", or null.
    fn titleOf(f: *Fixture, state: []const u8, thread: Id) !?[]const u8 {
        for (try f.records_(state, .title)) |r| if (std.mem.eql(u8, &r.body.title.thread, &thread)) {
            const x = r.body.title;
            return try std.fmt.allocPrint(f.arena.allocator(), "{s} by {d} seq {d}", .{ x.title, f.keyByte(x.signer), x.seq });
        };
        return null;
    }

    fn hide(f: *Fixture, kp: Ed25519.KeyPair, ids: []const Id) ![]const u8 {
        const a = f.arena.allocator();
        const sorted = try a.dupe(Id, ids);
        std.mem.sort(Id, sorted, {}, struct {
            fn lt(_: void, x: Id, y: Id) bool {
                return records.lessKey(x, y);
            }
        }.lt);
        return f.line(kp, .{ .hide = .{ .signer = pk(kp), .reason = .spam, .ids = sorted } });
    }

    fn mods(f: *Fixture, version: u64, mod_keys: []const Key, banned: []const Key) ![]const u8 {
        return f.line(f.owner, .{ .mods = .{ .version = version, .mods = mod_keys, .banned = banned } });
    }

    fn apply(f: *Fixture, state: []const u8, deltas: []const []const u8) ![]const u8 {
        var cur = state;
        for (deltas) |d| {
            const res = try t.update(Self, f.params, cur, &.{.{ .delta = d }});
            switch (res) {
                .ok => |ok| cur = ok.new_state,
                .err => |e| {
                    std.debug.print("update failed: {any}\n", .{e});
                    return error.TestUnexpectedResult;
                },
            }
        }
        return cur;
    }

    fn refused(f: *Fixture, state: []const u8, delta: []const u8) ![]const u8 {
        return (try t.update(Self, f.params, state, &.{.{ .delta = delta }})).err.invalid_update_with_info;
    }

    fn records_(f: *Fixture, state: []const u8, tag: std.meta.Tag(Body)) ![]Record {
        const a = f.arena.allocator();
        var out: std.ArrayList(Record) = .empty;
        for (try parseState(a, state)) |r| if (r.body == tag) try out.append(a, r);
        return out.items;
    }

    /// The head kept for `thread`, as "<status> by <key byte> seq <n>", or null.
    fn headOf(f: *Fixture, state: []const u8, thread: Id) !?[]const u8 {
        for (try f.records_(state, .head)) |r| if (std.mem.eql(u8, &r.body.head.thread, &thread)) {
            const h = r.body.head;
            return try std.fmt.allocPrint(f.arena.allocator(), "{t} by {d} seq {d}", .{ h.status, f.keyByte(h.signer), h.seq });
        };
        return null;
    }

    fn keyByte(f: *Fixture, k: Key) u8 {
        for ([_]Ed25519.KeyPair{ f.owner, f.theo, f.juno, f.spam }, 1..) |kp, i| if (std.mem.eql(u8, &pk(kp), &k)) return @intCast(i);
        return 0;
    }
};

fn expectValid(params: []const u8, state: []const u8) !void {
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, params, state, .{})).ok);
}

fn expectInvalid(params: []const u8, state: []const u8) !void {
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, params, state, .{})).ok);
}

test "records round-trip and verify; only canonical encodings parse" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    const params = try checkParams(f.params);
    const cases = [_]struct { kp: Ed25519.KeyPair, body: Body }{
        .{ .kp = f.juno, .body = .{ .open = .{ .author = Fixture.pk(f.juno), .time = 5, .kind = .pollen, .thread = @splat(0xab), .nonce = 3, .tags = &.{ 1, 5, 9999 }, .title = b64_title } } },
        .{ .kp = f.juno, .body = .{ .head = .{ .signer = Fixture.pk(f.juno), .thread = @splat(0xab), .seq = 2, .status = .merged } } },
        .{ .kp = f.theo, .body = .{ .hide = .{ .signer = Fixture.pk(f.theo), .reason = .abuse, .ids = &.{ @splat(1), @splat(2) } } } },
        .{ .kp = f.owner, .body = .{ .mods = .{ .version = 2, .mods = &.{Fixture.pk(f.theo)} } } },
        .{ .kp = f.juno, .body = .{ .title = .{ .signer = Fixture.pk(f.juno), .thread = @splat(0xab), .seq = 4, .title = b64_other } } },
        .{ .kp = f.theo, .body = .{ .other = .{ .kind = "pin", .signer = Fixture.pk(f.theo), .rest = "ab 1" } } },
        .{ .kp = f.juno, .body = .{ .link = .{ .signer = Fixture.pk(f.juno), .time = 7, .thread = @splat(0xab), .to = @splat(0xcd) } } },
        .{ .kp = f.juno, .body = .{ .link = .{ .signer = Fixture.pk(f.juno), .time = 7, .from = .{ .owner = @splat(0x12), .name = "pixie" }, .thread = @splat(0xab), .to = @splat(0xab), .rel = "blocks", .nonce = 9 } } },
    };
    for (cases) |case| {
        const l = try sign(a, case.kp, f.params, case.body);
        const rec = try parseLine(a, l);
        try testing.expectEqualStrings(l, rec.line);
        try verify(a, params, f.params, rec);
    }
    const sig = repeat("0", sig_hex_len);
    const k = repeat("11", 32);
    const id = repeat("ab", 32);
    _ = try parseLine(a, "open " ++ k ++ " 5 issue " ++ id ++ " 0 - " ++ b64_title ++ " " ++ sig);
    _ = try parseLine(a, "head " ++ k ++ " " ++ id ++ " 1 closed 2,3 " ++ sig);
    // HV-160: a title, and kinds for a later release (kept as written)
    _ = try parseLine(a, "title " ++ k ++ " " ++ id ++ " 3 " ++ b64_title ++ " " ++ sig);
    // HV-167: links, from this repository and from another
    const here = try parseLine(a, "link " ++ k ++ " 5 - " ++ id ++ " " ++ k ++ " - 0 " ++ sig);
    try testing.expect(here.body.link.from == null and here.body.link.rel.len == 0);
    const there = try parseLine(a, "link " ++ k ++ " 5 " ++ k ++ "/pixie " ++ id ++ " " ++ id ++ " duplicate 3 " ++ sig);
    try testing.expectEqualStrings("pixie", there.body.link.from.?.name);
    try testing.expectEqualStrings("duplicate", there.body.link.rel);
    const later = try parseLine(a, "post " ++ k ++ " 5 issue - - 0 " ++ b64_title ++ " " ++ sig);
    try testing.expectEqualStrings("post", later.body.other.kind);
    try testing.expectEqualStrings("5 issue - - 0 " ++ b64_title, later.body.other.rest);
    try testing.expectEqualStrings("", (try parseLine(a, "pin " ++ k ++ " " ++ sig)).body.other.rest);
    const bad = [_][]const u8{
        "open " ++ k ++ " 5 comment " ++ id ++ " 0 - " ++ b64_title ++ " " ++ sig, // not a thread's kind
        "open " ++ k ++ " 5 issue - 0 - " ++ b64_title ++ " " ++ sig, // no thread
        "open " ++ k ++ " 5 issue " ++ id ++ " 0 - - " ++ sig, // no title
        "open " ++ k ++ " 5 issue " ++ id ++ " 0 - not!b64 " ++ sig,
        "open " ++ k ++ " 5 issue " ++ id ++ " 0 3,2 " ++ b64_title ++ " " ++ sig, // tags not ascending
        "open " ++ k ++ " 5 issue " ++ id ++ " 0 2,2 " ++ b64_title ++ " " ++ sig, // twice
        "open " ++ k ++ " 5 issue " ++ id ++ " 0 0 " ++ b64_title ++ " " ++ sig, // id 0
        "open " ++ k ++ " 5 issue " ++ id ++ " 0 10000 " ++ b64_title ++ " " ++ sig, // past 9999
        "open " ++ k ++ " 5 issue " ++ id ++ " 0 07 " ++ b64_title ++ " " ++ sig, // a leading zero
        "open " ++ k ++ " 5 issue " ++ id ++ " 0 , " ++ b64_title ++ " " ++ sig,
        "head " ++ k ++ " " ++ id ++ " 0 open - " ++ sig, // seq 0
        "head " ++ k ++ " " ++ id ++ " 1 shut - " ++ sig,
        "head " ++ k ++ " " ++ id ++ " 1 open - x " ++ sig, // an extra field
        "title " ++ k ++ " " ++ id ++ " 0 " ++ b64_title ++ " " ++ sig, // seq 0
        "title " ++ k ++ " " ++ id ++ " 1 - " ++ sig, // no title
        "title " ++ k ++ " " ++ id ++ " 1 " ++ b64_title ++ " x " ++ sig, // an extra field
        "Post " ++ k ++ " x " ++ sig, // an other kind: [a-z] only
        "postsandmorethan16 " ++ k ++ " x " ++ sig, // past 16 letters
        "note " ++ k ++ "  x " ++ sig, // two spaces
        "note " ++ k ++ " x\x01 " ++ sig, // not printable
        "note - x " ++ sig, // no signer
        "link " ++ k ++ " 5 - " ++ id ++ " " ++ id ++ " - 0 " ++ sig, // a thread linking to itself
        "link " ++ k ++ " 5 " ++ k ++ "/Pixie " ++ id ++ " " ++ id ++ " - 0 " ++ sig, // not a hive name
        "link " ++ k ++ " 5 " ++ k ++ "/ " ++ id ++ " " ++ k ++ " - 0 " ++ sig, // no name
        "link " ++ k ++ " 5 " ++ k ++ " " ++ id ++ " " ++ k ++ " - 0 " ++ sig, // no "/name"
        "link " ++ k ++ " 5 - " ++ id ++ " " ++ k ++ " Blocks 0 " ++ sig, // [a-z] only
        "link " ++ k ++ " 5 - " ++ id ++ " " ++ k ++ " abcdefghijklmnopq 0 " ++ sig, // past 16 letters
        "link " ++ k ++ " 5 - " ++ id ++ " " ++ k ++ " - " ++ sig, // no nonce
        "link " ++ k ++ " 5 - " ++ id ++ " " ++ k ++ " - 0 x " ++ sig, // an extra field
    };
    for (bad) |l| try testing.expectError(error.InvalidRecord, parseLine(a, l));
    // at most 24 tags
    var tags: std.ArrayList(u8) = .empty;
    for (1..max_tags + 2) |i| try tags.print(a, "{s}{d}", .{ if (i > 1) "," else "", i });
    const tl = try std.fmt.allocPrint(a, "head " ++ k ++ " " ++ id ++ " 1 open {s} " ++ sig, .{tags.items});
    try testing.expectError(error.InvalidRecord, parseLine(a, tl));
}

test "sizes are the contract's to check: a title is 1 to 256 bytes" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const sig = repeat("0", sig_hex_len);
    const k = repeat("11", 32);
    const id = repeat("ab", 32);
    const enc = std.base64.standard.Encoder;
    const raw = try a.alloc(u8, max_title + 1);
    @memset(raw, 'x');
    for ([_]usize{ max_title, max_title + 1 }) |n| {
        const b = try a.alloc(u8, enc.calcSize(n));
        _ = enc.encode(b, raw[0..n]);
        const l = try std.mem.concat(a, u8, &.{ "open " ++ k ++ " 5 issue " ++ id ++ " 0 - ", b, " " ++ sig });
        if (n == max_title) _ = try parseLine(a, l) else try testing.expectError(error.InvalidRecord, parseLine(a, l));
    }
}

test "params: a buzz's and a part" {
    const f = try Fixture.init(5);
    defer f.deinit();
    const a = f.arena.allocator();
    const p = try checkParams(f.params);
    try testing.expectEqual(Fixture.pk(f.owner), p.buzz.owner);
    try testing.expectEqual(@as(u8, 5), p.buzz.difficulty);
    try testing.expectEqualSlices(u8, f.buzz, p.buzz_raw);
    try testing.expectEqual(@as(u16, 0), p.part);
    try testing.expectEqual(@as(u16, 300), (try checkParams(try indexParams(a, f.buzz, 300))).part);
    try testing.expectError(error.InvalidParams, checkParams(f.buzz[0..33]));
    try testing.expect((try t.validate(Self, "short", empty_state, .{})) == .err);
    // an open's work hash, as web/threads.js workId computes it (tests/threads_test.js)
    const q = try indexParams(a, try L.buzzParams(a, try records.hiveParams(a, @as(Key, @splat(0xab)), "hive"), 4, 0), 300);
    const open = "open " ++ records.repeat("11", 32) ++ " 5 issue " ++ records.repeat("cd", 32) ++ " 7 1,4 e30=";
    try testing.expectEqualStrings("e3c98dfaf7b78183b571875aea528066f4aab0e4ccd3791f30801037a01d5cfe", &std.fmt.bytesToHex(L.workId(contract_type, q, open), .lower));
}

test "opens and their heads: the author's, the owner's and a mod's; a keeper's beats the author's, then the highest seq" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const o = try f.open(f.juno, &.{ 1, 3 });
    var s = try f.apply(empty_state, &.{ try f.mods(1, &.{Fixture.pk(f.theo)}, &.{}), o.line, try f.head(f.juno, o.thread, 1, .open, &.{ 1, 3 }) });
    try expectValid(f.params, s);
    try testing.expectEqualStrings("open by 3 seq 1", (try f.headOf(s, o.thread)).?);
    // a stranger's head is dropped, whatever its seq
    s = try f.apply(s, &.{try f.head(f.spam, o.thread, 9, .closed, &.{})});
    try testing.expectEqualStrings("open by 3 seq 1", (try f.headOf(s, o.thread)).?);
    // the author retags with a higher seq
    s = try f.apply(s, &.{try f.head(f.juno, o.thread, 2, .open, &.{1})});
    try testing.expectEqualStrings("open by 3 seq 2", (try f.headOf(s, o.thread)).?);
    // a mod closes it; the author can't reopen, even with a far higher seq; the owner can
    s = try f.apply(s, &.{try f.head(f.theo, o.thread, 1, .closed, &.{})});
    try testing.expectEqualStrings("closed by 2 seq 1", (try f.headOf(s, o.thread)).?);
    s = try f.apply(s, &.{try f.head(f.juno, o.thread, records.max_int, .open, &.{2})});
    try testing.expectEqualStrings("closed by 2 seq 1", (try f.headOf(s, o.thread)).?);
    s = try f.apply(s, &.{try f.head(f.owner, o.thread, 4, .open, &.{ 2, 4 })});
    try testing.expectEqualStrings("open by 1 seq 4", (try f.headOf(s, o.thread)).?);
    // an older head that arrives late changes nothing; one head per thread
    try testing.expectEqualStrings(s, try f.apply(s, &.{try f.head(f.juno, o.thread, 2, .merged, &.{})}));
    try testing.expectEqual(@as(usize, 1), (try f.records_(s, .head)).len);
    try expectValid(f.params, s);
    // ties: the smaller line
    const x = try f.head(f.theo, o.thread, 10, .closed, &.{});
    const y = try f.head(f.owner, o.thread, 10, .merged, &.{});
    const tie = try f.apply(s, &.{ x, y });
    const want = if (std.mem.order(u8, x, y) == .lt) "closed by 2 seq 10" else "merged by 1 seq 10";
    try testing.expectEqualStrings(want, (try f.headOf(tie, o.thread)).?);
    try testing.expectEqualStrings(tie, try f.apply(s, &.{ y, x }));
}

test "orphan heads (a thread with no open here): the owner's and mods' only, at most 64" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    const old: Id = @splat(0x0d); // an old buzz thread
    var s = try f.apply(empty_state, &.{ try f.mods(1, &.{Fixture.pk(f.theo)}, &.{}), try f.head(f.juno, old, 5, .closed, &.{}) });
    try testing.expect((try f.headOf(s, old)) == null);
    s = try f.apply(s, &.{ try f.head(f.theo, old, 1, .closed, &.{1}), try f.head(f.owner, old, 2, .open, &.{}) });
    try testing.expectEqualStrings("open by 1 seq 2", (try f.headOf(s, old)).?);
    try expectValid(f.params, s);
    // 64 more: the 65 orphan threads keep the 64 smallest lines, in any order
    var lines: std.ArrayList([]const u8) = .empty;
    for (0..max_orphans) |i| {
        var th: Id = @splat(0x50);
        th[1] = @intCast(i);
        try lines.append(a, try f.head(f.owner, th, 1, .closed, &.{}));
    }
    const all = try std.mem.concat(a, u8, lines.items);
    const full = try f.apply(s, &.{all});
    try testing.expectEqual(@as(usize, max_orphans), (try f.records_(full, .head)).len);
    try expectValid(f.params, full);
    var rev: std.ArrayList([]const u8) = .empty;
    var i = lines.items.len;
    while (i > 0) : (i -= 1) try rev.append(a, lines.items[i - 1]);
    try testing.expectEqualStrings(full, try f.apply(try f.apply(empty_state, &.{ try f.mods(1, &.{Fixture.pk(f.theo)}, &.{}), try std.mem.concat(a, u8, rev.items) }), &.{ try f.head(f.theo, old, 1, .closed, &.{1}), try f.head(f.owner, old, 2, .open, &.{}) }));
    // an author's head on their own thread isn't an orphan and doesn't count
    const o = try f.open(f.juno, &.{});
    const more = try f.apply(full, &.{ o.line, try f.head(f.juno, o.thread, 1, .open, &.{}) });
    try testing.expectEqual(@as(usize, max_orphans + 1), (try f.records_(more, .head)).len);
}

test "HV-160: titles: the open's author, the owner or a mod; a keeper's beats the author's, then the highest seq; one per thread" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const o = try f.open(f.juno, &.{});
    var s = try f.apply(empty_state, &.{ try f.mods(1, &.{Fixture.pk(f.theo)}, &.{}), o.line, try f.title(f.juno, o.thread, 1, b64_other) });
    try expectValid(f.params, s);
    try testing.expectEqualStrings(b64_other ++ " by 3 seq 1", (try f.titleOf(s, o.thread)).?);
    // a stranger's is dropped, whatever its seq
    s = try f.apply(s, &.{try f.title(f.spam, o.thread, 9, b64_title)});
    try testing.expectEqualStrings(b64_other ++ " by 3 seq 1", (try f.titleOf(s, o.thread)).?);
    // the author again, a higher seq
    s = try f.apply(s, &.{try f.title(f.juno, o.thread, 2, b64_title)});
    try testing.expectEqualStrings(b64_title ++ " by 3 seq 2", (try f.titleOf(s, o.thread)).?);
    // a mod's beats the author's, even a far higher seq after it
    s = try f.apply(s, &.{ try f.title(f.theo, o.thread, 1, b64_other), try f.title(f.juno, o.thread, records.max_int, b64_title) });
    try testing.expectEqualStrings(b64_other ++ " by 2 seq 1", (try f.titleOf(s, o.thread)).?);
    try testing.expectEqual(@as(usize, 1), (try f.records_(s, .title)).len);
    try expectValid(f.params, s);
    // no open here (an old buzz thread): no title, not even the owner's
    const old: Id = @splat(0x0d);
    s = try f.apply(s, &.{try f.title(f.owner, old, 1, b64_title)});
    try testing.expect((try f.titleOf(s, old)) == null);
    // a hidden title goes, and a banned key's
    const ot = try f.open(f.juno, &.{});
    const tl = try f.title(f.juno, ot.thread, 1, b64_other);
    s = try f.apply(s, &.{ ot.line, tl });
    try testing.expect((try f.titleOf(s, ot.thread)) != null);
    s = try f.apply(s, &.{try f.hide(f.theo, &.{recordId(tl[0 .. tl.len - 2 - sig_hex_len])})});
    try testing.expect((try f.titleOf(s, ot.thread)) == null);
    try expectValid(f.params, s);
}

test "HV-174: at most 128 titles in a part: the owner's and mods' first, then by line" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    var lines: std.ArrayList(u8) = .empty;
    try lines.appendSlice(a, try f.mods(1, &.{Fixture.pk(f.theo)}, &.{}));
    var titled: std.ArrayList([]const u8) = .empty;
    var threads: std.ArrayList(Id) = .empty;
    for (0..max_titles + 4) |i| {
        const kp = records.testKeyPair(@intCast(40 + i / 30));
        const o = try f.open(kp, &.{});
        try lines.appendSlice(a, o.line);
        const tl = try f.title(kp, o.thread, 1, b64_other);
        try lines.appendSlice(a, tl);
        try titled.append(a, tl[0 .. tl.len - 1]);
        try threads.append(a, o.thread);
    }
    const by_mod = try f.title(f.theo, threads.items[threads.items.len - 1], 1, b64_title);
    try lines.appendSlice(a, by_mod);
    const s = try f.apply(empty_state, &.{lines.items});
    const kept = try f.records_(s, .title);
    try testing.expectEqual(@as(usize, max_titles), kept.len);
    try testing.expect(std.mem.indexOf(u8, s, by_mod) != null);
    // the authors' that stay are the smallest lines
    std.mem.sort([]const u8, titled.items[0 .. titled.items.len - 1], {}, struct {
        fn lt(_: void, x: []const u8, y: []const u8) bool {
            return std.mem.order(u8, x, y) == .lt;
        }
    }.lt);
    for (titled.items[0 .. titled.items.len - 1], 0..) |tl, i| try testing.expectEqual(i < max_titles - 1, std.mem.indexOf(u8, s, tl) != null);
    try expectValid(f.params, s);
}

test "HV-174: other kinds: one per unsigned part over every line, even with a longer line between two copies" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    const k = std.fmt.bytesToHex(Fixture.pk(f.owner), .lower);
    const lines = [_][]const u8{
        try std.fmt.allocPrint(a, "foo {s} {s}", .{ &k, repeat("0", sig_hex_len) }),
        try std.fmt.allocPrint(a, "foo {s} a {s}", .{ &k, repeat("1", sig_hex_len) }),
        try std.fmt.allocPrint(a, "foo {s} {s}", .{ &k, repeat("f", sig_hex_len) }),
    };
    var recs: [3]Record = undefined;
    for (lines, &recs) |l, *r| r.* = try parseLine(a, l);
    const kept = try normalize(a, Fixture.pk(f.owner), &recs);
    try testing.expectEqual(@as(usize, 2), kept.len);
    try testing.expectEqualStrings(lines[0], kept[0].line);
    try testing.expectEqualStrings(lines[1], kept[1].line);
}

test "HV-160: other kinds: the owner's and mods' kept as written, at most 64, the owner's first; a stranger's dropped" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    var s = try f.apply(empty_state, &.{ try f.mods(1, &.{Fixture.pk(f.theo)}, &.{}), try f.other(f.theo, "pin", "ab 1"), try f.other(f.juno, "pin", "cd 2") });
    try expectValid(f.params, s);
    const kept = try f.records_(s, .other);
    try testing.expectEqual(@as(usize, 1), kept.len);
    try testing.expectEqualStrings("ab 1", kept[0].body.other.rest);
    // 70 from a mod and 2 from the owner: the owner's 2 and 62 of the mod's, by line
    var lines: std.ArrayList(u8) = .empty;
    for (0..70) |i| try lines.appendSlice(a, try f.other(f.theo, "note", try std.fmt.allocPrint(a, "{d}", .{i})));
    try lines.appendSlice(a, try f.other(f.owner, "note", "x"));
    try lines.appendSlice(a, try f.other(f.owner, "note", "y"));
    s = try f.apply(s, &.{lines.items});
    const many = try f.records_(s, .other);
    try testing.expectEqual(@as(usize, max_others), many.len);
    var owners: usize = 0;
    for (many) |r| if (std.mem.eql(u8, &r.body.other.signer, &Fixture.pk(f.owner))) {
        owners += 1;
    };
    try testing.expectEqual(@as(usize, 2), owners);
    try expectValid(f.params, s);
    // past 1 KiB: refused as a record
    const long = try a.alloc(u8, max_other_line);
    @memset(long, 'z');
    try testing.expectError(error.InvalidRecord, sign(a, f.theo, f.params, .{ .other = .{ .kind = "note", .signer = Fixture.pk(f.theo), .rest = long } }));
}

test "HV-174: links: anyone's, one per (signer, from, thread, to, rel), the earliest; each signer's its own" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const x: Id = @splat(0x0a);
    const y: Id = @splat(0x0b);
    const z: Id = @splat(0x0c);
    const pixie: From = .{ .owner = @splat(0x12), .name = "pixie" };
    var s = try f.apply(empty_state, &.{ try f.mods(1, &.{Fixture.pk(f.theo)}, &.{}), try f.link(f.juno, null, x, y, 100) });
    try expectValid(f.params, s);
    try testing.expectEqualStrings("3:10>11", try f.linksOf(s));
    // the same link from someone else: both kept, each its signer's (readers show it once)
    s = try f.apply(s, &.{try f.link(f.spam, null, x, y, 50)});
    try testing.expectEqual(@as(usize, 2), (try f.records_(s, .link)).len);
    // the same signer again, earlier: the earlier stays, one per signer
    s = try f.apply(s, &.{ try f.link(f.juno, null, x, y, 20), try f.link(f.juno, null, x, y, 300) });
    try testing.expectEqual(@as(usize, 2), (try f.records_(s, .link)).len);
    var juno_time: u64 = 0;
    for (try f.records_(s, .link)) |r| if (std.mem.eql(u8, &r.body.link.signer, &Fixture.pk(f.juno))) {
        juno_time = r.body.link.time;
    };
    try testing.expectEqual(@as(u64, 20), juno_time);
    // another repository's thread, another target, a relation: each its own
    s = try f.apply(s, &.{ try f.link(f.juno, pixie, x, y, 100), try f.link(f.juno, null, x, z, 100) });
    try testing.expectEqual(@as(usize, 4), (try f.records_(s, .link)).len);
    const rel = try f.line(f.juno, .{ .link = try stampLink(f.arena.allocator(), f.params, .{ .signer = Fixture.pk(f.juno), .time = 100, .thread = x, .to = y, .rel = "blocks" }) });
    s = try f.apply(s, &.{rel});
    try testing.expectEqual(@as(usize, 5), (try f.records_(s, .link)).len);
    try expectValid(f.params, s);
    // a hidden link goes; a banned key's go, and only theirs
    s = try f.apply(s, &.{try f.hide(f.owner, &.{recordId(rel[0 .. rel.len - 2 - sig_hex_len])})});
    try testing.expectEqual(@as(usize, 4), (try f.records_(s, .link)).len);
    s = try f.apply(s, &.{try f.mods(2, &.{Fixture.pk(f.theo)}, &.{Fixture.pk(f.juno)})});
    try testing.expectEqualStrings("4:10>11", try f.linksOf(s));
    try expectValid(f.params, s);
}

test "HV-174: one key's copies of another's links can't erase them: not by the per-signer cap, not with a ban" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    const from: Id = @splat(0x01);
    const one: Id = @splat(0x21);
    const two: Id = @splat(0x22);
    // juno links `from` to two threads, at real times
    const legit = try std.mem.concat(a, u8, &.{ try f.link(f.juno, null, from, one, 1_764_000_000), try f.link(f.juno, null, from, two, 1_764_000_000) });
    var s = try f.apply(empty_state, &.{ try f.mods(1, &.{Fixture.pk(f.theo)}, &.{}), legit });
    // spam: 32 links dated 0 to other threads, then copies of juno's, dated 1
    var spam: std.ArrayList(u8) = .empty;
    for (0..max_signer_links) |i| {
        var to: Id = @splat(0x40);
        to[1] = @intCast(i);
        try spam.appendSlice(a, try f.link(f.spam, null, from, to, 0));
    }
    try spam.appendSlice(a, try f.link(f.spam, null, from, one, 1));
    try spam.appendSlice(a, try f.link(f.spam, null, from, two, 1));
    s = try f.apply(s, &.{spam.items});
    var junos: usize = 0;
    for (try f.records_(s, .link)) |r| junos += @intFromBool(std.mem.eql(u8, &r.body.link.signer, &Fixture.pk(f.juno)));
    try testing.expectEqual(@as(usize, 2), junos);
    try expectValid(f.params, s);
    // a ban of the copying key leaves juno's
    s = try f.apply(s, &.{try f.mods(2, &.{Fixture.pk(f.theo)}, &.{Fixture.pk(f.spam)})});
    try testing.expectEqualStrings("3:1>33 3:1>34", try f.linksOf(s));
    try expectValid(f.params, s);
}

test "HV-174: a hide naming a key drops all its links in the part, not its opens" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    const o = try f.open(f.spam, &.{});
    var lines: std.ArrayList(u8) = .empty;
    for (0..20) |i| {
        var to: Id = @splat(0x50);
        to[1] = @intCast(i);
        try lines.appendSlice(a, try f.link(f.spam, null, @splat(0x02), to, 100 + i));
    }
    var s = try f.apply(empty_state, &.{ o.line, lines.items, try f.link(f.juno, null, @splat(0x02), @splat(0x03), 5) });
    try testing.expectEqual(@as(usize, 21), (try f.records_(s, .link)).len);
    s = try f.apply(s, &.{try f.hide(f.owner, &.{Fixture.pk(f.spam)})});
    try testing.expectEqualStrings("3:2>3", try f.linksOf(s));
    try testing.expectEqual(@as(usize, 1), (try f.records_(s, .open)).len);
    try expectValid(f.params, s);
}

test "HV-174: a link naming this repository by name is refused (it's written -)" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const self: From = .{ .owner = Fixture.pk(f.owner), .name = "hive" };
    const other: From = .{ .owner = Fixture.pk(f.owner), .name = "hive2" };
    try testing.expectEqualStrings("a link naming this repository by name (it's written \"-\")", try f.refused(empty_state, try f.link(f.juno, self, @splat(1), @splat(1), 5)));
    const s = try f.apply(empty_state, &.{try f.link(f.juno, other, @splat(1), @splat(1), 5)});
    try testing.expectEqual(@as(usize, 1), (try f.records_(s, .link)).len);
    try expectInvalid(f.params, try std.mem.concat(f.arena.allocator(), u8, &.{ empty_state, try f.link(f.juno, self, @splat(1), @splat(2), 5) }));
}

test "HV-167: links: at most 32 per signer, the earliest (the owner and mods: no limit), then 192, keepers' first" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    const from: Id = @splat(0x01);
    const target = struct {
        fn id(i: usize) Id {
            var to: Id = @splat(0x02);
            std.mem.writeInt(u16, to[0..2], @intCast(i), .big);
            return to;
        }
    }.id;
    // juno: 35 links, the last 3 latest; theo (a mod): 40
    var juno: std.ArrayList(u8) = .empty;
    for (0..max_signer_links + 3) |i| try juno.appendSlice(a, try f.link(f.juno, null, from, target(i), 1000 + i));
    var theo: std.ArrayList(u8) = .empty;
    for (0..40) |i| try theo.appendSlice(a, try f.link(f.theo, null, from, target(100 + i), 5000 + i));
    const s = try f.apply(empty_state, &.{ try f.mods(1, &.{Fixture.pk(f.theo)}, &.{}), juno.items, theo.items });
    try expectValid(f.params, s);
    var n_juno: usize = 0;
    var latest: u64 = 0;
    for (try f.records_(s, .link)) |r| if (std.mem.eql(u8, &r.body.link.signer, &Fixture.pk(f.juno))) {
        n_juno += 1;
        latest = @max(latest, r.body.link.time);
    };
    try testing.expectEqual(@as(usize, max_signer_links), n_juno);
    try testing.expectEqual(@as(u64, 1000 + max_signer_links - 1), latest);
    try testing.expectEqual(@as(usize, max_signer_links + 40), (try f.records_(s, .link)).len);

    // strangers fill the part; a later stranger's falls out, an earlier one pushes the latest out;
    // a mod's stays, whatever its time
    var lines: std.ArrayList([]const u8) = .empty;
    for (0..max_links) |i| try lines.append(a, try f.link(records.testKeyPair(@intCast(10 + i / max_signer_links)), null, from, target(i), 2000 + i));
    const full = try f.apply(empty_state, &.{try std.mem.concat(a, u8, lines.items)});
    try testing.expectEqual(@as(usize, max_links), (try f.records_(full, .link)).len);
    try expectValid(f.params, full);
    const late = try f.link(f.juno, null, from, target(1000), 9000);
    try testing.expectEqualStrings(full, try f.apply(full, &.{late}));
    const early = try f.link(f.juno, null, from, target(1001), 1);
    const s2 = try f.apply(full, &.{early});
    try testing.expect(std.mem.indexOf(u8, s2, early) != null);
    try testing.expect(std.mem.indexOf(u8, s2, lines.items[lines.items.len - 1]) == null);
    const by_mod = try f.link(f.owner, null, from, target(1002), 9999);
    const s3 = try f.apply(s2, &.{by_mod});
    try testing.expect(std.mem.indexOf(u8, s3, by_mod) != null);
    try testing.expectEqual(@as(usize, max_links), (try f.records_(s3, .link)).len);
    try expectValid(f.params, s3);
    // the same set in another order: the same state
    var rev: std.ArrayList([]const u8) = .empty;
    try rev.append(a, by_mod);
    try rev.append(a, late);
    try rev.append(a, early);
    var i = lines.items.len;
    while (i > 0) : (i -= 1) try rev.append(a, lines.items[i - 1]);
    try testing.expectEqualStrings(s3, try f.apply(empty_state, &.{try std.mem.concat(a, u8, rev.items)}));
}

test "HV-174: links by rank: keepers', then a thread's author's from it, then everyone's; a backdated flood can't push the author's out" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    const o = try f.open(f.juno, &.{});
    const target = struct {
        fn id(i: usize) Id {
            var to: Id = @splat(0x06);
            std.mem.writeInt(u16, to[0..2], @intCast(i), .big);
            return to;
        }
    }.id;
    // juno, who opened o here, links from o at a real time; a stranger's link from o too
    const mine = try f.link(f.juno, null, o.thread, target(9000), 1_764_000_000);
    const strangers_from_o = try f.link(f.spam, null, o.thread, target(9001), 1_764_000_000);
    // a flood dated 1970 from free keys fills the part
    var flood: std.ArrayList(u8) = .empty;
    for (0..max_links) |i| try flood.appendSlice(a, try f.link(records.testKeyPair(@intCast(30 + i / max_signer_links)), null, @splat(0x09), target(i), i));
    const s = try f.apply(empty_state, &.{ o.line, mine, strangers_from_o, flood.items });
    try testing.expectEqual(@as(usize, max_links), (try f.records_(s, .link)).len);
    try testing.expect(std.mem.indexOf(u8, s, mine) != null);
    try testing.expect(std.mem.indexOf(u8, s, strangers_from_o) == null);
    try expectValid(f.params, s);
    // another repository's thread with the same id gives no rank: its author isn't known here
    const away = try f.link(f.juno, .{ .owner = @splat(0x12), .name = "pixie" }, o.thread, target(9002), 1_764_000_000);
    try testing.expectEqualStrings(s, try f.apply(s, &.{away}));
}

test "HV-167: proof of work on links, as on opens" {
    const f = try Fixture.init(8);
    defer f.deinit();
    const a = f.arena.allocator();
    const good = try f.link(f.juno, null, @splat(1), @splat(2), 5);
    try testing.expect(L.work(L.workId(contract_type, f.params, good[0 .. good.len - 2 - sig_hex_len])) >= 8);
    const s = try f.apply(empty_state, &.{good});
    try expectValid(f.params, s);
    var x = (try parseLine(a, good[0 .. good.len - 1])).body.link;
    x.nonce += 1;
    while (L.work(L.workId(contract_type, f.params, try formatBody(a, .{ .link = x }))) >= 8) x.nonce += 1;
    try testing.expectEqualStrings("a link without enough proof of work", try f.refused(s, try f.line(f.juno, .{ .link = x })));
    try expectInvalid(f.params, try std.mem.concat(a, u8, &.{ empty_state, try f.line(f.juno, .{ .link = x }) }));
}

test "at most 32 opens per author, the earliest; the owner and mods have no limit" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    var juno: std.ArrayList([]const u8) = .empty;
    var theo: std.ArrayList(u8) = .empty;
    for (0..max_author_opens + 3) |_| try juno.append(a, (try f.open(f.juno, &.{})).line);
    for (0..max_author_opens + 3) |_| try theo.appendSlice(a, (try f.open(f.theo, &.{})).line);
    var later: std.ArrayList(u8) = .empty;
    for (juno.items[1..]) |l| try later.appendSlice(a, l);
    const s = try f.apply(empty_state, &.{ try f.mods(1, &.{Fixture.pk(f.theo)}, &.{}), later.items, juno.items[0], theo.items });
    try expectValid(f.params, s);
    var n_juno: usize = 0;
    var n_theo: usize = 0;
    for (try f.records_(s, .open)) |r| {
        if (std.mem.eql(u8, &r.body.open.author, &Fixture.pk(f.juno))) n_juno += 1 else n_theo += 1;
    }
    try testing.expectEqual(@as(usize, max_author_opens), n_juno);
    try testing.expectEqual(@as(usize, max_author_opens + 3), n_theo);
    try testing.expect(std.mem.indexOf(u8, s, juno.items[0]) != null);
    try testing.expect(std.mem.indexOf(u8, s, juno.items[juno.items.len - 1]) == null);
}

test "448 opens: past that, the earliest by (time, line) stay, in any order; the rest go to the next part" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    // 14 strangers, 32 opens each
    var lines: std.ArrayList([]const u8) = .empty;
    for (0..max_opens) |i| try lines.append(a, (try f.open(records.testKeyPair(@intCast(10 + i / max_author_opens)), &.{})).line);
    const full = try f.apply(empty_state, &.{try std.mem.concat(a, u8, lines.items)});
    try expectValid(f.params, full);
    // a later one falls out; an earlier one (an older time) pushes the latest out
    const late = try f.open(f.juno, &.{});
    try testing.expectEqualStrings(full, try f.apply(full, &.{late.line}));
    const early = try f.openAt(f.juno, &.{}, 1_600_000_000);
    const s = try f.apply(full, &.{early.line});
    try testing.expect(std.mem.indexOf(u8, s, early.line) != null);
    try testing.expect(std.mem.indexOf(u8, s, lines.items[lines.items.len - 1]) == null);
    try testing.expectEqual(@as(usize, max_opens), (try f.records_(s, .open)).len);
    try expectValid(f.params, s);
    // the same set in another order: the same state
    var rev: std.ArrayList([]const u8) = .empty;
    try rev.append(a, early.line);
    try rev.append(a, late.line);
    var i = lines.items.len;
    while (i > 0) : (i -= 1) try rev.append(a, lines.items[i - 1]);
    try testing.expectEqualStrings(s, try f.apply(empty_state, &.{try std.mem.concat(a, u8, rev.items)}));
    // a head of an open that fell out: the author's goes, a mod's stays as an orphan
    const gone = lines.items[lines.items.len - 1];
    const thread = (try parseLine(a, gone[0 .. gone.len - 1])).body.open.thread;
    const s2 = try f.apply(s, &.{try f.head(f.owner, thread, 1, .closed, &.{})});
    try testing.expectEqualStrings("closed by 1 seq 1", (try f.headOf(s2, thread)).?);
    // a state holding 449 isn't valid
    try expectInvalid(f.params, try std.mem.concat(a, u8, &.{ empty_state, try std.mem.concat(a, u8, lines.items), early.line }));
}

test "hides: opens and heads, by the owner and mods; tombstones; at most 32" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    const spam = try f.open(f.spam, &.{});
    const spam_head = try f.head(f.spam, spam.thread, 1, .open, &.{});
    const fine = try f.open(f.juno, &.{});
    var s = try f.apply(empty_state, &.{ spam.line, spam_head, fine.line, try f.hide(f.juno, &.{spam.id}) });
    try testing.expectEqual(@as(usize, 2), (try f.records_(s, .open)).len);
    try testing.expect(std.mem.indexOf(u8, s, "hide ") == null);
    s = try f.apply(s, &.{ try f.mods(1, &.{Fixture.pk(f.theo)}, &.{}), try f.hide(f.theo, &.{spam.id}) });
    try expectValid(f.params, s);
    try testing.expectEqual(@as(usize, 1), (try f.records_(s, .open)).len);
    try testing.expect((try f.headOf(s, spam.thread)) == null); // its author no longer has an open here
    try testing.expectEqualStrings(s, try f.apply(s, &.{ spam.line, spam_head }));
    // a head hidden by id
    const h = try f.head(f.owner, fine.thread, 1, .closed, &.{});
    s = try f.apply(s, &.{h});
    try testing.expectEqualStrings("closed by 1 seq 1", (try f.headOf(s, fine.thread)).?);
    s = try f.apply(s, &.{try f.hide(f.owner, &.{recordId(h[0 .. h.len - 2 - sig_hex_len])})});
    try testing.expect((try f.headOf(s, fine.thread)) == null);
    // 32 hides at most: the owner's first, then the smallest lines; never refused
    const mods = try f.mods(1, &.{Fixture.pk(f.theo)}, &.{});
    var hides: std.ArrayList(u8) = .empty;
    for (0..max_hides - 1) |i| try hides.appendSlice(a, try f.hide(f.theo, &.{@as(Id, @splat(@intCast(i)))}));
    const nearly = try f.apply(empty_state, &.{ mods, hides.items });
    try expectValid(f.params, nearly);
    // two 32nd hides on two peers: each takes the other's state, to the same state
    const h1 = try f.hide(f.theo, &.{@as(Id, @splat(0xa1))});
    const h2 = try f.hide(f.owner, &.{@as(Id, @splat(0xa2))});
    const peer_a = try f.apply(nearly, &.{h1});
    const peer_b = try f.apply(nearly, &.{h2});
    const ab = (try t.update(Self, f.params, peer_a, &.{.{ .state = peer_b }})).ok.new_state;
    const ba = (try t.update(Self, f.params, peer_b, &.{.{ .state = peer_a }})).ok.new_state;
    try testing.expectEqualStrings(ab, ba);
    try testing.expectEqual(@as(usize, max_hides), (try f.records_(ab, .hide)).len);
    try testing.expect(std.mem.indexOf(u8, ab, h2) != null); // the owner's stays
    try expectValid(f.params, ab);
    // and an open after them still merges
    const later = try f.open(f.juno, &.{});
    try testing.expect(std.mem.indexOf(u8, try f.apply(ab, &.{ h1, later.line }), later.line) != null);
}

test "past 448 opens, the owner's and mods' stay: opens dated 1970 push out only others'" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    const mods = try f.mods(1, &.{Fixture.pk(f.theo)}, &.{});
    var lines: std.ArrayList(u8) = .empty;
    try lines.appendSlice(a, mods);
    for (0..max_opens - 1) |i| try lines.appendSlice(a, (try f.open(if (i % 2 == 0) f.owner else f.theo, &.{})).line);
    const juno = try f.open(f.juno, &.{});
    try lines.appendSlice(a, juno.line);
    const full = try f.apply(empty_state, &.{lines.items});
    try testing.expectEqual(@as(usize, max_opens), (try f.records_(full, .open)).len);
    // a spammer's opens dated 1970: juno's (a stranger's) goes, no keeper's
    var spam: std.ArrayList(u8) = .empty;
    for (0..3) |i| try spam.appendSlice(a, (try f.openAt(f.spam, &.{}, i)).line);
    const s = try f.apply(full, &.{spam.items});
    try testing.expectEqual(@as(usize, max_opens), (try f.records_(s, .open)).len);
    try testing.expect(std.mem.indexOf(u8, s, juno.line) == null);
    var keepers: usize = 0;
    for (try f.records_(s, .open)) |r| {
        if (!std.mem.eql(u8, &r.body.open.author, &Fixture.pk(f.spam))) keepers += 1;
    }
    try testing.expectEqual(@as(usize, max_opens - 1), keepers);
    try expectValid(f.params, s);
    try testing.expectEqualStrings(s, try f.apply(empty_state, &.{ spam.items, lines.items }));
}

test "a mod's head isn't lost: kept over a later author's head, it stays when the open is hidden" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const o = try f.open(f.juno, &.{});
    const mods = try f.mods(1, &.{Fixture.pk(f.theo)}, &.{});
    var s = try f.apply(empty_state, &.{ mods, o.line, try f.head(f.theo, o.thread, 1, .closed, &.{}), try f.head(f.juno, o.thread, 2, .open, &.{}) });
    try testing.expectEqualStrings("closed by 2 seq 1", (try f.headOf(s, o.thread)).?);
    s = try f.apply(s, &.{try f.hide(f.owner, &.{o.id})});
    try testing.expectEqualStrings("closed by 2 seq 1", (try f.headOf(s, o.thread)).?); // now an orphan
    try expectValid(f.params, s);
}

test "cost guards: more lines than a full state, or an update past a state's size, refused unread" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    var lines: std.ArrayList(u8) = .empty;
    try lines.appendSlice(a, empty_state);
    for (0..max_lines + 1) |i| {
        var th: Id = @splat(0x44);
        std.mem.writeInt(u16, th[0..2], @intCast(i), .big);
        try lines.appendSlice(a, try f.head(f.owner, th, 1, .closed, &.{}));
    }
    try expectInvalid(f.params, lines.items);
    try testing.expect((try t.update(Self, f.params, empty_state, &.{.{ .delta = lines.items[empty_state.len..] }})) == .err);
    const huge = try a.alloc(u8, max_update + 1);
    @memset(huge, 'x');
    try testing.expect((try t.update(Self, f.params, empty_state, &.{.{ .delta = huge }})) == .err);
}

test "cost guards across a call: its parts together bring at most a full state's new records" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    var heads: std.ArrayList([]const u8) = .empty;
    for (0..4400) |i| {
        var th: Id = @splat(0x45);
        std.mem.writeInt(u16, th[0..2], @intCast(i), .big);
        try heads.append(a, try f.head(f.owner, th, 1, .closed, &.{}));
    }
    const h = heads.items;
    // (a) one part of a full state's worth of new records: taken
    try testing.expect((try t.update(Self, f.params, empty_state, &.{.{ .delta = try std.mem.concat(a, u8, h[0..max_lines]) }})) == .ok);
    // (b) two parts, together past it: refused (each alone is taken)
    try testing.expect((try t.update(Self, f.params, empty_state, &.{ .{ .delta = try std.mem.concat(a, u8, h[0..1000]) }, .{ .delta = try std.mem.concat(a, u8, h[1000..2000]) } })) == .err);
    // (c) a state and a delta together past it: refused (the state keeps 64
    // orphan heads, all new to an empty state; the delta a full part's worth)
    const part = try f.apply(empty_state, &.{try std.mem.concat(a, u8, h[0..600])});
    try testing.expect((try t.update(Self, f.params, empty_state, &.{.{ .delta = try std.mem.concat(a, u8, h[2000 .. 2000 + max_lines]) }})) == .ok);
    try testing.expect((try t.update(Self, f.params, empty_state, &.{.{ .state_and_delta = .{ .state = part, .delta = try std.mem.concat(a, u8, h[2000 .. 2000 + max_lines]) } }})) == .err);
    // (d) lines already known, or repeated within the call, don't count
    try testing.expect((try t.update(Self, f.params, part, &.{ .{ .state = part }, .{ .delta = try std.mem.concat(a, u8, h[0..900]) } })) == .ok);
    try testing.expect((try t.update(Self, f.params, empty_state, &.{ .{ .delta = try std.mem.concat(a, u8, h[0..700]) }, .{ .delta = try std.mem.concat(a, u8, h[0..700]) } })) == .ok);
}

test "bans drop a key's opens and heads" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const o = try f.open(f.spam, &.{});
    var s = try f.apply(empty_state, &.{ o.line, try f.head(f.spam, o.thread, 1, .open, &.{}), try f.mods(1, &.{}, &.{Fixture.pk(f.spam)}) });
    try testing.expectEqual(@as(usize, 0), (try f.records_(s, .open)).len);
    try testing.expectEqual(@as(usize, 0), (try f.records_(s, .head)).len);
    s = try f.apply(s, &.{try f.mods(2, &.{}, &.{})});
    try testing.expectEqual(@as(usize, 0), (try f.records_(s, .open)).len); // gone for good from this peer, as the buzz's
    try expectValid(f.params, s);
}

test "mods carry over: the buzz's owner-signed record, for this instance only" {
    const buzz = @import("buzz");
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    const o = try f.open(f.juno, &.{});
    const buzz_mods = try std.fmt.allocPrint(a, "{s}\n", .{try buzz.sign(a, f.owner, f.buzz, .{ .mods = .{ .version = 1, .mods = &.{Fixture.pk(f.theo)} } })});
    try testing.expectEqualStrings(buzz_mods, try f.mods(1, &.{Fixture.pk(f.theo)}, &.{}));
    const s = try f.apply(empty_state, &.{ o.line, buzz_mods, try f.head(f.theo, o.thread, 1, .closed, &.{}) });
    try expectValid(f.params, s);
    try testing.expectEqualStrings("closed by 2 seq 1", (try f.headOf(s, o.thread)).?);
    const by_theo = try std.fmt.allocPrint(a, "{s}\n", .{try buzz.sign(a, f.theo, f.buzz, .{ .mods = .{ .version = 5 } })});
    try testing.expectEqualStrings("bad signature", try f.refused(s, by_theo));
    const other_series = try L.buzzParams(a, try records.hiveParams(a, Fixture.pk(f.owner), "hive"), 0, 1);
    try testing.expectEqualStrings("bad signature", try f.refused(s, try std.fmt.allocPrint(a, "{s}\n", .{try buzz.sign(a, f.owner, other_series, .{ .mods = .{ .version = 5 } })})));
    const unsigned_part = try formatBody(a, .{ .mods = .{ .version = 5 } });
    const own_domain = try f.owner.sign(try L.signedMessage(a, contract_type, f.params, unsigned_part), null);
    try testing.expectEqualStrings("bad signature", try f.refused(s, try std.fmt.allocPrint(a, "{s} {x}\n", .{ unsigned_part, &own_domain.toBytes() })));
    // a record of part 0 isn't part 1's
    const part1 = try indexParams(a, f.buzz, 1);
    try testing.expectEqualStrings("bad signature", (try t.update(Self, part1, empty_state, &.{.{ .delta = o.line }})).err.invalid_update_with_info);
}

test "proof of work on opens, over this contract's params" {
    const f = try Fixture.init(8);
    defer f.deinit();
    const a = f.arena.allocator();
    const good = try f.open(f.juno, &.{});
    try testing.expect(L.work(L.workId(contract_type, f.params, good.line[0 .. good.line.len - 2 - sig_hex_len])) >= 8);
    const s = try f.apply(empty_state, &.{good.line});
    try expectValid(f.params, s);
    var o = (try parseLine(a, good.line[0 .. good.line.len - 1])).body.open;
    o.nonce += 1;
    while (L.work(L.workId(contract_type, f.params, try formatBody(a, .{ .open = o }))) >= 8) o.nonce += 1;
    try testing.expectEqualStrings("an open without enough proof of work", try f.refused(s, try f.line(f.juno, .{ .open = o })));
    // stamped for part 1: no work in part 0
    const part1 = try indexParams(a, f.buzz, 1);
    const for1 = try stamp(a, part1, o);
    if (L.work(L.workId(contract_type, f.params, try formatBody(a, .{ .open = for1 }))) < 8)
        try testing.expectEqualStrings("an open without enough proof of work", try f.refused(s, try f.line(f.juno, .{ .open = for1 })));
    // heads, hides and mods need none
    _ = try f.apply(s, &.{ try f.head(f.juno, good.thread, 1, .closed, &.{}), try f.hide(f.owner, &.{@splat(3)}), try f.mods(1, &.{}, &.{}) });
}

test "the longest index part, every record at its longest (links too, HV-167), fits in 1280 KiB" {

    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    var tags: [max_tags]u16 = undefined;
    for (&tags, 0..) |*x, i| x.* = @intCast(max_tag_id - max_tags + 1 + i);
    const raw: [max_title]u8 = @splat('x');
    const title = try a.alloc(u8, std.base64.standard.Encoder.calcSize(max_title));
    _ = std.base64.standard.Encoder.encode(title, &raw);
    var mod_keys: [L.max_mods]Key = undefined;
    for (&mod_keys, 0..) |*k, i| {
        k.* = @splat(0x33);
        k[0] = 0x10;
        k[1] = @intCast(i);
    }
    var banned: [L.max_banned]Key = undefined;
    for (&banned, 0..) |*k, i| {
        k.* = @splat(0x33);
        k[0] = 0x80;
        k[1] = @intCast(i);
    }
    var text: std.ArrayList(u8) = .empty;
    try text.appendSlice(a, empty_state);
    try text.appendSlice(a, try f.mods(records.max_int, &mod_keys, &banned));
    for (0..max_hides) |h| {
        var ids: [L.max_hide_ids]Id = undefined;
        for (&ids, 0..) |*x, j| {
            x.* = @splat(0xee);
            x[0] = @intCast(h);
            x[1] = @intCast(j);
        }
        try text.appendSlice(a, try f.line(f.owner, .{ .hide = .{ .signer = Fixture.pk(f.owner), .reason = .@"off-topic", .ids = &ids } }));
    }
    for (0..max_opens) |i| {
        var thread: Id = @splat(0x77);
        std.mem.writeInt(u16, thread[0..2], @intCast(i), .big);
        try text.appendSlice(a, try f.line(f.owner, .{ .open = .{ .author = Fixture.pk(f.owner), .time = records.max_int - i, .kind = .pollen, .thread = thread, .nonce = records.max_int, .tags = &tags, .title = title } }));
        try text.appendSlice(a, try f.head(f.owner, thread, records.max_int, .merged, &tags));
    }
    for (0..max_orphans) |i| {
        var thread: Id = @splat(0x99);
        thread[1] = @intCast(i);
        try text.appendSlice(a, try f.head(f.owner, thread, records.max_int, .merged, &tags));
    }
    // HV-160: 128 titles (HV-174) and 32 other kinds at their longest
    for (0..max_titles) |i| {
        var thread: Id = @splat(0x77);
        std.mem.writeInt(u16, thread[0..2], @intCast(i), .big);
        try text.appendSlice(a, try f.title(f.owner, thread, records.max_int, title));
    }
    for (0..max_others) |i| {
        const rest = try a.alloc(u8, max_other_line - "zzzzzzzzzzzzzzzz ".len - 64 - 1);
        @memset(rest, 'q');
        rest[0] = 'a' + @as(u8, @intCast(i / 26));
        rest[1] = 'a' + @as(u8, @intCast(i % 26));
        try text.appendSlice(a, try f.other(f.owner, "zzzzzzzzzzzzzzzz", rest));
    }
    // HV-167: 192 links at their longest: another repository's, a 16-letter relation
    const long_name = repeat("n", records.max_name);
    for (0..max_links) |i| {
        var to: Id = @splat(0x77);
        std.mem.writeInt(u16, to[0..2], @intCast(i), .big);
        try text.appendSlice(a, try f.line(f.owner, .{ .link = .{ .signer = Fixture.pk(f.owner), .time = records.max_int, .from = .{ .owner = @splat(0xfe), .name = long_name }, .thread = @splat(0xcc), .to = to, .rel = repeat("z", max_rel), .nonce = records.max_int } }));
    }
    const recs = try parseState(a, text.items);
    try testing.expectEqual(@as(usize, 1 + max_hides + 2 * max_opens + max_orphans + max_titles + max_others + max_links), recs.len);
    const state = try serialize(a, try normalize(a, Fixture.pk(f.owner), recs));
    try testing.expectEqual(text.items.len, state.len);
    try testing.expect(state.len <= max_state);
    try testing.expectEqual(max_lines, recs.len);
    try expectValid(f.params, state);
}

test "merging is commutative and idempotent" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const mods = try f.mods(1, &.{Fixture.pk(f.theo)}, &.{});
    const o1 = try f.open(f.juno, &.{1});
    const o2 = try f.open(f.spam, &.{});
    const o3 = try f.open(f.theo, &.{ 2, 3 });
    const old: Id = @splat(0x0d);
    const items = [_][]const u8{
        o1.line,                                         o2.line,                                          o3.line,
        try f.head(f.juno, o1.thread, 1, .open, &.{1}),  try f.head(f.theo, o1.thread, 2, .closed, &.{1}), try f.head(f.juno, o1.thread, 3, .open, &.{}),
        try f.head(f.spam, o3.thread, 7, .closed, &.{}), try f.head(f.owner, old, 1, .closed, &.{}),       try f.head(f.juno, old, 4, .open, &.{}),
        try f.hide(f.theo, &.{o2.id}), try f.hide(f.juno, &.{o1.id}), // not a mod: dropped
        mods,
        // HV-167: links, one by three signers (HV-174: each its own)
        try f.link(f.juno, null, o1.thread, o3.thread, 10), try f.link(f.spam, null, o1.thread, o3.thread, 5),
        try f.link(f.theo, null, o1.thread, o3.thread, 50),  try f.link(f.spam, null, o3.thread, o1.thread, 7),
    };
    var prng: std.Random.DefaultPrng = .init(0x1dec);
    const rand = prng.random();
    var first: ?[]const u8 = null;
    var order = items;
    for (0..40) |_| {
        rand.shuffle([]const u8, &order);
        // as the buzz's: a mod's hide before the mods record naming them, or an
        // author's head before their open, is dropped until a peer syncs it again
        var s = try f.apply(empty_state, &.{ mods, o1.line, o3.line });
        var i: usize = 0;
        while (i < order.len) {
            const n = rand.intRangeAtMost(usize, 1, 4);
            const batch = order[i..@min(order.len, i + n)];
            s = try f.apply(s, &.{try std.mem.concat(f.arena.allocator(), u8, batch)});
            if (rand.boolean()) s = try f.apply(s, &.{batch[0]});
            i += n;
        }
        if (first) |want| try testing.expectEqualStrings(want, s) else first = s;
    }
    try expectValid(f.params, first.?);
    try testing.expectEqual(@as(usize, 2), (try f.records_(first.?, .open)).len);
    try testing.expectEqualStrings("closed by 2 seq 2", (try f.headOf(first.?, o1.thread)).?); // the mod's beats the author's seq 3
    try testing.expect((try f.headOf(first.?, o3.thread)) == null);
    try testing.expectEqualStrings("closed by 1 seq 1", (try f.headOf(first.?, old)).?);
    try testing.expectEqual(@as(usize, 4), (try f.records_(first.?, .link)).len);
}

test "peers catch up with summaries and deltas" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const o = try f.open(f.juno, &.{});
    const peer_a = try f.apply(empty_state, &.{ o.line, try f.head(f.juno, o.thread, 1, .closed, &.{}), try f.hide(f.owner, &.{@splat(9)}) });
    var peer_b = try f.apply(empty_state, &.{o.line});
    const summary = (try t.summarize(Self, f.params, peer_b)).ok;
    const delta = (try t.delta(Self, f.params, peer_a, summary)).ok;
    peer_b = try f.apply(peer_b, &.{delta});
    try testing.expectEqualStrings(peer_a, peer_b);
}

test "states must be canonical" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const al = f.arena.allocator();
    const o = try f.open(f.juno, &.{});
    const x = o.line;
    const y = try f.head(f.juno, o.thread, 1, .open, &.{});
    const good = try f.apply(empty_state, &.{ x, y });
    try expectValid(f.params, good);
    const lo, const hi = if (std.mem.order(u8, x, y) == .lt) .{ x, y } else .{ y, x };
    for ([_][]const u8{
        try std.mem.concat(al, u8, &.{ empty_state, hi, lo }),
        try std.mem.concat(al, u8, &.{ empty_state, lo, lo, hi }),
        try std.mem.concat(al, u8, &.{ empty_state, lo, hi, try f.head(f.spam, o.thread, 2, .closed, &.{}) }), // a stranger's head
        try std.mem.concat(al, u8, &.{ empty_state, x, try f.head(f.juno, o.thread, 2, .closed, &.{}), y }), // two heads of one thread
        good[0 .. good.len - 1],
    }) |bad| try expectInvalid(f.params, bad);
}
