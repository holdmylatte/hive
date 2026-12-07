//! Keeper questions on the user's terminal (HV-172). git owns the helper's
//! stdin and stdout, so a question goes to the terminal itself: `/dev/tty` on
//! macOS and Linux, the console (`CONIN$` and `CONOUT$`) on Windows.
//!
//! The dialog (`askOn`) talks to a `Terminal`, a small interface: the real
//! ones below, a fake in the tests, so the same prompt and parsing are tested
//! on every platform.
//!
//! On Windows the console is used only when the user can see it: when the
//! helper's stderr is that console (git in cmd, PowerShell or Windows
//! Terminal) or its window is visible. A console can exist hidden (an editor
//! that runs git with a hidden window, Git Bash's mintty without a pseudo
//! console): reading it would wait for an answer nobody can type. Git Bash's
//! window (mintty) isn't a Windows console: its terminal reaches a native
//! program as MSYS pipes, which this program can't read as a terminal, so
//! there it says so and names the alternatives.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;

/// Where a question is asked: write all of `bytes` (UTF-8), read one line
/// (without its line end) into `buf`. False and null: the terminal failed.
pub const Terminal = struct {
    ctx: *anyopaque,
    writeAllFn: *const fn (ctx: *anyopaque, bytes: []const u8) bool,
    readLineFn: *const fn (ctx: *anyopaque, buf: []u8) ?[]const u8,
};

/// The question, its labels numbered from 1, and the chosen label; null for
/// the first (the safe one), an empty line, anything else, or a failed terminal.
pub fn askOn(t: Terminal, question: []const u8, labels: []const []const u8) ?[]const u8 {
    var text: [8192]u8 = undefined;
    var w: Io.Writer = .fixed(&text);
    prompt(&w, question, labels) catch {
        // a question longer than the buffer: its text first, then the choices
        if (!t.writeAllFn(t.ctx, "hive: ") or !t.writeAllFn(t.ctx, question)) return null;
        w = .fixed(&text);
        promptChoices(&w, labels) catch return null;
        if (!t.writeAllFn(t.ctx, "\n")) return null;
    };
    if (!t.writeAllFn(t.ctx, w.buffered())) return null;
    var line: [256]u8 = undefined;
    return choice(t.readLineFn(t.ctx, &line) orelse return null, labels);
}

fn prompt(w: *Io.Writer, question: []const u8, labels: []const []const u8) !void {
    try w.print("hive: {s}\n", .{question});
    try promptChoices(w, labels);
}

fn promptChoices(w: *Io.Writer, labels: []const []const u8) !void {
    for (labels, 1..) |l, i| try w.print("  {d}) {s}\n", .{ i, l });
    try w.print("Choose 1-{d} (Enter: 1): ", .{labels.len});
}

/// The label a typed line picks: a number from 2 up; 1, Enter and anything else pick none.
pub fn choice(line: []const u8, labels: []const []const u8) ?[]const u8 {
    const n = std.fmt.parseInt(usize, std.mem.trim(u8, line, " \r\t"), 10) catch return null;
    if (n < 2 or n > labels.len) return null;
    return labels[n - 1];
}

// ---- /dev/tty (macOS, Linux) -------------------------------------------------------------

/// The terminal git runs in, or null when there's none (a service, an editor's git).
pub fn openTty(io: Io) ?Io.File {
    return Io.Dir.cwd().openFile(io, "/dev/tty", .{ .mode = .read_write }) catch null;
}

const Tty = struct {
    io: Io,
    file: Io.File,

    fn writeAll(ctx: *anyopaque, bytes: []const u8) bool {
        const self: *Tty = @ptrCast(@alignCast(ctx));
        var wbuf: [1024]u8 = undefined;
        var w = self.file.writerStreaming(self.io, &wbuf);
        w.interface.writeAll(bytes) catch return false;
        w.interface.flush() catch return false;
        return true;
    }

    fn readLine(ctx: *anyopaque, buf: []u8) ?[]const u8 {
        const self: *Tty = @ptrCast(@alignCast(ctx));
        var r = self.file.readerStreaming(self.io, buf);
        const line = r.interface.takeDelimiter('\n') catch return null;
        return line orelse "";
    }
};

/// Asks on `/dev/tty`, opened by `openTty`.
pub fn askTty(io: Io, file: Io.File, question: []const u8, labels: []const []const u8) ?[]const u8 {
    var tty: Tty = .{ .io = io, .file = file };
    return askOn(.{ .ctx = &tty, .writeAllFn = Tty.writeAll, .readLineFn = Tty.readLine }, question, labels);
}

// ---- the console (Windows) ---------------------------------------------------------------

/// Where a Windows helper can ask.
pub const Place = enum {
    /// the console, which the user sees
    console,
    /// Git Bash's window (mintty): no console this program can read
    git_bash,
    /// no console, or a hidden one
    none,
};

/// Where to ask, from what the helper sees: its stderr is an MSYS pty pipe
/// (mintty, checked first: it may keep a hidden console behind it), its
/// stderr is a console, the console's window is visible.
pub fn place(stderr_is_msys_pty: bool, stderr_is_console: bool, console_window_visible: bool) Place {
    if (stderr_is_msys_pty) return .git_bash;
    if (stderr_is_console or console_window_visible) return .console;
    return .none;
}

/// Whether a pipe's name (from GetFileInformationByHandleEx) is an MSYS or
/// Cygwin pty's, as `\msys-1888ae32e00d56aa-pty0-to-master`: git for Windows'
/// own test (compat/winansi.c).
pub fn isMsysPtyName(name: []const u16) bool {
    return (containsAscii(name, "msys-") or containsAscii(name, "cygwin-")) and containsAscii(name, "-pty");
}

fn containsAscii(hay: []const u16, needle: []const u8) bool {
    if (needle.len > hay.len) return false;
    var i: usize = 0;
    while (i + needle.len <= hay.len) : (i += 1) {
        for (needle, 0..) |c, j| {
            if (hay[i + j] != c) break;
        } else return true;
    }
    return false;
}

/// UTF-8 as UTF-16 for the console, at most `out.len` units at a time:
/// returns how many bytes of `utf8` it took and how many units it wrote.
/// A byte that isn't UTF-8 becomes U+FFFD; a code point is never split.
pub fn toUtf16(utf8: []const u8, out: []u16) struct { read: usize, written: usize } {
    var i: usize = 0;
    var n: usize = 0;
    while (i < utf8.len) {
        var cp: u21 = 0xfffd;
        var len: usize = 1;
        if (std.unicode.utf8ByteSequenceLength(utf8[i])) |l| {
            if (i + l <= utf8.len) {
                if (std.unicode.utf8Decode(utf8[i..][0..l])) |c| {
                    cp = c;
                    len = l;
                } else |_| {}
            }
        } else |_| {}
        const units: usize = if (cp >= 0x10000) 2 else 1;
        if (n + units > out.len) break;
        if (cp >= 0x10000) {
            const v = cp - 0x10000;
            out[n] = @intCast(0xd800 + (v >> 10));
            out[n + 1] = @intCast(0xdc00 + (v & 0x3ff));
        } else out[n] = @intCast(cp);
        n += units;
        i += len;
    }
    return .{ .read = i, .written = n };
}

/// A console line as bytes: ASCII kept, anything else '?' (an answer is a number).
pub fn fromUtf16(units: []const u16, out: []u8) []const u8 {
    const n = @min(units.len, out.len);
    for (units[0..n], 0..) |u, i| out[i] = if (u < 0x80) @intCast(u) else '?';
    return out[0..n];
}

const win = struct {
    const HANDLE = std.os.windows.HANDLE;
    const BOOL = c_int;
    const DWORD = u32;
    const GENERIC_READ: DWORD = 0x80000000;
    const GENERIC_WRITE: DWORD = 0x40000000;
    const FILE_SHARE_READ: DWORD = 1;
    const FILE_SHARE_WRITE: DWORD = 2;
    const OPEN_EXISTING: DWORD = 3;
    const STD_ERROR_HANDLE: DWORD = @bitCast(@as(i32, -12));
    const FILE_TYPE_PIPE: DWORD = 3;
    const FileNameInfo: c_int = 2;
    const ENABLE_PROCESSED_INPUT: DWORD = 0x1;
    const ENABLE_LINE_INPUT: DWORD = 0x2;
    const ENABLE_ECHO_INPUT: DWORD = 0x4;
    const INVALID: HANDLE = std.os.windows.INVALID_HANDLE_VALUE;

    extern "kernel32" fn CreateFileW(name: [*:0]const u16, access: DWORD, share: DWORD, sa: ?*anyopaque, disposition: DWORD, flags: DWORD, template: ?HANDLE) callconv(.winapi) HANDLE;
    extern "kernel32" fn CloseHandle(h: HANDLE) callconv(.winapi) BOOL;
    extern "kernel32" fn GetStdHandle(which: DWORD) callconv(.winapi) ?HANDLE;
    extern "kernel32" fn GetFileType(h: HANDLE) callconv(.winapi) DWORD;
    extern "kernel32" fn GetFileInformationByHandleEx(h: HANDLE, class: c_int, info: *anyopaque, size: DWORD) callconv(.winapi) BOOL;
    extern "kernel32" fn GetConsoleMode(h: HANDLE, mode: *DWORD) callconv(.winapi) BOOL;
    extern "kernel32" fn SetConsoleMode(h: HANDLE, mode: DWORD) callconv(.winapi) BOOL;
    extern "kernel32" fn ReadConsoleW(h: HANDLE, buf: [*]u16, len: DWORD, read: *DWORD, control: ?*anyopaque) callconv(.winapi) BOOL;
    extern "kernel32" fn WriteConsoleW(h: HANDLE, buf: [*]const u16, len: DWORD, written: *DWORD, reserved: ?*anyopaque) callconv(.winapi) BOOL;
    extern "kernel32" fn GetConsoleWindow() callconv(.winapi) ?*anyopaque;
    extern "user32" fn IsWindowVisible(hwnd: *anyopaque) callconv(.winapi) BOOL;

    fn where() Place {
        const err = GetStdHandle(STD_ERROR_HANDLE);
        var msys = false;
        var console = false;
        if (err) |h| if (h != INVALID) {
            var mode: DWORD = 0;
            console = GetConsoleMode(h, &mode) != 0;
            if (!console and GetFileType(h) == FILE_TYPE_PIPE) {
                // FILE_NAME_INFO: the name's length in bytes, then the name
                var info: extern struct { len: DWORD, name: [512]u16 } = undefined;
                if (GetFileInformationByHandleEx(h, FileNameInfo, &info, @sizeOf(@TypeOf(info))) != 0)
                    msys = isMsysPtyName(info.name[0..@min(info.len / 2, info.name.len)]);
            }
        };
        const visible = if (GetConsoleWindow()) |hwnd| IsWindowVisible(hwnd) != 0 else false;
        return place(msys, console, visible);
    }

    const Console = struct {
        in: HANDLE,
        out: HANDLE,

        fn writeAll(ctx: *anyopaque, bytes: []const u8) bool {
            const self: *Console = @ptrCast(@alignCast(ctx));
            var units: [512]u16 = undefined;
            var rest = bytes;
            while (rest.len > 0) {
                const c = toUtf16(rest, &units);
                rest = rest[c.read..];
                var off: usize = 0;
                while (off < c.written) {
                    var done: DWORD = 0;
                    if (WriteConsoleW(self.out, units[off..].ptr, @intCast(c.written - off), &done, null) == 0 or done == 0) return false;
                    off += done;
                }
            }
            return true;
        }

        /// One line in the console's own line editing (cooked mode), CR LF trimmed;
        /// a longer line is read to its end, so nothing is left for the shell.
        fn readLine(ctx: *anyopaque, buf: []u8) ?[]const u8 {
            const self: *Console = @ptrCast(@alignCast(ctx));
            var units: [256]u16 = undefined;
            var len: usize = 0;
            var overflow = false;
            while (true) {
                var chunk: [256]u16 = undefined;
                var got: DWORD = 0;
                if (ReadConsoleW(self.in, &chunk, chunk.len, &got, null) == 0) return null;
                if (got == 0) return null; // closed
                const take = @min(got, units.len - len);
                @memcpy(units[len..][0..take], chunk[0..take]);
                len += take;
                if (take < got) overflow = true;
                if (std.mem.indexOfScalar(u16, chunk[0..got], '\n') != null) break;
                if (len == units.len) overflow = true;
            }
            if (overflow) return "";
            const nl = std.mem.indexOfScalar(u16, units[0..len], '\n') orelse len;
            return fromUtf16(units[0..nl], buf);
        }
    };

    fn ask(question: []const u8, labels: []const []const u8) error{NoConsole}!?[]const u8 {
        const in = CreateFileW(std.unicode.utf8ToUtf16LeStringLiteral("CONIN$"), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, null, OPEN_EXISTING, 0, null);
        if (in == INVALID) return error.NoConsole;
        defer _ = CloseHandle(in);
        const out = CreateFileW(std.unicode.utf8ToUtf16LeStringLiteral("CONOUT$"), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, null, OPEN_EXISTING, 0, null);
        if (out == INVALID) return error.NoConsole;
        defer _ = CloseHandle(out);
        // the console's own line editing and echo while it asks, then the mode it had
        var old: DWORD = 0;
        if (GetConsoleMode(in, &old) == 0) return error.NoConsole;
        _ = SetConsoleMode(in, (old & ~@as(DWORD, 0x200)) | ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT);
        defer _ = SetConsoleMode(in, old);
        var console: Console = .{ .in = in, .out = out };
        return askOn(.{ .ctx = &console, .writeAllFn = Console.writeAll, .readLineFn = Console.readLine }, question, labels);
    }
};

/// Where a Windows helper would ask (`.console` elsewhere: unused there).
pub fn windowsPlace() Place {
    if (builtin.os.tag != .windows) return .console;
    return win.where();
}

/// Asks on the console (Windows only): the chosen label, null for the safe
/// choice, error.NoConsole when there's none to open.
pub fn askConsole(question: []const u8, labels: []const []const u8) error{NoConsole}!?[]const u8 {
    if (builtin.os.tag != .windows) return error.NoConsole;
    return win.ask(question, labels);
}

// ---- tests -------------------------------------------------------------------------------

const Fake = struct {
    out: std.ArrayList(u8) = .empty,
    lines: []const []const u8,
    fail_write: bool = false,

    fn writeAll(ctx: *anyopaque, bytes: []const u8) bool {
        const self: *Fake = @ptrCast(@alignCast(ctx));
        if (self.fail_write) return false;
        self.out.appendSlice(std.testing.allocator, bytes) catch return false;
        return true;
    }

    fn readLine(ctx: *anyopaque, buf: []u8) ?[]const u8 {
        const self: *Fake = @ptrCast(@alignCast(ctx));
        if (self.lines.len == 0) return null;
        const l = self.lines[0];
        self.lines = self.lines[1..];
        @memcpy(buf[0..l.len], l);
        return buf[0..l.len];
    }

    fn terminal(self: *Fake) Terminal {
        return .{ .ctx = self, .writeAllFn = writeAll, .readLineFn = readLine };
    }
};

test "HV-172: a question, its numbered choices, and the typed answer" {
    const labels: []const []const u8 = &.{ "Cancel", "Force-push" };
    var f: Fake = .{ .lines = &.{"2\r"} };
    defer f.out.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("Force-push", askOn(f.terminal(), "Move main … to a72b1f0?", labels).?);
    try std.testing.expectEqualStrings("hive: Move main … to a72b1f0?\n  1) Cancel\n  2) Force-push\nChoose 1-2 (Enter: 1): ", f.out.items);

    for ([_][]const u8{ "", "1", " 1 ", "3", "0", "yes", "-2" }) |typed| {
        var g: Fake = .{ .lines = &.{typed} };
        defer g.out.deinit(std.testing.allocator);
        try std.testing.expectEqual(@as(?[]const u8, null), askOn(g.terminal(), "?", labels));
    }
    try std.testing.expectEqualStrings("Force-push", choice(" 2 \r", labels).?);
    // a terminal that fails or closes: no answer
    var closed: Fake = .{ .lines = &.{} };
    defer closed.out.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(?[]const u8, null), askOn(closed.terminal(), "?", labels));
    var broken: Fake = .{ .lines = &.{"2"}, .fail_write = true };
    try std.testing.expectEqual(@as(?[]const u8, null), askOn(broken.terminal(), "?", labels));
}

test "HV-172: a question longer than the prompt buffer is still asked whole" {
    const long_bytes: [9000]u8 = @splat('x');
    const long: []const u8 = &long_bytes;
    var f: Fake = .{ .lines = &.{"2"} };
    defer f.out.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("Sign", askOn(f.terminal(), long, &.{ "Cancel", "Sign" }).?);
    try std.testing.expectEqualStrings("hive: ", f.out.items[0..6]);
    try std.testing.expectEqualStrings(long, f.out.items[6..][0..long.len]);
    try std.testing.expectEqualStrings("\n  1) Cancel\n  2) Sign\nChoose 1-2 (Enter: 1): ", f.out.items[6 + long.len ..]);
}

test "HV-172: where Windows asks: a console the user sees, not Git Bash's pipes or a hidden one" {
    try std.testing.expectEqual(Place.console, place(false, true, false)); // cmd, PowerShell, Windows Terminal
    try std.testing.expectEqual(Place.console, place(false, false, true)); // git's signing call: stderr captured, window shown
    try std.testing.expectEqual(Place.git_bash, place(true, false, false)); // mintty
    try std.testing.expectEqual(Place.git_bash, place(true, false, true));
    try std.testing.expectEqual(Place.none, place(false, false, false)); // an editor's git, a service

    const L = std.unicode.utf8ToUtf16LeStringLiteral;
    try std.testing.expect(isMsysPtyName(L("\\msys-1888ae32e00d56aa-pty0-to-master")));
    try std.testing.expect(isMsysPtyName(L("\\cygwin-e022582115c10879-pty3-from-master")));
    try std.testing.expect(!isMsysPtyName(L("\\msys-1888ae32e00d56aa-sigwait")));
    try std.testing.expect(!isMsysPtyName(L("\\Winsock2\\CatalogChangeListener-1f8-0")));
    try std.testing.expect(!isMsysPtyName(L("")));
}

test "HV-172: the console's UTF-16, both ways" {
    var out: [16]u16 = undefined;
    const L = std.unicode.utf8ToUtf16LeStringLiteral;
    var c = toUtf16("Move … 🐝", &out);
    try std.testing.expectEqualSlices(u16, L("Move … 🐝"), out[0..c.written]);
    try std.testing.expectEqual(@as(usize, "Move … 🐝".len), c.read);
    // not UTF-8, and a sequence cut short: U+FFFD each
    c = toUtf16("a\xffb\xe2\x80", &out);
    try std.testing.expectEqualSlices(u16, &.{ 'a', 0xfffd, 'b', 0xfffd, 0xfffd }, out[0..c.written]);
    // a code point is never split across two writes
    var two: [2]u16 = undefined;
    c = toUtf16("a🐝", &two);
    try std.testing.expectEqual(@as(usize, 1), c.written);
    try std.testing.expectEqual(@as(usize, 1), c.read);

    var buf: [8]u8 = undefined;
    try std.testing.expectEqualStrings("2?", fromUtf16(L("2é"), &buf));
}
