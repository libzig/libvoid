const std = @import("std");
const linux = std.os.linux;
const checkErr = @import("utils.zig").checkErr;

const SecurityOptions = @import("config.zig").SecurityOptions;
const SeccompInstruction = @import("config.zig").SecurityOptions.SeccompInstruction;

const SECCOMP_SET_MODE_FILTER: u32 = 1;

const SeccompProgram = extern struct {
    len: u16,
    filter: [*]SeccompInstruction,
};

pub fn apply(security: SecurityOptions, allocator: std.mem.Allocator) !void {
    if (security.seccomp_mode == .strict) {
        try checkErr(linux.prctl(@intFromEnum(linux.PR.SET_SECCOMP), 1, 0, 0, 0), error.SeccompFailed);
        return;
    }

    if (security.seccomp_filter) |filter| {
        try applySeccompFilter(filter);
    }
    for (security.seccomp_filters) |filter| {
        try applySeccompFilter(filter);
    }
    for (security.seccomp_filter_fds) |fd| {
        try applySeccompFilterFd(fd, allocator);
    }
}

fn applySeccompFilter(filter: []const SeccompInstruction) !void {
    var prog = SeccompProgram{
        .len = @intCast(filter.len),
        .filter = @constCast(filter.ptr),
    };
    try checkErr(linux.seccomp(SECCOMP_SET_MODE_FILTER, 0, @ptrCast(&prog)), error.SeccompFailed);
}

fn applySeccompFilterFd(fd: i32, allocator: std.mem.Allocator) !void {
    var file = std.fs.File{ .handle = fd };
    const raw = try file.readToEndAlloc(allocator, 1024 * 1024);
    defer allocator.free(raw);

    if (raw.len == 0 or raw.len % @sizeOf(SeccompInstruction) != 0) {
        return error.InvalidSeccompFdProgram;
    }

    const count = raw.len / @sizeOf(SeccompInstruction);
    const filter = try allocator.alloc(SeccompInstruction, count);
    defer allocator.free(filter);

    @memcpy(std.mem.sliceAsBytes(filter), raw);
    try applySeccompFilter(filter);
}

/// Parse raw bytes into seccomp filter instructions (for validation only).
pub fn parseFilterBytes(allocator: std.mem.Allocator, raw: []const u8) ![]SeccompInstruction {
    if (raw.len == 0 or raw.len % @sizeOf(SeccompInstruction) != 0) {
        return error.InvalidSeccompFdProgram;
    }
    const count = raw.len / @sizeOf(SeccompInstruction);
    const filter = try allocator.alloc(SeccompInstruction, count);
    @memcpy(std.mem.sliceAsBytes(filter), raw);
    return filter;
}

test "seccomp mode enum covers strict and disabled" {
    const mode_strict: SecurityOptions.SeccompMode = .strict;
    const mode_disabled: SecurityOptions.SeccompMode = .disabled;
    try std.testing.expect(mode_strict != mode_disabled);
}

test "seccomp parseFilterBytes rejects empty input" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidSeccompFdProgram, parseFilterBytes(allocator, ""));
}

test "seccomp parseFilterBytes rejects non-aligned input" {
    const allocator = std.testing.allocator;
    // SeccompInstruction is 8 bytes; 5 bytes is not aligned
    try std.testing.expectError(error.InvalidSeccompFdProgram, parseFilterBytes(allocator, "hello"));
}

test "seccomp parseFilterBytes accepts valid instruction-sized input" {
    const allocator = std.testing.allocator;
    // Create a buffer that's exactly 2 instructions (16 bytes)
    var buf: [16]u8 = [_]u8{0} ** 16;
    // Set first instruction code field (u16 at offset 0)
    buf[0] = 0x06; // BPF_RET
    buf[1] = 0x00;

    const filter = try parseFilterBytes(allocator, &buf);
    defer allocator.free(filter);
    try std.testing.expectEqual(@as(usize, 2), filter.len);
}

test "seccomp filter validation rejects zero-length filter in config" {
    // This tests the validation in libvoid.validate(), not the syscall
    const libvoid = @import("libvoid.zig");
    const cfg: libvoid.JailConfig = .{
        .name = "seccomp-test",
        .rootfs_path = "/",
        .cmd = &.{"/bin/true"},
        .security = .{
            .seccomp_filter = &.{},
            .no_new_privs = true,
        },
    };
    try std.testing.expectError(error.InvalidSeccompFilter, libvoid.validate(cfg));
}
