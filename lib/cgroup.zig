const std = @import("std");
const linux = std.os.linux;
const compat = @import("compat.zig");
const utils = @import("utils.zig");
const ResourceArgs = @import("config.zig").ResourceLimits;

const Resource = enum {
    cpu,
    memory,
    pids,

    fn max(self: Resource) []const u8 {
        return switch (self) {
            inline else => |v| @tagName(v) ++ ".max",
        };
    }
};

/// container id
cid: []const u8,
options: ResourceArgs,
allocator: std.mem.Allocator,
enabled: bool,

const Cgroup = @This();

pub fn init(cid: []const u8, options: ResourceArgs, allocator: std.mem.Allocator) !Cgroup {
    const enabled = options.mem != null or options.cpu != null or options.pids != null;
    var cgroups = Cgroup{
        .cid = cid,
        .options = options,
        .allocator = allocator,
        .enabled = enabled,
    };

    if (!enabled) return cgroups;

    try cgroups.initDirs();
    try cgroups.applyResourceLimits();
    return cgroups;
}

fn applyResourceLimits(self: *Cgroup) !void {
    if (self.options.mem) |val| {
        try self.setResourceMax(.memory, val);
    }

    if (self.options.cpu) |val| {
        try self.setResourceMax(.cpu, val);
    }

    if (self.options.pids) |val| {
        try self.setResourceMax(.pids, val);
    }
}

fn initDirs(self: *Cgroup) !void {
    const path = try std.mem.concat(self.allocator, u8, &.{ utils.CGROUP_PATH ++ "libvoid/", self.cid });
    defer self.allocator.free(path);
    _ = try utils.createDirIfNotExists(path);
}

pub fn setResourceMax(self: *Cgroup, resource: Resource, limit: []const u8) !void {
    const path = try std.mem.concat(self.allocator, u8, &.{ utils.CGROUP_PATH, "libvoid/", self.cid, "/", resource.max() });
    defer self.allocator.free(path);
    const file = try compat.openFileAbsolute(path, .{ .mode = .read_write });
    defer compat.fileClose(file);
    try compat.fileWriteAll(file, limit);
}

pub fn enterCgroup(self: *Cgroup, pid: linux.pid_t) !void {
    if (!self.enabled) return;

    const cgroup_path = try std.mem.concat(self.allocator, u8, &.{ utils.CGROUP_PATH, "libvoid/", self.cid, "/cgroup.procs" });
    defer self.allocator.free(cgroup_path);
    const file = try compat.openFileAbsolute(cgroup_path, .{ .mode = .write_only });
    defer compat.fileClose(file);
    var pid_buff: [32]u8 = undefined;
    const pid_str = try std.fmt.bufPrint(&pid_buff, "{}", .{pid});
    try compat.fileWriteAll(file, pid_str);
}

pub fn deinit(self: *Cgroup) !void {
    if (!self.enabled) return;

    const path = try std.mem.concat(self.allocator, u8, &.{ utils.CGROUP_PATH ++ "libvoid/", self.cid });
    defer self.allocator.free(path);
    try compat.deleteDirAbsolute(path);
}

test "resource max path construction" {
    try std.testing.expectEqualStrings("memory.max", Resource.memory.max());
    try std.testing.expectEqualStrings("cpu.max", Resource.cpu.max());
    try std.testing.expectEqualStrings("pids.max", Resource.pids.max());
}

test "cgroup is disabled when no limits are set" {
    const args = ResourceArgs{};
    try std.testing.expect(args.mem == null);
    try std.testing.expect(args.cpu == null);
    try std.testing.expect(args.pids == null);
}

test "cgroup enabled flag derived from options" {
    // No limits → disabled
    const enabled_none = (ResourceArgs{}).mem != null or (ResourceArgs{}).cpu != null or (ResourceArgs{}).pids != null;
    try std.testing.expect(!enabled_none);

    // Memory limit → enabled
    const enabled_mem = (ResourceArgs{ .mem = "512M" }).mem != null;
    try std.testing.expect(enabled_mem);

    // CPU limit → enabled
    const enabled_cpu = (ResourceArgs{ .cpu = "50000 100000" }).cpu != null;
    try std.testing.expect(enabled_cpu);

    // PID limit → enabled
    const enabled_pids = (ResourceArgs{ .pids = "100" }).pids != null;
    try std.testing.expect(enabled_pids);
}

test "validate rejects empty resource limit strings" {
    const libvoid = @import("libvoid.zig");
    const cfg: libvoid.JailConfig = .{
        .name = "cgroup-test",
        .rootfs_path = "/",
        .cmd = &.{"/bin/true"},
        .resources = .{ .mem = "" },
    };
    try std.testing.expectError(error.InvalidMemoryLimit, libvoid.validate(cfg));

    const cfg2: libvoid.JailConfig = .{
        .name = "cgroup-test2",
        .rootfs_path = "/",
        .cmd = &.{"/bin/true"},
        .resources = .{ .cpu = "" },
    };
    try std.testing.expectError(error.InvalidCpuLimit, libvoid.validate(cfg2));

    const cfg3: libvoid.JailConfig = .{
        .name = "cgroup-test3",
        .rootfs_path = "/",
        .cmd = &.{"/bin/true"},
        .resources = .{ .pids = "" },
    };
    try std.testing.expectError(error.InvalidPidsLimit, libvoid.validate(cfg3));
}
