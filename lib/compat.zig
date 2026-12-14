const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const c = std.c;

const c_ext = struct {
    extern "c" fn fork() posix.pid_t;
    extern "c" fn _exit(status: c_int) noreturn;
    extern "c" fn close(fd: c_int) c_int;
    extern "c" fn flock(fd: c_int, operation: c_int) c_int;
    extern "c" fn socket(domain: c_int, sock_type: c_int, protocol: c_int) c_int;
    extern "c" fn send(sockfd: c_int, buf: *const anyopaque, len: usize, flags: c_int) isize;
    extern "c" fn recv(sockfd: c_int, buf: *anyopaque, len: usize, flags: c_int) isize;
    extern "c" fn setpgid(pid: posix.pid_t, pgid: posix.pid_t) c_int;
    extern "c" fn setregid(rgid: linux.gid_t, egid: linux.gid_t) c_int;
    extern "c" fn setreuid(ruid: linux.uid_t, euid: linux.uid_t) c_int;
};

pub fn io() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

pub fn timestamp() i64 {
    return std.Io.Clock.real.now(io()).toSeconds();
}

pub fn nanoTimestamp() i128 {
    return @as(i128, std.Io.Clock.real.now(io()).toNanoseconds());
}

pub fn close(fd: posix.fd_t) void {
    _ = c_ext.close(fd);
}

pub fn read(fd: posix.fd_t, buf: []u8) posix.ReadError!usize {
    return posix.read(fd, buf);
}

pub fn write(fd: posix.fd_t, bytes: []const u8) !usize {
    if (bytes.len == 0) return 0;
    while (true) {
        const rc = c.write(fd, bytes.ptr, bytes.len);
        if (rc >= 0) return @intCast(rc);
        switch (posix.errno(rc)) {
            .INTR => continue,
            .AGAIN => return error.WouldBlock,
            .BADF => return error.NotOpenForWriting,
            .PIPE => return error.BrokenPipe,
            .DQUOT => return error.DiskQuota,
            .FBIG => return error.FileTooBig,
            .IO => return error.InputOutput,
            .INVAL => return error.InvalidArgument,
            .NOSPC => return error.NoSpaceLeft,
            .PERM, .ACCES => return error.AccessDenied,
            else => |e| return posix.unexpectedErrno(e),
        }
    }
}

pub fn writeAllFd(fd: posix.fd_t, bytes: []const u8) !void {
    var written: usize = 0;
    while (written < bytes.len) {
        const n = try write(fd, bytes[written..]);
        if (n == 0) return error.WriteFailed;
        written += n;
    }
}

pub fn readAllFdAlloc(allocator: std.mem.Allocator, fd: posix.fd_t, max_bytes: usize) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var buf: [4096]u8 = undefined;
    while (true) {
        const n = try posix.read(fd, &buf);
        if (n == 0) break;
        if (out.items.len + n > max_bytes) return error.StreamTooLong;
        try out.appendSlice(allocator, buf[0..n]);
    }
    return out.toOwnedSlice(allocator);
}

pub const FdWriter = struct {
    fd: posix.fd_t,

    pub fn writeAll(self: FdWriter, bytes: []const u8) !void {
        return writeAllFd(self.fd, bytes);
    }

    pub fn print(self: FdWriter, comptime fmt: []const u8, args: anytype) !void {
        var stack_buf: [2048]u8 = undefined;
        var w = std.Io.Writer.fixed(&stack_buf);
        w.print(fmt, args) catch {
            const alloc_buf = try std.fmt.allocPrint(std.heap.page_allocator, fmt, args);
            defer std.heap.page_allocator.free(alloc_buf);
            return writeAllFd(self.fd, alloc_buf);
        };
        return writeAllFd(self.fd, w.buffered());
    }
};

pub fn pipe() ![2]posix.fd_t {
    var fds: [2]posix.fd_t = undefined;
    if (c.pipe(&fds) != 0) return error.SystemResources;
    return fds;
}

pub fn fork() !posix.pid_t {
    const rc = c_ext.fork();
    if (rc < 0) return error.SystemResources;
    return rc;
}

pub const WaitPidResult = struct {
    pid: posix.pid_t,
    status: u32,
};

pub fn waitpid(pid: posix.pid_t, flags: u32) WaitPidResult {
    var status: c_int = 0;
    while (true) {
        const rc = c.waitpid(pid, &status, @intCast(flags));
        if (rc < 0 and posix.errno(rc) == .INTR) continue;
        return .{
            .pid = if (rc < 0) 0 else rc,
            .status = @bitCast(status),
        };
    }
}

pub fn decodeWaitStatus(status_bits: u32) !u8 {
    if (linux.W.IFEXITED(status_bits)) {
        return linux.W.EXITSTATUS(status_bits);
    }
    if (linux.W.IFSIGNALED(status_bits)) {
        const sig: u32 = @intFromEnum(linux.W.TERMSIG(status_bits));
        return @intCast((128 + sig) & 0xff);
    }
    return error.WaitFailed;
}

pub fn exit(code: u8) noreturn {
    c_ext._exit(@intCast(code));
}

pub fn chdir(path: []const u8) !void {
    const z = try posix.toPosixPath(path);
    if (c.chdir(&z) != 0) return error.FileNotFound;
}

pub fn getcwd(buf: []u8) ![]u8 {
    const ptr = c.getcwd(buf.ptr, buf.len) orelse return error.NameTooLong;
    return std.mem.span(@as([*:0]u8, @ptrCast(ptr)));
}

pub fn getcwdAlloc(allocator: std.mem.Allocator) ![]u8 {
    var buf: [posix.PATH_MAX]u8 = undefined;
    const slice = try getcwd(&buf);
    return allocator.dupe(u8, slice);
}

pub fn setsid() !posix.pid_t {
    const rc = c.setsid();
    if (rc < 0) return error.PermissionDenied;
    return rc;
}

pub fn setpgid(pid: posix.pid_t, pgid: posix.pid_t) !void {
    if (c_ext.setpgid(pid, pgid) != 0) return error.PermissionDenied;
}

pub fn setregid(rgid: linux.gid_t, egid: linux.gid_t) !void {
    if (c_ext.setregid(rgid, egid) != 0) return error.PermissionDenied;
}

pub fn setreuid(ruid: linux.uid_t, euid: linux.uid_t) !void {
    if (c_ext.setreuid(ruid, euid) != 0) return error.PermissionDenied;
}

pub fn fchmodat(dirfd: posix.fd_t, path: []const u8, mode: linux.mode_t, flags: u32) !void {
    _ = flags;
    const z = try posix.toPosixPath(path);
    const rc = linux.fchmodat(dirfd, &z, mode);
    switch (linux.errno(rc)) {
        .SUCCESS => return,
        .ACCES, .PERM => return error.AccessDenied,
        .NOENT => return error.FileNotFound,
        .NOTDIR => return error.NotDir,
        else => |e| return posix.unexpectedErrno(e),
    }
}

pub fn access(path: []const u8, mode: linux.mode_t) !void {
    const z = try posix.toPosixPath(path);
    const rc = linux.access(&z, mode);
    switch (linux.errno(rc)) {
        .SUCCESS => return,
        .ACCES, .PERM => return error.PermissionDenied,
        .NOENT => return error.FileNotFound,
        .NOTDIR => return error.NotDir,
        else => return error.FileNotFound,
    }
}

pub fn flock(fd: posix.fd_t, op: i32) !void {
    while (true) {
        const rc = c_ext.flock(fd, op);
        if (rc == 0) return;
        switch (posix.errno(rc)) {
            .INTR => continue,
            .AGAIN => return error.WouldBlock,
            else => |e| return posix.unexpectedErrno(e),
        }
    }
}

pub fn isatty(fd: posix.fd_t) bool {
    return c.isatty(fd) != 0;
}

pub fn socket(domain: u32, sock_type: u32, protocol: u32) !posix.socket_t {
    const rc = c_ext.socket(@intCast(domain), @intCast(sock_type), @intCast(protocol));
    if (rc < 0) return error.SystemResources;
    return rc;
}

pub fn bind(sock: posix.socket_t, addr: *const posix.sockaddr, len: posix.socklen_t) !void {
    if (c.bind(sock, addr, len) != 0) return error.BindFailed;
}

pub fn send(sock: posix.socket_t, buf: []const u8, flags: u32) !usize {
    while (true) {
        const rc = c_ext.send(sock, buf.ptr, buf.len, @intCast(flags));
        if (rc >= 0) return @intCast(rc);
        switch (posix.errno(rc)) {
            .INTR => continue,
            .AGAIN => return error.WouldBlock,
            else => |e| return posix.unexpectedErrno(e),
        }
    }
}

pub fn recv(sock: posix.socket_t, buf: []u8, flags: u32) !usize {
    while (true) {
        const rc = c_ext.recv(sock, buf.ptr, buf.len, @intCast(flags));
        if (rc >= 0) return @intCast(rc);
        switch (posix.errno(rc)) {
            .INTR => continue,
            .AGAIN => return error.WouldBlock,
            else => |e| return posix.unexpectedErrno(e),
        }
    }
}

pub fn getenv(key: []const u8) ?[]const u8 {
    if (key.len == 0 or key.len >= 512) return null;
    var buf: [512]u8 = undefined;
    @memcpy(buf[0..key.len], key);
    buf[key.len] = 0;
    const raw = c.getenv(buf[0..key.len :0]) orelse return null;
    return std.mem.span(raw);
}

pub fn getEnvMap(allocator: std.mem.Allocator) !std.process.Environ.Map {
    var map = std.process.Environ.Map.init(allocator);
    errdefer map.deinit();
    var envp = c.environ;
    while (envp[0]) |entry_ptr| : (envp += 1) {
        const entry = std.mem.span(entry_ptr);
        if (std.mem.indexOfScalar(u8, entry, '=')) |eq| {
            try map.put(entry[0..eq], entry[eq + 1 ..]);
        }
    }
    return map;
}

pub fn createNullDelimitedEnvMap(
    arena: std.mem.Allocator,
    env_map: *const std.process.Environ.Map,
) ![:null]?[*:0]u8 {
    const count = env_map.count();
    const envp = try arena.allocSentinel(?[*:0]u8, count, null);
    var it = env_map.iterator();
    var i: usize = 0;
    while (it.next()) |entry| : (i += 1) {
        const k = entry.key_ptr.*;
        const v = entry.value_ptr.*;
        const line = try arena.allocSentinel(u8, k.len + 1 + v.len, 0);
        @memcpy(line[0..k.len], k);
        line[k.len] = '=';
        @memcpy(line[k.len + 1 ..], v);
        envp[i] = line.ptr;
    }
    return envp;
}

pub fn execvpeZ(
    file: [*:0]const u8,
    argv: [*:null]const ?[*:0]const u8,
    envp: [*:null]const ?[*:0]const u8,
) error{CmdFailed}!noreturn {
    const file_slice = std.mem.span(file);
    if (std.mem.indexOfScalar(u8, file_slice, '/') != null) {
        _ = linux.execve(file, argv, envp);
        return error.CmdFailed;
    }

    const path_env = findEnvValue(envp, "PATH") orelse getenv("PATH") orelse "/usr/local/bin:/usr/bin:/bin";
    var path_buf: [posix.PATH_MAX]u8 = undefined;
    var it = std.mem.splitScalar(u8, path_env, ':');
    while (it.next()) |dir| {
        const prefix = if (dir.len == 0) "." else dir;
        if (prefix.len + 1 + file_slice.len + 1 > path_buf.len) continue;
        @memcpy(path_buf[0..prefix.len], prefix);
        path_buf[prefix.len] = '/';
        @memcpy(path_buf[prefix.len + 1 .. prefix.len + 1 + file_slice.len], file_slice);
        path_buf[prefix.len + 1 + file_slice.len] = 0;
        const candidate: [*:0]const u8 = @ptrCast(&path_buf);
        _ = linux.execve(candidate, argv, envp);
    }
    return error.CmdFailed;
}

fn findEnvValue(envp: [*:null]const ?[*:0]const u8, key: []const u8) ?[]const u8 {
    var i: usize = 0;
    while (envp[i]) |entry_ptr| : (i += 1) {
        const entry = std.mem.span(entry_ptr);
        if (entry.len > key.len and entry[key.len] == '=' and std.mem.eql(u8, entry[0..key.len], key)) {
            return entry[key.len + 1 ..];
        }
    }
    return null;
}

pub fn openFileAbsolute(path: []const u8, opts: std.Io.Dir.OpenFileOptions) !std.Io.File {
    return std.Io.Dir.openFileAbsolute(io(), path, opts);
}

pub fn createFileAbsolute(path: []const u8, opts: std.Io.Dir.CreateFileOptions) !std.Io.File {
    return std.Io.Dir.createFileAbsolute(io(), path, opts);
}

pub fn createFileCwd(sub_path: []const u8, opts: std.Io.Dir.CreateFileOptions) !std.Io.File {
    return std.Io.Dir.cwd().createFile(io(), sub_path, opts);
}

pub fn deleteFileAbsolute(path: []const u8) !void {
    return std.Io.Dir.deleteFileAbsolute(io(), path);
}

pub fn deleteDirAbsolute(path: []const u8) !void {
    return std.Io.Dir.deleteDirAbsolute(io(), path);
}

pub fn deleteTreeAbsolute(path: []const u8) !void {
    var root = try std.Io.Dir.openDirAbsolute(io(), "/", .{});
    defer root.close(io());
    const rel = std.mem.trimStart(u8, path, "/");
    if (rel.len == 0) return error.InvalidArgument;
    return root.deleteTree(io(), rel);
}

pub fn makeDirAbsolute(path: []const u8) !void {
    return std.Io.Dir.createDirAbsolute(io(), path, .default_dir);
}

pub fn openDirAbsolute(path: []const u8, opts: std.Io.Dir.OpenOptions) !std.Io.Dir {
    return std.Io.Dir.openDirAbsolute(io(), path, opts);
}

pub fn openDirCwd(sub_path: []const u8, opts: std.Io.Dir.OpenOptions) !std.Io.Dir {
    return std.Io.Dir.cwd().openDir(io(), sub_path, opts);
}

pub fn readLinkAbsolute(path: []const u8, buf: []u8) ![]u8 {
    const n = try std.Io.Dir.readLinkAbsolute(io(), path, buf);
    return buf[0..n];
}

pub fn makePathAbsolute(path: []const u8) !void {
    var root = try std.Io.Dir.openDirAbsolute(io(), "/", .{});
    defer root.close(io());
    const rel = std.mem.trimStart(u8, path, "/");
    if (rel.len == 0) return;
    return root.createDirPath(io(), rel);
}

pub fn makePathCwd(sub_path: []const u8) !void {
    return std.Io.Dir.cwd().createDirPath(io(), sub_path);
}

pub fn symLinkCwd(target: []const u8, link_path: []const u8) !void {
    return std.Io.Dir.cwd().symLink(io(), target, link_path, .{});
}

pub fn readFileAbsoluteAlloc(allocator: std.mem.Allocator, path: []const u8, max_bytes: usize) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(io(), path, allocator, .limited(max_bytes));
}

pub fn fileWriteAll(file: std.Io.File, bytes: []const u8) !void {
    return file.writeStreamingAll(io(), bytes);
}

pub fn fileRead(file: std.Io.File, buf: []u8) !usize {
    var bufs = [_][]u8{buf};
    return file.readStreaming(io(), &bufs);
}

pub fn fileClose(file: std.Io.File) void {
    file.close(io());
}

pub fn dirClose(dir: std.Io.Dir) void {
    dir.close(io());
}

pub fn spawnAndWaitIgnore(argv: []const []const u8) !std.process.Child.Term {
    var child = try std.process.spawn(io(), .{
        .argv = argv,
        .stdin = .inherit,
        .stdout = .ignore,
        .stderr = .ignore,
    });
    return child.wait(io());
}
