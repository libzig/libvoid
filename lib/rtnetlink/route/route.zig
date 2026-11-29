const std = @import("std");
const nalign = @import("../utils.zig").nalign;
const linux = std.os.linux;
const RouteScope = @import("../address/address.zig").AddressScope;
const Attr = @import("attrs.zig").Attr;

const Flags = enum(u32) {
    // next hop flags
    Dead = 1,
    Pervasive = 2,
    Onlink = 4,
    Offload = 8,
    Linkdown = 16,
    Unresolved = 32,
    Trap = 64,
    // flags
    Notify = 0x100,
    Cloned = 0x200,
    Equalize = 0x400,
    Prefix = 0x800,
    LookupTable = 0x1000,
    FibMatch = 0x2000,
    RtOffload = 0x4000,
    RtTrap = 0x8000,
    OffloadFailed = 0x20000000,

    _,
};

const RouteType = enum(u8) {
    Unspec = 0,
    Unicast = 1,
    Local = 2,
    Broadcast = 3,
    Anycast = 4,
    Multicast = 5,
    BlackHole = 6,
    Unreachable = 7,
    Prohibit = 8,
    Throw = 9,
    Nat = 10,
    ExternalResolve = 11,
    _,
};

const Protocol = enum(u8) {
    Unspec = 0,
    IcmpRedirect = 1,
    Kernel = 2,
    Boot = 3,
    Static = 4,
    Gated = 8,
    Ra = 9,
    Mrt = 10,
    Zebra = 11,
    Bird = 12,
    DnRouted = 13,
    Xorp = 14,
    Ntk = 15,
    Dhcp = 16,
    Mrouted = 17,
    KeepAlived = 18,
    Babel = 42,
    OpenNr = 99,
    Bgp = 186,
    Isis = 187,
    Ospf = 188,
    Rip = 189,
    Eigrp = 192,
    _,
};

const RouteTable = enum(u8) {
    Unspec = 0,
    Compat = 252,
    Default = 253,
    Main = 254,
    Local = 255,
};

pub const RouteHeader = extern struct {
    family: u8 = linux.AF.INET,
    dest_prefix_len: u8 = 0,
    src_prefix_len: u8 = 0,
    tos: u8 = 0,
    table: RouteTable = .Main,
    protocol: Protocol = .Unspec,
    scope: RouteScope = .Universe,
    type: RouteType = .Unspec,
    flags: u32 = 0,
};

pub const RouteInfo = struct {
    hdr: RouteHeader,
    attrs: std.ArrayList(Attr),
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) RouteInfo {
        return .{
            .hdr = .{},
            .attrs = .empty,
            .allocator = allocator,
        };
    }

    pub fn size(self: *const RouteInfo) usize {
        var s: usize = @sizeOf(RouteHeader);
        for (self.attrs.items) |a| {
            s += a.size();
        }
        return nalign(s);
    }

    pub fn encode(self: *const RouteInfo, buff: []u8) !void {
        @memcpy(buff[0..@sizeOf(RouteHeader)], std.mem.asBytes(&self.hdr));
        var start: usize = @sizeOf(RouteHeader);

        for (self.attrs.items) |attr| {
            start += try attr.encode(buff[start..]);
        }
    }
    pub fn deinit(self: *RouteInfo) void {
        self.attrs.deinit(self.allocator);
    }
};

const RequestType = enum {
    create,
    delete,
    get,

    fn toMsgType(self: RequestType) linux.NetlinkMessageType {
        return switch (self) {
            .create => .RTM_NEWROUTE,
            .delete => .RTM_DELROUTE,
            .get => .RTM_GETROUTE,
        };
    }

    fn getFlags(self: RequestType) u16 {
        var flags: u16 = linux.NLM_F_REQUEST | linux.NLM_F_ACK;
        switch (self) {
            .create => flags |= linux.NLM_F_CREATE | linux.NLM_F_EXCL,
            else => {},
        }

        return flags;
    }
};

hdr: linux.nlmsghdr,
msg: RouteInfo,
allocator: std.mem.Allocator,

const Route = @This();
pub fn init(allocator: std.mem.Allocator, req_type: RequestType) Route {
    return .{
        .hdr = .{
            .type = req_type.toMsgType(),
            .flags = req_type.getFlags(),
            .len = 0,
            .pid = 0,
            .seq = 0,
        },
        .msg = RouteInfo.init(allocator),
        .allocator = allocator,
    };
}

pub fn compose(self: *Route) ![]u8 {
    const size: usize = self.msg.size() + @sizeOf(linux.nlmsghdr);

    var buff = try self.allocator.alloc(u8, size);
    self.hdr.len = @intCast(size);

    // copy data into buff
    @memset(buff, 0);
    var start: usize = 0;
    @memcpy(buff[0..@sizeOf(linux.nlmsghdr)], std.mem.asBytes(&self.hdr));
    start += @sizeOf(linux.nlmsghdr);
    try self.msg.encode(buff[start..]);

    return buff;
}

pub fn addAttr(self: *Route, attr: Attr) !void {
    try self.msg.attrs.append(self.allocator, attr);
}

pub fn deinit(self: *Route) void {
    self.msg.deinit();
}
