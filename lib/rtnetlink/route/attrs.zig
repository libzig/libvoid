const std = @import("std");
const nalign = @import("../utils.zig").nalign;

comptime {
    std.debug.assert(@sizeOf(std.os.linux.rtattr) == @sizeOf(RtAttr));
}

pub const RtAttr = packed struct {
    len: u16,
    type: AttrType,
};

pub const AttrType = enum(u16) {
    Unspec = 0,
    Dst = 1,
    Src = 2,
    Iif = 3,
    Oif = 4,
    Gateway = 5,
    Priority = 6,
    Prefsrc = 7,
    Metrics = 8,
    Multipath = 9,
    Flow = 11,
    CacheInfo = 12,
    Table = 15,
    Mark = 16,
    Stats = 17,
    Via = 18,
    NewDst = 19,
    Pref = 20,
    Type = 21,
    Encap = 22,
    Expires = 23,
    Pad = 24,
    Uid = 25,
    Propagate = 26,
    Proto = 27,
    Sport = 28,
    Dport = 29,
    Id = 30,
};
/// Route attribute payloads currently model IPv4 fields only.
/// IPv6 route families are rejected by route parser validation.
pub const Attr = union(enum) {
    destination: [4]u8,
    gateway: [4]u8,
    preferred_source: [4]u8,
    output_if: u32,

    fn getAttr(self: Attr) RtAttr {
        var attr: RtAttr = switch (self) {
            .destination => |val| .{ .len = val.len, .type = .Dst },
            .gateway => |val| .{ .len = val.len, .type = .Gateway },
            .preferred_source => |val| .{ .len = val.len, .type = .Prefsrc },
            .output_if => .{ .len = 4, .type = .Oif },
        };

        attr.len = @intCast(nalign(attr.len + @sizeOf(RtAttr)));
        return attr;
    }

    pub fn size(self: Attr) usize {
        const len = switch (self) {
            .destination => |val| val.len,
            .gateway => |val| val.len,
            .preferred_source => |val| val.len,
            .output_if => 4,
        };
        return nalign(len + @sizeOf(RtAttr));
    }

    pub fn encode(self: Attr, buff: []u8) !usize {
        const header = self.getAttr();
        @memcpy(buff[0..@sizeOf(RtAttr)], std.mem.asBytes(&header));
        _ = try self.encodeVal(buff[@sizeOf(RtAttr)..]);
        return nalign(header.len);
    }

    inline fn encodeVal(self: Attr, buff: []u8) !usize {
        return switch (self) {
            .destination => |val| {
                @memcpy(buff[0..val.len], &val);
                return val.len;
            },
            .gateway => |val| {
                @memcpy(buff[0..val.len], &val);
                return val.len;
            },
            .preferred_source => |val| {
                @memcpy(buff[0..val.len], &val);
                return val.len;
            },
            .output_if => |val| {
                @memcpy(buff[0..4], std.mem.asBytes(&val));
                return 4;
            },
        };
    }
};

test "route attr ipv4 fields have expected encoded size" {
    const destination_attr = Attr{ .destination = .{ 10, 0, 0, 0 } };
    const gateway_attr = Attr{ .gateway = .{ 10, 0, 0, 1 } };
    const preferred_source_attr = Attr{ .preferred_source = .{ 10, 0, 0, 2 } };

    try std.testing.expectEqual(@as(usize, 8), destination_attr.size());
    try std.testing.expectEqual(@as(usize, 8), gateway_attr.size());
    try std.testing.expectEqual(@as(usize, 8), preferred_source_attr.size());
}
