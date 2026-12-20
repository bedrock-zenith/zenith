const std = @import("std");
const monitor = @import("diagnostics").matrices_monitor;
const IpAddress = std.Io.net.IpAddress;

// Maybe we should do it more in raknet way, peer shouldn't be identified by its Ip+port?
// So offline path + registered connection path

// TODO: IpAddress is union and has to have own hashing function to exclude unused floating bytes from union
peers: std.AutoHashMapUnmanaged(IpAddress, *anyopaque{}) = .empty,

// the mux should be called more of WebRTC listener or generally speaking muxer is fine idk, just not the way MiNet does it
pub fn rx(endpoint: *const IpAddress, msg: []const u8) void {
    _ = endpoint; // autofix

    const data = msg;
    s: switch (data[0]) {
        0...3 => {
            if (!StunPacket.like(data)) break :s;

            const message_type = std.mem.readInt(u16, data[0..2], .big);
            const message_length = std.mem.readInt(u16, data[2..4], .big);
            std.log.info("STUN kind {d}, {d}, {s}, {s}", .{ message_type, message_length, data[4..8], data[8..20] });

            std.log.info("stun attribute code: {d}, len: {d}", .{ std.mem.readInt(u16, data[20..22], .big), std.mem.readInt(u16, data[22..24], .big) });
        },
        16...19 => std.log.info("ZRTP kind", .{}),
        20...63 => std.log.info("DTLS kind", .{}),
        64...79 => std.log.info("TURN kind", .{}),
        128...191 => std.log.info("RTP / RTCP kind", .{}),
        else => {},
    }

    monitor.track(.RtcDropped);
}

pub const StunPacket = struct {
    pub const cookie: u32 = 0x2112A442;

    pub fn like(data: []const u8) bool {
        if (data[0] > 3) return false;
        if (data.len < 20) return false;
        const len = std.mem.readInt(u16, data[2..4], .big);
        if (len > data.len) return false;
        if (std.mem.readInt(u32, data[4..8], .big) != cookie) return false;
        return true;
    }

    pub fn read(allocator: std.mem.Allocator) !*StunPacket {
        const stun = try allocator.create(StunPacket);

        return stun;
    }
};
