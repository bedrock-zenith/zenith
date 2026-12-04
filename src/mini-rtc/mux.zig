const std = @import("std");
const monitor = @import("diagnostics").matrices_monitor;
const IpAddress = std.Io.net.IpAddress;

// TODO: IpAddress is union and has to have own hashing function to exclude unused floating bytes from union
peers: std.AutoHashMapUnmanaged(IpAddress, *anyopaque{}) = .empty,

pub fn rx(endpoint: *const IpAddress, msg: []const u8) void {
    _ = endpoint; // autofix

    const data = msg;
    switch (data[0]) {
        0...3 => {
            const message_type = std.mem.readInt(u16, data[0..2], .big);
            const message_length = std.mem.readInt(u16, data[2..4], .big);
            std.log.info("STUN kind {d}, {d}, {s}, {s}", .{ message_type, message_length, data[4..8], data[8..20] });
        },
        16...19 => std.log.info("ZRTP kind", .{}),
        20...63 => std.log.info("DTLS kind", .{}),
        64...79 => std.log.info("TURN kind", .{}),
        128...191 => std.log.info("RTP / RTCP kind", .{}),
        else => std.log.info("Unknown idk", .{}),
    }

    monitor.track(.RtcDropped);
}
