pub const SessionDescription = @import("sdp/session-description.zig");
pub const identity = @import("sdp/identity.zig");
pub const native = @import("native/inet.zig");
pub const dtls = @import("dtls/root.zig");
pub const rtc = @import("libdatachannel");

pub const mux = @import("mux.zig");

test {
    @import("std").testing.refAllDecls(@This());
}

test "libdatachannel peer connection lifecycle" {
    const std = @import("std");
    const cfg: rtc.rtcConfiguration = std.mem.zeroes(rtc.rtcConfiguration);
    const pc = rtc.rtcCreatePeerConnection(&cfg);
    try std.testing.expect(pc >= 0);
    _ = rtc.rtcDeletePeerConnection(pc);
}
