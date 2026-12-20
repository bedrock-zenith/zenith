//! NetherNet WebRTC peer session and message framing built on `mini-rtc` (`libdatachannel`)
//! and `auth`, following the `go-nethernet-reference` protocol.

const std = @import("std");
const webrtc = @import("mini-rtc");
const rtc = webrtc.rtc;

pub const bedrock = @import("bedrock.zig");

pub const Reliability = enum {
    reliable,
    unreliable,

    pub fn label(self: Reliability) []const u8 {
        return switch (self) {
            .reliable => "ReliableDataChannel",
            .unreliable => "UnreliableDataChannel",
        };
    }

    pub fn fromLabel(s: []const u8) ?Reliability {
        if (std.mem.eql(u8, s, "ReliableDataChannel")) return .reliable;
        if (std.mem.eql(u8, s, "UnreliableDataChannel")) return .unreliable;
        return null;
    }
};

pub const FramingError = error{
    MessageTooShort,
    UnexpectedSegmentCount,
    InvalidPromisedSegments,
    OutOfMemory,
};

/// Reassembles NetherNet DataChannel segments (`[remaining_segments: u8][payload...]`).
pub const SegmentReassembler = struct {
    reliability: Reliability,
    expected_segments: u8 = 0,
    buffer: std.ArrayList(u8) = .empty,

    pub fn init(reliability: Reliability) SegmentReassembler {
        return .{ .reliability = reliability };
    }

    pub fn deinit(self: *SegmentReassembler, allocator: std.mem.Allocator) void {
        self.buffer.deinit(allocator);
    }

    /// Feeds one raw DataChannel message. Returns an owned complete packet slice
    /// when `remaining_segments == 0`, or `null` if more segments are expected.
    pub fn feed(self: *SegmentReassembler, allocator: std.mem.Allocator, raw: []const u8) FramingError!?[]u8 {
        if (raw.len < 2) return error.MessageTooShort;
        const segments = raw[0];
        const payload = raw[1..];

        if (self.reliability == .unreliable and segments > 0) {
            return error.UnexpectedSegmentCount;
        }
        if (self.expected_segments > 0 and self.expected_segments - 1 != segments) {
            return error.InvalidPromisedSegments;
        }

        self.expected_segments = segments;
        try self.buffer.appendSlice(allocator, payload);

        if (segments > 0) return null;

        const out = try self.buffer.toOwnedSlice(allocator);
        return out;
    }
};

/// Segments and sends a NetherNet packet over a `libdatachannel` DataChannel.
pub fn sendFramedPacket(
    dc: c_int,
    allocator: std.mem.Allocator,
    payload: []const u8,
    max_message_size: usize,
) !void {
    const effective_max = if (max_message_size > 1) max_message_size else 10000;
    const chunk_cap = effective_max - 1;
    const total_segments: usize = if (payload.len == 0) 1 else (payload.len + chunk_cap - 1) / chunk_cap;
    if (total_segments > 256) return error.MessageTooLarge;

    const frame = try allocator.alloc(u8, @min(payload.len, chunk_cap) + 1);
    defer allocator.free(frame);

    var offset: usize = 0;
    var seg_idx: usize = 0;
    while (seg_idx < total_segments) : (seg_idx += 1) {
        const end = @min(offset + chunk_cap, payload.len);
        const chunk = payload[offset..end];
        frame[0] = @intCast(total_segments - 1 - seg_idx);
        @memcpy(frame[1 .. 1 + chunk.len], chunk);

        const rc = rtc.rtcSendMessage(dc, @ptrCast(frame.ptr), @intCast(1 + chunk.len));
        if (rc < 0) return error.SendFailed;

        offset = end;
    }
}

pub const ServerConfig = struct {
    ice_servers: []const [*:0]const u8 = &.{},
    bind_address: ?[*:0]const u8 = null,
    port_range_begin: u16 = 0,
    port_range_end: u16 = 0,
    max_message_size: c_int = 262144,
    enable_ice_udp_mux: bool = false,
};

pub const PacketCallback = *const fn (
    session: *PeerSession,
    reliability: Reliability,
    packet: []const u8,
) void;

pub const StateCallback = *const fn (
    session: *PeerSession,
    state: rtc.rtcState,
) void;

const ChannelCtx = struct {
    session: *PeerSession,
    reliability: Reliability,
};

pub const PeerSession = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    pc: c_int,
    reliable_dc: c_int = -1,
    unreliable_dc: c_int = -1,
    reliable_ctx: ChannelCtx = undefined,
    unreliable_ctx: ChannelCtx = undefined,
    reliable_reassembler: SegmentReassembler = SegmentReassembler.init(.reliable),
    unreliable_reassembler: SegmentReassembler = SegmentReassembler.init(.unreliable),
    gathering_done: std.Io.Event = .unset,
    remote_identity: ?webrtc.identity.VerifiedIdentity = null,
    on_packet: ?PacketCallback = null,
    on_state_change: ?StateCallback = null,
    user_data: ?*anyopaque = null,

    pub fn createServer(
        allocator: std.mem.Allocator,
        io: std.Io,
        config: ServerConfig,
    ) !*PeerSession {
        const session = try allocator.create(PeerSession);
        errdefer allocator.destroy(session);

        session.* = .{
            .allocator = allocator,
            .io = io,
            .pc = -1,
        };
        session.reliable_ctx = .{ .session = session, .reliability = .reliable };
        session.unreliable_ctx = .{ .session = session, .reliability = .unreliable };

        var cfg: rtc.rtcConfiguration = std.mem.zeroes(rtc.rtcConfiguration);
        if (config.ice_servers.len > 0) {
            cfg.iceServers = @ptrCast(@constCast(config.ice_servers.ptr));
            cfg.iceServersCount = @intCast(config.ice_servers.len);
        }
        cfg.bindAddress = config.bind_address;
        cfg.certificateType = rtc.RTC_CERTIFICATE_ECDSA;
        cfg.iceTransportPolicy = rtc.RTC_TRANSPORT_POLICY_ALL;
        cfg.enableIceUdpMux = config.enable_ice_udp_mux;
        cfg.portRangeBegin = config.port_range_begin;
        cfg.portRangeEnd = config.port_range_end;
        cfg.maxMessageSize = config.max_message_size;

        const pc = rtc.rtcCreatePeerConnection(&cfg);
        if (pc < 0) return error.PeerConnectionCreateFailed;
        session.pc = pc;

        rtc.rtcSetUserPointer(pc, session);
        _ = rtc.rtcSetGatheringStateChangeCallback(pc, onGatheringStateChange);
        _ = rtc.rtcSetDataChannelCallback(pc, onDataChannel);
        _ = rtc.rtcSetStateChangeCallback(pc, onPeerStateChange);

        return session;
    }

    pub fn destroy(self: *PeerSession) void {
        if (self.reliable_dc >= 0) {
            _ = rtc.rtcDeleteDataChannel(self.reliable_dc);
            self.reliable_dc = -1;
        }
        if (self.unreliable_dc >= 0) {
            _ = rtc.rtcDeleteDataChannel(self.unreliable_dc);
            self.unreliable_dc = -1;
        }
        if (self.pc >= 0) {
            _ = rtc.rtcDeletePeerConnection(self.pc);
            self.pc = -1;
        }
        self.reliable_reassembler.deinit(self.allocator);
        self.unreliable_reassembler.deinit(self.allocator);
        if (self.remote_identity) |id| {
            self.allocator.free(id.domain);
            self.allocator.free(id.token);
        }
        self.allocator.destroy(self);
    }

    /// Processes a remote SDP offer:
    /// 1. Strips and verifies `a=identity` via `mini-rtc` + `auth`.
    /// 2. Passes the stripped offer to `libdatachannel` (`rtcSetRemoteDescription`).
    /// 3. Waits for ICE gathering to complete so all candidates are embedded.
    /// 4. Signs the local DTLS fingerprint and attaches `a=identity` to the answer SDP.
    pub fn acceptOffer(
        self: *PeerSession,
        allocator: std.mem.Allocator,
        offer_sdp: []const u8,
        local_identity: webrtc.identity.LocalIdentity,
        verify_opts: webrtc.identity.VerifyOptions,
    ) ![]const u8 {
        const prepared = try webrtc.identity.prepareRemoteSdp(self.allocator, offer_sdp, verify_opts);
        defer self.allocator.free(prepared.sdp);

        if (self.remote_identity) |old| {
            self.allocator.free(old.domain);
            self.allocator.free(old.token);
        }
        self.remote_identity = prepared.identity;

        const offer_z = try allocator.allocSentinel(u8, prepared.sdp.len, 0);
        @memcpy(offer_z, prepared.sdp);
        defer allocator.free(offer_z);

        const rc = rtc.rtcSetRemoteDescription(self.pc, offer_z.ptr, "offer");
        if (rc < 0) return error.SetRemoteDescriptionFailed;

        try self.gathering_done.wait(self.io);

        var sdp_buf: [16384]u8 = undefined;
        const sdp_len = rtc.rtcGetLocalDescription(self.pc, &sdp_buf, sdp_buf.len);
        if (sdp_len <= 0) return error.GetLocalDescriptionFailed;

        const raw_answer = std.mem.sliceTo(sdp_buf[0..@intCast(sdp_len)], 0);
        return webrtc.identity.finalizeLocalSdp(allocator, raw_answer, local_identity);
    }

    pub fn sendPacket(self: *PeerSession, reliability: Reliability, payload: []const u8) !void {
        const dc = switch (reliability) {
            .reliable => self.reliable_dc,
            .unreliable => self.unreliable_dc,
        };
        if (dc < 0) return error.DataChannelNotOpen;
        const max_sz = rtc.rtcMaxMessageSize(dc);
        const max_usize: usize = if (max_sz > 1) @intCast(max_sz) else 10000;
        try sendFramedPacket(dc, self.allocator, payload, max_usize);
    }

    fn onGatheringStateChange(_: c_int, state: rtc.rtcGatheringState, ptr: ?*anyopaque) callconv(.c) void {
        const session: *PeerSession = @ptrCast(@alignCast(ptr orelse return));
        if (state == rtc.RTC_GATHERING_COMPLETE) {
            session.gathering_done.set(session.io);
        }
    }

    fn onPeerStateChange(_: c_int, state: rtc.rtcState, ptr: ?*anyopaque) callconv(.c) void {
        const session: *PeerSession = @ptrCast(@alignCast(ptr orelse return));
        if (session.on_state_change) |cb| {
            cb(session, state);
        }
    }

    fn onDataChannel(_: c_int, dc: c_int, ptr: ?*anyopaque) callconv(.c) void {
        const session: *PeerSession = @ptrCast(@alignCast(ptr orelse return));
        var label_buf: [128]u8 = undefined;
        const len = rtc.rtcGetDataChannelLabel(dc, &label_buf, label_buf.len);
        if (len <= 0) return;

        const label = std.mem.sliceTo(label_buf[0..@intCast(len)], 0);
        const rel = Reliability.fromLabel(label) orelse {
            std.log.warn("nethernet: ignoring unknown DataChannel '{s}'", .{label});
            return;
        };

        const ch_ctx: *ChannelCtx = switch (rel) {
            .reliable => blk: {
                session.reliable_dc = dc;
                break :blk &session.reliable_ctx;
            },
            .unreliable => blk: {
                session.unreliable_dc = dc;
                break :blk &session.unreliable_ctx;
            },
        };

        rtc.rtcSetUserPointer(dc, ch_ctx);
        _ = rtc.rtcSetOpenCallback(dc, onChannelOpen);
        _ = rtc.rtcSetMessageCallback(dc, onChannelMessage);
        _ = rtc.rtcSetClosedCallback(dc, onChannelClosed);
    }

    fn onChannelOpen(_: c_int, ptr: ?*anyopaque) callconv(.c) void {
        const ch_ctx: *ChannelCtx = @ptrCast(@alignCast(ptr orelse return));
        std.log.info("nethernet: {s} opened", .{ch_ctx.reliability.label()});
    }

    fn onChannelClosed(_: c_int, ptr: ?*anyopaque) callconv(.c) void {
        const ch_ctx: *ChannelCtx = @ptrCast(@alignCast(ptr orelse return));
        std.log.info("nethernet: {s} closed", .{ch_ctx.reliability.label()});
    }

    fn onChannelMessage(_: c_int, message_ptr: [*c]const u8, size: c_int, ptr: ?*anyopaque) callconv(.c) void {
        const ch_ctx: *ChannelCtx = @ptrCast(@alignCast(ptr orelse return));
        const session = ch_ctx.session;

        const raw: []const u8 = if (size >= 0)
            message_ptr[0..@intCast(size)]
        else
            std.mem.span(@as([*:0]const u8, @ptrCast(message_ptr)));

        const reassembler = switch (ch_ctx.reliability) {
            .reliable => &session.reliable_reassembler,
            .unreliable => &session.unreliable_reassembler,
        };

        const completed = reassembler.feed(session.allocator, raw) catch |err| {
            std.log.err("nethernet: framing error on {s}: {}", .{ ch_ctx.reliability.label(), err });
            return;
        };

        if (completed) |pkt| {
            defer session.allocator.free(pkt);
            if (session.on_packet) |cb| {
                cb(session, ch_ctx.reliability, pkt);
            }
        }
    }
};

test "nethernet segment reassembler: single and multi-segment" {
    var r = SegmentReassembler.init(.reliable);
    defer r.deinit(std.testing.allocator);

    // Single-segment packet (segments = 0)
    const single = (try r.feed(std.testing.allocator, &.{ 0, 0xFE, 0x01, 0x02 })).?;
    defer std.testing.allocator.free(single);
    try std.testing.expectEqualSlices(u8, &.{ 0xFE, 0x01, 0x02 }, single);

    // Multi-segment packet (segments = 2, 1, 0)
    try std.testing.expect((try r.feed(std.testing.allocator, &.{ 2, 'A', 'B' })) == null);
    try std.testing.expect((try r.feed(std.testing.allocator, &.{ 1, 'C', 'D' })) == null);
    const multi = (try r.feed(std.testing.allocator, &.{ 0, 'E' })).?;
    defer std.testing.allocator.free(multi);
    try std.testing.expectEqualSlices(u8, "ABCDE", multi);
}

test "nethernet segment reassembler rejects segments on unreliable channel" {
    var r = SegmentReassembler.init(.unreliable);
    defer r.deinit(std.testing.allocator);

    try std.testing.expectError(error.UnexpectedSegmentCount, r.feed(std.testing.allocator, &.{ 1, 0xAA }));
}

test {
    std.testing.refAllDecls(@This());
}
