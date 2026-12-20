const std = @import("std");
const Io = std.Io;

const webrtc = @import("mini-rtc");
const nethernet = @import("nethernet");

pub const ServerContext = struct {
    io: Io,
    allocator: std.mem.Allocator,
    operator_kp: std.crypto.sign.ecdsa.EcdsaP384Sha384.KeyPair,
    sessions_mu: Io.Mutex = .init,
    sessions: std.ArrayList(*nethernet.PeerSession) = .empty,
};

pub fn listen(ctx: *ServerContext, ip: std.Io.net.IpAddress) !void {
    var server = try Io.net.IpAddress.listen(&ip, ctx.io, .{});
    var read_buffer: [65536]u8 = undefined;
    var write_buffer: [65536]u8 = undefined;

    while (true) {
        var stream = try server.accept(ctx.io);
        defer stream.close(ctx.io);

        var reader = stream.reader(ctx.io, &read_buffer);
        var writer = stream.writer(ctx.io, &write_buffer);

        const reader_interface = &reader.interface;
        const writer_interface = &writer.interface;

        try reader_interface.fillMore();
        const body = reader_interface.buffered();
        if (body[0] == 22) continue;

        var web_server: std.http.Server = .init(reader_interface, writer_interface);
        try handle(ctx, &web_server);

        std.log.info("Connection Closed", .{});
    }
}

pub fn listenUdp(io: Io, socket: Io.net.Socket) !void {
    var buf: [2048]u8 = undefined;
    while (true) {
        const msg = try socket.receive(io, &buf);

        webrtc.mux.rx(&msg.from, msg.data);
        const is_stun = msg.data.len >= 20 and
            std.mem.eql(u8, msg.data[4..8], &.{ 0x21, 0x12, 0xA4, 0x42 });

        switch (msg.data[0]) {
            0...3 => {
                const message_type = std.mem.readInt(u16, msg.data[0..2], .big);
                const message_length = std.mem.readInt(u16, msg.data[2..4], .big);
                std.log.info("STUN kind {d}, {d}, {s}, {s}", .{ message_type, message_length, msg.data[4..8], msg.data[8..20] });
            },
            16...19 => std.log.info("ZRTP kind", .{}),
            20...63 => std.log.info("DTLS kind", .{}),
            64...79 => std.log.info("TURN kind", .{}),
            128...191 => std.log.info("RTP / RTCP kind", .{}),
            else => std.log.info("Unknown idk", .{}),
        }

        std.log.info("UDP packet from {f}: {d} bytes (stun={})", .{
            msg.from,
            msg.data.len,
            is_stun,
        });
    }
}

pub const Motd = struct {
    name: []const u8,
    protocol: u32,
    version: []const u8,
    level: []const u8,
    players: u32,
    maxPlayers: u32,
    gameType: u32,
};

fn onGamePacket(session: *nethernet.PeerSession, reliability: nethernet.Reliability, packet: []const u8) void {
    _ = session;
    if (nethernet.bedrock.RequestNetworkSettingsPacket.parse(packet)) |req| {
        std.log.info(
            "RequestNetworkSettingsPacket ({s}): protocol={d} (id={d}, zigzag={d}, raw=0x{x})",
            .{
                reliability.label(),
                req.protocol_version,
                req.header.packet_id,
                req.header.zigzag,
                req.header.raw,
            },
        );
        return;
    } else |_| {}

    const preview_len = @min(packet.len, 32);
    std.log.info(
        "Bedrock game packet received ({s}, {d} bytes): {x}",
        .{ reliability.label(), packet.len, packet[0..preview_len] },
    );
}

fn onPeerStateChange(_: *nethernet.PeerSession, state: webrtc.rtc.rtcState) void {
    std.log.info("NetherNet peer state changed: {d}", .{state});
}

pub fn handle(ctx: *ServerContext, web_server: *std.http.Server) !void {
    var request = try web_server.receiveHead();
    std.log.info("url: {s}, method: {}", .{ request.head.target, request.head.method });

    if (std.mem.startsWith(u8, request.head.target, "/v1/join/")) {
        var iter = request.iterateHeaders();
        var length: u64 = 0;
        while (iter.next()) |header| {
            if (std.mem.eql(u8, "Content-Length", header.name)) {
                length = try std.fmt.parseInt(u64, header.value, 10);
            }
        }

        if (request.head.method == .POST) {
            const body_reader = web_server.reader.bodyReader(&.{}, .none, length);
            const buffer = try body_reader.readAllocAll(std.heap.smp_allocator, @as(usize, length));
            defer std.heap.smp_allocator.free(buffer);

            std.log.info("data: {s}", .{buffer});

            var arena: std.heap.ArenaAllocator = .init(std.heap.smp_allocator);
            defer arena.deinit();
            const allocator = arena.allocator();

            const session = try nethernet.PeerSession.createServer(ctx.allocator, ctx.io, .{});
            errdefer session.destroy();
            session.on_packet = onGamePacket;
            session.on_state_change = onPeerStateChange;

            const now = Io.Clock.Timestamp.now(ctx.io, .real).raw.toSeconds();
            const local_id = try webrtc.identity.LocalIdentity.initSelfSigned(
                allocator,
                ctx.operator_kp,
                "https://authorization.franchise.minecraft-services.net/",
                now,
            );

            const answer_sdp = try session.acceptOffer(allocator, buffer, local_id, .{
                .self_signed = false,
                .require_identity = false,
                .now_seconds = now,
            });

            ctx.sessions_mu.lockUncancelable(ctx.io);
            defer ctx.sessions_mu.unlock(ctx.io);
            try ctx.sessions.append(ctx.allocator, session);

            std.log.warn("SDP Answer:\n{s}", .{answer_sdp});

            try request.respond(answer_sdp, .{
                .status = .ok,
                .extra_headers = &.{.{ .name = "Content-Type", .value = "application/sdp" }},
            });
            return;
        }

        try request.respond("", .{
            .status = .bad_request,
        });

        return;
    }

    if (std.mem.startsWith(u8, request.head.target, "/v1/join") and request.head.method == .GET) {
        std.log.info("identified", .{});
        var some_data_buffer: [1024]u8 = undefined;
        var data = std.Io.Writer.fixed(&some_data_buffer);
        try std.json.Stringify.value(
            Motd{
                .name = "Test Server",
                .protocol = 155,
                .version = "1.26.50",
                .level = "Provider name",
                .gameType = 0,
                .maxPlayers = 40,
                .players = 5,
            },
            .{},
            &data,
        );

        std.log.info("json motd: {s}", .{data.buffered()});

        try request.respond(data.buffered(), .{
            .status = .ok,
            .extra_headers = &.{.{ .name = "Content-Type", .value = "application/json" }},
        });

        return;
    }

    try request.respond("", .{
        .status = .bad_request,
    });
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const allocator = std.heap.smp_allocator;

    webrtc.rtc.rtcInitLogger(webrtc.rtc.RTC_LOG_INFO, null);

    var ctx: ServerContext = .{
        .io = io,
        .allocator = allocator,
        .operator_kp = std.crypto.sign.ecdsa.EcdsaP384Sha384.KeyPair.generate(io),
    };
    defer {
        for (ctx.sessions.items) |s| s.destroy();
        ctx.sessions.deinit(allocator);
    }

    var task = io.async(listen, .{ &ctx, std.Io.net.IpAddress{ .ip6 = try .parse("0::", 19133) } });
    try task.await(io);
}
