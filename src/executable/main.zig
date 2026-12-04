const std = @import("std");
const Io = std.Io;

const webrtc = @import("mini-rtc");
const Jwt = @import("auth");

pub const ServerContext = struct {
    io: Io,
    operator_kp: std.crypto.sign.ecdsa.EcdsaP384Sha384.KeyPair,
    dtls_cert: webrtc.dtls.SelfSignedCert,
    udp4_port: u16,
    udp6_port: u16,
    host_ips: []const []const u8,
};

pub fn listen(ctx: *const ServerContext, ip: std.Io.net.IpAddress) !void {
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

pub fn handle(ctx: *const ServerContext, web_server: *std.http.Server) !void {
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

            var tokenizer: webrtc.SessionDescription.SdpTokenizer = .{ .buffer = buffer };
            const client_sdp: webrtc.SessionDescription = try .parseLeaky(&tokenizer, allocator);
            std.log.info("{any}", .{&client_sdp});

            if (client_sdp.identity) |id| {
                var seperator = std.mem.splitScalar(u8, id, '.');
                while (seperator.next()) |chunk| {
                    var bfs: [2048]u8 = undefined;
                    const decoder: std.base64.Base64Decoder = .init(std.base64.url_safe_alphabet_chars, null);
                    if (decoder.calcSizeForSlice(chunk)) |sz| {
                        if (sz <= bfs.len) {
                            const slice = bfs[0..sz];
                            decoder.decode(slice, chunk) catch continue;
                            std.log.warn("{s}", .{slice});
                        }
                    } else |_| {}
                }
            }

            const fp = ctx.dtls_cert.fingerprintAttr();
            const identity_b64 = try buildIdentityAssertion(ctx, fp, allocator);

            const candidates = try allocator.alloc(webrtc.SessionDescription.IceCandidate, ctx.host_ips.len);
            for (ctx.host_ips, 0..) |host_ip, i| {
                const is_ip6 = std.mem.indexOfScalar(u8, host_ip, ':') != null;
                candidates[i] = .{
                    .foundation = "1",
                    .component_id = .rtp,
                    .transport = .udp,
                    .priority = 2130706431 - @as(u32, @intCast(i)),
                    .ip = host_ip,
                    .port = if (is_ip6) ctx.udp6_port else ctx.udp4_port,
                    .candidate_type = .host,
                };
            }

            const answer: webrtc.SessionDescription = .{
                .session_id = 987654321,
                .identity = identity_b64,
                .ice_lite = true,
                .media_descriptors = .{
                    .@"webrtc-datachannel" = .{
                        .port = 9,
                        .ice_ufrag = "zen1",
                        .ice_pwd = "zenithTestIcePassword123",
                        .ice_option = .trickle,
                        .fingerprint = fp,
                        .setup = .passive,
                        .m_id = 0,
                        .sctp_port = 5000,
                        .max_message_size = webrtc.SessionDescription.MAX_MESSAGE_SIZE,
                        .ice_candidates = candidates,
                    },
                },
            };

            var writer: std.Io.Writer.Allocating = .init(allocator);
            try answer.print(&writer.writer);
            const answer_sdp = writer.written();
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

fn buildIdentityAssertion(
    ctx: *const ServerContext,
    fp: webrtc.SessionDescription.Fingerprint,
    allocator: std.mem.Allocator,
) ![]const u8 {
    // 1. Canonical JSON for a=fingerprint lines.
    var fp_buf: [256]u8 = undefined;
    var fp_w: std.Io.Writer = .fixed(&fp_buf);
    try fp.print(&fp_w);
    const fp_text = fp_w.buffered();
    const space_idx = std.mem.indexOfScalar(u8, fp_text, ' ') orelse return error.InvalidFingerprint;
    const fp_alg = fp_text[0..space_idx];
    const fp_digest = fp_text[space_idx + 1 ..];

    const canonical_fp = try std.json.Stringify.valueAlloc(allocator, .{
        .fingerprint = &[_]struct {
            algorithm: []const u8,
            digest: []const u8,
        }{.{
            .algorithm = fp_alg,
            .digest = fp_digest,
        }},
    }, .{});

    // 2. Detached JWS over canonical fingerprint JSON.
    const fp_jws_msg: Jwt = .{
        .header = .{ .alg = .ES384 },
        .payload = canonical_fp,
    };
    var fp_jws_buf: [512]u8 = undefined;
    const fingerprints_jws = try fp_jws_msg.signDetached(.{ .es384 = ctx.operator_kp }, &fp_jws_buf);

    // 3. Server identity JWT with embedded JWK `cpk`, self-signed with operator_kp.
    const coords = ctx.operator_kp.public_key.p.affineCoordinates();
    const x_bytes = coords.x.toBytes(.big);
    const y_bytes = coords.y.toBytes(.big);
    var x_b64_buf: [64]u8 = undefined;
    var y_b64_buf: [64]u8 = undefined;
    const x_b64 = std.base64.url_safe_no_pad.Encoder.encode(&x_b64_buf, &x_bytes);
    const y_b64 = std.base64.url_safe_no_pad.Encoder.encode(&y_b64_buf, &y_bytes);

    const now = Io.Clock.Timestamp.now(ctx.io, .real).raw.toSeconds();
    const jwt_payload = try std.json.Stringify.valueAlloc(allocator, .{
        .iss = "zenith",
        .iat = now,
        .exp = now + 86400,
        .cpk = .{
            .kty = "EC",
            .crv = "P-384",
            .x = x_b64,
            .y = y_b64,
        },
    }, .{});

    const id_jwt: Jwt = .{
        .header = .{ .alg = .ES384, .typ = "JWT" },
        .payload = jwt_payload,
    };
    var jwt_buf: [1024]u8 = undefined;
    const token = try id_jwt.sign(.{ .es384 = ctx.operator_kp }, &jwt_buf);

    // 4. Inner assertion JSON string & outer identity envelope.
    const assertion_json = try std.json.Stringify.valueAlloc(allocator, .{
        .fingerprints = fingerprints_jws,
        .token = token,
    }, .{});
    const envelope_json = try std.json.Stringify.valueAlloc(allocator, .{
        .assertion = assertion_json,
        .idp = .{
            .domain = "https://authorization.franchise.minecraft-services.net/",
            .protocol = "default",
        },
    }, .{});

    const out = try allocator.alloc(u8, std.base64.standard.Encoder.calcSize(envelope_json.len));
    return std.base64.standard.Encoder.encode(out, envelope_json);
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const allocator = std.heap.smp_allocator;

    var writer = std.Io.File.stdout().writerStreaming(io, &.{});
    var interface = &writer.interface;

    var host_ips: std.ArrayList([]const u8) = .empty;
    try host_ips.append(allocator, "127.0.0.1");
    {
        var buffer: [16384]u8 align(8) = undefined;
        var iter: webrtc.native.Iterator = try .init(&buffer, .{});
        defer iter.deinit();

        while (iter.nextEx()) |ip| {
            try interface.print("ip: {} ", .{ip.kind});
            _ = try ip.address.format(interface);
            _ = try interface.write("\n");

            switch (ip.address) {
                .ip4 => |addr| {
                    const b = addr.bytes;
                    const ip_str = try std.fmt.allocPrint(allocator, "{d}.{d}.{d}.{d}", .{ b[0], b[1], b[2], b[3] });
                    try host_ips.append(allocator, ip_str);
                },
                .ip6 => |addr| {
                    // Format bare IPv6 address without port or brackets for SDP candidate.
                    var addr_copy = addr;
                    addr_copy.port = 0;
                    const ip_str = try std.fmt.allocPrint(allocator, "{f}", .{addr_copy});
                    // Strip trailing ":0" if Ip6Address.format includes port.
                    const bare = if (std.mem.endsWith(u8, ip_str, ":0")) ip_str[0 .. ip_str.len - 2] else ip_str;
                    const trimmed = if (bare.len >= 2 and bare[0] == '[' and bare[bare.len - 1] == ']')
                        bare[1 .. bare.len - 1]
                    else
                        bare;
                    try host_ips.append(allocator, trimmed);
                },
            }
        }
    }

    const udp4_port: u16 = 19134;
    const udp4_addr: Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 0, 0, 0, 0 }, .port = udp4_port } };
    const udp4_socket = try Io.net.IpAddress.bind(&udp4_addr, io, .{ .mode = .dgram, .protocol = .udp });
    std.log.info("UDP4 ICE socket listening on 0.0.0.0:{d}", .{udp4_port});

    const udp6_port: u16 = 19135;
    const udp6_addr: Io.net.IpAddress = .{ .ip6 = try .parse("0::", udp6_port) };
    const udp6_socket = try Io.net.IpAddress.bind(&udp6_addr, io, .{ .mode = .dgram, .protocol = .udp, .ip6_only = true });
    std.log.info("UDP6 ICE socket listening on [::]:{d}", .{udp6_port});

    const ctx: ServerContext = .{
        .io = io,
        .operator_kp = std.crypto.sign.ecdsa.EcdsaP384Sha384.KeyPair.generate(io),
        .dtls_cert = try webrtc.dtls.SelfSignedCert.generate(io),
        .udp4_port = udp4_port,
        .udp6_port = udp6_port,
        .host_ips = host_ips.items,
    };

    var udp4_task = io.async(listenUdp, .{ io, udp4_socket });
    defer udp4_task.cancel(io) catch {};

    var udp6_task = io.async(listenUdp, .{ io, udp6_socket });
    defer udp6_task.cancel(io) catch {};

    var task = io.async(listen, .{ &ctx, std.Io.net.IpAddress{ .ip6 = try .parse("0::", 19133) } });
    //errdefer task.cancel(io) catch {};

    try task.await(io);
}
