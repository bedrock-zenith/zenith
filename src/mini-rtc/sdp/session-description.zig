const std = @import("std");
pub const SdpTokenizer = @import("tokenizer.zig");

pub const MAX_MESSAGE_SIZE = 262144;

session_id: u64,
identity: ?[]const u8 = null,
ice_lite: bool,
media_descriptors: MediaDescription,

pub const IceCandidate = struct {
    foundation: []const u8 = "0",
    component_id: ComponentId = .rtp,
    transport: Transport,
    priority: u32,
    ip: []const u8,
    port: u16,
    candidate_type: CandidateType,
    generation: ?u32 = null,
    network_id: ?u32 = null,
    network_cost: ?u32 = null,

    pub const CandidateType = enum {
        host,
        srflx,
        prflx,
        relay,
        unknown,
    };

    pub const ComponentId = enum(u2) {
        rtp = 1,
        rtcp = 2,
        _,
    };

    pub const Transport = enum {
        udp,
        tcp,
    };

    pub fn parse(value: []const u8) !IceCandidate {
        var candidate = value;

        if (std.mem.startsWith(u8, candidate, "candidate:")) {
            candidate = candidate["candidate:".len..];
        }

        var iter = std.mem.tokenizeAny(u8, candidate, " \t");

        const foundation = iter.next() orelse return error.InvalidCandidate;

        const comp_tok = iter.next() orelse return error.InvalidCandidate;
        const comp_value = std.fmt.parseInt(u8, comp_tok, 10) catch return error.InvalidCandidate;

        if (comp_value > 3) return error.InvalidCandidate;

        const component_id: ComponentId = @fromBackingInt(@intCast(comp_value));

        const transport_tok = iter.next() orelse return error.InvalidCandidate;

        const transport: Transport = blk: {
            if (std.ascii.eqlIgnoreCase(transport_tok, "udp")) break :blk .udp;
            if (std.ascii.eqlIgnoreCase(transport_tok, "tcp")) break :blk .tcp;
            return error.InvalidTransport;
        };

        const prio_tok = iter.next() orelse return error.InvalidCandidate;
        const priority = std.fmt.parseInt(u32, prio_tok, 10) catch return error.InvalidCandidate;

        const ip = iter.next() orelse return error.InvalidCandidate;

        const port_tok = iter.next() orelse return error.InvalidCandidate;
        const port = std.fmt.parseInt(u16, port_tok, 10) catch return error.InvalidCandidate;

        const typ_label = iter.next() orelse return error.InvalidCandidate;
        if (!std.mem.eql(u8, typ_label, "typ")) return error.InvalidCandidate;

        const candidate_type_raw = iter.next() orelse return error.InvalidCandidate;

        const candidate_type: CandidateType = blk: {
            inline for (.{
                CandidateType.host,
                CandidateType.srflx,
                CandidateType.prflx,
                CandidateType.relay,
            }) |e| {
                if (std.mem.eql(u8, candidate_type_raw, @tagName(e))) {
                    break :blk e;
                }
            }
            break :blk .unknown;
        };

        var result = IceCandidate{
            .foundation = foundation,
            .component_id = component_id,
            .transport = transport,
            .priority = priority,
            .ip = ip,
            .port = port,
            .candidate_type = candidate_type,
        };

        while (iter.next()) |key| {
            const val = iter.next() orelse return error.InvalidCandidate;

            if (std.mem.eql(u8, key, "generation")) {
                result.generation = std.fmt.parseInt(u32, val, 10) catch return error.InvalidCandidate;
            } else if (std.mem.eql(u8, key, "network-id")) {
                result.network_id = std.fmt.parseInt(u32, val, 10) catch return error.InvalidCandidate;
            } else if (std.mem.eql(u8, key, "network-cost")) {
                result.network_cost = std.fmt.parseInt(u32, val, 10) catch return error.InvalidCandidate;
            }
        }

        return result;
    }
    pub fn print(self: IceCandidate, writer: *std.Io.Writer) !void {
        try writer.print("candidate:{s} {d} {s} {d} {s} {d} typ {s}", .{
            self.foundation,
            @backingInt(self.component_id),
            @tagName(self.transport),
            self.priority,
            self.ip,
            self.port,
            @tagName(self.candidate_type),
        });

        if (self.generation) |gen| {
            try writer.print(" generation {d}", .{gen});
        }
        if (self.network_id) |net_id| {
            try writer.print(" network-id {d}", .{net_id});
        }
        if (self.network_cost) |cost| {
            try writer.print(" network-cost {d}", .{cost});
        }
    }
};

pub const Fingerprint = union(enum) {
    @"sha-256": [32]u8,
    @"sha-512": [64]u8,
    @"sha-1": [20]u8,
    pub fn parse(value: []const u8) !Fingerprint {
        var raw = value;
        if (std.mem.startsWith(u8, value, "fingerprint:")) {
            raw = raw["fingerprint:".len..];
        }

        var iter = std.mem.tokenizeAny(u8, raw, " \t");

        const algorithm = iter.next() orelse return error.InvalidFingerprint;
        const encoded = iter.next() orelse return error.InvalidFingerprint;

        if (iter.next() != null) return error.InvalidFingerprint;

        var finger: Fingerprint = undefined;

        inline for (@typeInfo(Fingerprint).@"union".field_names) |a| {
            if (std.mem.eql(u8, algorithm, a)) {
                finger = @unionInit(Fingerprint, a, undefined);
                try parseHex(encoded, &@field(finger, a));
                return finger;
            }
        }

        return error.InvalidFingerprint;
    }

    pub fn print(self: Fingerprint, writer: *std.Io.Writer) !void {
        const hex_digits = "0123456789ABCDEF";

        switch (self) {
            inline else => |bytes, tag| {
                try writer.print("{s} ", .{@tagName(tag)});

                for (bytes, 0..) |b, i| {
                    try writer.writeByte(hex_digits[b >> 4]);
                    try writer.writeByte(hex_digits[b & 0x0F]);

                    if (i < bytes.len - 1) {
                        try writer.writeByte(':');
                    }
                }
            },
        }
    }

    fn parseHex(value: []const u8, out: []u8) !void {
        var iter = std.mem.tokenizeScalar(u8, value, ':');

        for (0..out.len) |i| {
            const byte = iter.next() orelse return error.InvalidFingerprint;

            if (byte.len != 2) return error.InvalidFingerprint;

            out[i] = std.fmt.parseInt(u8, byte, 16) catch return error.InvalidFingerprint;
        }

        if (iter.next() != null) return error.InvalidFingerprint;
    }
};

pub const MediaDescription = union(enum) {
    @"webrtc-datachannel": struct {
        port: u16,
        ice_pwd: []const u8,
        ice_ufrag: []const u8,
        ice_option: IceOption = .trickle,
        fingerprint: Fingerprint,
        setup: IceSetup = .actpass,
        m_id: u64 = 0,
        sctp_port: u16 = 5000,
        max_message_size: u32 = MAX_MESSAGE_SIZE,
        ice_candidates: []const IceCandidate,
    },
    pub fn print(self: *const MediaDescription, writer: *std.Io.Writer) !void {
        switch (self.*) {
            .@"webrtc-datachannel" => |dc| {
                try writer.print("m=application {d} UDP/DTLS/SCTP webrtc-datachannel\r\n", .{dc.port});

                try writer.print("a=ice-ufrag:{s}\r\n", .{dc.ice_ufrag});
                try writer.print("a=ice-pwd:{s}\r\n", .{dc.ice_pwd});
                try writer.print("a=ice-options:{s}\r\n", .{@tagName(dc.ice_option)});

                _ = try writer.write("a=fingerprint:");
                try dc.fingerprint.print(writer);
                _ = try writer.write("\r\n");

                try writer.print("a=setup:{s}\r\n", .{@tagName(dc.setup)});
                try writer.print("a=mid:{d}\r\n", .{dc.m_id});
                try writer.print("a=sctp-port:{d}\r\n", .{dc.sctp_port});
                try writer.print("a=max-message-size:{d}\r\n", .{dc.max_message_size});

                for (dc.ice_candidates) |candidate| {
                    try writer.print("a=", .{});
                    try candidate.print(writer);
                    try writer.print("\r\n", .{});
                }
            },
        }
    }
};

pub const IceSetup = enum(u8) {
    actpass,
    active,
    passive,
    holdconn,
};

pub const IceOption = enum(u8) {
    trickle,
    renomination,
};

pub fn print(self: *const @This(), writer: *std.Io.Writer) !void {
    try writer.print("v=0\r\n", .{});

    try writer.print("o=- {d} 2 IN IP4 127.0.0.1\r\n", .{self.session_id});

    try writer.print("s=-\r\n", .{});
    try writer.print("t=0 0\r\n", .{});
    try writer.print("a=group:BUNDLE 0\r\n", .{});
    try writer.print("a=extmap-allow-mixed\r\n", .{});
    try writer.print("a=msid-semantic: WMS\r\n", .{});

    if (self.ice_lite) {
        try writer.print("a=ice-lite\r\n", .{});
    }

    if (self.identity) |i| {
        try writer.print("a=identity:{s}\r\n", .{i});
    }
    try self.media_descriptors.print(writer);
}

pub fn parseLeaky(tokenizer: *SdpTokenizer, allocator: std.mem.Allocator) !@This() {
    var session_id: ?u64 = null;
    var identity: ?[]const u8 = null;
    var ice_lite = false;

    var media_port: ?u16 = null;
    var in_media = false;

    var ice_pwd: ?[]const u8 = null;
    var ice_ufrag: ?[]const u8 = null;
    var ice_option: IceOption = .trickle;
    var fingerprint: ?Fingerprint = null;
    var setup: IceSetup = .actpass;

    var m_id: u64 = 0;
    var sctp_port: u16 = 5000;
    var max_message_size: u32 = MAX_MESSAGE_SIZE;

    var candidates: std.ArrayList(IceCandidate) = .empty;

    while (try tokenizer.nextField()) |field| {
        const value = field.field;

        switch (field.identifier) {
            'o' => {
                session_id = try parseOriginSessionId(value);
            },

            'm' => {
                if (media_port != null) return error.InvalidSdp;

                media_port = try parseMediaPort(value);
                in_media = true;
            },

            'a' => {
                if (std.mem.eql(u8, value, "ice-lite")) {
                    ice_lite = true;
                    continue;
                }

                if (std.mem.startsWith(u8, value, "identity:")) {
                    identity = value["identity:".len..];
                    continue;
                }

                if (!in_media) continue;

                if (std.mem.startsWith(u8, value, "ice-ufrag:")) {
                    ice_ufrag = value["ice-ufrag:".len..];
                } else if (std.mem.startsWith(u8, value, "ice-pwd:")) {
                    ice_pwd = value["ice-pwd:".len..];
                } else if (std.mem.startsWith(u8, value, "ice-options:")) {
                    ice_option = try parseIceOption(value["ice-options:".len..]);
                } else if (std.mem.startsWith(u8, value, "fingerprint:")) {
                    fingerprint = try Fingerprint.parse(value["fingerprint:".len..]);
                } else if (std.mem.startsWith(u8, value, "setup:")) {
                    setup = try parseIceSetup(value["setup:".len..]);
                } else if (std.mem.startsWith(u8, value, "mid:")) {
                    m_id = std.fmt.parseInt(
                        u64,
                        value["mid:".len..],
                        10,
                    ) catch return error.InvalidSdp;
                } else if (std.mem.startsWith(u8, value, "sctp-port:")) {
                    sctp_port = std.fmt.parseInt(
                        u16,
                        value["sctp-port:".len..],
                        10,
                    ) catch return error.InvalidSdp;
                } else if (std.mem.startsWith(u8, value, "max-message-size:")) {
                    max_message_size = std.fmt.parseInt(
                        u32,
                        value["max-message-size:".len..],
                        10,
                    ) catch return error.InvalidSdp;
                } else if (std.mem.startsWith(u8, value, "candidate:")) {
                    try candidates.append(
                        allocator,
                        try IceCandidate.parse(value),
                    );
                }
            },

            // discard others
            else => {},
        }
    }

    const parsed_session_id = session_id orelse return error.InvalidSdp;
    const parsed_identity = identity;

    const parsed_port = media_port orelse return error.InvalidSdp;
    const parsed_ufrag = ice_ufrag orelse return error.InvalidSdp;
    const parsed_pwd = ice_pwd orelse return error.InvalidSdp;
    const parsed_fingerprint = fingerprint orelse return error.InvalidSdp;

    return .{
        .session_id = parsed_session_id,
        .identity = parsed_identity,
        .ice_lite = ice_lite,
        .media_descriptors = .{
            .@"webrtc-datachannel" = .{
                .port = parsed_port,
                .ice_pwd = parsed_pwd,
                .ice_ufrag = parsed_ufrag,
                .ice_option = ice_option,
                .fingerprint = parsed_fingerprint,
                .setup = setup,
                .m_id = m_id,
                .sctp_port = sctp_port,
                .max_message_size = max_message_size,
                .ice_candidates = candidates.items,
            },
        },
    };
}

fn parseOriginSessionId(value: []const u8) !u64 {
    var iter = std.mem.tokenizeAny(u8, value, " \t");
    _ = iter.next() orelse return error.InvalidSdp;
    const id = iter.next() orelse return error.InvalidSdp;
    return std.fmt.parseInt(u64, id, 10) catch return error.InvalidSdp;
}

fn parseMediaPort(value: []const u8) !u16 {
    var iter = std.mem.tokenizeAny(u8, value, " \t");

    const media = iter.next() orelse return error.InvalidSdp;
    const port = iter.next() orelse return error.InvalidSdp;
    const protocol = iter.next() orelse return error.InvalidSdp;
    const format = iter.next() orelse return error.InvalidSdp;

    if (!std.mem.eql(u8, media, "application")) {
        return error.UnsupportedMedia;
    }

    if (!std.ascii.eqlIgnoreCase(protocol, "UDP/DTLS/SCTP")) {
        return error.UnsupportedMedia;
    }

    if (!std.mem.eql(u8, format, "webrtc-datachannel")) {
        return error.UnsupportedMedia;
    }

    return std.fmt.parseInt(u16, port, 10) catch return error.InvalidSdp;
}

fn parseIceOption(value: []const u8) !IceOption {
    var iter = std.mem.tokenizeAny(u8, value, " \t");

    while (iter.next()) |option| {
        if (std.mem.eql(u8, option, "trickle")) {
            return .trickle;
        }

        if (std.mem.eql(u8, option, "renomination")) {
            return .renomination;
        }
    }

    return error.InvalidSdp;
}

fn parseIceSetup(value: []const u8) !IceSetup {
    inline for (.{
        IceSetup.actpass,
        IceSetup.active,
        IceSetup.passive,
        IceSetup.holdconn,
    }) |setup| {
        if (std.mem.eql(u8, value, @tagName(setup))) {
            return setup;
        }
    }

    return error.InvalidSdp;
}
