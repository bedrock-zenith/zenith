//! Minimal Bedrock packet framing and `RequestNetworkSettingsPacket` parser.

const std = @import("std");

pub const ParseError = error{
    UnexpectedEof,
    VarIntTooLong,
    UnexpectedPacketId,
    TrailingBytes,
};

pub const VarIntResult = struct {
    value: u32,
    len: usize,
};

/// Decodes an unsigned LEB128 varint (up to 5 bytes / 32 bits).
pub fn decodeUleb128(data: []const u8) ParseError!VarIntResult {
    var result: u32 = 0;
    var shift: u5 = 0;
    for (data, 0..) |byte, i| {
        if (i >= 5) return error.VarIntTooLong;
        result |= @as(u32, byte & 0x7F) << shift;
        if ((byte & 0x80) == 0) {
            return .{ .value = result, .len = i + 1 };
        }
        if (shift >= 28) return error.VarIntTooLong;
        shift += 7;
    }
    return error.UnexpectedEof;
}

/// Decodes a ZigZag-encoded 32-bit signed integer.
pub fn zigzagDecode32(v: u32) i32 {
    const shifted = v >> 1;
    const mask = 0 -% (v & 1);
    return @bitCast(shifted ^ mask);
}

/// Encodes a 32-bit signed integer using ZigZag encoding.
pub fn zigzagEncode32(v: i32) u32 {
    const uv: u32 = @bitCast(v);
    const sign: u32 = @bitCast(v >> 31);
    return (uv << 1) ^ sign;
}

pub const PacketHeader = struct {
    raw: u32,
    zigzag: i32,
    packet_id: u10,
    sender_subclient: u2,
    target_subclient: u2,

    pub fn fromRaw(raw: u32) PacketHeader {
        return .{
            .raw = raw,
            .zigzag = zigzagDecode32(raw),
            .packet_id = @truncate(raw & 0x3FF),
            .sender_subclient = @truncate((raw >> 10) & 0x3),
            .target_subclient = @truncate((raw >> 12) & 0x3),
        };
    }
};

pub const RequestNetworkSettingsPacket = struct {
    pub const packet_id: u10 = 193;

    header: PacketHeader,
    protocol_version: u32,

    /// Parses a `RequestNetworkSettingsPacket` from a NetherNet/Bedrock payload.
    /// Accepts either a length-prefixed Bedrock batch (`[uleb128 len][header][u32 BE]`)
    /// or a raw packet (`[header][u32 BE]`).
    pub fn parse(data: []const u8) ParseError!RequestNetworkSettingsPacket {
        var slice = data;

        // Strip optional `0xFE` game packet prefix if present.
        if (slice.len > 0 and slice[0] == 0xFE) {
            slice = slice[1..];
        }

        // Unwrap length-prefixed Bedrock batch frame if `uleb128(len) == remaining.len`.
        if (decodeUleb128(slice)) |first| {
            if (first.value > 0 and first.len + first.value == slice.len) {
                slice = slice[first.len..];
            }
        } else |_| {}

        const hdr_vi = try decodeUleb128(slice);
        const header = PacketHeader.fromRaw(hdr_vi.value);
        if (header.packet_id != packet_id and header.zigzag != packet_id) {
            return error.UnexpectedPacketId;
        }

        const rest = slice[hdr_vi.len..];
        if (rest.len < 4) return error.UnexpectedEof;

        const protocol_version = std.mem.readInt(u32, rest[0..4], .big);
        return .{
            .header = header,
            .protocol_version = protocol_version,
        };
    }
};

test "parse RequestNetworkSettingsPacket raw and batch-framed" {
    // Raw: header 193 (0xC1 0x01) + protocol 800 (0x00000320 BE)
    const raw_pkt = [_]u8{ 0xC1, 0x01, 0x00, 0x00, 0x03, 0x20 };
    const parsed_raw = try RequestNetworkSettingsPacket.parse(&raw_pkt);
    try std.testing.expectEqual(@as(u10, 193), parsed_raw.header.packet_id);
    try std.testing.expectEqual(@as(u32, 800), parsed_raw.protocol_version);

    // Batch-framed: length 6 (0x06) + raw_pkt
    const batch_pkt = [_]u8{ 0x06, 0xC1, 0x01, 0x00, 0x00, 0x03, 0x20 };
    const parsed_batch = try RequestNetworkSettingsPacket.parse(&batch_pkt);
    try std.testing.expectEqual(@as(u10, 193), parsed_batch.header.packet_id);
    try std.testing.expectEqual(@as(u32, 800), parsed_batch.protocol_version);

    // ZigZag-encoded header 193 -> 386 (0x82 0x03) + protocol 800
    const zz_pkt = [_]u8{ 0x82, 0x03, 0x00, 0x00, 0x03, 0x20 };
    const parsed_zz = try RequestNetworkSettingsPacket.parse(&zz_pkt);
    try std.testing.expectEqual(@as(i32, 193), parsed_zz.header.zigzag);
    try std.testing.expectEqual(@as(u32, 800), parsed_zz.protocol_version);
}
