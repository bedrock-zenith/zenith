/// TODO: STIP and verify correctness
const std = @import("std");
const SessionDescription = @import("../sdp/session-description.zig");

const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;

/// Minimal self-signed X.509 v3 certificate (ECDSA P-256 + SHA-256) for DTLS.
pub const SelfSignedCert = struct {
    key_pair: EcdsaP256.KeyPair,
    der_buf: [512]u8,
    der_len: usize,
    fingerprint: [32]u8,

    pub fn derBytes(self: *const SelfSignedCert) []const u8 {
        return self.der_buf[0..self.der_len];
    }

    pub fn fingerprintAttr(self: *const SelfSignedCert) SessionDescription.Fingerprint {
        return .{ .@"sha-256" = self.fingerprint };
    }

    pub fn generate(io: std.Io) !SelfSignedCert {
        const kp = EcdsaP256.KeyPair.generate(io);
        var cert: SelfSignedCert = .{
            .key_pair = kp,
            .der_buf = undefined,
            .der_len = 0,
            .fingerprint = undefined,
        };

        var tbs_buf: [320]u8 = undefined;
        const tbs = try buildTbsCertificate(&tbs_buf, kp.public_key);

        const sig = try kp.sign(tbs, null);
        const r_bytes = sig.r;
        const s_bytes = sig.s;

        var sig_seq_buf: [80]u8 = undefined;
        var sig_inner: DerWriter = .{ .buf = &sig_seq_buf };
        try sig_inner.writeInteger(&r_bytes);
        try sig_inner.writeInteger(&s_bytes);
        const sig_seq_inner = sig_inner.written();

        var sig_der_buf: [84]u8 = undefined;
        var sig_der_w: DerWriter = .{ .buf = &sig_der_buf };
        try sig_der_w.writeTlv(0x30, sig_seq_inner);
        const sig_der = sig_der_w.written();

        // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
        var body_buf: [480]u8 = undefined;
        var body: DerWriter = .{ .buf = &body_buf };
        try body.writeRaw(tbs);
        // ecdsa-with-SHA256: 1.2.840.10045.4.3.2
        try body.writeRaw(&.{ 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 });
        try body.writeBitString(sig_der);

        var out: DerWriter = .{ .buf = &cert.der_buf };
        try out.writeTlv(0x30, body.written());
        cert.der_len = out.pos;

        std.crypto.hash.sha2.Sha256.hash(cert.derBytes(), &cert.fingerprint, .{});
        return cert;
    }
};

fn buildTbsCertificate(buf: []u8, pk: EcdsaP256.PublicKey) ![]const u8 {
    var w: DerWriter = .{ .buf = buf };

    // [0] EXPLICIT version v3 (2)
    try w.writeRaw(&.{ 0xa0, 0x03, 0x02, 0x01, 0x02 });
    // serialNumber: 1
    try w.writeRaw(&.{ 0x02, 0x01, 0x01 });
    // signature: ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
    try w.writeRaw(&.{ 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 });
    // issuer: CN=zenith
    const name_der = &[_]u8{
        0x30, 0x11, 0x31, 0x0f, 0x30, 0x0d, 0x06, 0x03, 0x55, 0x04, 0x03,
        0x0c, 0x06, 'z',  'e',  'n',  'i',  't',  'h',
    };
    try w.writeRaw(name_der);
    // validity: 2025-01-01 to 2035-01-01 (UTCTime)
    try w.writeRaw(&.{
        0x30, 0x1e,
        0x17, 0x0d,
        '2',  '5',
        '0',  '1',
        '0',  '1',
        '0',  '0',
        '0',  '0',
        '0',  '0',
        'Z',  0x17,
        0x0d, '3',
        '5',  '0',
        '1',  '0',
        '1',  '0',
        '0',  '0',
        '0',  '0',
        '0',  'Z',
    });
    // subject: CN=zenith
    try w.writeRaw(name_der);

    // subjectPublicKeyInfo: ecPublicKey (1.2.840.10045.2.1) + prime256v1 (1.2.840.10045.3.1.7)
    const uncompressed = pk.toUncompressedSec1();
    var spki_body_buf: [100]u8 = undefined;
    var spki_body: DerWriter = .{ .buf = &spki_body_buf };
    try spki_body.writeRaw(&.{
        0x30, 0x13,
        0x06, 0x07,
        0x2a, 0x86,
        0x48, 0xce,
        0x3d, 0x02,
        0x01, 0x06,
        0x08, 0x2a,
        0x86, 0x48,
        0xce, 0x3d,
        0x03, 0x01,
        0x07,
    });
    try spki_body.writeBitString(&uncompressed);
    try w.writeTlv(0x30, spki_body.written());

    // Wrap in SEQUENCE
    const inner = w.written();
    var out_buf: [320]u8 = undefined;
    @memcpy(out_buf[0..inner.len], inner);
    var tbs_w: DerWriter = .{ .buf = buf };
    try tbs_w.writeTlv(0x30, out_buf[0..inner.len]);
    return tbs_w.written();
}

const DerWriter = struct {
    buf: []u8,
    pos: usize = 0,

    fn written(self: *const DerWriter) []const u8 {
        return self.buf[0..self.pos];
    }

    fn writeRaw(self: *DerWriter, bytes: []const u8) !void {
        if (self.pos + bytes.len > self.buf.len) return error.BufferTooSmall;
        @memcpy(self.buf[self.pos..][0..bytes.len], bytes);
        self.pos += bytes.len;
    }

    fn writeByte(self: *DerWriter, b: u8) !void {
        if (self.pos + 1 > self.buf.len) return error.BufferTooSmall;
        self.buf[self.pos] = b;
        self.pos += 1;
    }

    fn writeLength(self: *DerWriter, len: usize) !void {
        if (len < 128) {
            try self.writeByte(@intCast(len));
        } else if (len <= 0xff) {
            try self.writeByte(0x81);
            try self.writeByte(@intCast(len));
        } else {
            try self.writeByte(0x82);
            try self.writeByte(@intCast(len >> 8));
            try self.writeByte(@intCast(len & 0xff));
        }
    }

    fn writeTlv(self: *DerWriter, tag: u8, payload: []const u8) !void {
        try self.writeByte(tag);
        try self.writeLength(payload.len);
        try self.writeRaw(payload);
    }

    fn writeBitString(self: *DerWriter, payload: []const u8) !void {
        try self.writeByte(0x03);
        try self.writeLength(payload.len + 1);
        try self.writeByte(0x00);
        try self.writeRaw(payload);
    }

    fn writeInteger(self: *DerWriter, big_endian: []const u8) !void {
        const trimmed = std.mem.trimStart(u8, big_endian, &.{0});
        const need_pad = trimmed.len == 0 or (trimmed[0] & 0x80) != 0;
        try self.writeByte(0x02);
        try self.writeLength(trimmed.len + @intFromBool(need_pad));
        if (need_pad) try self.writeByte(0x00);
        try self.writeRaw(trimmed);
    }
};

test "SelfSignedCert generates valid DER certificate and sha-256 fingerprint" {
    const cert = try SelfSignedCert.generate(std.testing.io);
    try std.testing.expect(cert.derBytes().len > 100);
    try std.testing.expectEqual(@as(u8, 0x30), cert.derBytes()[0]);
    const parsed = try std.crypto.Certificate.parse(.{ .buffer = cert.derBytes(), .index = 0 });
    _ = parsed;
}
