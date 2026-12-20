//! NetherNet SDP `a=identity` hook: strips/attaches `a=identity` around
//! `libdatachannel` SDP processing and signs/verifies DTLS fingerprint
//! assertions using `auth` (ES384 JWS + JWT `cpk` binding).

const std = @import("std");
const auth = @import("auth");

const EcdsaP384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;

pub const Error = error{
    MissingIdentity,
    InvalidIdentity,
    InvalidFingerprint,
    MissingFingerprint,
    InvalidToken,
    InvalidPublicKey,
    TokenExpired,
    TokenNotYetValid,
    VerificationFailed,
    OutOfMemory,
};

pub const Fingerprint = struct {
    algorithm: []const u8,
    digest: []const u8,
};

pub const StrippedSdp = struct {
    /// SDP with all `a=identity:...` lines removed, suitable for `libdatachannel`.
    sdp: []const u8,
    /// Raw base64 value from `a=identity:<value>`, if present.
    identity: ?[]const u8,
};

pub const VerifiedIdentity = struct {
    public_key: EcdsaP384.PublicKey,
    domain: []const u8,
    token: []const u8,
};

pub const PreparedRemoteSdp = struct {
    sdp: []const u8,
    identity: ?VerifiedIdentity,
};

pub const VerifyOptions = struct {
    /// When true, verifies that the identity JWT is self-signed by its `cpk` public key
    /// (standard for Bedrock Dedicated Server / self-signed peers).
    self_signed: bool = true,
    /// When true, returns `error.MissingIdentity` if `a=identity` is absent.
    require_identity: bool = true,
    /// Optional current Unix timestamp in seconds for `exp`/`nbf` validation.
    now_seconds: ?i64 = null,
    /// Optional RSA public key (e.g. Mojang authorization JWKS) to verify RS256 client tokens.
    issuer_rsa_key: ?auth.RsaPublicKey = null,
};

pub const LocalIdentity = struct {
    key_pair: EcdsaP384.KeyPair,
    token: []const u8,
    domain: []const u8,

    /// Builds a self-signed ES384 identity JWT with an embedded JWK `cpk` claim.
    pub fn initSelfSigned(
        allocator: std.mem.Allocator,
        key_pair: EcdsaP384.KeyPair,
        domain: []const u8,
        now_seconds: i64,
    ) !LocalIdentity {
        const coords = key_pair.public_key.p.affineCoordinates();
        const x_bytes = coords.x.toBytes(.big);
        const y_bytes = coords.y.toBytes(.big);

        var x_b64_buf: [64]u8 = undefined;
        var y_b64_buf: [64]u8 = undefined;
        const x_b64 = std.base64.url_safe_no_pad.Encoder.encode(&x_b64_buf, &x_bytes);
        const y_b64 = std.base64.url_safe_no_pad.Encoder.encode(&y_b64_buf, &y_bytes);

        const jwt_payload = try std.json.Stringify.valueAlloc(allocator, .{
            .iss = "zenith",
            .iat = now_seconds,
            .exp = now_seconds + 86400,
            .cpk = .{
                .kty = "EC",
                .crv = "P-384",
                .x = x_b64,
                .y = y_b64,
            },
        }, .{});
        defer allocator.free(jwt_payload);

        const id_jwt: auth = .{
            .header = .{ .alg = .ES384, .typ = "JWT" },
            .payload = jwt_payload,
        };
        var jwt_buf: [2048]u8 = undefined;
        const token_slice = id_jwt.sign(.{ .es384 = key_pair }, &jwt_buf) catch return error.InvalidToken;
        const token = try allocator.dupe(u8, token_slice);

        return .{
            .key_pair = key_pair,
            .token = token,
            .domain = domain,
        };
    }

    /// Signs the DTLS fingerprints in `raw_sdp` and returns the base64 `a=identity` value.
    pub fn signFingerprints(
        self: LocalIdentity,
        allocator: std.mem.Allocator,
        raw_sdp: []const u8,
    ) ![]const u8 {
        const fps = try extractFingerprints(allocator, raw_sdp);
        defer allocator.free(fps);
        if (fps.len == 0) return error.MissingFingerprint;

        const canonical_fp = try buildCanonicalFingerprintsJson(allocator, fps);
        defer allocator.free(canonical_fp);

        const fp_jws: auth = .{
            .header = .{ .alg = .ES384 },
            .payload = canonical_fp,
        };
        var fp_jws_buf: [512]u8 = undefined;
        const fingerprints_jws = fp_jws.signDetached(.{ .es384 = self.key_pair }, &fp_jws_buf) catch
            return error.InvalidToken;

        const assertion_json = try std.json.Stringify.valueAlloc(allocator, .{
            .fingerprints = fingerprints_jws,
            .token = self.token,
        }, .{});
        defer allocator.free(assertion_json);

        const envelope_json = try std.json.Stringify.valueAlloc(allocator, .{
            .assertion = assertion_json,
            .idp = .{
                .domain = self.domain,
                .protocol = "default",
            },
        }, .{});
        defer allocator.free(envelope_json);

        const out = try allocator.alloc(u8, std.base64.standard.Encoder.calcSize(envelope_json.len));
        return std.base64.standard.Encoder.encode(out, envelope_json);
    }

    /// Signs `raw_sdp`'s DTLS fingerprints and attaches `a=identity:<base64>` at session level.
    pub fn signSdp(
        self: LocalIdentity,
        allocator: std.mem.Allocator,
        raw_sdp: []const u8,
    ) ![]const u8 {
        const identity_b64 = try self.signFingerprints(allocator, raw_sdp);
        defer allocator.free(identity_b64);
        return attachIdentity(allocator, raw_sdp, identity_b64);
    }
};

/// Strips any `a=identity:...` lines from `raw_sdp` and returns the cleaned SDP
/// alongside the extracted base64 identity value (if present).
pub fn stripIdentity(allocator: std.mem.Allocator, raw_sdp: []const u8) !StrippedSdp {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var extracted: ?[]const u8 = null;
    errdefer if (extracted) |e| allocator.free(e);

    var pos: usize = 0;
    while (pos < raw_sdp.len) {
        const nl_idx = std.mem.indexOfScalarPos(u8, raw_sdp, pos, '\n');
        const line_end = nl_idx orelse raw_sdp.len;
        const next_pos = if (nl_idx) |idx| idx + 1 else raw_sdp.len;

        const raw_line = raw_sdp[pos..line_end];
        const line = std.mem.trimEnd(u8, raw_line, "\r");

        if (std.mem.startsWith(u8, line, "a=identity:")) {
            if (extracted == null) {
                extracted = try allocator.dupe(u8, line["a=identity:".len..]);
            }
        } else {
            try out.appendSlice(allocator, raw_sdp[pos..next_pos]);
        }

        pos = next_pos;
    }

    return .{
        .sdp = try out.toOwnedSlice(allocator),
        .identity = extracted,
    };
}

/// Inserts `a=identity:<identity_b64>` at session level (right before the first `m=` line,
/// or at the end if no `m=` line exists), replacing any existing `a=identity:` line.
pub fn attachIdentity(
    allocator: std.mem.Allocator,
    raw_sdp: []const u8,
    identity_b64: []const u8,
) ![]const u8 {
    const stripped = try stripIdentity(allocator, raw_sdp);
    defer allocator.free(stripped.sdp);
    if (stripped.identity) |old| allocator.free(old);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var inserted = false;
    var pos: usize = 0;
    while (pos < stripped.sdp.len) {
        const nl_idx = std.mem.indexOfScalarPos(u8, stripped.sdp, pos, '\n');
        const line_end = nl_idx orelse stripped.sdp.len;
        const next_pos = if (nl_idx) |idx| idx + 1 else stripped.sdp.len;

        const line = std.mem.trimEnd(u8, stripped.sdp[pos..line_end], "\r");
        if (!inserted and std.mem.startsWith(u8, line, "m=")) {
            try out.appendSlice(allocator, "a=identity:");
            try out.appendSlice(allocator, identity_b64);
            try out.appendSlice(allocator, "\r\n");
            inserted = true;
        }
        try out.appendSlice(allocator, stripped.sdp[pos..next_pos]);
        pos = next_pos;
    }

    if (!inserted) {
        if (out.items.len > 0 and out.items[out.items.len - 1] != '\n') {
            try out.appendSlice(allocator, "\r\n");
        }
        try out.appendSlice(allocator, "a=identity:");
        try out.appendSlice(allocator, identity_b64);
        try out.appendSlice(allocator, "\r\n");
    }

    return out.toOwnedSlice(allocator);
}

/// Extracts all `a=fingerprint:<alg> <digest>` entries from `raw_sdp`.
pub fn extractFingerprints(allocator: std.mem.Allocator, raw_sdp: []const u8) ![]Fingerprint {
    var list: std.ArrayList(Fingerprint) = .empty;
    errdefer list.deinit(allocator);

    var pos: usize = 0;
    while (pos < raw_sdp.len) {
        const nl_idx = std.mem.indexOfScalarPos(u8, raw_sdp, pos, '\n');
        const line_end = nl_idx orelse raw_sdp.len;
        const next_pos = if (nl_idx) |idx| idx + 1 else raw_sdp.len;

        const line = std.mem.trimEnd(u8, raw_sdp[pos..line_end], "\r");
        if (std.mem.startsWith(u8, line, "a=fingerprint:")) {
            const val = line["a=fingerprint:".len..];
            const sp = std.mem.indexOfScalar(u8, val, ' ') orelse return error.InvalidFingerprint;
            const alg = val[0..sp];
            const digest = std.mem.trim(u8, val[sp + 1 ..], " \t");
            if (alg.len == 0 or digest.len == 0) return error.InvalidFingerprint;
            try list.append(allocator, .{ .algorithm = alg, .digest = digest });
        }

        pos = next_pos;
    }

    return list.toOwnedSlice(allocator);
}

/// Builds canonical JSON `{"fingerprint":[{"algorithm":...,"digest":...}]}` matching NetherNet.
pub fn buildCanonicalFingerprintsJson(
    allocator: std.mem.Allocator,
    fingerprints: []const Fingerprint,
) ![]const u8 {
    return std.json.Stringify.valueAlloc(allocator, .{ .fingerprint = fingerprints }, .{});
}

/// Verifies a remote `a=identity` base64 payload against `raw_sdp`'s DTLS fingerprints
/// using `auth` JWS/JWT verification.
pub fn verifySdpIdentity(
    allocator: std.mem.Allocator,
    raw_sdp: []const u8,
    identity_b64: []const u8,
    options: VerifyOptions,
) !VerifiedIdentity {
    const fps = try extractFingerprints(allocator, raw_sdp);
    defer allocator.free(fps);
    if (fps.len == 0) return error.MissingFingerprint;

    const canonical_fp = try buildCanonicalFingerprintsJson(allocator, fps);
    defer allocator.free(canonical_fp);

    const decoded_len = std.base64.standard.Decoder.calcSizeForSlice(identity_b64) catch
        return error.InvalidIdentity;
    const envelope_bytes = try allocator.alloc(u8, decoded_len);
    defer allocator.free(envelope_bytes);
    std.base64.standard.Decoder.decode(envelope_bytes, identity_b64) catch
        return error.InvalidIdentity;

    const Envelope = struct {
        assertion: []const u8,
        idp: struct {
            domain: []const u8,
            protocol: []const u8,
        },
    };
    const envelope = std.json.parseFromSlice(Envelope, allocator, envelope_bytes, .{
        .ignore_unknown_fields = true,
    }) catch return error.InvalidIdentity;
    defer envelope.deinit();

    if (!std.mem.eql(u8, envelope.value.idp.protocol, "default")) {
        return error.InvalidIdentity;
    }

    const Assertion = struct {
        fingerprints: []const u8,
        token: []const u8,
    };
    const assertion = std.json.parseFromSlice(Assertion, allocator, envelope.value.assertion, .{
        .ignore_unknown_fields = true,
    }) catch return error.InvalidIdentity;
    defer assertion.deinit();

    const token = assertion.value.token;
    const fp_sig = assertion.value.fingerprints;
    if (!isThreePartJws(token) or !isThreePartJws(fp_sig)) {
        return error.InvalidIdentity;
    }

    // Decode JWT payload to extract `cpk` and optional temporal claims.
    var payload_buf: [4096]u8 = undefined;
    const payload_json = auth.decodePayload(token, &payload_buf) catch return error.InvalidToken;

    const parsed_claims = std.json.parseFromSlice(std.json.Value, allocator, payload_json, .{}) catch
        return error.InvalidToken;
    defer parsed_claims.deinit();

    if (parsed_claims.value != .object) return error.InvalidToken;
    const claims_obj = parsed_claims.value.object;

    if (options.now_seconds) |now| {
        if (claims_obj.get("exp")) |exp_val| {
            const exp = switch (exp_val) {
                .integer => |i| i,
                .float => |f| @as(i64, @intFromFloat(f)),
                else => return error.InvalidToken,
            };
            if (now >= exp) return error.TokenExpired;
        }
        if (claims_obj.get("nbf")) |nbf_val| {
            const nbf = switch (nbf_val) {
                .integer => |i| i,
                .float => |f| @as(i64, @intFromFloat(f)),
                else => return error.InvalidToken,
            };
            if (now < nbf) return error.TokenNotYetValid;
        }
    }

    const cpk_val = claims_obj.get("cpk") orelse return error.InvalidPublicKey;
    const public_key = try parseCpkPublicKey(allocator, cpk_val);

    if (options.self_signed) {
        if (!auth.verify(token, .{ .es384 = public_key })) {
            return error.VerificationFailed;
        }
    } else if (options.issuer_rsa_key) |rsa_key| {
        if (!auth.verify(token, .{ .rsa = rsa_key })) {
            return error.VerificationFailed;
        }
    }

    if (!auth.verifyDetached(fp_sig, canonical_fp, .{ .es384 = public_key })) {
        return error.VerificationFailed;
    }

    return .{
        .public_key = public_key,
        .domain = try allocator.dupe(u8, envelope.value.idp.domain),
        .token = try allocator.dupe(u8, token),
    };
}

/// Hook for incoming remote SDPs before calling `rtcSetRemoteDescription`:
/// strips `a=identity:...` and verifies it via `auth`.
pub fn prepareRemoteSdp(
    allocator: std.mem.Allocator,
    raw_sdp: []const u8,
    options: VerifyOptions,
) !PreparedRemoteSdp {
    const stripped = try stripIdentity(allocator, raw_sdp);
    errdefer allocator.free(stripped.sdp);
    defer if (stripped.identity) |id| allocator.free(id);

    if (stripped.identity) |id_b64| {
        const verified = try verifySdpIdentity(allocator, stripped.sdp, id_b64, options);
        return .{
            .sdp = stripped.sdp,
            .identity = verified,
        };
    }

    if (options.require_identity) {
        return error.MissingIdentity;
    }

    return .{
        .sdp = stripped.sdp,
        .identity = null,
    };
}

/// Hook for outgoing local SDPs from `libdatachannel`: signs the DTLS fingerprints
/// and attaches `a=identity:...` to the SDP.
pub fn finalizeLocalSdp(
    allocator: std.mem.Allocator,
    raw_sdp: []const u8,
    local_identity: LocalIdentity,
) ![]const u8 {
    return local_identity.signSdp(allocator, raw_sdp);
}

fn isThreePartJws(s: []const u8) bool {
    if (s.len == 0) return false;
    var dots: usize = 0;
    for (s) |c| {
        if (c == '.') dots += 1;
    }
    return dots == 2;
}

fn parseCpkPublicKey(allocator: std.mem.Allocator, cpk_val: std.json.Value) !EcdsaP384.PublicKey {
    switch (cpk_val) {
        .object => |obj| {
            const kty = obj.get("kty") orelse return error.InvalidPublicKey;
            const crv = obj.get("crv") orelse return error.InvalidPublicKey;
            const x_val = obj.get("x") orelse return error.InvalidPublicKey;
            const y_val = obj.get("y") orelse return error.InvalidPublicKey;

            if (kty != .string or !std.mem.eql(u8, kty.string, "EC")) return error.InvalidPublicKey;
            if (crv != .string or !std.mem.eql(u8, crv.string, "P-384")) return error.InvalidPublicKey;
            if (x_val != .string or y_val != .string) return error.InvalidPublicKey;

            const x_len = std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(x_val.string) catch
                return error.InvalidPublicKey;
            const y_len = std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(y_val.string) catch
                return error.InvalidPublicKey;
            if (x_len != 48 or y_len != 48) return error.InvalidPublicKey;

            var sec1: [97]u8 = undefined;
            sec1[0] = 0x04;
            std.base64.url_safe_no_pad.Decoder.decode(sec1[1..49], x_val.string) catch
                return error.InvalidPublicKey;
            std.base64.url_safe_no_pad.Decoder.decode(sec1[49..97], y_val.string) catch
                return error.InvalidPublicKey;

            return EcdsaP384.PublicKey.fromSec1(&sec1) catch return error.InvalidPublicKey;
        },
        .string => |b64_der| {
            const der_len = std.base64.standard.Decoder.calcSizeForSlice(b64_der) catch
                return error.InvalidPublicKey;
            const der = try allocator.alloc(u8, der_len);
            defer allocator.free(der);
            std.base64.standard.Decoder.decode(der, b64_der) catch
                return error.InvalidPublicKey;

            // X.509 SPKI for P-384 ends with 97-byte uncompressed SEC1 point (0x04 || X(48) || Y(48)).
            if (der.len < 97 or der[der.len - 97] != 0x04) return error.InvalidPublicKey;
            return EcdsaP384.PublicKey.fromSec1(der[der.len - 97 ..]) catch
                return error.InvalidPublicKey;
        },
        else => return error.InvalidPublicKey,
    }
}

test "sdp identity hook roundtrip: sign, attach, strip, and verify" {
    const sample_sdp =
        "v=0\r\n" ++
        "o=- 12345 2 IN IP4 127.0.0.1\r\n" ++
        "s=-\r\n" ++
        "t=0 0\r\n" ++
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
        "c=IN IP4 0.0.0.0\r\n" ++
        "a=fingerprint:sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99\r\n" ++
        "a=setup:actpass\r\n";

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const kp = EcdsaP384.KeyPair.generate(std.testing.io);
    const local_id = try LocalIdentity.initSelfSigned(alloc, kp, "self", 1000);

    const signed_sdp = try finalizeLocalSdp(alloc, sample_sdp, local_id);
    try std.testing.expect(std.mem.indexOf(u8, signed_sdp, "a=identity:") != null);

    const prepared = try prepareRemoteSdp(alloc, signed_sdp, .{
        .self_signed = true,
        .require_identity = true,
        .now_seconds = 1010,
    });

    try std.testing.expect(std.mem.indexOf(u8, prepared.sdp, "a=identity:") == null);
    try std.testing.expectEqualStrings(sample_sdp, prepared.sdp);
    try std.testing.expect(prepared.identity != null);
    try std.testing.expectEqualStrings("self", prepared.identity.?.domain);
}

test "sdp identity hook rejects tampered fingerprint" {
    const sample_sdp =
        "v=0\r\n" ++
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
        "a=fingerprint:sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99\r\n";

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const kp = EcdsaP384.KeyPair.generate(std.testing.io);
    const local_id = try LocalIdentity.initSelfSigned(alloc, kp, "self", 1000);
    const signed_sdp = try finalizeLocalSdp(alloc, sample_sdp, local_id);

    const tampered = try std.mem.replaceOwned(u8, alloc, signed_sdp, "AA:BB:CC", "00:00:00");
    try std.testing.expectError(error.VerificationFailed, prepareRemoteSdp(alloc, tampered, .{
        .self_signed = true,
        .require_identity = true,
        .now_seconds = 1010,
    }));
}
