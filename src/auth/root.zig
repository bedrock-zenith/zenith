//! Compact JWS (RFC 7515) and JWT (RFC 7519) signing and verification.
//! Payload is treated as an arbitrary byte sequence so both JWT claims and raw JWS payloads

const std = @import("std");
const crypto = std.crypto;
const b64 = std.base64.url_safe_no_pad;

const Jwt = @This();

header: Header,
/// Optional cached `BASE64URL(UTF8(header))` produced by `Header.encode`.
/// When set, `sign` and `signDetached` reuse it instead of re-encoding `header`.
encoded_header: ?[]const u8 = null,
/// Raw payload bytes (UTF-8 JSON claims for JWT, or arbitrary octets for JWS).
payload: []const u8,

pub const Error = error{
    AlgorithmMismatch,
    UnsupportedAlgorithm,
    BufferTooSmall,
    InvalidHeader,
    InvalidToken,
    InvalidPayload,
    CryptoError,
};

pub const Algorithm = enum {
    none,
    HS256,
    HS384,
    HS512,
    ES256,
    ES384,
    ES256K,
    EdDSA,
    RS256,
    RS384,
    RS512,
    PS256,
    PS384,
    PS512,

    pub fn fromString(s: []const u8) ?Algorithm {
        return std.meta.stringToEnum(Algorithm, s);
    }

    pub fn signatureSize(self: Algorithm) ?usize {
        return switch (self) {
            .none => 0,
            .HS256 => crypto.auth.hmac.sha2.HmacSha256.mac_length,
            .HS384 => crypto.auth.hmac.sha2.HmacSha384.mac_length,
            .HS512 => crypto.auth.hmac.sha2.HmacSha512.mac_length,
            .ES256 => crypto.sign.ecdsa.EcdsaP256Sha256.Signature.encoded_length,
            .ES384 => crypto.sign.ecdsa.EcdsaP384Sha384.Signature.encoded_length,
            .ES256K => crypto.sign.ecdsa.EcdsaSecp256k1Sha256.Signature.encoded_length,
            .EdDSA => crypto.sign.Ed25519.Signature.encoded_length,
            .RS256, .RS384, .RS512, .PS256, .PS384, .PS512 => null,
        };
    }
};

pub const Header = struct {
    alg: Algorithm,
    typ: ?[]const u8 = null,
    cty: ?[]const u8 = null,
    kid: ?[]const u8 = null,
    jku: ?[]const u8 = null,
    x5u: ?[]const u8 = null,
    x5t: ?[]const u8 = null,
    @"x5t#S256": ?[]const u8 = null,
    x5c: ?[]const []const u8 = null,
    crit: ?[]const []const u8 = null,

    /// Serializes this JOSE Header as minified JSON and base64url-encodes it into `out`
    /// so it can be cached across tokens via `Jwt.encoded_header`.
    pub fn encode(self: Header, out: []u8) Error![]const u8 {
        if (self.crit) |c| {
            if (c.len == 0) return error.InvalidHeader;
        }

        var json_buf: [4096]u8 = undefined;
        var writer: std.Io.Writer = .fixed(&json_buf);
        std.json.Stringify.value(
            self,
            .{ .emit_null_optional_fields = false },
            &writer,
        ) catch return error.BufferTooSmall;

        const json_bytes = writer.buffered();
        const b64_len = b64.Encoder.calcSize(json_bytes.len);
        if (out.len < b64_len) return error.BufferTooSmall;

        return b64.Encoder.encode(out[0..b64_len], json_bytes);
    }

    /// Decodes a base64url-encoded JOSE Header using `scratch` for JSON decoding and slices.
    pub fn decode(encoded_header: []const u8, scratch: []u8) Error!Header {
        const json_len = b64.Decoder.calcSizeForSlice(encoded_header) catch return error.InvalidHeader;
        if (json_len > scratch.len) return error.BufferTooSmall;
        b64.Decoder.decode(scratch[0..json_len], encoded_header) catch return error.InvalidHeader;

        var fba: std.heap.FixedBufferAllocator = .init(scratch[json_len..]);
        const allocator = fba.allocator();
        const obj = try parseHeaderObject(allocator, scratch[0..json_len]);

        const alg_str = (try getOptionalString(obj, "alg")) orelse return error.InvalidHeader;
        const alg = Algorithm.fromString(alg_str) orelse return error.InvalidHeader;

        const crit = try getOptionalStringArray(allocator, obj, "crit");
        if (crit) |c| {
            if (c.len == 0) return error.InvalidHeader;
        }

        return .{
            .alg = alg,
            .typ = try getOptionalString(obj, "typ"),
            .cty = try getOptionalString(obj, "cty"),
            .kid = try getOptionalString(obj, "kid"),
            .jku = try getOptionalString(obj, "jku"),
            .x5u = try getOptionalString(obj, "x5u"),
            .x5t = try getOptionalString(obj, "x5t"),
            .@"x5t#S256" = try getOptionalString(obj, "x5t#S256"),
            .x5c = try getOptionalStringArray(allocator, obj, "x5c"),
            .crit = crit,
        };
    }
};

pub const RsaPublicKey = struct {
    /// Big-endian unsigned RSA modulus bytes (`n`).
    modulus: []const u8,
    /// Big-endian unsigned RSA public exponent bytes (`e`).
    exponent: []const u8,
};

pub const SigningKey = union(enum) {
    none,
    hmac: []const u8,
    es256: crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair,
    es384: crypto.sign.ecdsa.EcdsaP384Sha384.KeyPair,
    es256k: crypto.sign.ecdsa.EcdsaSecp256k1Sha256.KeyPair,
    eddsa: crypto.sign.Ed25519.KeyPair,

    pub fn verifyKey(self: SigningKey) VerifyKey {
        return switch (self) {
            .none => .none,
            .hmac => |k| .{ .hmac = k },
            .es256 => |kp| .{ .es256 = kp.public_key },
            .es384 => |kp| .{ .es384 = kp.public_key },
            .es256k => |kp| .{ .es256k = kp.public_key },
            .eddsa => |kp| .{ .eddsa = kp.public_key },
        };
    }
};

pub const VerifyKey = union(enum) {
    none,
    hmac: []const u8,
    es256: crypto.sign.ecdsa.EcdsaP256Sha256.PublicKey,
    es384: crypto.sign.ecdsa.EcdsaP384Sha384.PublicKey,
    es256k: crypto.sign.ecdsa.EcdsaSecp256k1Sha256.PublicKey,
    eddsa: crypto.sign.Ed25519.PublicKey,
    rsa: RsaPublicKey,
};

/// Signs and returns a compact JWS/JWT (`<header>.<payload>.<signature>`) in `out`.
pub fn sign(self: *const @This(), key: SigningKey, out: []u8) Error![]const u8 {
    return self.signInternal(key, out, false);
}

/// Signs and returns a compact JWS/JWT with a detached payload (`<header>..<signature>`) in `out`.
pub fn signDetached(self: *const @This(), key: SigningKey, out: []u8) Error![]const u8 {
    return self.signInternal(key, out, true);
}

/// Verifies a compact JWS/JWT (`<header>.<payload>.<signature>`) against `key`.
pub fn verify(token: []const u8, key: VerifyKey) bool {
    const parts = splitCompactToken(token) orelse return false;
    if (!isValidBase64Url(parts.payload_b64)) return false;
    return verifyInput(parts.header_b64, parts.signature_b64, .{ .contiguous = parts.signing_input }, key);
}

/// Verifies a detached compact JWS/JWT (`<header>..<signature>`) against raw `payload` and `key`.
pub fn verifyDetached(token: []const u8, payload: []const u8, key: VerifyKey) bool {
    const parts = splitCompactToken(token) orelse return false;
    if (parts.payload_b64.len != 0) return false;
    return verifyInput(parts.header_b64, parts.signature_b64, .{
        .detached = .{
            .header_b64 = parts.header_b64,
            .payload = payload,
        },
    }, key);
}

/// Decodes the JOSE Header from a compact JWS/JWT using `scratch` for JSON parsing and slices.
pub fn decodeHeader(token: []const u8, scratch: []u8) Error!Header {
    const parts = splitCompactToken(token) orelse return error.InvalidToken;
    return Header.decode(parts.header_b64, scratch);
}

/// Decodes the base64url payload from a compact JWS/JWT into `out`.
pub fn decodePayload(token: []const u8, out: []u8) Error![]const u8 {
    const parts = splitCompactToken(token) orelse return error.InvalidToken;
    const decoded_len = b64.Decoder.calcSizeForSlice(parts.payload_b64) catch return error.InvalidPayload;
    if (out.len < decoded_len) return error.BufferTooSmall;
    b64.Decoder.decode(out[0..decoded_len], parts.payload_b64) catch return error.InvalidPayload;
    return out[0..decoded_len];
}

const CompactParts = struct {
    header_b64: []const u8,
    payload_b64: []const u8,
    signature_b64: []const u8,
    signing_input: []const u8,
};

const SigningInput = union(enum) {
    contiguous: []const u8,
    detached: struct {
        header_b64: []const u8,
        payload: []const u8,
    },
};

fn splitCompactToken(token: []const u8) ?CompactParts {
    const first_dot = std.mem.indexOf(u8, token, ".") orelse return null;
    const last_dot = std.mem.lastIndexOf(u8, token, ".") orelse return null;
    if (first_dot >= last_dot) return null;
    return .{
        .header_b64 = token[0..first_dot],
        .payload_b64 = token[first_dot + 1 .. last_dot],
        .signature_b64 = token[last_dot + 1 ..],
        .signing_input = token[0..last_dot],
    };
}

fn signInternal(self: *const Jwt, key: SigningKey, out: []u8, detached: bool) Error![]const u8 {
    const alg = self.header.alg;
    const key_matches = switch (key) {
        .none => alg == .none,
        .hmac => alg == .HS256 or alg == .HS384 or alg == .HS512,
        .es256 => alg == .ES256,
        .es384 => alg == .ES384,
        .es256k => alg == .ES256K,
        .eddsa => alg == .EdDSA,
    };
    if (!key_matches) {
        return switch (alg) {
            .RS256, .RS384, .RS512, .PS256, .PS384, .PS512 => error.UnsupportedAlgorithm,
            else => error.AlgorithmMismatch,
        };
    }

    const sig_raw_len = alg.signatureSize() orelse return error.UnsupportedAlgorithm;
    const sig_b64_len = b64.Encoder.calcSize(sig_raw_len);

    const header_len = blk: {
        if (self.encoded_header) |enc| {
            if (enc.len == 0 or !isValidBase64Url(enc)) return error.InvalidHeader;
            if (out.len < enc.len) return error.BufferTooSmall;
            @memcpy(out[0..enc.len], enc);
            break :blk enc.len;
        }
        const enc = try self.header.encode(out);
        break :blk enc.len;
    };

    var sig_buf: [96]u8 = undefined;
    if (detached) {
        const total_len = header_len + 2 + sig_b64_len;
        if (out.len < total_len) return error.BufferTooSmall;

        out[header_len] = '.';
        out[header_len + 1] = '.';

        const sig_len = try computeSignature(alg, key, .{
            .detached = .{
                .header_b64 = out[0..header_len],
                .payload = self.payload,
            },
        }, &sig_buf);
        std.debug.assert(sig_len == sig_raw_len);

        _ = b64.Encoder.encode(out[header_len + 2 ..][0..sig_b64_len], sig_buf[0..sig_len]);
        return out[0..total_len];
    }

    const payload_b64_len = b64.Encoder.calcSize(self.payload.len);
    const total_len = header_len + 1 + payload_b64_len + 1 + sig_b64_len;
    if (out.len < total_len) return error.BufferTooSmall;

    out[header_len] = '.';
    const payload_start = header_len + 1;
    _ = b64.Encoder.encode(out[payload_start..][0..payload_b64_len], self.payload);

    const sig_dot_idx = payload_start + payload_b64_len;
    out[sig_dot_idx] = '.';

    const sig_len = try computeSignature(alg, key, .{ .contiguous = out[0..sig_dot_idx] }, &sig_buf);
    std.debug.assert(sig_len == sig_raw_len);

    _ = b64.Encoder.encode(out[sig_dot_idx + 1 ..][0..sig_b64_len], sig_buf[0..sig_len]);
    return out[0..total_len];
}

fn verifyInput(header_b64: []const u8, signature_b64: []const u8, input: SigningInput, key: VerifyKey) bool {
    const alg = parseVerifyHeader(header_b64) orelse return false;

    const sig_len = b64.Decoder.calcSizeForSlice(signature_b64) catch return false;
    var sig_buf: [512]u8 = undefined;
    if (sig_len > sig_buf.len) return false;
    b64.Decoder.decode(sig_buf[0..sig_len], signature_b64) catch return false;
    const sig_bytes = sig_buf[0..sig_len];

    return switch (key) {
        .none => alg == .none and sig_bytes.len == 0,
        .hmac => |secret| switch (alg) {
            .HS256 => verifyHmac(crypto.auth.hmac.sha2.HmacSha256, secret, sig_bytes, input),
            .HS384 => verifyHmac(crypto.auth.hmac.sha2.HmacSha384, secret, sig_bytes, input),
            .HS512 => verifyHmac(crypto.auth.hmac.sha2.HmacSha512, secret, sig_bytes, input),
            else => false,
        },
        .es256 => |pk| alg == .ES256 and verifyEcdsa(crypto.sign.ecdsa.EcdsaP256Sha256, pk, sig_bytes, input),
        .es384 => |pk| alg == .ES384 and verifyEcdsa(crypto.sign.ecdsa.EcdsaP384Sha384, pk, sig_bytes, input),
        .es256k => |pk| alg == .ES256K and verifyEcdsa(crypto.sign.ecdsa.EcdsaSecp256k1Sha256, pk, sig_bytes, input),
        .eddsa => |pk| alg == .EdDSA and verifyEdDsa(pk, sig_bytes, input),
        .rsa => |rsa_pk| switch (alg) {
            .RS256 => verifyRsa(crypto.hash.sha2.Sha256, false, rsa_pk, sig_bytes, input),
            .RS384 => verifyRsa(crypto.hash.sha2.Sha384, false, rsa_pk, sig_bytes, input),
            .RS512 => verifyRsa(crypto.hash.sha2.Sha512, false, rsa_pk, sig_bytes, input),
            .PS256 => verifyRsa(crypto.hash.sha2.Sha256, true, rsa_pk, sig_bytes, input),
            .PS384 => verifyRsa(crypto.hash.sha2.Sha384, true, rsa_pk, sig_bytes, input),
            .PS512 => verifyRsa(crypto.hash.sha2.Sha512, true, rsa_pk, sig_bytes, input),
            else => false,
        },
    };
}

fn parseVerifyHeader(header_b64: []const u8) ?Algorithm {
    var decoded_buf: [4096]u8 = undefined;
    const json_len = b64.Decoder.calcSizeForSlice(header_b64) catch return null;
    if (json_len > decoded_buf.len) return null;
    b64.Decoder.decode(decoded_buf[0..json_len], header_b64) catch return null;

    var scratch: [8192]u8 = undefined;
    var fba: std.heap.FixedBufferAllocator = .init(&scratch);
    const obj = parseHeaderObject(fba.allocator(), decoded_buf[0..json_len]) catch return null;

    // RFC 7515 §4.1.11: reject any critical extensions we do not implement.
    if (obj.get("crit") != null) return null;

    const alg_val = obj.get("alg") orelse return null;
    if (alg_val != .string) return null;
    return Algorithm.fromString(alg_val.string);
}

fn parseHeaderObject(allocator: std.mem.Allocator, header_json: []const u8) Error!std.json.ObjectMap {
    if (!std.unicode.utf8ValidateSlice(header_json)) return error.InvalidHeader;

    var scanner: std.json.Scanner = .initCompleteInput(allocator, header_json);
    defer scanner.deinit();

    if ((scanner.peekNextTokenType() catch return error.InvalidHeader) != .object_begin) {
        return error.InvalidHeader;
    }

    const value = std.json.innerParse(std.json.Value, allocator, &scanner, .{
        .duplicate_field_behavior = .@"error",
        .max_value_len = header_json.len,
        .allocate = .alloc_always,
    }) catch |err| {
        return if (err == error.OutOfMemory) error.BufferTooSmall else error.InvalidHeader;
    };

    if ((scanner.next() catch return error.InvalidHeader) != .end_of_document) {
        return error.InvalidHeader;
    }

    return switch (value) {
        .object => |obj| obj,
        else => error.InvalidHeader,
    };
}

fn getOptionalString(obj: std.json.ObjectMap, key: []const u8) Error!?[]const u8 {
    const val = obj.get(key) orelse return null;
    return switch (val) {
        .string => |s| s,
        else => error.InvalidHeader,
    };
}

fn getOptionalStringArray(allocator: std.mem.Allocator, obj: std.json.ObjectMap, key: []const u8) Error!?[]const []const u8 {
    const val = obj.get(key) orelse return null;
    const arr = switch (val) {
        .array => |a| a,
        else => return error.InvalidHeader,
    };
    const out = allocator.alloc([]const u8, arr.items.len) catch return error.BufferTooSmall;
    for (arr.items, 0..) |item, i| {
        out[i] = switch (item) {
            .string => |s| s,
            else => return error.InvalidHeader,
        };
    }
    return out;
}

fn isValidBase64Url(encoded: []const u8) bool {
    if (encoded.len == 0) return true;
    const rem = encoded.len % 4;
    if (rem == 1) return false;

    const tail_len: usize = if (rem == 0) 4 else rem;
    const prefix_len = encoded.len - tail_len;
    for (encoded[0..prefix_len]) |c| {
        switch (c) {
            'A'...'Z', 'a'...'z', '0'...'9', '-', '_' => {},
            else => return false,
        }
    }

    var tmp: [3]u8 = undefined;
    const decoded_tail = b64.Decoder.calcSizeForSlice(encoded[prefix_len..]) catch return false;
    b64.Decoder.decode(tmp[0..decoded_tail], encoded[prefix_len..]) catch return false;
    return true;
}

fn updateBase64Url(ctx: anytype, raw: []const u8) void {
    var buf: [1024]u8 = undefined; // 768 raw bytes -> 1024 base64url chars (3-byte aligned).
    var i: usize = 0;
    while (i < raw.len) {
        const chunk_len = @min(768, raw.len - i);
        const encoded = b64.Encoder.encode(&buf, raw[i..][0..chunk_len]);
        ctx.update(encoded);
        i += chunk_len;
    }
}

fn feedSigningInput(ctx: anytype, input: SigningInput) void {
    switch (input) {
        .contiguous => |bytes| ctx.update(bytes),
        .detached => |d| {
            ctx.update(d.header_b64);
            ctx.update(".");
            updateBase64Url(ctx, d.payload);
        },
    }
}

fn computeSignature(alg: Algorithm, key: SigningKey, input: SigningInput, out_sig: []u8) Error!usize {
    return switch (key) {
        .none => 0,
        .hmac => |secret| switch (alg) {
            .HS256 => signHmac(crypto.auth.hmac.sha2.HmacSha256, secret, input, out_sig),
            .HS384 => signHmac(crypto.auth.hmac.sha2.HmacSha384, secret, input, out_sig),
            .HS512 => signHmac(crypto.auth.hmac.sha2.HmacSha512, secret, input, out_sig),
            else => unreachable,
        },
        .es256 => |kp| signEcdsa(crypto.sign.ecdsa.EcdsaP256Sha256, kp, input, out_sig),
        .es384 => |kp| signEcdsa(crypto.sign.ecdsa.EcdsaP384Sha384, kp, input, out_sig),
        .es256k => |kp| signEcdsa(crypto.sign.ecdsa.EcdsaSecp256k1Sha256, kp, input, out_sig),
        .eddsa => |kp| signEdDsa(kp, input, out_sig),
    };
}

fn signHmac(comptime Hmac: type, secret: []const u8, input: SigningInput, out_sig: []u8) usize {
    var h = Hmac.init(secret);
    feedSigningInput(&h, input);
    var mac: [Hmac.mac_length]u8 = undefined;
    h.final(&mac);
    @memcpy(out_sig[0..Hmac.mac_length], &mac);
    return Hmac.mac_length;
}

fn verifyHmac(comptime Hmac: type, secret: []const u8, sig_bytes: []const u8, input: SigningInput) bool {
    if (sig_bytes.len != Hmac.mac_length) return false;
    var expected: [Hmac.mac_length]u8 = undefined;
    _ = signHmac(Hmac, secret, input, &expected);
    return crypto.timing_safe.eql([Hmac.mac_length]u8, expected, sig_bytes[0..Hmac.mac_length].*);
}

fn signEcdsa(comptime Scheme: type, kp: Scheme.KeyPair, input: SigningInput, out_sig: []u8) Error!usize {
    var st = kp.signer(null) catch return error.CryptoError;
    feedSigningInput(&st, input);
    const sig = st.finalize() catch return error.CryptoError;
    const bytes = sig.toBytes();
    @memcpy(out_sig[0..bytes.len], &bytes);
    return bytes.len;
}

fn verifyEcdsa(comptime Scheme: type, pk: Scheme.PublicKey, sig_bytes: []const u8, input: SigningInput) bool {
    if (sig_bytes.len != Scheme.Signature.encoded_length) return false;
    const sig = Scheme.Signature.fromBytes(sig_bytes[0..Scheme.Signature.encoded_length].*);
    var st = sig.verifier(pk) catch return false;
    feedSigningInput(&st, input);
    st.verify() catch return false;
    return true;
}

fn signEdDsa(kp: crypto.sign.Ed25519.KeyPair, input: SigningInput, out_sig: []u8) Error!usize {
    const sig = switch (input) {
        .contiguous => |bytes| kp.sign(bytes, null) catch return error.CryptoError,
        .detached => |d| blk: {
            var nonce_h = crypto.hash.sha2.Sha256.init(.{});
            nonce_h.update(&kp.secret_key.bytes);
            nonce_h.update(d.header_b64);
            nonce_h.update(".");
            updateBase64Url(&nonce_h, d.payload);
            var base_nonce: [32]u8 = undefined;
            nonce_h.final(&base_nonce);

            var st = kp.signerWithBaseNonce(base_nonce, null) catch return error.CryptoError;
            st.update(d.header_b64);
            st.update(".");
            updateBase64Url(&st, d.payload);
            break :blk st.finalize();
        },
    };
    const bytes = sig.toBytes();
    @memcpy(out_sig[0..bytes.len], &bytes);
    return bytes.len;
}

fn verifyEdDsa(pk: crypto.sign.Ed25519.PublicKey, sig_bytes: []const u8, input: SigningInput) bool {
    const Ed25519 = crypto.sign.Ed25519;
    if (sig_bytes.len != Ed25519.Signature.encoded_length) return false;
    const sig = Ed25519.Signature.fromBytes(sig_bytes[0..Ed25519.Signature.encoded_length].*);
    var st = sig.verifier(pk) catch return false;
    feedSigningInput(&st, input);
    st.verify() catch return false;
    return true;
}

fn verifyRsa(
    comptime Hash: type,
    comptime is_pss: bool,
    rsa_pk: RsaPublicKey,
    sig_bytes: []const u8,
    input: SigningInput,
) bool {
    const rsa = crypto.Certificate.rsa;
    const modulus = std.mem.trimStart(u8, rsa_pk.modulus, &.{0});
    const exponent = std.mem.trimStart(u8, rsa_pk.exponent, &.{0});
    if (exponent.len == 0 or exponent.len > modulus.len) return false;
    if (sig_bytes.len != modulus.len) return false;

    const public_key = rsa.PublicKey.fromBytes(exponent, modulus) catch return false;

    var detached_buf: [8192]u8 = undefined;
    const parts_storage: [3][]const u8 = switch (input) {
        .contiguous => |bytes| .{ bytes, &.{}, &.{} },
        .detached => |d| blk: {
            const b64_len = b64.Encoder.calcSize(d.payload.len);
            if (b64_len > detached_buf.len) return false;
            const payload_b64 = b64.Encoder.encode(detached_buf[0..b64_len], d.payload);
            break :blk .{ d.header_b64, ".", payload_b64 };
        },
    };
    const msg_parts: []const []const u8 = switch (input) {
        .contiguous => parts_storage[0..1],
        .detached => parts_storage[0..3],
    };

    switch (modulus.len) {
        inline 128, 256, 384, 512 => |modulus_len| {
            const sig_ptr: *const [modulus_len]u8 = sig_bytes[0..modulus_len];
            if (is_pss) {
                if (((public_key.n.bits() - 2) / 8 + 1) != modulus_len) return false;
                rsa.PSSSignature.concatVerify(modulus_len, sig_ptr, msg_parts, public_key, Hash) catch return false;
            } else {
                rsa.PKCS1v1_5Signature.concatVerify(modulus_len, sig_ptr, msg_parts, public_key, Hash) catch return false;
            }
            return true;
        },
        else => return false,
    }
}

test "RFC 7515 Appendix A.1 HS256 vector and detached verification" {
    const key_b64 = "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow";
    var secret: [64]u8 = undefined;
    try b64.Decoder.decode(&secret, key_b64);

    const token =
        "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9." ++
        "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ." ++
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    try std.testing.expect(verify(token, .{ .hmac = &secret }));
    try std.testing.expect(!verify(token, .none));

    const detached_token =
        "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.." ++
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const payload = "{\"iss\":\"joe\",\r\n \"exp\":1300819380,\r\n \"http://example.com/is_root\":true}";

    try std.testing.expect(verifyDetached(detached_token, payload, .{ .hmac = &secret }));
    try std.testing.expect(!verifyDetached(token, payload, .{ .hmac = &secret }));
    try std.testing.expect(!verifyDetached(detached_token, "tampered", .{ .hmac = &secret }));

    var scratch: [1024]u8 = undefined;
    const hdr = try decodeHeader(token, &scratch);
    try std.testing.expectEqual(Algorithm.HS256, hdr.alg);
    try std.testing.expectEqualStrings("JWT", hdr.typ.?);

    var payload_out: [256]u8 = undefined;
    const decoded_payload = try decodePayload(token, &payload_out);
    try std.testing.expectEqualStrings(payload, decoded_payload);
}

test "RFC 7515 Appendix A.2 RS256 vector" {
    const n_b64 =
        "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMs" ++
        "D1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdV" ++
        "MTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ";
    const e_b64 = "AQAB";
    var modulus: [256]u8 = undefined;
    var exponent: [3]u8 = undefined;
    try b64.Decoder.decode(&modulus, n_b64);
    try b64.Decoder.decode(&exponent, e_b64);

    const token =
        "eyJhbGciOiJSUzI1NiJ9." ++
        "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ." ++
        "cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw";

    try std.testing.expect(verify(token, .{ .rsa = .{ .modulus = &modulus, .exponent = &exponent } }));
    try std.testing.expect(!verify(token, .{ .hmac = &modulus }));
}

test "RFC 7515 Appendix A.3 ES256 vector" {
    var x: [32]u8 = undefined;
    var y: [32]u8 = undefined;
    try b64.Decoder.decode(&x, "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU");
    try b64.Decoder.decode(&y, "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0");
    const pk: crypto.sign.ecdsa.EcdsaP256Sha256.PublicKey = .{
        .p = try crypto.ecc.P256.fromSerializedAffineCoordinates(x, y, .big),
    };

    const token =
        "eyJhbGciOiJFUzI1NiJ9." ++
        "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ." ++
        "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";

    try std.testing.expect(verify(token, .{ .es256 = pk }));
}

test "RFC 7515 Appendix A.5 none and Appendix E crit rejection" {
    const unsecured =
        "eyJhbGciOiJub25lIn0." ++
        "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.";
    try std.testing.expect(verify(unsecured, .none));
    try std.testing.expect(!verify(unsecured, .{ .hmac = "secret" }));

    const invalid_crit =
        "eyJhbGciOiJub25lIiwNCiAiY3JpdCI6WyJodHRwOi8vZXhhbXBsZS5jb20vVU5ERUZJTkVEIl0sDQogImh0dHA6Ly9leGFtcGxlLmNvbS9VTkRFRklORUQiOnRydWUNCn0." ++
        "RkFJTA.";
    try std.testing.expect(!verify(invalid_crit, .none));
}

test "ES384 cached header sign, signDetached, verify, and verifyDetached" {
    const kp = crypto.sign.ecdsa.EcdsaP384Sha384.KeyPair.generate(std.testing.io);
    const header: Header = .{ .alg = .ES384, .typ = "JWT" };

    var hdr_buf: [128]u8 = undefined;
    const cached_hdr = try header.encode(&hdr_buf);

    const payload = "{\"sub\":\"12345\"}";
    const msg: Jwt = .{
        .header = header,
        .encoded_header = cached_hdr,
        .payload = payload,
    };

    var token_buf: [512]u8 = undefined;
    const token = try msg.sign(.{ .es384 = kp }, &token_buf);
    try std.testing.expect(verify(token, .{ .es384 = kp.public_key }));

    var detached_buf: [512]u8 = undefined;
    const detached = try msg.signDetached(.{ .es384 = kp }, &detached_buf);
    try std.testing.expect(std.mem.indexOf(u8, detached, "..") != null);
    try std.testing.expect(verifyDetached(detached, payload, .{ .es384 = kp.public_key }));
    try std.testing.expect(!verifyDetached(detached, "{\"sub\":\"99999\"}", .{ .es384 = kp.public_key }));
}

test "EdDSA sign and signDetached roundtrip" {
    const kp = crypto.sign.Ed25519.KeyPair.generate(std.testing.io);
    const msg: Jwt = .{
        .header = .{ .alg = .EdDSA },
        .payload = "hello world",
    };

    var token_buf: [256]u8 = undefined;
    const token = try msg.sign(.{ .eddsa = kp }, &token_buf);
    try std.testing.expect(verify(token, .{ .eddsa = kp.public_key }));

    var detached_buf: [256]u8 = undefined;
    const detached = try msg.signDetached(.{ .eddsa = kp }, &detached_buf);
    try std.testing.expect(verifyDetached(detached, "hello world", .{ .eddsa = kp.public_key }));
    try std.testing.expect(!verifyDetached(detached, "hello world!", .{ .eddsa = kp.public_key }));
}
