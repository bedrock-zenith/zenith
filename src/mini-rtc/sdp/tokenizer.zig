const std = @import("std");

buffer: []const u8 = &.{},
index: usize = 0,
state: State = .identity_character,

pub fn feed(self: *@This(), buffer: []const u8) void {
    self.buffer = buffer;
    self.index = 0;
    self.state = .identity_character;
}

pub fn next(self: *@This()) error{ UnexpectedToken, EndOfBuffer }!Token {
    while (true) switch (self.state) {
        .identity_character => {
            // Skip empty lines or leading CR/LF
            while (self.index < self.buffer.len and (self.buffer[self.index] == '\r' or self.buffer[self.index] == '\n')) {
                self.index += 1;
            }
            const char = try nextChar(self);
            self.state = .identity_sign;
            return .{ .identity = char };
        },
        .identity_sign => {
            if (try nextChar(self) != '=') return error.UnexpectedToken;
            self.state = .identity_value;
        },
        .identity_value => {
            const start = self.index;
            while (self.index < self.buffer.len) {
                switch (self.buffer[self.index]) {
                    '\r' => {
                        self.state = .sentinel_r;
                        break;
                    },
                    // Specs say it should always be CRLF, but it's good practice to handle only LF new lines
                    '\n' => {
                        self.state = .sentinel_n;
                        break;
                    },
                    else => self.index += 1,
                }
            }

            if (self.state == .identity_value) {
                if (self.index == start) return error.EndOfBuffer;
                return .{ .value_chunk = self.buffer[start..self.index] };
            }

            return .{ .value_chunk_end = self.buffer[start..self.index] };
        },
        .sentinel_r => {
            if (try nextChar(self) != '\r') return error.UnexpectedToken;
            self.state = .sentinel_n;
        },
        .sentinel_n => {
            if (try nextChar(self) != '\n') return error.UnexpectedToken;
            self.state = .identity_character;
        },
    };
}

pub fn nextField(self: *@This()) error{ UnexpectedToken, EndOfBuffer }!?Field {
    const id_token = self.next() catch |err| switch (err) {
        error.EndOfBuffer => return null,
        else => return err,
    };
    const id = switch (id_token) {
        .identity => |c| c,
        else => return error.UnexpectedToken,
    };
    const val_token = try self.next();
    const val = switch (val_token) {
        .value_chunk_end => |v| v,
        else => return error.UnexpectedToken,
    };
    return Field{
        .identifier = id,
        .field = val,
    };
}

inline fn nextChar(self: *@This()) error{EndOfBuffer}!u8 {
    if (self.index >= self.buffer.len) return error.EndOfBuffer;
    defer self.index += 1;

    return self.buffer[self.index];
}

const State = enum {
    identity_character,
    identity_sign,
    identity_value,
    sentinel_r,
    sentinel_n,
};

pub const Token = union(enum) {
    identity: u8,
    value_chunk: []const u8,
    value_chunk_end: []const u8,
};

pub const Field = struct {
    identifier: u8,
    field: []const u8,
};
