const std = @import("std");

pub fn Monitor(comptime enum_kind: type) type {
    const info = @typeInfo(enum_kind);
    const Data = @Struct(
        .auto,
        null,
        info.@"enum".field_names,
        &@as([info.@"enum".field_names.len]type, @splat(std.atomic.Value(u64))),
        &@as([info.@"enum".field_names.len]std.builtin.Type.Struct.FieldAttributes, @splat(.{ .default_value_ptr = &@as(u64, 0) })),
    );
    return struct {
        mutex: std.atomic.Mutex = .unlocked,
        data: Data = std.mem.zeroInit(Data, .{}),

        pub fn track(self: *@This(), comptime kind: enum_kind) void {
            const value: *std.atomic.Value(u64) = &@field(self.data, @tagName(kind));
            _ = value.fetchAdd(1, .monotonic);
        }
    };
}

var matrices_monitor_var: Monitor(Matrices) = .{};
pub const matrices_monitor = &matrices_monitor_var;

pub const Matrices = enum {
    RtcDropped,
    RtcDispatched,
};
