/// Most of this APIs heavily rely on SysCalls or Sys APIs
/// There for its good practice to expose only structs that has to do with Iterator it self
const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;

const IpAddress = std.Io.net.IpAddress;

pub const Options = struct {
    /// Include loopback addresses (127.0.0.0/8, ::1).
    loopback: bool = false,
    link_local: bool = false,
};

pub const Error = error{
    InterfaceEnumerationFailed,
    /// Linux: buffer under `min_buffer_size`.
    /// Windows: the adapter list did not fit.
    BufferTooSmall,
};

/// Coarse interface category.
pub const Kind = enum {
    /// Wired NIC.
    ethernet,
    /// 802.11.
    wifi,
    /// Mobile broadband. Windows: by IfType. Linux: by `ww*` interface name.
    cellular,
    /// VPN and tunnel devices (tun, WireGuard, PPP, GRE/SIT, Teredo, ...).
    tunnel,
    /// Hypervisor, container, bridge and hotspot adapters.
    virtual,
    loopback,
    /// Looks physical but was not recognised.
    unknown,
};

pub const Entry = struct {
    address: IpAddress,
    kind: Kind,
};

/// Comfortable on both backends. Windows needs the whole adapter list to fit
/// in the buffer; Linux only needs room for one netlink batch.
pub const recommended_buffer_size = 32 * 1024;

pub const Iterator = switch (builtin.os.tag) {
    .linux => LinuxIterator,
    .windows => WindowsIterator,
    else => @compileError("interface enumeration is not implemented for this OS"),
};

fn ip4(b: [4]u8, options: Options) ?IpAddress {
    if (b[0] == 0 or b[0] >= 224) return null;
    if (b[0] == 127 and !options.loopback) return null;
    return .{ .ip4 = .{ .bytes = b, .port = 0 } };
}

fn ip6(b: [16]u8, scope: u32, options: Options) ?IpAddress {
    if (b[0] == 0xff) return null; // multicast

    const zero_prefix = std.mem.allEqual(u8, b[0..15], 0);
    if (zero_prefix and b[15] == 0) return null; // ::
    if (zero_prefix and b[15] == 1 and !options.loopback) return null; // ::1

    // A link-local address is ambiguous without its interface index.
    const link_local = b[0] == 0xfe and (b[1] & 0xc0) == 0x80;
    if (link_local and (scope == 0 or !options.link_local)) return null;

    return .{
        .ip6 = .{
            .bytes = b,
            .port = 0,
            .interface = .{ .index = if (link_local) scope else 0 },
        },
    };
}

// -----------------------------------------------------------------------------
// LINUX
// -----------------------------------------------------------------------------

const AF_NETLINK = 16;
const SOCK_RAW = 3;
const SOCK_CLOEXEC = 0o2000000;
const NETLINK_ROUTE = 0;

const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFLA_IFNAME: u16 = 3;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;

const IFF_LOOPBACK: u32 = 0x8;
const ARPHRD_ETHER: u16 = 1;
const ARPHRD_PPP: u16 = 512;
const ARPHRD_TUNNEL: u16 = 768;
const ARPHRD_TUNNEL6: u16 = 769;
const ARPHRD_LOOPBACK: u16 = 772;
const ARPHRD_SIT: u16 = 776;
const ARPHRD_IPGRE: u16 = 778;
const ARPHRD_IEEE80211: u16 = 801;
const ARPHRD_IP6GRE: u16 = 823;
const ARPHRD_NONE: u16 = 65534;

const NlMsgHdr = extern struct { len: u32, type: u16, flags: u16, seq: u32, pid: u32 };
const IfInfoMsg = extern struct { family: u8, _pad: u8 = 0, type: u16 = 0, index: i32, flags: u32 = 0, change: u32 = 0 };
const IfAddrMsg = extern struct { family: u8, prefix_len: u8, flags: u8, scope: u8, index: u32 };
const RtAttr = extern struct { len: u16, type: u16 };

const LinuxIterator = struct {
    const KindCacheEntry = struct { index: u32, kind: Kind };
    const AddrItem = struct { address: IpAddress, if_index: u32 };

    fd: i32,
    link_fd: ?i32 = null,
    buf: []u8,
    pos: usize = 0,
    end: usize = 0,
    done: bool = false,
    options: Options,
    kind_cache: [32]KindCacheEntry = undefined,
    kind_cache_len: usize = 0,

    pub const min_buffer_size = 8192;

    pub fn init(buffer: []align(8) u8, options: Options) Error!LinuxIterator {
        if (buffer.len < min_buffer_size) return error.BufferTooSmall;

        const sock = linux.socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
        if (linux.errno(sock) != .SUCCESS) return error.InterfaceEnumerationFailed;
        const fd: i32 = @intCast(sock);
        errdefer _ = linux.close(fd);

        const Request = extern struct { hdr: NlMsgHdr, msg: IfAddrMsg };
        const req: Request = .{
            .hdr = .{
                .len = @sizeOf(Request),
                .type = RTM_GETADDR,
                .flags = NLM_F_REQUEST | NLM_F_DUMP,
                .seq = 1,
                .pid = 0,
            },
            .msg = .{ .family = 0, .prefix_len = 0, .flags = 0, .scope = 0, .index = 0 },
        };
        const sent = linux.sendto(fd, std.mem.asBytes(&req).ptr, @sizeOf(Request), 0, null, 0);
        if (linux.errno(sent) != .SUCCESS) return error.InterfaceEnumerationFailed;

        return .{ .fd = fd, .buf = buffer, .options = options };
    }

    pub fn next(self: *LinuxIterator) ?IpAddress {
        return if (self.nextAddr()) |item| item.address else null;
    }

    pub fn nextEx(self: *LinuxIterator) ?Entry {
        const item = self.nextAddr() orelse return null;
        return .{
            .address = item.address,
            .kind = self.classifyInterface(item.if_index),
        };
    }

    fn nextAddr(self: *LinuxIterator) ?AddrItem {
        while (!self.done) {
            // Walk the messages already in the buffer.
            while (self.pos + @sizeOf(NlMsgHdr) <= self.end) {
                const hdr = std.mem.bytesToValue(NlMsgHdr, self.buf[self.pos..self.end][0..@sizeOf(NlMsgHdr)]);

                const len: usize = hdr.len;
                if (len < @sizeOf(NlMsgHdr) or self.pos + len > self.end) {
                    self.done = true; // malformed or truncated
                    return null;
                }

                const msg = self.buf[self.pos .. self.pos + len];
                self.pos += std.mem.alignForward(usize, len, 4);

                switch (hdr.type) {
                    NLMSG_DONE, NLMSG_ERROR => {
                        self.done = true;
                        return null;
                    },
                    RTM_NEWADDR => if (parseAddr(msg, self.options)) |item| return item,
                    else => {},
                }
            }

            // Buffer drained: fetch the next batch of the dump.
            if (!self.refill()) self.done = true;
        }
        return null;
    }

    pub fn deinit(self: *LinuxIterator) void {
        _ = linux.close(self.fd);
        if (self.link_fd) |lfd| {
            _ = linux.close(lfd);
            self.link_fd = null;
        }
        self.done = true;
    }

    fn refill(self: *LinuxIterator) bool {
        while (true) {
            const rc = linux.recvfrom(self.fd, self.buf.ptr, self.buf.len, 0, null, null);
            switch (linux.errno(rc)) {
                .SUCCESS => {
                    if (rc == 0) return false;
                    self.pos = 0;
                    self.end = rc;
                    return true;
                },
                .INTR => continue,
                else => return false,
            }
        }
    }

    fn parseAddr(msg: []const u8, options: Options) ?AddrItem {
        const attrs_start = @sizeOf(NlMsgHdr) + @sizeOf(IfAddrMsg);
        if (msg.len < attrs_start) return null;
        const ifa = std.mem.bytesToValue(IfAddrMsg, msg[@sizeOf(NlMsgHdr)..][0..@sizeOf(IfAddrMsg)]);

        var address: ?[]const u8 = null;
        var local: ?[]const u8 = null;

        var off: usize = attrs_start;
        while (off + @sizeOf(RtAttr) <= msg.len) {
            const attr = std.mem.bytesToValue(RtAttr, msg[off..(off + @sizeOf(RtAttr))]);
            if (attr.len < @sizeOf(RtAttr) or off + attr.len > msg.len) break;
            const payload = msg[off + @sizeOf(RtAttr) .. off + attr.len];
            switch (attr.type) {
                IFA_ADDRESS => address = payload,
                IFA_LOCAL => local = payload,
                else => {},
            }
            off += std.mem.alignForward(usize, attr.len, 4);
        }

        // On point-to-point links IFA_ADDRESS is the peer; IFA_LOCAL is ours.
        const raw = local orelse address orelse return null;

        const ip: IpAddress = switch (ifa.family) {
            2 => if (raw.len == 4) ip4(raw[0..4].*, options) else null,
            10 => if (raw.len == 16) ip6(raw[0..16].*, ifa.index, options) else null,
            else => null,
        } orelse return null;

        return .{ .address = ip, .if_index = ifa.index };
    }

    fn classifyInterface(self: *LinuxIterator, if_index: u32) Kind {
        for (self.kind_cache[0..self.kind_cache_len]) |entry| {
            if (entry.index == if_index) return entry.kind;
        }
        const kind = self.queryInterfaceKind(if_index);
        if (self.kind_cache_len < self.kind_cache.len) {
            self.kind_cache[self.kind_cache_len] = .{ .index = if_index, .kind = kind };
            self.kind_cache_len += 1;
        }
        return kind;
    }

    fn queryInterfaceKind(self: *LinuxIterator, if_index: u32) Kind {
        const lfd = self.link_fd orelse blk: {
            const sock = linux.socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
            if (linux.errno(sock) != .SUCCESS) return .unknown;
            const fd: i32 = @intCast(sock);
            self.link_fd = fd;
            break :blk fd;
        };

        const Request = extern struct { hdr: NlMsgHdr, msg: IfInfoMsg };
        const req: Request = .{
            .hdr = .{
                .len = @sizeOf(Request),
                .type = RTM_GETLINK,
                .flags = NLM_F_REQUEST,
                .seq = 1,
                .pid = 0,
            },
            .msg = .{ .family = 0, .index = @intCast(if_index) },
        };
        const sent = linux.sendto(lfd, std.mem.asBytes(&req).ptr, @sizeOf(Request), 0, null, 0);
        if (linux.errno(sent) != .SUCCESS) return .unknown;

        var buf: [4096]u8 align(4) = undefined;
        const len: usize = while (true) {
            const rc = linux.recvfrom(lfd, &buf, buf.len, 0, null, null);
            switch (linux.errno(rc)) {
                .SUCCESS => break rc,
                .INTR => continue,
                else => return .unknown,
            }
        };

        if (len < @sizeOf(NlMsgHdr)) return .unknown;
        const hdr = std.mem.bytesToValue(NlMsgHdr, buf[0..@sizeOf(NlMsgHdr)]);
        if (hdr.type != RTM_NEWLINK or hdr.len > len) return .unknown;

        const attrs_start = @sizeOf(NlMsgHdr) + @sizeOf(IfInfoMsg);
        if (hdr.len < attrs_start) return .unknown;
        const ifm = std.mem.bytesToValue(IfInfoMsg, buf[@sizeOf(NlMsgHdr)..][0..@sizeOf(IfInfoMsg)]);

        var ifname: ?[]const u8 = null;
        var info_kind: ?[]const u8 = null;

        var off: usize = attrs_start;
        while (off + @sizeOf(RtAttr) <= hdr.len) {
            const attr = std.mem.bytesToValue(RtAttr, buf[off..(off + @sizeOf(RtAttr))]);
            if (attr.len < @sizeOf(RtAttr) or off + attr.len > hdr.len) break;
            const payload = buf[off + @sizeOf(RtAttr) .. off + attr.len];
            switch (attr.type) {
                IFLA_IFNAME => ifname = trimNull(payload),
                IFLA_LINKINFO => info_kind = parseLinkInfoKind(payload),
                else => {},
            }
            off += std.mem.alignForward(usize, attr.len, 4);
        }

        const has_wireless = if (ifname) |name| sysfsHasWireless(name) else false;
        return classifyLinuxLink(ifm.flags, ifm.type, ifname, info_kind, has_wireless);
    }

    fn trimNull(s: []const u8) []const u8 {
        return if (std.mem.indexOfScalar(u8, s, 0)) |nul| s[0..nul] else s;
    }

    fn parseLinkInfoKind(linkinfo: []const u8) ?[]const u8 {
        var off: usize = 0;
        while (off + @sizeOf(RtAttr) <= linkinfo.len) {
            const attr = std.mem.bytesToValue(RtAttr, linkinfo[off..(off + @sizeOf(RtAttr))]);
            if (attr.len < @sizeOf(RtAttr) or off + attr.len > linkinfo.len) break;
            if (attr.type == IFLA_INFO_KIND) {
                return trimNull(linkinfo[off + @sizeOf(RtAttr) .. off + attr.len]);
            }
            off += std.mem.alignForward(usize, attr.len, 4);
        }
        return null;
    }

    fn sysfsHasWireless(ifname: []const u8) bool {
        var path_buf: [128]u8 = undefined;
        for ([_][]const u8{ "wireless", "phy80211" }) |subdir| {
            const slice = std.fmt.bufPrint(path_buf[0 .. path_buf.len - 1], "/sys/class/net/{s}/{s}", .{ ifname, subdir }) catch continue;
            path_buf[slice.len] = 0;
            const path: [*:0]const u8 = @ptrCast(path_buf[0..slice.len :0].ptr);
            const rc = linux.faccessat(linux.AT.FDCWD, path, 0, 0);
            if (linux.errno(rc) == .SUCCESS) return true;
        }
        return false;
    }

    fn classifyLinuxLink(
        flags: u32,
        arphrd_type: u16,
        ifname: ?[]const u8,
        info_kind: ?[]const u8,
        has_wireless: bool,
    ) Kind {
        if ((flags & IFF_LOOPBACK) != 0 or arphrd_type == ARPHRD_LOOPBACK) return .loopback;

        if (info_kind) |kind_str| {
            if (matchesAnyExact(kind_str, &.{
                "tun", "wireguard", "ipip", "sit", "gre", "gretap", "ip6gre", "ip6tnl", "vti", "vti6", "xfrm", "ppp",
            })) return .tunnel;
            if (matchesAnyExact(kind_str, &.{
                "bridge", "veth", "macvlan", "ipvlan", "vxlan", "dummy", "bond", "team", "vlan", "nlmon", "ifb",
            })) return .virtual;
        }

        switch (arphrd_type) {
            ARPHRD_PPP, ARPHRD_TUNNEL, ARPHRD_TUNNEL6, ARPHRD_SIT, ARPHRD_IPGRE, ARPHRD_IP6GRE, ARPHRD_NONE => return .tunnel,
            ARPHRD_IEEE80211 => return .wifi,
            else => {},
        }

        if (has_wireless) return .wifi;

        if (ifname) |name| {
            if (std.mem.startsWith(u8, name, "ww")) return .cellular;
            if (std.mem.startsWith(u8, name, "wl")) return .wifi;
            if (startsWithAny(name, &.{ "tun", "tap", "wg", "ppp" })) return .tunnel;
            if (startsWithAny(name, &.{ "docker", "br-", "veth", "virbr", "vboxnet", "vmnet" })) return .virtual;
            if (startsWithAny(name, &.{ "en", "eth" })) return .ethernet;
        }

        if (arphrd_type == ARPHRD_ETHER) return .ethernet;
        return .unknown;
    }

    fn matchesAnyExact(value: []const u8, candidates: []const []const u8) bool {
        for (candidates) |c| {
            if (std.mem.eql(u8, value, c)) return true;
        }
        return false;
    }

    fn startsWithAny(value: []const u8, prefixes: []const []const u8) bool {
        for (prefixes) |p| {
            if (std.mem.startsWith(u8, value, p)) return true;
        }
        return false;
    }
};

// -----------------------------------------------------------------------------
// Windows
// -----------------------------------------------------------------------------

const SockAddr = extern struct { family: u16 };
const SockAddrIn = extern struct { family: u16, port: u16, addr: [4]u8 };
const SockAddrIn6 = extern struct { family: u16, port: u16, flow_info: u32, addr: [16]u8, scope_id: u32 };

const UnicastAddress = extern struct {
    _header: u64,
    next: ?*UnicastAddress,
    sockaddr: ?*const SockAddr,
    sockaddr_len: i32,
};

const Adapter = extern struct {
    length: u32,
    if_index: u32,
    next: ?*Adapter,
    adapter_name: ?[*:0]const u8,
    first_unicast: ?*UnicastAddress,
    _anycast_multicast_dns: [3]?*anyopaque,
    dns_suffix: ?[*:0]const u16,
    description: ?[*:0]const u16,
    friendly_name: ?[*:0]const u16,
    _physical_address: [8]u8,
    _physical_address_length: u32,
    flags: u32,
    mtu: u32,
    if_type: u32,
    oper_status: u32,
    ipv6_if_index: u32,
};

const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
const IF_TYPE_PPP: u32 = 23;
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
const IF_TYPE_PROP_VIRTUAL: u32 = 53;
const IF_TYPE_FASTETHER: u32 = 62;
const IF_TYPE_FASTETHER_FX: u32 = 69;
const IF_TYPE_IEEE80211: u32 = 71;
const IF_TYPE_GIGABITETHERNET: u32 = 117;
const IF_TYPE_TUNNEL: u32 = 131;
const IF_TYPE_WWANPP: u32 = 243;
const IF_TYPE_WWANPP2: u32 = 244;

extern "iphlpapi" fn GetAdaptersAddresses(
    family: u32,
    flags: u32,
    reserved: ?*anyopaque,
    adapter_addresses: ?*anyopaque,
    size: *u32,
) callconv(.winapi) u32;

const WindowsIterator = struct {
    adapter: ?*Adapter,
    unicast: ?*UnicastAddress = null,
    ipv6_index: u32 = 0,
    current_kind: Kind = .unknown,
    options: Options,

    pub fn init(buffer: []align(8) u8, options: Options) Error!WindowsIterator {
        var size: u32 = @intCast(@min(buffer.len, std.math.maxInt(u32)));
        const status = GetAdaptersAddresses(
            0, // AF_UNSPEC
            0x2 | 0x4 | 0x8, // skip anycast, multicast, DNS server lists
            null,
            buffer.ptr,
            &size,
        );
        return switch (status) {
            0 => WindowsIterator{ .adapter = @ptrCast(buffer.ptr), .options = options },
            232 => WindowsIterator{ .adapter = null, .options = options }, // ERROR_NO_DATA
            111 => error.BufferTooSmall, // ERROR_BUFFER_OVERFLOW
            else => error.InterfaceEnumerationFailed,
        };
    }

    pub fn next(self: *WindowsIterator) ?IpAddress {
        return if (self.nextEx()) |entry| entry.address else null;
    }

    pub fn nextEx(self: *WindowsIterator) ?Entry {
        while (true) {
            if (self.unicast) |entry| {
                self.unicast = entry.next;
                const sa = entry.sockaddr orelse continue;
                switch (sa.family) {
                    2 => {
                        const a: *const SockAddrIn = @ptrCast(@alignCast(sa));
                        if (ip4(a.addr, self.options)) |ip| {
                            return .{ .address = ip, .kind = self.current_kind };
                        }
                    },
                    23 => {
                        const a: *const SockAddrIn6 = @ptrCast(@alignCast(sa));
                        const scope = if (a.scope_id != 0) a.scope_id else self.ipv6_index;
                        if (ip6(a.addr, scope, self.options)) |ip| {
                            return .{ .address = ip, .kind = self.current_kind };
                        }
                    },
                    else => {},
                }
                continue;
            }

            const adapter = self.adapter orelse return null;
            self.adapter = adapter.next;
            if (adapter.oper_status != 1) continue; // IfOperStatusUp

            self.ipv6_index = adapter.ipv6_if_index;
            self.current_kind = classifyAdapter(adapter);
            self.unicast = adapter.first_unicast;
        }
    }

    pub fn deinit(self: *WindowsIterator) void {
        self.adapter = null;
        self.unicast = null;
    }

    fn classifyAdapter(adapter: *const Adapter) Kind {
        return switch (adapter.if_type) {
            IF_TYPE_SOFTWARE_LOOPBACK => .loopback,
            IF_TYPE_PPP, IF_TYPE_TUNNEL => .tunnel,
            IF_TYPE_WWANPP, IF_TYPE_WWANPP2 => .cellular,
            IF_TYPE_IEEE80211 => if (adapterMatchesAny(adapter, &.{"Wi-Fi Direct"})) .virtual else .wifi,
            IF_TYPE_PROP_VIRTUAL => if (adapterMatchesAny(adapter, &.{
                "WireGuard", "Wintun", "Tailscale", "ZeroTier", "OpenVPN", "TAP-",
            })) .tunnel else .virtual,
            IF_TYPE_ETHERNET_CSMACD, IF_TYPE_FASTETHER, IF_TYPE_FASTETHER_FX, IF_TYPE_GIGABITETHERNET => blk: {
                if (adapterMatchesAny(adapter, &.{
                    "WireGuard", "Wintun", "TAP-Windows", "OpenVPN", "Tailscale", "ZeroTier", "AnyConnect", "Fortinet",
                })) break :blk .tunnel;
                if (adapterMatchesAny(adapter, &.{
                    "Hyper-V", "vEthernet", "WSL", "VirtualBox", "VMware", "Docker", "Loopback",
                })) break :blk .virtual;
                break :blk .ethernet;
            },
            else => .unknown,
        };
    }

    fn adapterMatchesAny(adapter: *const Adapter, needles: []const []const u8) bool {
        for (needles) |needle| {
            if (containsAsciiCaseInsensitiveUtf16(adapter.description, needle)) return true;
            if (containsAsciiCaseInsensitiveUtf16(adapter.friendly_name, needle)) return true;
        }
        return false;
    }

    fn containsAsciiCaseInsensitiveUtf16(maybe_ptr: ?[*:0]const u16, needle: []const u8) bool {
        const ptr = maybe_ptr orelse return false;
        const haystack = std.mem.span(ptr);
        if (needle.len == 0) return true;
        if (haystack.len < needle.len) return false;
        for (0..haystack.len - needle.len + 1) |i| {
            var matched = true;
            for (needle, 0..) |nc, j| {
                const hc_raw = haystack[i + j];
                const hc: u8 = if (hc_raw < 128) std.ascii.toLower(@intCast(hc_raw)) else 0;
                if (hc != std.ascii.toLower(nc)) {
                    matched = false;
                    break;
                }
            }
            if (matched) return true;
        }
        return false;
    }
};

test "Iterator nextEx returns address and kind" {
    var buf: [recommended_buffer_size]u8 align(8) = undefined;
    var it = try Iterator.init(&buf, .{ .loopback = true });
    defer it.deinit();

    var saw_any = false;
    while (it.nextEx()) |entry| {
        saw_any = true;
        switch (entry.address) {
            .ip4 => |ip| if (ip.bytes[0] == 127) {
                try std.testing.expectEqual(Kind.loopback, entry.kind);
            },
            .ip6 => |ip| if (std.mem.allEqual(u8, ip.bytes[0..15], 0) and ip.bytes[15] == 1) {
                try std.testing.expectEqual(Kind.loopback, entry.kind);
            },
        }
    }
    try std.testing.expect(saw_any);
}

test "Linux link classification" {
    try std.testing.expectEqual(Kind.loopback, LinuxIterator.classifyLinuxLink(IFF_LOOPBACK, ARPHRD_LOOPBACK, "lo", null, false));
    try std.testing.expectEqual(Kind.ethernet, LinuxIterator.classifyLinuxLink(0, ARPHRD_ETHER, "enp3s0", null, false));
    try std.testing.expectEqual(Kind.wifi, LinuxIterator.classifyLinuxLink(0, ARPHRD_ETHER, "wlp2s0", null, true));
    try std.testing.expectEqual(Kind.wifi, LinuxIterator.classifyLinuxLink(0, ARPHRD_ETHER, "wlan0", null, false));
    try std.testing.expectEqual(Kind.cellular, LinuxIterator.classifyLinuxLink(0, ARPHRD_ETHER, "wwan0", null, false));
    try std.testing.expectEqual(Kind.tunnel, LinuxIterator.classifyLinuxLink(0, ARPHRD_NONE, "wg0", "wireguard", false));
    try std.testing.expectEqual(Kind.virtual, LinuxIterator.classifyLinuxLink(0, ARPHRD_ETHER, "veth123", "veth", false));
    try std.testing.expectEqual(Kind.virtual, LinuxIterator.classifyLinuxLink(0, ARPHRD_ETHER, "docker0", "bridge", false));
}

test "Windows adapter classification" {
    const desc_hyperv = std.unicode.utf8ToUtf16LeStringLiteral("Hyper-V Virtual Ethernet Adapter");
    const desc_intel = std.unicode.utf8ToUtf16LeStringLiteral("Intel(R) Ethernet Controller");
    const desc_wg = std.unicode.utf8ToUtf16LeStringLiteral("WireGuard Tunnel");
    const friendly_wsl = std.unicode.utf8ToUtf16LeStringLiteral("vEthernet (WSL)");

    var base: Adapter = .{
        .length = @sizeOf(Adapter),
        .if_index = 1,
        .next = null,
        .adapter_name = null,
        .first_unicast = null,
        ._anycast_multicast_dns = .{ null, null, null },
        .dns_suffix = null,
        .description = null,
        .friendly_name = null,
        ._physical_address = @splat(0),
        ._physical_address_length = 0,
        .flags = 0,
        .mtu = 1500,
        .if_type = IF_TYPE_ETHERNET_CSMACD,
        .oper_status = 1,
        .ipv6_if_index = 1,
    };

    base.description = desc_intel;
    try std.testing.expectEqual(Kind.ethernet, WindowsIterator.classifyAdapter(&base));

    base.description = desc_hyperv;
    try std.testing.expectEqual(Kind.virtual, WindowsIterator.classifyAdapter(&base));

    base.description = desc_intel;
    base.friendly_name = friendly_wsl;
    try std.testing.expectEqual(Kind.virtual, WindowsIterator.classifyAdapter(&base));

    base.friendly_name = null;
    base.description = desc_wg;
    try std.testing.expectEqual(Kind.tunnel, WindowsIterator.classifyAdapter(&base));

    base.description = null;
    base.if_type = IF_TYPE_IEEE80211;
    try std.testing.expectEqual(Kind.wifi, WindowsIterator.classifyAdapter(&base));

    base.if_type = IF_TYPE_SOFTWARE_LOOPBACK;
    try std.testing.expectEqual(Kind.loopback, WindowsIterator.classifyAdapter(&base));

    base.if_type = IF_TYPE_WWANPP;
    try std.testing.expectEqual(Kind.cellular, WindowsIterator.classifyAdapter(&base));
}
