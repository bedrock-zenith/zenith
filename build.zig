const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const test_step = b.step("test", "Run tests");
    const diagnostics = addModule("diagnostics", b, target, optimize, test_step, &.{});
    const auth = addModule("auth", b, target, optimize, test_step, &.{});

    const libdatachannel_lib, const libdatachannel_c = buildLibDataChannel(b, target, optimize);

    const mini_rtc = addModule("mini-rtc", b, target, optimize, test_step, &.{
        .{ .name = "diagnostics", .module = diagnostics },
        .{ .name = "libdatachannel", .module = libdatachannel_c },
        .{ .name = "auth", .module = auth },
    });
    mini_rtc.linkLibrary(libdatachannel_lib);

    const nethernet = addModule("nethernet", b, target, optimize, test_step, &.{
        .{ .name = "mini-rtc", .module = mini_rtc },
        .{ .name = "auth", .module = auth },
    });

    {
        // main executable
        const exe = b.addExecutable(.{
            .name = "zenith",
            .root_module = b.createModule(.{
                .root_source_file = b.path("src/executable/main.zig"),
                .target = target,
                .optimize = optimize,
                .imports = &.{
                    .{ .name = "mini-rtc", .module = mini_rtc },
                    .{ .name = "auth", .module = auth },
                    .{ .name = "nethernet", .module = nethernet },
                },
            }),
        });
        b.installArtifact(exe);
        const run_step = b.step("run", "Run the app");
        const run_cmd = b.addRunArtifact(exe);
        run_cmd.addPassthruArgs();
        run_step.dependOn(&run_cmd.step);
        run_cmd.step.dependOn(b.getInstallStep());

        const exe_tests = b.addTest(.{
            .root_module = exe.root_module,
        });

        const run_exe_tests = b.addRunArtifact(exe_tests);
        test_step.dependOn(&run_exe_tests.step);
    }

    {
        // main codegen executable
        const exe = b.addExecutable(.{
            .name = "meta-gen",
            .root_module = b.createModule(.{
                .root_source_file = b.path("src/meta/main.zig"),
                .target = target,
                .optimize = optimize,
                .imports = &.{},
            }),
        });
        b.installArtifact(exe);
        const run_step = b.step("generate", "Generate protocol and other resources");
        const run_cmd = b.addRunArtifact(exe);
        run_cmd.addPassthruArgs();

        run_step.dependOn(&run_cmd.step);

        run_cmd.step.dependOn(b.getInstallStep());

        const exe_tests = b.addTest(.{
            .root_module = exe.root_module,
        });

        const run_exe_tests = b.addRunArtifact(exe_tests);
        test_step.dependOn(&run_exe_tests.step);
    }
}

fn addModule(
    comptime name: []const u8,
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.Optimize,
    test_step: *std.Build.Step,
    imports: []const std.Build.Module.Import,
) *std.Build.Module {
    const m = b.addModule(name, .{
        .root_source_file = b.path("src/" ++ name ++ "/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = imports,
    });

    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = m })).step);

    return m;
}

fn buildLibDataChannel(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.Optimize,
) struct { *std.Build.Step.Compile, *std.Build.Module } {
    const is_windows = target.result.os.tag == .windows;

    const mbedtls_dep = b.dependency("mbedtls", .{
        .target = target,
        .optimize = optimize,
    });
    const mbedtls_lib = mbedtls_dep.artifact("mbedtls");
    const mbedtls_user_cfg = b.addConfigHeader(.{
        .style = .blank,
        .include_path = "mbedtls_user_config.h",
    }, .{
        .MBEDTLS_SSL_DTLS_SRTP = 1,
    });
    mbedtls_lib.root_module.addConfigHeader(mbedtls_user_cfg);
    mbedtls_lib.root_module.addCMacro("MBEDTLS_USER_CONFIG_FILE", "\"mbedtls_user_config.h\"");

    const juice_dep = b.dependency("libjuice", .{});
    const juice_mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    juice_mod.addIncludePath(juice_dep.path("include"));
    juice_mod.addIncludePath(juice_dep.path("include/juice"));
    juice_mod.addIncludePath(juice_dep.path("src"));
    juice_mod.addCMacro("JUICE_STATIC", "1");
    if (optimize != .debug) {
        juice_mod.addCMacro("RELEASE", "1");
    }
    if (is_windows) {
        juice_mod.addCMacro("WIN32_LEAN_AND_MEAN", "1");
        juice_mod.addCMacro("NOMINMAX", "1");
        juice_mod.linkSystemLibrary("ws2_32", .{});
    }
    juice_mod.addCSourceFiles(.{
        .root = juice_dep.path("src"),
        .files = &.{
            "addr.c",
            "agent.c",
            "crc32.c",
            "const_time.c",
            "conn.c",
            "conn_poll.c",
            "conn_thread.c",
            "conn_mux.c",
            "base64.c",
            "hash.c",
            "hmac.c",
            "ice.c",
            "juice.c",
            "log.c",
            "random.c",
            "server.c",
            "stun.c",
            "timestamp.c",
            "tcp.c",
            "turn.c",
            "udp.c",
        },
        .flags = &.{"-std=c11"},
    });
    const juice_lib = b.addLibrary(.{
        .name = "juice",
        .linkage = .static,
        .root_module = juice_mod,
    });

    const usrsctp_dep = b.dependency("usrsctp", .{});
    const usrsctp_mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    usrsctp_mod.addIncludePath(usrsctp_dep.path("usrsctplib"));
    usrsctp_mod.addCMacro("__Userspace__", "1");
    usrsctp_mod.addCMacro("SCTP_SIMPLE_ALLOCATOR", "1");
    usrsctp_mod.addCMacro("SCTP_PROCESS_LEVEL_LOCKS", "1");
    if (is_windows) {
        usrsctp_mod.addCMacro("SCTP_STDINT_INCLUDE", "<stdint.h>");
        usrsctp_mod.linkSystemLibrary("ws2_32", .{});
        usrsctp_mod.linkSystemLibrary("iphlpapi", .{});
    } else if (target.result.os.tag == .linux) {
        usrsctp_mod.addCMacro("_GNU_SOURCE", "1");
    } else if (target.result.os.tag.isDarwin()) {
        usrsctp_mod.addCMacro("__APPLE_USE_RFC_2292", "1");
    }
    usrsctp_mod.addCSourceFiles(.{
        .root = usrsctp_dep.path("usrsctplib"),
        .files = &.{
            "netinet/sctp_asconf.c",
            "netinet/sctp_auth.c",
            "netinet/sctp_bsd_addr.c",
            "netinet/sctp_callout.c",
            "netinet/sctp_cc_functions.c",
            "netinet/sctp_crc32.c",
            "netinet/sctp_indata.c",
            "netinet/sctp_input.c",
            "netinet/sctp_output.c",
            "netinet/sctp_pcb.c",
            "netinet/sctp_peeloff.c",
            "netinet/sctp_sha1.c",
            "netinet/sctp_ss_functions.c",
            "netinet/sctp_sysctl.c",
            "netinet/sctp_timer.c",
            "netinet/sctp_userspace.c",
            "netinet/sctp_usrreq.c",
            "netinet/sctputil.c",
            "netinet6/sctp6_usrreq.c",
            "user_environment.c",
            "user_mbuf.c",
            "user_recv_thread.c",
            "user_socket.c",
        },
        .flags = &.{
            "-Wno-address-of-packed-member",
            "-Wno-deprecated-declarations",
        },
    });
    const usrsctp_lib = b.addLibrary(.{
        .name = "usrsctp",
        .linkage = .static,
        .root_module = usrsctp_mod,
    });

    const plog_dep = b.dependency("plog", .{});
    const dc_dep = b.dependency("libdatachannel", .{});

    const dc_mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .link_libcpp = true,
    });
    dc_mod.addIncludePath(dc_dep.path("include"));
    dc_mod.addIncludePath(dc_dep.path("include/rtc"));
    dc_mod.addIncludePath(dc_dep.path("src"));
    dc_mod.addIncludePath(plog_dep.path("include"));
    dc_mod.addIncludePath(juice_dep.path("include"));
    dc_mod.addIncludePath(usrsctp_dep.path("usrsctplib"));
    dc_mod.addIncludePath(mbedtls_lib.getEmittedIncludeTree());
    dc_mod.addConfigHeader(mbedtls_user_cfg);
    dc_mod.addCMacro("MBEDTLS_USER_CONFIG_FILE", "\"mbedtls_user_config.h\"");

    dc_mod.addCMacro("RTC_STATIC", "1");
    dc_mod.addCMacro("JUICE_STATIC", "1");
    dc_mod.addCMacro("RTC_EXPORTS", "1");
    dc_mod.addCMacro("RTC_ENABLE_WEBSOCKET", "0");
    dc_mod.addCMacro("RTC_ENABLE_MEDIA", "0");
    dc_mod.addCMacro("USE_MBEDTLS", "1");
    dc_mod.addCMacro("USE_NICE", "0");
    dc_mod.addCMacro("RTC_SYSTEM_JUICE", "0");
    dc_mod.addCMacro("RTC_SYSTEM_SRTP", "0");
    if (is_windows) {
        dc_mod.addCMacro("WIN32_LEAN_AND_MEAN", "1");
        dc_mod.addCMacro("NOMINMAX", "1");
        dc_mod.linkSystemLibrary("ws2_32", .{});
        dc_mod.linkSystemLibrary("iphlpapi", .{});
        dc_mod.linkSystemLibrary("bcrypt", .{});
    }

    dc_mod.linkLibrary(mbedtls_lib);
    dc_mod.linkLibrary(juice_lib);
    dc_mod.linkLibrary(usrsctp_lib);

    dc_mod.addCSourceFiles(.{
        .root = dc_dep.path("src"),
        .files = &.{
            "candidate.cpp",
            "channel.cpp",
            "configuration.cpp",
            "datachannel.cpp",
            "dependencydescriptor.cpp",
            "description.cpp",
            "iceudpmuxlistener.cpp",
            "mediahandler.cpp",
            "global.cpp",
            "message.cpp",
            "peerconnection.cpp",
            "rtcpreceivingsession.cpp",
            "track.cpp",
            "websocket.cpp",
            "websocketserver.cpp",
            "rtppacketizationconfig.cpp",
            "video_layers_allocation.cpp",
            "rtcpsrreporter.cpp",
            "rtppacketizer.cpp",
            "rtpdepacketizer.cpp",
            "h264rtppacketizer.cpp",
            "h264rtpdepacketizer.cpp",
            "nalunit.cpp",
            "h265rtppacketizer.cpp",
            "h265rtpdepacketizer.cpp",
            "h265nalunit.cpp",
            "av1rtppacketizer.cpp",
            "av1rtpdepacketizer.cpp",
            "vp8rtppacketizer.cpp",
            "vp8rtpdepacketizer.cpp",
            "vp9rtppacketizer.cpp",
            "vp9rtpdepacketizer.cpp",
            "rtcpnackresponder.cpp",
            "rtp.cpp",
            "capi.cpp",
            "plihandler.cpp",
            "pacinghandler.cpp",
            "rembhandler.cpp",
            "rtcpapphandler.cpp",
            "impl/certificate.cpp",
            "impl/channel.cpp",
            "impl/datachannel.cpp",
            "impl/dtlssrtptransport.cpp",
            "impl/dtlstransport.cpp",
            "impl/icetransport.cpp",
            "impl/iceudpmuxlistener.cpp",
            "impl/init.cpp",
            "impl/peerconnection.cpp",
            "impl/logcounter.cpp",
            "impl/sctptransport.cpp",
            "impl/threadpool.cpp",
            "impl/tls.cpp",
            "impl/track.cpp",
            "impl/utils.cpp",
            "impl/processor.cpp",
            "impl/sha.cpp",
            "impl/pollinterrupter.cpp",
            "impl/pollservice.cpp",
            "impl/http.cpp",
            "impl/httpproxytransport.cpp",
            "impl/tcpserver.cpp",
            "impl/tcptransport.cpp",
            "impl/tlstransport.cpp",
            "impl/transport.cpp",
            "impl/verifiedtlstransport.cpp",
            "impl/websocket.cpp",
            "impl/websocketserver.cpp",
            "impl/wstransport.cpp",
            "impl/wshandshake.cpp",
        },
        .flags = &.{"-std=c++17"},
    });

    const dc_lib = b.addLibrary(.{
        .name = "datachannel",
        .linkage = .static,
        .root_module = dc_mod,
    });

    const rtc_tc = b.addTranslateC(.{
        .root_source_file = dc_dep.path("include/rtc/rtc.h"),
        .target = target,
        .optimize = optimize,
    });
    rtc_tc.addIncludePath(dc_dep.path("include/rtc"));
    rtc_tc.defineCMacro("RTC_STATIC", "1");
    rtc_tc.defineCMacro("RTC_ENABLE_WEBSOCKET", "0");
    rtc_tc.defineCMacro("RTC_ENABLE_MEDIA", "0");

    return .{ dc_lib, rtc_tc.createModule() };
}
