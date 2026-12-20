const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const test_step = b.step("test", "Run tests");
    const diagnostics = addModule("diagnostics", b, target, test_step, &.{});
    const mini_rtc = addModule("mini-rtc", b, target, test_step, &.{.{ .name = "diagnostics", .module = diagnostics }});
    const auth = addModule("auth", b, target, test_step, &.{});

    const webrtc = b.dependency("webrtc", .{ .target = target, .optimize = optimize });
    const protocols = b.dependency("media_protocols", .{ .target = target, .optimize = optimize });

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
                    .{ .name = "rtp", .module = protocols.module("rtp") },
                    .{ .name = "webrtc", .module = webrtc.module("webrtc") },
                    .{ .name = "ice", .module = protocols.module("ice") },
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

fn addModule(comptime name: []const u8, b: *std.Build, target: std.Build.ResolvedTarget, test_step: *std.Build.Step, imports: []const std.Build.Module.Import) *std.Build.Module {
    const m = b.addModule(name, .{
        .root_source_file = b.path("src/" ++ name ++ "/root.zig"),
        .target = target,
        .imports = imports,
    });

    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = m })).step);

    return m;
}
