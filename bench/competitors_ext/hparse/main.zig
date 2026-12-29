const std = @import("std");
const hparse = @import("hparse");

const WARMUP_NS: u64 = 30 * std.time.ns_per_ms;
const ROUND_NS: u64 = 60 * std.time.ns_per_ms;
const ROUNDS: usize = 5;
const BATCH: usize = 64;

const Payload = struct {
    kind: []u8,
    name: []u8,
    buf: []u8,
    wire_bytes: usize,
    expected_count: usize,
};

fn parseOnce(buf: []const u8) usize {
    var method: hparse.Method = .unknown;
    var path: ?[]const u8 = null;
    var http_version: hparse.Version = .@"1.0";
    var headers: [64]hparse.Header = undefined;
    var header_count: usize = 0;

    const consumed = hparse.parseRequest(
        buf,
        &method,
        &path,
        &http_version,
        &headers,
        &header_count,
    ) catch return 0;

    return consumed + header_count;
}

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    const args = try std.process.argsAlloc(allocator);
    defer std.process.argsFree(allocator, args);
    if (args.len < 2) {
        std.debug.print("Usage: {s} <payload_dir>\n", .{args[0]});
        std.process.exit(2);
    }
    const payload_dir = args[1];

    const manifest_path = try std.fs.path.join(allocator, &.{ payload_dir, "manifest.tsv" });
    defer allocator.free(manifest_path);

    const manifest_data = try std.fs.cwd().readFileAlloc(allocator, manifest_path, 1024 * 1024);
    defer allocator.free(manifest_data);

    var payloads = std.ArrayList(Payload).empty;
    defer {
        for (payloads.items) |p| {
            allocator.free(p.kind);
            allocator.free(p.name);
            allocator.free(p.buf);
        }
        payloads.deinit(allocator);
    }

    var lines = std.mem.splitScalar(u8, manifest_data, '\n');
    _ = lines.next(); // skip header
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        var cols = std.mem.splitScalar(u8, line, '\t');
        const kind = cols.next() orelse continue;
        const name = cols.next() orelse continue;
        const filename = cols.next() orelse continue;
        const wire_str = cols.next() orelse continue;
        const exp_str = cols.next() orelse continue;

        const wire_bytes = try std.fmt.parseInt(usize, wire_str, 10);
        const expected_count = try std.fmt.parseInt(usize, exp_str, 10);
        const file_path = try std.fs.path.join(allocator, &.{ payload_dir, filename });
        defer allocator.free(file_path);
        const buf = try std.fs.cwd().readFileAlloc(allocator, file_path, 16 * 1024 * 1024);

        try payloads.append(allocator, .{
            .kind = try allocator.dupe(u8, kind),
            .name = try allocator.dupe(u8, name),
            .buf = buf,
            .wire_bytes = wire_bytes,
            .expected_count = expected_count,
        });
    }

    // Verify parity across all head payloads before timing.
    for (payloads.items) |p| {
        if (!std.mem.eql(u8, p.kind, "head")) continue;
        var method: hparse.Method = .unknown;
        var path: ?[]const u8 = null;
        var http_version: hparse.Version = .@"1.0";
        var headers: [64]hparse.Header = undefined;
        var header_count: usize = 0;

        const consumed = hparse.parseRequest(
            p.buf,
            &method,
            &path,
            &http_version,
            &headers,
            &header_count,
        ) catch |err| {
            std.debug.print("PARITY FAIL [hparse] on {s}: err={}\n", .{ p.name, err });
            std.process.exit(1);
        };
        if (consumed != p.wire_bytes or header_count != p.expected_count or path == null) {
            std.debug.print(
                "PARITY FAIL [hparse] on {s}: consumed={d} (expected {d}), headers={d} (expected {d})\n",
                .{ p.name, consumed, p.wire_bytes, header_count, p.expected_count },
            );
            std.process.exit(1);
        }
    }

    var stdout_buf: [4096]u8 = undefined;
    var stdout_writer = std.fs.File.stdout().writer(&stdout_buf);
    const out = &stdout_writer.interface;
    try out.print("kind\tpayload\tparser\twire_bytes\tns_per_iter\tm_req_s\tgib_s\tstatus\n", .{});

    for (payloads.items) |p| {
        if (!std.mem.eql(u8, p.kind, "head")) continue;

        var warm_timer = try std.time.Timer.start();
        while (warm_timer.read() < WARMUP_NS) {
            std.mem.doNotOptimizeAway(parseOnce(p.buf));
        }

        const expected = parseOnce(p.buf);
        if (expected == 0) {
            std.debug.print("PARITY FAIL [hparse] during timing init on {s}\n", .{p.name});
            std.process.exit(1);
        }

        var eff_batch: usize = BATCH;
        var cal_timer = try std.time.Timer.start();
        var cal_acc: usize = 0;
        var cb: usize = 0;
        while (cb < BATCH) : (cb += 1) {
            cal_acc +%= parseOnce(p.buf);
        }
        std.mem.doNotOptimizeAway(cal_acc);
        const cal_dt = cal_timer.read();
        const cal_target: u64 = ROUND_NS / 128;
        if (cal_dt < cal_target) {
            const denom: u64 = if (cal_dt > 0) cal_dt else 1;
            var scale: u64 = cal_target / denom;
            if (scale > 1024) scale = 1024;
            if (scale > 1) eff_batch = BATCH * @as(usize, @intCast(scale));
        }

        var samples: [ROUNDS]f64 = undefined;
        for (&samples) |*sample| {
            var iters: u64 = 0;
            var acc: usize = 0;
            var elapsed_ns: u64 = 0;
            var timer = try std.time.Timer.start();
            while (true) {
                var b: usize = 0;
                while (b < eff_batch) : (b += 1) {
                    acc +%= parseOnce(p.buf);
                }
                iters += @as(u64, @intCast(eff_batch));
                elapsed_ns = timer.read();
                if (elapsed_ns >= ROUND_NS) break;
            }
            std.mem.doNotOptimizeAway(acc);
            const expected_acc = expected *% @as(usize, @truncate(iters));
            if (acc != expected_acc) {
                std.debug.print(
                    "PARITY FAIL [hparse] during timing on {s} (got {d}, expected {d})\n",
                    .{ p.name, acc, expected_acc },
                );
                std.process.exit(1);
            }
            sample.* = @as(f64, @floatFromInt(elapsed_ns)) / @as(f64, @floatFromInt(iters));
        }

        std.mem.sort(f64, &samples, {}, std.sort.asc(f64));
        const ns = samples[ROUNDS / 4];
        const m_req_s = 1e3 / ns;
        const gib_s = @as(f64, @floatFromInt(p.wire_bytes)) / (ns * 1e-9) / (1024.0 * 1024.0 * 1024.0);
        try out.print(
            "head\t{s}\thparse\t{d}\t{d:.3}\t{d:.4}\t{d:.4}\tok\n",
            .{ p.name, p.wire_bytes, ns, m_req_s, gib_s },
        );
    }
    try out.flush();
}
