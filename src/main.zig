const std = @import("std");
const httpz = @import("httpz");
const kawaiibin = @import("kawaiibin");

const App = kawaiibin.App;
const Config = kawaiibin.Config;
const utils = kawaiibin.utils;
const handlers = @import("handlers.zig");

// ─── Entry Point ────────────────────────────────────────────────────────────

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;

    const config = try loadConfig(io, gpa);

    var app = try App.init(io, config, gpa);
    defer app.deinit();

    // Purge any already-expired pastes at startup
    app.purgeExpired() catch {};

    // Background 24h expiry cleanup thread (runs every 5 minutes)
    var running = std.atomic.Value(bool).init(true);
    const cleanup_thread = try std.Thread.spawn(.{}, purgeLoop, .{ &app, &running });
    defer {
        running.store(false, .release);
        cleanup_thread.join();
    }

    // Configure HTTP server with lazy streaming for up to 5 GiB uploads
    var server = try httpz.Server(*App).init(io, gpa, .{
        .address = .all(config.port),
        .workers = .{
            .large_buffer_size = utils.CHUNK_SIZE,
        },
        .request = .{
            .lazy_read_size = utils.CHUNK_SIZE,
            .max_body_size = utils.MAX_FILE_SIZE,
        },
        .timeout = .{
            .request = null,
        },
    }, &app);
    defer {
        server.stop();
        server.deinit();
    }

    const cors = try server.middleware(httpz.middleware.Cors, .{
        .origin = config.cors_origin orelse "*",
        .methods = "GET,POST,PATCH,DELETE,OPTIONS",
        .headers = "Content-Type,X-Filename,X-Password,X-Delay-Ms,X-Available-At,X-Chunk-Index,X-Is-Final,X-Max-Downloads,X-Kind,X-Owner-Token,X-Viewer-Token,X-Item-Password",
    });

    var router = try server.router(.{
        .middlewares = &.{cors},
    });
    router.get("/", handlers.handleIndex, .{});
    router.head("/", handlers.handleIndex, .{});
    router.get("/cat", handlers.handleCat, .{});
    router.post("/p", handlers.handleCreatePaste, .{});
    router.post("/p/upload/init", handlers.handleUploadInit, .{});
    router.post("/p/upload/:id/chunk", handlers.handleUploadChunk, .{});
    router.get("/p/:id", handlers.handleGetPaste, .{});

    // Live sharing sessions (1 host -> N viewers)
    router.post("/api/sessions", handlers.handleCreateSession, .{});
    router.get("/api/sessions/:id", handlers.handleGetSession, .{});
    router.post("/api/sessions/:id/auth", handlers.handleSessionAuth, .{});
    router.get("/api/sessions/:id/events", handlers.handleSessionEvents, .{});
    router.post("/api/sessions/:id/items", handlers.handleCreateSessionItem, .{});
    router.patch("/api/sessions/:id/items/:item_id", handlers.handlePatchSessionItem, .{});
    router.delete("/api/sessions/:id/items/:item_id", handlers.handleDeleteSessionItem, .{});
    router.get("/api/sessions/:id/items/:item_id/content", handlers.handleGetSessionItemContent, .{});
    router.patch("/api/sessions/:id", handlers.handlePatchSession, .{});
    router.delete("/api/sessions/:id", handlers.handleDeleteSession, .{});

    std.debug.print(
        \\
        \\  kawaiibin API · http://localhost:{d}
        \\  db: {s} · blobs: {s}
        \\  policy: every paste & file deleted in 24h · max size: 5 GB
        \\  rate limit: {d} req/window per IP
        \\
    , .{ config.port, config.db_path, config.storage_dir, config.rate_limit_max_tokens });

    try server.listen();
}

fn purgeLoop(app: *App, running: *std.atomic.Value(bool)) void {
    var ticks: usize = 0;
    while (running.load(.acquire)) {
        std.Io.sleep(app.io, std.Io.Duration.fromSeconds(5), .awake) catch break;
        ticks += 1;
        if (ticks >= 60) { // every 5 minutes
            ticks = 0;
            app.purgeExpired() catch {};
        }
    }
}

// ─── Configuration from Environment Variables ───────────────────────────────

fn loadConfig(io: std.Io, allocator: std.mem.Allocator) !Config {
    var config: Config = .{};

    if (getEnv("KAWAIIBIN_PORT") orelse getEnv("ZIGBIN_PORT")) |port_str| {
        if (std.fmt.parseInt(u16, port_str, 10) catch null) |port| {
            config.port = port;
        }
    }

    if (getEnv("KAWAIIBIN_DB_PATH") orelse getEnv("ZIGBIN_DB_PATH")) |db_path| {
        config.db_path = toSentinel(db_path);
    }

    if (getEnv("KAWAIIBIN_STORAGE_DIR")) |dir| {
        config.storage_dir = dir;
    }

    if (getEnv("KAWAIIBIN_ENCRYPTION_KEY") orelse getEnv("ZIGBIN_ENCRYPTION_KEY")) |passphrase| {
        if (passphrase.len > 0) {
            config.encryption_key = utils.deriveKey(passphrase);
        } else {
            config.encryption_key = try loadOrGenerateMasterKey(io, allocator, config.storage_dir);
        }
    } else {
        config.encryption_key = try loadOrGenerateMasterKey(io, allocator, config.storage_dir);
    }

    if (getEnv("KAWAIIBIN_RATE_LIMIT") orelse getEnv("ZIGBIN_RATE_LIMIT")) |limit_str| {
        if (std.fmt.parseInt(u32, limit_str, 10) catch null) |limit| {
            config.rate_limit_max_tokens = limit;
            config.rate_limit_refill_rate = @as(f64, @floatFromInt(limit)) /
                @as(f64, @floatFromInt(config.rate_limit_window_ms));
        }
    }

    if (getEnv("KAWAIIBIN_RATE_WINDOW") orelse getEnv("ZIGBIN_RATE_WINDOW")) |window_str| {
        if (std.fmt.parseInt(i64, window_str, 10) catch null) |window| {
            config.rate_limit_window_ms = window;
            config.rate_limit_refill_rate = @as(f64, @floatFromInt(config.rate_limit_max_tokens)) /
                @as(f64, @floatFromInt(window));
        }
    }

    if (getEnv("KAWAIIBIN_TRUST_PROXY") orelse getEnv("ZIGBIN_TRUST_PROXY")) |val| {
        config.trust_forwarded_for = std.mem.eql(u8, val, "true") or
            std.mem.eql(u8, val, "1") or
            std.mem.eql(u8, val, "yes");
    }

    if (getEnv("KAWAIIBIN_CORS_ORIGIN") orelse getEnv("ZIGBIN_CORS_ORIGIN")) |origin| {
        config.cors_origin = origin;
    }

    return config;
}

/// Loads an existing 32-byte master key from `<storage_dir>/.master.key` or
/// generates a fresh CSPRNG key and persists it. Never uses a hardcoded key.
fn loadOrGenerateMasterKey(io: std.Io, allocator: std.mem.Allocator, storage_dir: []const u8) ![32]u8 {
    const cwd = std.Io.Dir.cwd();
    try cwd.createDirPath(io, storage_dir);

    const key_path = try std.fmt.allocPrint(allocator, "{s}/.master.key", .{storage_dir});
    defer allocator.free(key_path);

    if (cwd.openFile(io, key_path, .{})) |f| {
        defer f.close(io);
        var buf: [32]u8 = undefined;
        var read_buf: [64]u8 = undefined;
        var reader = f.reader(io, &read_buf);
        if (reader.interface.readSliceAll(&buf)) |_| {
            return buf;
        } else |_| {}
    } else |_| {}

    var key: [32]u8 = undefined;
    io.random(&key);

    if (cwd.createFile(io, key_path, .{})) |f| {
        defer f.close(io);
        f.writeStreamingAll(io, &key) catch {};
    } else |_| {}

    return key;
}

fn getEnv(key: [*:0]const u8) ?[]const u8 {
    const val = std.c.getenv(key) orelse return null;
    return std.mem.sliceTo(val, 0);
}

fn toSentinel(s: []const u8) [:0]const u8 {
    return @ptrCast(s.ptr[0..s.len :0]);
}
