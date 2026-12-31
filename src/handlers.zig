const std = @import("std");
const httpz = @import("httpz");
const kawaiibin = @import("kawaiibin");

const App = kawaiibin.App;
const Paste = kawaiibin.Paste;
const utils = kawaiibin.utils;

// ─── Security Headers Helper ────────────────────────────────────────────────

fn addSecurityHeaders(res: *httpz.Response) void {
    res.header("X-Content-Type-Options", "nosniff");
    res.header("X-Frame-Options", "DENY");
    res.header("Referrer-Policy", "no-referrer");
    res.header("Permissions-Policy", "geolocation=(), microphone=(), camera=()");
    res.header("Cross-Origin-Resource-Policy", "same-site");
}

fn logReq(io: std.Io, method: []const u8, path: []const u8, status: u16, start_ms: i64, detail: []const u8) void {
    const elapsed = @max(0, utils.nowMs(io) - start_ms);
    if (detail.len > 0) {
        std.debug.print("[kawaiibin] {s} {s} -> {d} ({d}ms) {s}\n", .{ method, path, status, elapsed, detail });
    } else {
        std.debug.print("[kawaiibin] {s} {s} -> {d} ({d}ms)\n", .{ method, path, status, elapsed });
    }
}

// ─── HTTP Handlers (Controller Layer) ───────────────────────────────────────

/// GET / — Health check
pub fn handleIndex(_: *App, _: *httpz.Request, res: *httpz.Response) !void {
    addSecurityHeaders(res);
    res.status = 200;
    try res.json(.{
        .status = "ok",
        .service = "kawaiibin",
        .ttl_hours = 24,
        .max_size_gb = 5,
        .cat = " /\\_/\\  ( o.o )  > ^ <  meow~",
        .endpoints = .{
            .create = "POST /p",
            .get = "GET /p/:id",
            .chunked_init = "POST /p/upload/init",
            .chunked_chunk = "POST /p/upload/:id/chunk",
            .cat = "GET /cat",
        },
    }, .{});
}

/// GET /cat — kawaii ASCII cat
pub fn handleCat(_: *App, _: *httpz.Request, res: *httpz.Response) !void {
    addSecurityHeaders(res);
    res.content_type = .TEXT;
    res.status = 200;
    res.body =
        \\      /\_/\
        \\     ( o.o )  < kawaiibin
        \\     > ^ <    24h then poof~
        \\    /|   |\
        \\   (_|   |_)
        \\
        \\   meow! share safely.
        \\
    ;
}

/// POST /p — Create a new paste or file (streaming, any size, 24h TTL)
///
/// Headers (all optional):
///   X-Filename:      original filename (for file uploads)
///   X-Password:      password to protect the paste/file
///   X-Delay-Ms:      availability delay in ms (must be >= 0 and < 24h)
///   X-Available-At:  unix timestamp (ms) from which the item is accessible (< 24h from now)
pub fn handleCreatePaste(app: *App, req: *httpz.Request, res: *httpz.Response) !void {
    addSecurityHeaders(res);

    // ── Rate Limiting ──
    const client_ip = getClientIp(app, req);
    const now = utils.nowMs(app.io);

    if (!app.rate_limiter.check(client_ip, now)) {
        logReq(app.io, "POST", "/p", 429, now, client_ip);
        res.status = 429;
        try res.json(.{
            .status = "error",
            .message = "too many requests — please try again later",
        }, .{});
        return;
    }

    if (req.body_len == 0 and req.unread_body == 0) {
        res.status = 400;
        try res.json(.{ .status = "error", .message = "missing content" }, .{});
        return;
    }

    if (req.body_len + req.unread_body > utils.MAX_FILE_SIZE) {
        res.status = 413;
        try res.json(.{ .status = "error", .message = "payload exceeds 5 GB limit" }, .{});
        return;
    }

    const filename = req.header("x-filename");
    const password = req.header("x-password");
    const kind = req.header("x-kind") orelse "file";

    const delay_ms: ?i64 = if (req.header("x-delay-ms")) |val|
        utils.parseInt(val) orelse {
            res.status = 400;
            try res.json(.{ .status = "error", .message = "invalid X-Delay-Ms header" }, .{});
            return;
        }
    else
        null;

    const max_downloads: ?i64 = if (req.header("x-max-downloads")) |val|
        utils.parseInt(val) orelse {
            res.status = 400;
            try res.json(.{ .status = "error", .message = "invalid X-Max-Downloads header" }, .{});
            return;
        }
    else
        null;

    const available_at: ?i64 = if (req.header("x-available-at")) |val|
        utils.parseInt(val) orelse {
            res.status = 400;
            try res.json(.{ .status = "error", .message = "invalid X-Available-At header" }, .{});
            return;
        }
    else
        null;

    var req_reader = try req.reader(60_000);
    var io_reader = HttpzIoReader{ .inner = &req_reader };
    var id_buf: [utils.ID_LENGTH]u8 = undefined;

    const paste = app.createFromReader(.{
        .filename = filename,
        .password = password,
        .delay_ms = delay_ms,
        .available_at = available_at,
        .max_downloads = max_downloads,
        .kind = kind,
    }, &io_reader.interface, &id_buf, res.arena) catch |err| switch (err) {
        error.InvalidDelay => {
            res.status = 400;
            try res.json(.{
                .status = "error",
                .message = "delay must be below 24 hours",
            }, .{});
            return;
        },
        error.InvalidMaxDownloads => {
            res.status = 400;
            try res.json(.{
                .status = "error",
                .message = "max downloads must be between 1 and 10000",
            }, .{});
            return;
        },
        else => return err,
    };

    logReq(app.io, "POST", "/p", 201, now, paste.id);
    res.status = 201;
    try res.json(.{
        .id = paste.id,
        .filename = paste.filename,
        .size_bytes = paste.size_bytes,
        .protected = paste.isProtected(),
        .encrypted = paste.encrypted,
        .created_at = paste.created_at,
        .available_at = paste.available_at,
        .expires_at = paste.expires_at,
        .max_downloads = paste.max_downloads,
        .kind = paste.kind,
        .status = "created",
    }, .{});
}

/// POST /p/upload/init — Initialize a chunked upload session
pub fn handleUploadInit(app: *App, req: *httpz.Request, res: *httpz.Response) !void {
    addSecurityHeaders(res);

    const client_ip = getClientIp(app, req);
    const now = utils.nowMs(app.io);
    if (!app.rate_limiter.check(client_ip, now)) {
        res.status = 429;
        try res.json(.{ .status = "error", .message = "too many requests — please try again later" }, .{});
        return;
    }

    const filename = req.header("x-filename");
    const password = req.header("x-password");
    const kind = req.header("x-kind") orelse "file";

    const delay_ms: ?i64 = if (req.header("x-delay-ms")) |val|
        utils.parseInt(val) orelse {
            res.status = 400;
            try res.json(.{ .status = "error", .message = "invalid X-Delay-Ms header" }, .{});
            return;
        }
    else
        null;

    const max_downloads: ?i64 = if (req.header("x-max-downloads")) |val|
        utils.parseInt(val) orelse {
            res.status = 400;
            try res.json(.{ .status = "error", .message = "invalid X-Max-Downloads header" }, .{});
            return;
        }
    else
        null;

    const id = app.initUpload(.{
        .filename = filename,
        .password = password,
        .delay_ms = delay_ms,
        .max_downloads = max_downloads,
        .kind = kind,
    }) catch |err| switch (err) {
        error.InvalidDelay => {
            res.status = 400;
            try res.json(.{ .status = "error", .message = "delay must be below 24 hours" }, .{});
            return;
        },
        error.InvalidMaxDownloads => {
            res.status = 400;
            try res.json(.{ .status = "error", .message = "max downloads must be between 1 and 10000" }, .{});
            return;
        },
        error.TooManyPendingUploads => {
            res.status = 503;
            try res.json(.{ .status = "error", .message = "server busy, try again" }, .{});
            return;
        },
        else => return err,
    };

    logReq(app.io, "POST", "/p/upload/init", 200, now, id);
    res.status = 200;
    try res.json(.{
        .status = "ready",
        .id = id,
        .chunk_size = 400 * 1024,
    }, .{});
}

/// POST /p/upload/:id/chunk — Append a chunk to an active upload session
pub fn handleUploadChunk(app: *App, req: *httpz.Request, res: *httpz.Response) !void {
    addSecurityHeaders(res);

    const id = req.param("id").?;
    if (!utils.isValidId(id)) {
        res.status = 404;
        try res.json(.{ .status = "error", .message = "upload session not found" }, .{});
        return;
    }

    const chunk_idx_str = req.header("x-chunk-index") orelse {
        res.status = 400;
        try res.json(.{ .status = "error", .message = "missing X-Chunk-Index" }, .{});
        return;
    };
    const chunk_index = std.fmt.parseInt(u64, chunk_idx_str, 10) catch {
        res.status = 400;
        try res.json(.{ .status = "error", .message = "invalid X-Chunk-Index" }, .{});
        return;
    };

    const is_final = if (req.header("x-is-final")) |v| std.mem.eql(u8, v, "1") else false;
    const start_ms = utils.nowMs(app.io);
    const body = blk: {
        var req_reader = req.reader(30_000) catch |err| {
            logReq(app.io, "POST", "/p/upload/chunk", 400, start_ms, @errorName(err));
            res.status = 400;
            try res.json(.{ .status = "error", .message = "failed to read chunk body" }, .{});
            return;
        };
        const max_chunk: usize = 1024 * 1024; // 1 MiB safety cap per chunk
        const buf = try res.arena.alloc(u8, max_chunk);
        var total: usize = 0;
        while (total < max_chunk) {
            const n = req_reader.read(buf[total..]) catch |err| {
                logReq(app.io, "POST", "/p/upload/chunk", 400, start_ms, @errorName(err));
                res.status = 400;
                try res.json(.{ .status = "error", .message = "incomplete chunk body" }, .{});
                return;
            };
            if (n == 0) break;
            total += n;
        }
        break :blk buf[0..total];
    };

    const maybe_paste = app.appendUploadChunk(id, chunk_index, is_final, body, res.arena) catch |err| switch (err) {
        error.UploadNotFound => {
            logReq(app.io, "POST", "/p/upload/chunk", 404, start_ms, id);
            res.status = 404;
            try res.json(.{ .status = "error", .message = "upload session not found" }, .{});
            return;
        },
        error.InvalidChunkOrder => {
            logReq(app.io, "POST", "/p/upload/chunk", 409, start_ms, id);
            res.status = 409;
            try res.json(.{ .status = "error", .message = "invalid chunk order" }, .{});
            return;
        },
        error.PayloadTooLarge => {
            logReq(app.io, "POST", "/p/upload/chunk", 413, start_ms, id);
            res.status = 413;
            try res.json(.{ .status = "error", .message = "payload exceeds 5 GB limit" }, .{});
            return;
        },
        else => {
            logReq(app.io, "POST", "/p/upload/chunk", 500, start_ms, @errorName(err));
            return err;
        },
    };

    if (maybe_paste) |paste| {
        logReq(app.io, "POST", "/p/upload/chunk", 201, start_ms, paste.id);
        res.status = 201;
        try res.json(.{
            .id = paste.id,
            .filename = paste.filename,
            .size_bytes = paste.size_bytes,
            .protected = paste.isProtected(),
            .encrypted = paste.encrypted,
            .created_at = paste.created_at,
            .available_at = paste.available_at,
            .expires_at = paste.expires_at,
            .max_downloads = paste.max_downloads,
            .kind = paste.kind,
            .status = "created",
        }, .{});
    } else {
        logReq(app.io, "POST", "/p/upload/chunk", 200, start_ms, id);
        res.status = 200;
        try res.json(.{ .status = "ok", .chunk_index = chunk_index }, .{});
    }
}

/// GET /p/:id — Retrieve a paste or file (streaming)
pub fn handleGetPaste(app: *App, req: *httpz.Request, res: *httpz.Response) !void {
    addSecurityHeaders(res);

    // Light rate limit on reads to reduce scraping / brute-force ID probing.
    const client_ip = getClientIp(app, req);
    const now = utils.nowMs(app.io);
    if (!app.rate_limiter.check(client_ip, now)) {
        res.status = 429;
        try res.json(.{ .status = "error", .message = "too many requests — please try again later" }, .{});
        return;
    }

    const id = req.param("id").?;
    if (!utils.isValidId(id)) {
        res.status = 404;
        try res.json(.{ .status = "error", .message = "not found" }, .{});
        return;
    }

    var row = try app.getPaste(id) orelse {
        res.status = 404;
        try res.json(.{ .status = "error", .message = "not found" }, .{});
        return;
    };
    defer row.deinit();

    const paste = Paste.fromRow(&row);

    // Check expiration & purge immediately if expired
    if (paste.isExpired(now)) {
        app.deletePaste(id, res.arena);
        res.status = 410;
        try res.json(.{ .status = "error", .message = "expired and deleted" }, .{});
        return;
    }

    if (paste.hasDownloadLimitReached()) {
        app.deletePaste(id, res.arena);
        res.status = 410;
        try res.json(.{ .status = "error", .message = "download limit reached" }, .{});
        return;
    }

    // Check availability window
    if (paste.isNotYetAvailable(now)) {
        res.status = 425;
        try res.json(.{
            .status = "error",
            .message = "not yet available",
            .available_at = paste.available_at,
        }, .{});
        return;
    }

    // Check password protection
    if (paste.isProtected()) {
        const provided_pw = req.header("x-password") orelse blk: {
            const qs = try req.query();
            break :blk qs.get("pw");
        };

        if (provided_pw) |pw| {
            if (!utils.verifyPassword(pw, paste.password_hash.?)) {
                res.status = 403;
                try res.json(.{ .status = "error", .message = "invalid password" }, .{});
                return;
            }
        } else {
            res.status = 401;
            try res.json(.{
                .status = "error",
                .message = "password required",
            }, .{});
            return;
        }
    }

    // Metadata headers
    const size_str = try std.fmt.allocPrint(res.arena, "{d}", .{paste.size_bytes});
    res.header("X-File-Size", size_str);
    const created_str = try std.fmt.allocPrint(res.arena, "{d}", .{paste.created_at});
    res.header("X-Created-At", created_str);
    if (paste.expires_at) |exp| {
        const exp_str = try std.fmt.allocPrint(res.arena, "{d}", .{exp});
        res.header("X-Expires-At", exp_str);
    }
    if (paste.max_downloads) |md| {
        const md_str = try std.fmt.allocPrint(res.arena, "{d}", .{md});
        res.header("X-Max-Downloads", md_str);
    }
    const dc_str = try std.fmt.allocPrint(res.arena, "{d}", .{paste.download_count});
    res.header("X-Download-Count", dc_str);
    const kind_dup = try res.arena.dupe(u8, paste.kind);
    res.header("X-Kind", kind_dup);

    if (paste.filename) |fname| {
        const fname_dup = try res.arena.dupe(u8, fname);
        res.header("X-Filename", fname_dup);
        const disp = try std.fmt.allocPrint(res.arena, "attachment; filename=\"{s}\"", .{fname_dup});
        res.header("Content-Disposition", disp);
        res.content_type = .BINARY;
    } else {
        res.content_type = .TEXT;
    }

    logReq(app.io, "GET", "/p/:id", 200, now, id);
    res.status = 200;

    // Count only when explicitly consumed (download/consume=1). Metadata previews don't consume.
    const qs = req.query() catch null;
    const consume = if (qs) |q| blk: {
        const d = q.get("download") orelse q.get("consume") orelse "0";
        break :blk (std.mem.eql(u8, d, "1") or std.mem.eql(u8, d, "true"));
    } else false;

    var new_count: i64 = @intCast(paste.download_count);
    if (consume) {
        new_count = app.consumeDownload(id) catch @intCast(paste.download_count);
        if (paste.max_downloads) |maxd| {
            if (new_count >= maxd) {
                res.header("X-Last-Download", "1");
            }
        }
    }

    if (paste.size_bytes == 0 and paste.is_file) {
        res.body = "";
        if (consume) {
            if (paste.max_downloads) |maxd| {
                if (new_count >= maxd) app.deletePaste(id, res.arena);
            }
        }
        return;
    }

    const ChunkSink = struct {
        response: *httpz.Response,
        pub fn write(self: *@This(), chunk: []const u8) !void {
            try self.response.chunk(chunk);
        }
    };
    var sink = ChunkSink{ .response = res };

    app.streamPasteContent(id, paste, res.arena, &sink) catch |err| {
        logReq(app.io, "GET", "/p/:id", 500, now, @errorName(err));
        if (!res.chunked) {
            res.status = 500;
            try res.json(.{
                .status = "error",
                .message = "failed to decrypt content",
                .error_code = @errorName(err),
            }, .{});
        }
        return;
    };

    if (consume) {
        if (paste.max_downloads) |maxd| {
            if (new_count >= maxd) {
                app.deletePaste(id, res.arena);
            }
        }
    }
}

// ─── Helpers ────────────────────────────────────────────────────────────────

const HttpzIoReader = struct {
    inner: *httpz.Request.Reader,
    interface: std.Io.Reader = .{
        .seek = 0,
        .end = 0,
        .buffer = &.{},
        .vtable = &.{ .stream = streamFn },
    },

    fn streamFn(io_r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *HttpzIoReader = @alignCast(@fieldParentPtr("interface", io_r));
        const buf = limit.slice(try w.writableSliceGreedy(1));
        const n = self.inner.read(buf) catch return error.ReadFailed;
        if (n == 0) return error.EndOfStream;
        w.advance(n);
        return n;
    }
};

fn getClientIp(app: *App, req: *httpz.Request) []const u8 {
    if (app.config.trust_forwarded_for) {
        if (req.header("x-forwarded-for")) |xff| {
            if (std.mem.indexOfScalar(u8, xff, ',')) |comma| {
                return std.mem.trim(u8, xff[0..comma], " ");
            }
            return std.mem.trim(u8, xff, " ");
        }
    }
    return formatAddress(req.address);
}

fn formatAddress(addr: std.Io.net.IpAddress) []const u8 {
    const S = struct {
        threadlocal var buf: [64]u8 = undefined;
    };

    return switch (addr) {
        .ip4 => |ip4| std.fmt.bufPrint(&S.buf, "{d}.{d}.{d}.{d}", .{
            ip4.bytes[0], ip4.bytes[1], ip4.bytes[2], ip4.bytes[3],
        }) catch "unknown",
        .ip6 => |ip6| blk: {
            var pos: usize = 0;
            for (ip6.bytes, 0..) |byte, i| {
                const hex = "0123456789abcdef";
                S.buf[pos] = hex[byte >> 4];
                pos += 1;
                S.buf[pos] = hex[byte & 0x0f];
                pos += 1;
                if (i % 2 == 1 and i < 15) {
                    S.buf[pos] = ':';
                    pos += 1;
                }
            }
            break :blk S.buf[0..pos];
        },
    };
}
