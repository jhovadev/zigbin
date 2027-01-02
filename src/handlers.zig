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

// ─── Live Sharing Sessions (1 host -> N viewers) ────────────────────────────

const sessions = kawaiibin.sessions;

fn jsonError(res: *httpz.Response, status: u16, msg: []const u8) !void {
    res.status = status;
    try res.json(.{ .status = "error", .message = msg }, .{});
}

fn readBodyAlloc(req: *httpz.Request, res: *httpz.Response, max: usize) ![]u8 {
    var reader = try req.reader(30_000);
    const buf = try res.arena.alloc(u8, max);
    var total: usize = 0;
    while (total < max) {
        const n = reader.read(buf[total..]) catch return error.BadBody;
        if (n == 0) break;
        total += n;
    }
    return buf[0..total];
}

fn getJsonString(body: []const u8, key: []const u8) ?[]const u8 {
    // very small JSON string extractor: "key":"value"
    var pat_buf: [128]u8 = undefined;
    const pat = std.fmt.bufPrint(&pat_buf, "\"{s}\":\"", .{key}) catch return null;
    const i = std.mem.indexOf(u8, body, pat) orelse return null;
    const start = i + pat.len;
    var end = start;
    while (end < body.len) : (end += 1) {
        if (body[end] == '\\') { end += 1; continue; }
        if (body[end] == '"') break;
    }
    if (end > body.len) return null;
    return body[start..@min(end, body.len)];
}

fn getJsonInt(body: []const u8, key: []const u8) ?i64 {
    var pat_buf: [128]u8 = undefined;
    const pat = std.fmt.bufPrint(&pat_buf, "\"{s}\":", .{key}) catch return null;
    const i = std.mem.indexOf(u8, body, pat) orelse return null;
    var j = i + pat.len;
    while (j < body.len and (body[j] == ' ' or body[j] == '\t' or body[j] == '\n' or body[j] == '\r')) : (j += 1) {}
    var end = j;
    if (end < body.len and (body[end] == '-')) end += 1;
    while (end < body.len and body[end] >= '0' and body[end] <= '9') : (end += 1) {}
    if (end == j) return null;
    return std.fmt.parseInt(i64, body[j..end], 10) catch null;
}

fn getOwnerToken(req: *httpz.Request) ?[]const u8 {
    if (req.header("x-owner-token")) |v| return v;
    const qs = req.query() catch return null;
    return qs.get("owner_token");
}
fn getViewerToken(req: *httpz.Request) ?[]const u8 {
    if (req.header("x-viewer-token")) |v| return v;
    const qs = req.query() catch return null;
    return qs.get("viewer_token");
}

fn sessionAuthorized(app: *App, req: *httpz.Request, session: *sessions.Session) bool {
    if (getOwnerToken(req)) |t| {
        if (app.sessions.isOwner(session, t)) return true;
    }
    if (!sessions.SessionHub.hasPassword(session)) return true;
    if (getViewerToken(req)) |vt| {
        // viewer token is "v:<session_id>:<sig>" simple signed form using owner hash-derived key; keep simple: accept token == sha256(session_id + ":" + password_hash)
        return verifyViewerToken(app, session, vt);
    }
    return false;
}

fn verifyViewerToken(app: *App, session: *sessions.Session, token: []const u8) bool {
    // token format: hex sha256(session.id ++ "\n" ++ (password_hash or "")) + "." + first8
    var out: [64]u8 = undefined;
    const expected = makeViewerToken(session, &out);
    _ = app;
    if (expected.len != token.len) return false;
    return std.crypto.timing_safe.eql([64]u8, expected[0..64].*, token[0..64].*);
}

fn makeViewerToken(session: *sessions.Session, out: *[64]u8) []const u8 {
    var buf: [256]u8 = undefined;
    const ph = session.password_hash orelse "";
    const msg = std.fmt.bufPrint(&buf, "{s}\n{s}\nviewer", .{ session.id, ph }) catch session.id;
    return sessions.sha256Hex(msg, out);
}

pub fn handleCreateSession(app: *App, req: *httpz.Request, res: *httpz.Response) !void {
    addSecurityHeaders(res);
    const now = utils.nowMs(app.io);
    const body = readBodyAlloc(req, res, 16 * 1024) catch return jsonError(res, 400, "invalid body");
    const title = getJsonString(body, "title") orelse "live session";
    const password = getJsonString(body, "password");
    const ttl_seconds = getJsonInt(body, "ttl_seconds") orelse 3600;
    const clamped: i64 = @min(@max(ttl_seconds, @as(i64,60)), @as(i64,24 * 60 * 60));
    const ttl_ms: i64 = clamped * @as(i64,1000);

    const created = app.sessions.createSession(title, ttl_ms, password, now) catch |err| switch (err) {
        error.TooManySessions => return jsonError(res, 503, "too many active sessions"),
        else => return err,
    };
    const owner_token = created.owner_token;
    // return owner token once (client stores it locally)
    res.status = 201;
    const share_path = try std.fmt.allocPrint(res.arena, "/s/{s}", .{created.id});
    try res.json(.{
        .status = "created",
        .id = created.id,
        .owner_token = owner_token,
        .share_path = share_path,
        .expires_at = created.expires_at,
    }, .{});
    // owner_token was allocated by session hub; it's been serialized into response.
    app.allocator.free(owner_token);
}

pub fn handleSessionAuth(app: *App, req: *httpz.Request, res: *httpz.Response) !void {
    addSecurityHeaders(res);
    const id = req.param("id").?;
    if (!utils.isValidId(id)) return jsonError(res, 404, "not found");
    const body = readBodyAlloc(req, res, 4096) catch return jsonError(res, 400, "invalid body");
    const password = getJsonString(body, "password") orelse "";

    app.sessions.mutex.lockUncancelable(app.io);
    const session = app.sessions.sessions.getPtr(id);
    if (session == null) {
        app.sessions.mutex.unlock(app.io);
        return jsonError(res, 404, "not found");
    }
    const s = session.?;
    if (utils.nowMs(app.io) >= s.expires_at) {
        app.sessions.mutex.unlock(app.io);
        return jsonError(res, 410, "session expired");
    }
    const ok = if (s.password_hash) |ph| utils.verifyPassword(password, ph) else true;
    var token_buf: [64]u8 = undefined;
    const token = makeViewerToken(s, &token_buf);
    const token_copy = try res.arena.dupe(u8, token);
    const expires = s.expires_at;
    app.sessions.mutex.unlock(app.io);

    if (!ok) return jsonError(res, 403, "invalid password");
    try res.json(.{ .status = "ok", .viewer_token = token_copy, .expires_at = expires }, .{});
}

pub fn handleGetSession(app: *App, req: *httpz.Request, res: *httpz.Response) !void {
    addSecurityHeaders(res);
    const id = req.param("id").?;
    if (!utils.isValidId(id)) return jsonError(res, 404, "not found");
    app.sessions.mutex.lockUncancelable(app.io);
    const session = app.sessions.sessions.getPtr(id);
    if (session == null) { app.sessions.mutex.unlock(app.io); return jsonError(res, 404, "not found"); }
    const s = session.?;
    if (utils.nowMs(app.io) >= s.expires_at) { app.sessions.mutex.unlock(app.io); return jsonError(res, 410, "session expired"); }
    if (!sessionAuthorized(app, req, s)) {
        app.sessions.mutex.unlock(app.io);
        res.status = 401;
        try res.json(.{ .status = "protected", .message = "password required" }, .{});
        return;
    }
    const json = try app.sessions.sessionJsonLocked(res.arena, s);
    app.sessions.mutex.unlock(app.io);
    res.status = 200;
    res.content_type = .JSON;
    res.body = json;
}

pub fn handleDeleteSession(app: *App, req: *httpz.Request, res: *httpz.Response) !void {
    addSecurityHeaders(res);
    const id = req.param("id").?;
    if (!utils.isValidId(id)) return jsonError(res, 404, "not found");
    const owner = getOwnerToken(req) orelse return jsonError(res, 401, "owner token required");

    app.sessions.mutex.lockUncancelable(app.io);
    const session = app.sessions.sessions.getPtr(id) orelse { app.sessions.mutex.unlock(app.io); return jsonError(res, 404, "not found"); };
    if (!app.sessions.isOwner(session, owner)) { app.sessions.mutex.unlock(app.io); return jsonError(res, 403, "invalid owner token"); }
    app.sessions.mutex.unlock(app.io);

    // tell clients first
    app.sessions.broadcast(id, "session.closed", "{\"reason\":\"manual\"}");

    app.sessions.mutex.lockUncancelable(app.io);
    app.sessions.removeClientsForSessionLocked(id);
    app.sessions.mutex.unlock(app.io);

    const taken = app.sessions.takeSession(id) orelse return jsonError(res, 404, "not found");
    var s = taken;
    for (s.items.items) |*it| {
        sessions.deleteBlobFile(app.io, app.allocator, it.storage_ref);
    }
    app.sessions.deleteSessionFile(id);
    app.allocator.free(s.id);
    app.allocator.free(s.owner_token_hash);
    if (s.password_hash) |p| app.allocator.free(p);
    app.allocator.free(s.title);
    for (s.items.items) |*it| {
        app.allocator.free(it.id); app.allocator.free(it.kind); app.allocator.free(it.name); app.allocator.free(it.mime_type); app.allocator.free(it.storage_ref);
        if (it.preview_text) |p| app.allocator.free(p);
        if (it.password_hash) |p| app.allocator.free(p);
    }
    s.items.deinit(app.allocator);
    try res.json(.{ .status = "ok" }, .{});
}

pub fn handlePatchSession(app: *App, req: *httpz.Request, res: *httpz.Response) !void {
    addSecurityHeaders(res);
    const id = req.param("id").?;
    if (!utils.isValidId(id)) return jsonError(res, 404, "not found");
    const owner = getOwnerToken(req) orelse return jsonError(res, 401, "owner token required");
    const body = readBodyAlloc(req, res, 16 * 1024) catch return jsonError(res, 400, "invalid body");
    const close = std.mem.indexOf(u8, body, "\"closed\":true") != null;
    const ttl_seconds = getJsonInt(body, "ttl_seconds");

    app.sessions.mutex.lockUncancelable(app.io);
    const session = app.sessions.sessions.getPtr(id) orelse { app.sessions.mutex.unlock(app.io); return jsonError(res, 404, "not found"); };
    if (!app.sessions.isOwner(session, owner)) { app.sessions.mutex.unlock(app.io); return jsonError(res, 403, "invalid owner token"); }
    if (ttl_seconds) |t| {
        const clamped_t: i64 = @min(@max(t, @as(i64,60)), @as(i64,24 * 60 * 60));
        const ms: i64 = clamped_t * @as(i64,1000);
        session.expires_at = std.math.add(i64, utils.nowMs(app.io), ms) catch std.math.maxInt(i64);
        session.rev +%= 1;
    }
    if (close) { session.closed = true; session.rev +%= 1; }
    app.sessions.saveSessionLocked(session);
    const expires_at = session.expires_at;
    const closed = session.closed;
    app.sessions.mutex.unlock(app.io);

    if (closed) {
        app.sessions.broadcast(id, "session.closed", "{\"reason\":\"manual\"}");
        app.sessions.mutex.lockUncancelable(app.io);
        app.sessions.removeClientsForSessionLocked(id);
        app.sessions.mutex.unlock(app.io);
        if (app.sessions.takeSession(id)) |taken| {
            var ts = taken;
            for (ts.items.items) |*it| sessions.deleteBlobFile(app.io, app.allocator, it.storage_ref);
            app.sessions.deleteSessionFile(id);
            app.allocator.free(ts.id); app.allocator.free(ts.owner_token_hash); if (ts.password_hash) |p| app.allocator.free(p); app.allocator.free(ts.title);
            for (ts.items.items) |*it| { app.allocator.free(it.id); app.allocator.free(it.kind); app.allocator.free(it.name); app.allocator.free(it.mime_type); app.allocator.free(it.storage_ref); if (it.preview_text) |p| app.allocator.free(p); if (it.password_hash) |p| app.allocator.free(p); }
            ts.items.deinit(app.allocator);
        }
    }
    try res.json(.{ .status = "ok", .expires_at = expires_at, .closed = closed }, .{});
}

fn sessionItemsLimitReached(session: *sessions.Session) bool {
    return session.items.items.len >= sessions.MAX_ITEMS_PER_SESSION;
}

fn mimeFromKind(kind: []const u8, filename: ?[]const u8) []const u8 {
    if (filename) |f| {
        const lower_dot = std.mem.lastIndexOfScalar(u8, f, '.');
        if (lower_dot) |dot| {
            const ext = f[dot + 1 ..];
            if (std.ascii.eqlIgnoreCase(ext, "png")) return "image/png";
            if (std.ascii.eqlIgnoreCase(ext, "jpg") or std.ascii.eqlIgnoreCase(ext, "jpeg")) return "image/jpeg";
            if (std.ascii.eqlIgnoreCase(ext, "gif")) return "image/gif";
            if (std.ascii.eqlIgnoreCase(ext, "webp")) return "image/webp";
            if (std.ascii.eqlIgnoreCase(ext, "svg")) return "image/svg+xml";
            if (std.ascii.eqlIgnoreCase(ext, "txt") or std.ascii.eqlIgnoreCase(ext, "md")) return "text/plain; charset=utf-8";
            if (std.ascii.eqlIgnoreCase(ext, "json")) return "application/json";
            if (std.ascii.eqlIgnoreCase(ext, "mp3")) return "audio/mpeg";
            if (std.ascii.eqlIgnoreCase(ext, "wav")) return "audio/wav";
            if (std.ascii.eqlIgnoreCase(ext, "mp4")) return "video/mp4";
        }
    }
    if (std.mem.eql(u8, kind, "text")) return "text/plain; charset=utf-8";
    if (std.mem.eql(u8, kind, "image")) return "image/*";
    if (std.mem.eql(u8, kind, "audio")) return "audio/*";
    if (std.mem.eql(u8, kind, "video")) return "video/*";
    return "application/octet-stream";
}

fn buildSessionItemJson(arena: std.mem.Allocator, item: sessions.SessionItem) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    try sessions.SessionHub.appendItemJson(arena, &out, item);
    return out.items;
}

pub fn handleCreateSessionItem(app: *App, req: *httpz.Request, res: *httpz.Response) !void {
    addSecurityHeaders(res);
    const id = req.param("id").?;
    if (!utils.isValidId(id)) return jsonError(res, 404, "not found");
    const owner = getOwnerToken(req) orelse return jsonError(res, 401, "owner token required");
    const now = utils.nowMs(app.io);

    // quick auth/limits check
    app.sessions.mutex.lockUncancelable(app.io);
    const session = app.sessions.sessions.getPtr(id) orelse { app.sessions.mutex.unlock(app.io); return jsonError(res, 404, "not found"); };
    if (!app.sessions.isOwner(session, owner)) { app.sessions.mutex.unlock(app.io); return jsonError(res, 403, "invalid owner token"); }
    if (session.closed or now >= session.expires_at) { app.sessions.mutex.unlock(app.io); return jsonError(res, 410, "session closed/expired"); }
    if (sessionItemsLimitReached(session)) { app.sessions.mutex.unlock(app.io); return jsonError(res, 409, "too many items in session"); }
    app.sessions.mutex.unlock(app.io);

    const content_type = req.header("content-type") orelse "application/octet-stream";
    const is_json = std.mem.indexOf(u8, content_type, "application/json") != null;

    const filename_hdr = req.header("x-filename");
    const kind_hdr = req.header("x-kind") orelse "file";
    const item_password = req.header("x-item-password");
    const max_downloads_hdr = req.header("x-max-downloads");
    const max_downloads: ?u32 = if (max_downloads_hdr) |v| blk: {
        const n = utils.parseInt(v) orelse return jsonError(res, 400, "invalid X-Max-Downloads");
        if (n < 1 or n > 10000) return jsonError(res, 400, "invalid X-Max-Downloads");
        break :blk @intCast(n);
    } else null;

    var name_buf: [255]u8 = undefined;
    const name = if (filename_hdr) |f| utils.sanitizeFilename(f, &name_buf) else "text";

    var text_preview: ?[]u8 = null;
    var storage_id: []const u8 = undefined;
    var size_bytes: u64 = 0;
    var final_kind: []const u8 = App.normalizeKind(kind_hdr);
    var mime_type: []const u8 = mimeFromKind(final_kind, if (filename_hdr != null) name else null);

    if (is_json) {
        const body = readBodyAlloc(req, res, 256 * 1024) catch return jsonError(res, 400, "invalid body");
        const text = getJsonString(body, "text") orelse return jsonError(res, 400, "missing text");
        const item_name = getJsonString(body, "name") orelse "text snippet";
        const name2 = utils.sanitizeFilename(item_name, &name_buf);
        const kind_json = getJsonString(body, "kind") orelse "text";
        final_kind = kawaiibin.App.normalizeKind(kind_json);
        mime_type = if (std.mem.eql(u8, final_kind, "text")) "text/plain; charset=utf-8" else mimeFromKind(final_kind, name2);

        // Store text as encrypted paste blob (reusing paste storage, no DB row needed)
        var id_buf: [utils.ID_LENGTH]u8 = undefined;
        const sid = utils.generateId(app.io, &id_buf);
        const blob_path = try std.fmt.allocPrint(res.arena, "{s}/{s}.kbin", .{ app.config.storage_dir, sid });
        var file = try std.Io.Dir.cwd().createFile(app.io, blob_path, .{});
        errdefer { file.close(app.io); std.Io.Dir.cwd().deleteFile(app.io, blob_path) catch {}; }
        var reader = std.Io.Reader.fixed(text);
        size_bytes = try utils.encryptStream(app.io, res.arena, sid, app.config.encryption_key, &reader, file);
        file.close(app.io);
        storage_id = try res.arena.dupe(u8, sid);
        // no password on item => keep preview (small)
        if (item_password == null and std.mem.eql(u8, final_kind, "text")) {
            const preview_len = @min(text.len, 280);
            text_preview = try res.arena.dupe(u8, text[0..preview_len]);
        }
        const item = sessions.SessionItem{
            .id = try sessions.generateItemId(app.io, app.allocator),
            .kind = try app.allocator.dupe(u8, final_kind),
            .name = try app.allocator.dupe(u8, name2),
            .mime_type = try app.allocator.dupe(u8, mime_type),
            .size_bytes = size_bytes,
            .storage_ref = try std.fmt.allocPrint(app.allocator, "{s}", .{blob_path}),
            .preview_text = if (text_preview) |p| try app.allocator.dupe(u8, p) else null,
            .password_hash = if (item_password) |pw| blk: {
                if (pw.len == 0) break :blk null;
                var hb: [utils.PW_HASH_LEN]u8 = undefined;
                const h = utils.hashPassword(app.io, pw, &hb);
                break :blk try app.allocator.dupe(u8, h);
            } else null,
            .max_downloads = max_downloads,
            .downloads_used = 0,
            .created_at = now,
            .updated_at = now,
        };
        errdefer {
            const it = item;
            app.allocator.free(it.id); app.allocator.free(it.kind); app.allocator.free(it.name); app.allocator.free(it.mime_type); app.allocator.free(it.storage_ref);
            if (it.preview_text) |p| app.allocator.free(p);
            if (it.password_hash) |p| app.allocator.free(p);
        }
        app.sessions.addItem(id, item, now) catch |err| switch (err) {
            error.NotFound => return jsonError(res, 404, "not found"),
            error.SessionClosed => return jsonError(res, 410, "session closed/expired"),
            error.TooManyItems => return jsonError(res, 409, "too many items"),
            error.OutOfMemory => return error.OutOfMemory,
        };
        const payload = try buildSessionItemJson(res.arena, item);
        app.sessions.broadcast(id, "item.added", payload);
        res.status = 201;
        res.content_type = .JSON;
        res.body = payload;
        return;
    }

    // file upload (streaming)
    if (req.body_len == 0 and req.unread_body == 0) return jsonError(res, 400, "missing content");
    var req_reader = try req.reader(60_000);
    var io_reader = HttpzIoReader{ .inner = &req_reader };
    var id_buf: [utils.ID_LENGTH]u8 = undefined;
    const sid = utils.generateId(app.io, &id_buf);
    const blob_path = try std.fmt.allocPrint(res.arena, "{s}/{s}.kbin", .{ app.config.storage_dir, sid });
    var file = try std.Io.Dir.cwd().createFile(app.io, blob_path, .{});
    errdefer { file.close(app.io); std.Io.Dir.cwd().deleteFile(app.io, blob_path) catch {}; }
    size_bytes = try utils.encryptStream(app.io, res.arena, sid, app.config.encryption_key, &io_reader.interface, file);
    file.close(app.io);
    if (item_password == null and std.mem.eql(u8, final_kind, "text")) {
        // could read preview, skip for binary stream
        text_preview = null;
    }
    const item = sessions.SessionItem{
        .id = try sessions.generateItemId(app.io, app.allocator),
        .kind = try app.allocator.dupe(u8, final_kind),
        .name = try app.allocator.dupe(u8, name),
        .mime_type = try app.allocator.dupe(u8, mimeFromKind(final_kind, name)),
        .size_bytes = size_bytes,
        .storage_ref = try std.fmt.allocPrint(app.allocator, "{s}", .{blob_path}),
        .preview_text = null,
        .password_hash = if (item_password) |pw| blk: {
            if (pw.len == 0) break :blk null;
            var hb: [utils.PW_HASH_LEN]u8 = undefined;
            const h = utils.hashPassword(app.io, pw, &hb);
            break :blk try app.allocator.dupe(u8, h);
        } else null,
        .max_downloads = max_downloads,
        .downloads_used = 0,
        .created_at = now,
        .updated_at = now,
    };
    app.sessions.mutex.lockUncancelable(app.io);
    const sess2 = app.sessions.sessions.getPtr(id) orelse { app.sessions.mutex.unlock(app.io); return jsonError(res, 404, "not found"); };
    app.sessions.addItemLocked(sess2, item, now) catch |err| {
        app.sessions.mutex.unlock(app.io);
        return switch (err) {
            error.SessionClosed => jsonError(res, 410, "session closed/expired"),
            error.TooManyItems => jsonError(res, 409, "too many items"),
            error.OutOfMemory => error.OutOfMemory,
        };
    };
    app.sessions.mutex.unlock(app.io);
    const payload = try buildSessionItemJson(res.arena, item);
    app.sessions.broadcast(id, "item.added", payload);
    res.status = 201;
    res.content_type = .JSON;
    res.body = payload;
}

pub fn handleDeleteSessionItem(app: *App, req: *httpz.Request, res: *httpz.Response) !void {
    addSecurityHeaders(res);
    const id = req.param("id").?;
    const item_id = req.param("item_id").?;
    if (!utils.isValidId(id)) return jsonError(res, 404, "not found");
    const owner = getOwnerToken(req) orelse return jsonError(res, 401, "owner token required");

    app.sessions.mutex.lockUncancelable(app.io);
    const session = app.sessions.sessions.getPtr(id) orelse { app.sessions.mutex.unlock(app.io); return jsonError(res, 404, "not found"); };
    if (!app.sessions.isOwner(session, owner)) { app.sessions.mutex.unlock(app.io); return jsonError(res, 403, "invalid owner token"); }
    const removed = app.sessions.removeItemLocked(session, item_id, utils.nowMs(app.io)) catch |err| {
        app.sessions.mutex.unlock(app.io);
        return switch (err) {
            error.NotFound => jsonError(res, 404, "not found"),
            error.SessionClosed => jsonError(res, 410, "session closed/expired"),
        };
    };
    app.sessions.mutex.unlock(app.io);
    sessions.deleteBlobFile(app.io, app.allocator, removed.storage_ref);
    // free removed item
    const it = removed;
    app.allocator.free(it.id); app.allocator.free(it.kind); app.allocator.free(it.name); app.allocator.free(it.mime_type); app.allocator.free(it.storage_ref);
    if (it.preview_text) |p| app.allocator.free(p);
    if (it.password_hash) |p| app.allocator.free(p);

    const payload = try std.fmt.allocPrint(res.arena, "{{\"item_id\":\"{s}\",\"reason\":\"deleted\"}}", .{item_id});
    app.sessions.broadcast(id, "item.removed", payload);
    try res.json(.{ .status = "ok" }, .{});
}

pub fn handlePatchSessionItem(app: *App, req: *httpz.Request, res: *httpz.Response) !void {
    addSecurityHeaders(res);
    const id = req.param("id").?;
    const item_id = req.param("item_id").?;
    if (!utils.isValidId(id)) return jsonError(res, 404, "not found");
    const owner = getOwnerToken(req) orelse return jsonError(res, 401, "owner token required");
    const body = readBodyAlloc(req, res, 256 * 1024) catch return jsonError(res, 400, "invalid body");
    const new_name = getJsonString(body, "name");
    const new_text = getJsonString(body, "text");
    const new_password = getJsonString(body, "item_password"); // "" means clear
    const clear_password = std.mem.indexOf(u8, body, "\"clear_password\":true") != null;
    const clear_max_downloads = std.mem.indexOf(u8, body, "\"clear_max_downloads\":true") != null;
    const max_downloads = getJsonInt(body, "max_downloads");

    app.sessions.mutex.lockUncancelable(app.io);
    const session = app.sessions.sessions.getPtr(id) orelse { app.sessions.mutex.unlock(app.io); return jsonError(res, 404, "not found"); };
    if (!app.sessions.isOwner(session, owner)) { app.sessions.mutex.unlock(app.io); return jsonError(res, 403, "invalid owner token"); }
    var found: ?*sessions.SessionItem = null;
    for (session.items.items) |*it| { if (std.mem.eql(u8, it.id, item_id)) { found = it; break; } }
    if (found == null) { app.sessions.mutex.unlock(app.io); return jsonError(res, 404, "not found"); }
    const it = found.?;

    if (new_name) |nm| {
        var nb: [255]u8 = undefined;
        const sanitized = utils.sanitizeFilename(nm, &nb);
        const dup = try app.allocator.dupe(u8, sanitized);
        app.allocator.free(it.name);
        it.name = dup;
    }
    if (clear_password) {
        if (it.password_hash) |p| app.allocator.free(p);
        it.password_hash = null;
    } else if (new_password) |pw| {
        if (pw.len > 0) {
            var hb: [utils.PW_HASH_LEN]u8 = undefined;
            const h = utils.hashPassword(app.io, pw, &hb);
            const dup = try app.allocator.dupe(u8, h);
            if (it.password_hash) |p| app.allocator.free(p);
            it.password_hash = dup;
        }
    }
    if (clear_max_downloads) {
        it.max_downloads = null;
    } else if (max_downloads) |md| {
        if (md > 0 and md <= 10000) it.max_downloads = @intCast(md);
    }
    // text update: replace blob
    if (new_text) |txt| {
        if (std.mem.eql(u8, it.kind, "text")) {
            var id_buf: [utils.ID_LENGTH]u8 = undefined;
            const sid = utils.generateId(app.io, &id_buf);
            const blob_path = try std.fmt.allocPrint(app.allocator, "{s}/{s}.kbin", .{ app.config.storage_dir, sid });
            var file = try std.Io.Dir.cwd().createFile(app.io, blob_path, .{});
            errdefer { file.close(app.io); std.Io.Dir.cwd().deleteFile(app.io, blob_path) catch {}; app.allocator.free(blob_path); }
            var reader = std.Io.Reader.fixed(txt);
            const new_size = try utils.encryptStream(app.io, res.arena, sid, app.config.encryption_key, &reader, file);
            file.close(app.io);
            // delete old
            std.Io.Dir.cwd().deleteFile(app.io, it.storage_ref) catch {};
            app.allocator.free(it.storage_ref);
            it.storage_ref = blob_path;
            it.size_bytes = new_size;
            if (it.password_hash == null) {
                const preview_len = @min(txt.len, 280);
                const prev = try app.allocator.dupe(u8, txt[0..preview_len]);
                if (it.preview_text) |p| app.allocator.free(p);
                it.preview_text = prev;
            } else {
                if (it.preview_text) |p| app.allocator.free(p);
                it.preview_text = null;
            }
        }
    }
    it.updated_at = utils.nowMs(app.io);
    session.rev +%= 1;
    app.sessions.saveSessionLocked(session);
    const payload = try buildSessionItemJson(res.arena, it.*);
    app.sessions.mutex.unlock(app.io);

    app.sessions.broadcast(id, "item.updated", payload);
    res.status = 200;
    res.content_type = .JSON;
    res.body = payload;
}

pub fn handleGetSessionItemContent(app: *App, req: *httpz.Request, res: *httpz.Response) !void {
    addSecurityHeaders(res);
    const id = req.param("id").?;
    const item_id = req.param("item_id").?;
    if (!utils.isValidId(id)) return jsonError(res, 404, "not found");

    app.sessions.mutex.lockUncancelable(app.io);
    const session = app.sessions.sessions.getPtr(id) orelse { app.sessions.mutex.unlock(app.io); return jsonError(res, 404, "not found"); };
    if (utils.nowMs(app.io) >= session.expires_at or session.closed) { app.sessions.mutex.unlock(app.io); return jsonError(res, 410, "session expired/closed"); }
    if (!sessionAuthorized(app, req, session)) { app.sessions.mutex.unlock(app.io); return jsonError(res, 401, "unauthorized"); }

    var found_idx: ?usize = null;
    for (session.items.items, 0..) |it, idx| { if (std.mem.eql(u8, it.id, item_id)) { found_idx = idx; break; } }
    if (found_idx == null) { app.sessions.mutex.unlock(app.io); return jsonError(res, 404, "not found"); }
    const it = &session.items.items[found_idx.?];

    // item password
    if (it.password_hash) |ph| {
        const provided = req.header("x-item-password") orelse blk: {
            const qs = req.query() catch null;
            break :blk if (qs) |q| q.get("item_password") else null;
        } orelse {
            app.sessions.mutex.unlock(app.io);
            return jsonError(res, 401, "item password required");
        };
        if (!utils.verifyPassword(provided, ph)) { app.sessions.mutex.unlock(app.io); return jsonError(res, 403, "invalid item password"); }
    }

    const qs = req.query() catch null;
    const consume = if (qs) |q| blk: {
        const d = q.get("download") orelse q.get("consume") orelse "0";
        break :blk (std.mem.eql(u8, d, "1") or std.mem.eql(u8, d, "true"));
    } else false;

    // burn-after-n
    if (it.max_downloads) |md| {
        if (it.downloads_used >= md) {
            // already exhausted; remove
            const removed = session.items.swapRemove(found_idx.?);
            session.rev +%= 1;
            app.sessions.mutex.unlock(app.io);
            sessions.deleteBlobFile(app.io, app.allocator, removed.storage_ref);
            const pld = try std.fmt.allocPrint(res.arena, "{{\"item_id\":\"{s}\",\"reason\":\"exhausted\"}}", .{item_id});
            app.sessions.broadcast(id, "item.removed", pld);
            return jsonError(res, 410, "download limit reached");
        }
    }

    // copy metadata for response while locked
    const storage_ref = try res.arena.dupe(u8, it.storage_ref);
    const mime = try res.arena.dupe(u8, it.mime_type);
    const name = try res.arena.dupe(u8, it.name);
    const kind = try res.arena.dupe(u8, it.kind);
    const base = std.fs.path.basename(it.storage_ref);
    const item_storage_id = try res.arena.dupe(u8, if (std.mem.endsWith(u8, base, ".kbin")) base[0 .. base.len - 5] else base);

    var should_remove = false;
    if (consume) {
        it.downloads_used += 1;
        it.updated_at = utils.nowMs(app.io);
        if (it.max_downloads) |md| {
            if (it.downloads_used >= md) should_remove = true;
        }
        session.rev +%= 1;
    }
    var removed_item: ?sessions.SessionItem = null;
    if (should_remove) {
        removed_item = session.items.swapRemove(found_idx.?);
    }
    app.sessions.saveSessionLocked(session);
    app.sessions.mutex.unlock(app.io);

    // stream file
    res.status = 200;
    res.header("Content-Type", mime);
    if (!std.mem.eql(u8, kind, "text")) {
        const disp = try std.fmt.allocPrint(res.arena, "attachment; filename=\"{s}\"", .{name});
        res.header("Content-Disposition", disp);
    }

    var file = std.Io.Dir.cwd().openFile(app.io, storage_ref, .{}) catch return jsonError(res, 404, "file missing");
    defer file.close(app.io);

    const ChunkSink = struct { response: *httpz.Response, pub fn write(self: *@This(), chunk: []const u8) !void { try self.response.chunk(chunk); } };
    var sink = ChunkSink{ .response = res };

    // decrypt using the blob's basename (id used when encrypted)
    utils.decryptStream(app.io, res.arena, item_storage_id, app.config.encryption_key, file, &sink) catch {
        if (!res.chunked) return jsonError(res, 500, "decrypt failed");
        return;
    };

    if (removed_item) |ri| {
        sessions.deleteBlobFile(app.io, app.allocator, ri.storage_ref);
        const pld = try std.fmt.allocPrint(res.arena, "{{\"item_id\":\"{s}\",\"reason\":\"exhausted\"}}", .{item_id});
        app.sessions.broadcast(id, "item.removed", pld);
        // free
        const x = ri;
        app.allocator.free(x.id); app.allocator.free(x.kind); app.allocator.free(x.name); app.allocator.free(x.mime_type); app.allocator.free(x.storage_ref);
        if (x.preview_text) |p| app.allocator.free(p);
        if (x.password_hash) |p| app.allocator.free(p);
    }
}

pub fn handleSessionEvents(app: *App, req: *httpz.Request, res: *httpz.Response) !void {
    addSecurityHeaders(res);
    const id = req.param("id").?;
    if (!utils.isValidId(id)) return jsonError(res, 404, "not found");

    app.sessions.mutex.lockUncancelable(app.io);
    const session = app.sessions.sessions.getPtr(id) orelse { app.sessions.mutex.unlock(app.io); return jsonError(res, 404, "not found"); };
    const now = utils.nowMs(app.io);
    if (now >= session.expires_at or session.closed) { app.sessions.mutex.unlock(app.io); return jsonError(res, 410, "session expired/closed"); }
    if (!sessionAuthorized(app, req, session)) { app.sessions.mutex.unlock(app.io); return jsonError(res, 401, "unauthorized"); }
    const rev = session.rev;
    const expires_at = session.expires_at;
    const closed = session.closed;
    app.sessions.mutex.unlock(app.io);

    const stream = try res.startEventStreamSync();
    // send initial snapshot
    var snap_buf: [256]u8 = undefined;
    const snap = std.fmt.bufPrint(&snap_buf, "{{\"rev\":{d},\"expires_at\":{d},\"closed\":{s}}}", .{ rev, expires_at, if (closed) "true" else "false" }) catch "{\"rev\":0}";
    var msg_buf: [512]u8 = undefined;
    const msg = std.fmt.bufPrint(&msg_buf, "event: snapshot\ndata: {s}\n\n", .{snap}) catch "event: snapshot\ndata: {}\n\n";
    var wbuf: [1024]u8 = undefined;
    var writer = stream.writer(app.io, &wbuf);
    writer.interface.writeAll(msg) catch { stream.close(app.io); return; };
    writer.interface.flush() catch { stream.close(app.io); return; };

    _ = app.sessions.addClient(id, stream, now) catch {
        stream.close(app.io);
        return;
    };
    // broadcast viewer count
    const count = blk: {
        app.sessions.mutex.lockUncancelable(app.io);
        const c = app.sessions.viewerCountLocked(id);
        app.sessions.mutex.unlock(app.io);
        break :blk c;
    };
    var cbuf: [64]u8 = undefined;
    const cjson = std.fmt.bufPrint(&cbuf, "{{\"count\":{d}}}", .{count}) catch "{\"count\":1}";
    app.sessions.broadcast(id, "viewers.count", cjson);
}
