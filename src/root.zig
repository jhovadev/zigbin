const std = @import("std");
const zqlite = @import("zqlite");
const Io = std.Io;

pub const utils = @import("utils.zig");
pub const db = @import("db.zig");
pub const rate_limiter = @import("rate_limiter.zig");
pub const PasteRepository = db.PasteRepository;
pub const RateLimiter = rate_limiter.RateLimiter;

// ─── Domain Model ───────────────────────────────────────────────────────────

pub const Paste = struct {
    id: []const u8,
    content: []const u8,
    filename: ?[]const u8,
    password_hash: ?[]const u8,
    encrypted: bool,
    is_file: bool,
    size_bytes: u64,
    created_at: i64,
    available_at: ?i64,
    expires_at: ?i64,
    max_downloads: ?i64,
    download_count: u64,
    kind: []const u8,

    /// Row columns:
    /// 0=content, 1=filename, 2=password_hash, 3=encrypted,
    /// 4=is_file, 5=size_bytes, 6=created_at, 7=available_at, 8=expires_at,
    /// 9=max_downloads, 10=download_count, 11=kind
    pub fn fromRow(row: *zqlite.Row) Paste {
        const raw_content = row.text(0);
        const raw_filename = row.nullableText(1);
        const raw_pw_hash = row.nullableText(2);
        const raw_kind = row.nullableText(11);

        return .{
            .id = "",
            .content = std.mem.sliceTo(raw_content, 0),
            .filename = if (raw_filename) |f| std.mem.sliceTo(f, 0) else null,
            .password_hash = if (raw_pw_hash) |p| std.mem.sliceTo(p, 0) else null,
            .encrypted = row.boolean(3),
            .is_file = row.boolean(4),
            .size_bytes = @intCast(@max(0, row.int(5))),
            .created_at = row.int(6),
            .available_at = row.nullableInt(7),
            .expires_at = row.nullableInt(8),
            .max_downloads = row.nullableInt(9),
            .download_count = @intCast(@max(0, row.int(10))),
            .kind = if (raw_kind) |k| std.mem.sliceTo(k, 0) else "file",
        };
    }

    pub fn isProtected(self: Paste) bool {
        return self.password_hash != null;
    }

    pub fn isExpired(self: Paste, now_ms: i64) bool {
        if (self.expires_at) |exp| {
            return now_ms >= exp;
        }
        return false;
    }

    pub fn isNotYetAvailable(self: Paste, now_ms: i64) bool {
        if (self.available_at) |avail| {
            return now_ms < avail;
        }
        return false;
    }

    pub fn hasDownloadLimitReached(self: Paste) bool {
        if (self.max_downloads) |maxd| {
            return @as(i64, @intCast(self.download_count)) >= maxd;
        }
        return false;
    }
};

pub const CreateStreamOptions = struct {
    filename: ?[]const u8 = null,
    password: ?[]const u8 = null,
    delay_ms: ?i64 = null,
    available_at: ?i64 = null,
    max_downloads: ?i64 = null,
    kind: []const u8 = "file",
};

pub const PolicyError = error{
    InvalidDelay,
    InvalidMaxDownloads,
};

// ─── Configuration ──────────────────────────────────────────────────────────

pub const Config = struct {
    port: u16 = 5882,
    db_path: [:0]const u8 = "./kawaiibin.db",
    storage_dir: []const u8 = "./kawaiibin_blobs",
    id_length: usize = utils.ID_LENGTH,

    /// Strict 24h TTL — every paste and file is deleted in 24h.
    ttl_ms: i64 = utils.MAX_TTL_MS,

    /// AES-256-GCM master encryption key (always set at startup).
    encryption_key: [32]u8 = @splat(0),

    // ─── Rate Limiting ──────────────────────────────────────────────────
    rate_limit_max_tokens: u32 = 20,
    rate_limit_refill_rate: f64 = 20.0 / 60_000.0,
    rate_limit_window_ms: i64 = 120_000,
    trust_forwarded_for: bool = false,
    cors_origin: ?[]const u8 = null,

    pub const default: Config = .{};
};

// ─── Application Service ────────────────────────────────────────────────────

pub const PendingUpload = struct {
    id: []u8,
    base_nonce: [utils.nonce_len]u8,
    file_offset: u64,
    next_frame_index: u64,
    next_client_chunk: u64,
    total_bytes: u64,
    filename: ?[]u8,
    password_hash: ?[utils.PW_HASH_LEN]u8,
    created_at: i64,
    available_at: ?i64,
    expires_at: i64,
    max_downloads: ?i64,
    kind: []u8,
};

pub const App = struct {
    io: Io,
    repo: PasteRepository,
    config: Config,
    rate_limiter: RateLimiter,
    allocator: std.mem.Allocator,
    uploads_mutex: Io.Mutex = .init,
    pending_uploads: std.StringHashMap(PendingUpload),

    pub fn init(io: Io, config: Config, allocator: std.mem.Allocator) !App {
        // Ensure blob storage directory exists
        try Io.Dir.cwd().createDirPath(io, config.storage_dir);

        return .{
            .io = io,
            .repo = try PasteRepository.init(io, config.db_path),
            .config = config,
            .rate_limiter = RateLimiter.init(
                io,
                allocator,
                @floatFromInt(config.rate_limit_max_tokens),
                config.rate_limit_refill_rate,
                config.rate_limit_window_ms,
            ),
            .allocator = allocator,
            .pending_uploads = std.StringHashMap(PendingUpload).init(allocator),
        };
    }

    pub fn deinit(self: *App) void {
        var it = self.pending_uploads.iterator();
        while (it.next()) |entry| {
            self.allocator.free(entry.value_ptr.id);
            if (entry.value_ptr.filename) |f| self.allocator.free(f);
            self.allocator.free(entry.value_ptr.kind);
        }
        self.pending_uploads.deinit();
        self.rate_limiter.cleanupAll();
        self.rate_limiter.deinit();
        self.repo.deinit();
    }

    /// Computes validated `available_at` and strict 24h `expires_at`.
    /// Enforces that any delay is strictly below 24h (`[0, MAX_TTL_MS)`).
    pub fn resolveTimestamps(now: i64, delay_ms: ?i64, available_at_in: ?i64) PolicyError!struct {
        available_at: ?i64,
        expires_at: i64,
    } {
        const expires_at = now + utils.MAX_TTL_MS;

        if (delay_ms) |d| {
            if (d < 0 or d >= utils.MAX_TTL_MS) return error.InvalidDelay;
            return .{
                .available_at = if (d > 0) now + d else null,
                .expires_at = expires_at,
            };
        }

        if (available_at_in) |avail| {
            const diff = avail - now;
            if (diff < 0 or diff >= utils.MAX_TTL_MS) return error.InvalidDelay;
            return .{
                .available_at = if (diff > 0) avail else null,
                .expires_at = expires_at,
            };
        }

        return .{
            .available_at = null,
            .expires_at = expires_at,
        };
    }

    pub fn resolveMaxDownloads(raw: ?i64) PolicyError!?i64 {
        if (raw) |v| {
            if (v < 1 or v > 10_000) return error.InvalidMaxDownloads;
            return v;
        }
        return null;
    }

    pub fn normalizeKind(raw: []const u8) []const u8 {
        if (std.mem.eql(u8, raw, "text")) return "text";
        if (std.mem.eql(u8, raw, "image")) return "image";
        if (std.mem.eql(u8, raw, "audio")) return "audio";
        if (std.mem.eql(u8, raw, "video")) return "video";
        return "file";
    }

    /// Streams content from `reader` directly into an encrypted `.kbin` file on disk
    /// in O(1) memory, then records metadata in SQLite.
    pub fn createFromReader(
        self: *App,
        opts: CreateStreamOptions,
        reader: *Io.Reader,
        id_buf: []u8,
        arena: std.mem.Allocator,
    ) !Paste {
        const now = utils.nowMs(self.io);
        const ts = try resolveTimestamps(now, opts.delay_ms, opts.available_at);
        const max_downloads = try resolveMaxDownloads(opts.max_downloads);
        const kind = normalizeKind(opts.kind);

        const id = utils.generateId(self.io, id_buf);

        var pw_hash_buf: [utils.PW_HASH_LEN]u8 = undefined;
        const pw_hash: ?[]const u8 = if (opts.password) |pw|
            (if (pw.len > 0) utils.hashPassword(self.io, pw, &pw_hash_buf) else null)
        else
            null;

        var fname_buf: [255]u8 = undefined;
        const clean_filename: ?[]const u8 = if (opts.filename) |f|
            (if (f.len > 0) utils.sanitizeFilename(f, &fname_buf) else null)
        else
            null;

        const blob_path = try self.blobPathAlloc(arena, id);
        var file = try Io.Dir.cwd().createFile(self.io, blob_path, .{});
        errdefer {
            file.close(self.io);
            Io.Dir.cwd().deleteFile(self.io, blob_path) catch {};
        }

        const size_bytes = try utils.encryptStream(
            self.io,
            arena,
            id,
            self.config.encryption_key,
            reader,
            file,
        );
        file.close(self.io);

        const paste: Paste = .{
            .id = id,
            .content = "",
            .filename = clean_filename,
            .password_hash = pw_hash,
            .encrypted = true,
            .is_file = true,
            .size_bytes = size_bytes,
            .created_at = now,
            .available_at = ts.available_at,
            .expires_at = ts.expires_at,
            .max_downloads = max_downloads,
            .download_count = 0,
            .kind = kind,
        };

        try self.repo.insert(paste);
        return paste;
    }

    /// Initializes a chunked upload session (used when uploading through proxies with small body caps).
    pub fn initUpload(self: *App, opts: CreateStreamOptions) ![]const u8 {
        const now = utils.nowMs(self.io);
        const ts = try resolveTimestamps(now, opts.delay_ms, opts.available_at);
        const max_downloads = try resolveMaxDownloads(opts.max_downloads);
        const kind = normalizeKind(opts.kind);

        var id_buf: [utils.ID_LENGTH]u8 = undefined;
        const id_slice = utils.generateId(self.io, &id_buf);
        const id_owned = try self.allocator.dupe(u8, id_slice);
        errdefer self.allocator.free(id_owned);

        var fname_buf: [255]u8 = undefined;
        const fname_owned: ?[]u8 = if (opts.filename) |f|
            (if (f.len > 0) try self.allocator.dupe(u8, utils.sanitizeFilename(f, &fname_buf)) else null)
        else
            null;
        errdefer if (fname_owned) |f| self.allocator.free(f);

        var pw_hash: ?[utils.PW_HASH_LEN]u8 = null;
        if (opts.password) |pw| {
            if (pw.len > 0) {
                var buf: [utils.PW_HASH_LEN]u8 = undefined;
                _ = utils.hashPassword(self.io, pw, &buf);
                pw_hash = buf;
            }
        }

        const blob_path = try self.blobPathAlloc(self.allocator, id_owned);
        defer self.allocator.free(blob_path);
        var file = try Io.Dir.cwd().createFile(self.io, blob_path, .{});
        errdefer {
            file.close(self.io);
            Io.Dir.cwd().deleteFile(self.io, blob_path) catch {};
        }

        const base_nonce = try utils.writeStreamHeader(self.io, file);
        file.close(self.io);
        const kind_owned = try self.allocator.dupe(u8, kind);
        errdefer self.allocator.free(kind_owned);

        self.uploads_mutex.lockUncancelable(self.io);
        defer self.uploads_mutex.unlock(self.io);

        if (self.pending_uploads.count() >= 1000) return error.TooManyPendingUploads;

        try self.pending_uploads.put(id_owned, .{
            .id = id_owned,
            .base_nonce = base_nonce,
            .file_offset = 8 + utils.nonce_len,
            .next_frame_index = 0,
            .next_client_chunk = 0,
            .total_bytes = 0,
            .filename = fname_owned,
            .password_hash = pw_hash,
            .created_at = now,
            .available_at = ts.available_at,
            .expires_at = ts.expires_at,
            .max_downloads = max_downloads,
            .kind = kind_owned,
        });

        return id_owned;
    }

    /// Appends a single chunk (up to 64 KiB) or splits a larger chunk (e.g. 400 KiB)
    /// into 64 KiB AEAD frames. When `is_final` is true, finalizes the paste in SQLite.
    pub fn appendUploadChunk(
        self: *App,
        id: []const u8,
        chunk_index: u64,
        is_final: bool,
        data: []const u8,
        arena: std.mem.Allocator,
    ) !?Paste {
        self.uploads_mutex.lockUncancelable(self.io);
        defer self.uploads_mutex.unlock(self.io);

        const session = self.pending_uploads.getPtr(id) orelse return error.UploadNotFound;
        if (chunk_index != session.next_client_chunk) return error.InvalidChunkOrder;
        if (session.total_bytes + data.len > utils.MAX_FILE_SIZE) return error.PayloadTooLarge;

        const blob_path = try self.blobPathAlloc(arena, id);
        var file = try Io.Dir.cwd().openFile(self.io, blob_path, .{ .mode = .read_write });
        defer file.close(self.io);

        const ct_buf = try arena.alloc(u8, utils.CHUNK_SIZE);
        var pos: usize = 0;

        // Handle 0-byte final chunk
        if (data.len == 0) {
            session.file_offset = try utils.writeEncryptedChunkAt(
                self.io,
                id,
                self.config.encryption_key,
                session.base_nonce,
                session.next_frame_index,
                is_final,
                &.{},
                ct_buf,
                file,
                session.file_offset,
            );
            session.next_frame_index += 1;
        } else {
            while (pos < data.len) {
                const end = @min(pos + utils.CHUNK_SIZE, data.len);
                const slice = data[pos..end];
                const frame_is_final = is_final and (end == data.len);

                session.file_offset = try utils.writeEncryptedChunkAt(
                    self.io,
                    id,
                    self.config.encryption_key,
                    session.base_nonce,
                    session.next_frame_index,
                    frame_is_final,
                    slice,
                    ct_buf,
                    file,
                    session.file_offset,
                );
                session.next_frame_index += 1;
                session.total_bytes += slice.len;
                pos = end;
            }
        }
        session.next_client_chunk += 1;

        if (!is_final) return null;

        const removed = self.pending_uploads.fetchRemove(id).?.value;
        defer {
            self.allocator.free(removed.id);
            if (removed.filename) |f| self.allocator.free(f);
            self.allocator.free(removed.kind);
        }

        const paste: Paste = .{
            .id = try arena.dupe(u8, removed.id),
            .content = "",
            .filename = if (removed.filename) |f| try arena.dupe(u8, f) else null,
            .password_hash = if (removed.password_hash) |*h| try arena.dupe(u8, h) else null,
            .encrypted = true,
            .is_file = true,
            .size_bytes = removed.total_bytes,
            .created_at = removed.created_at,
            .available_at = removed.available_at,
            .expires_at = removed.expires_at,
            .max_downloads = removed.max_downloads,
            .download_count = 0,
            .kind = try arena.dupe(u8, removed.kind),
        };

        try self.repo.insert(paste);
        return paste;
    }

    pub fn getPaste(self: *App, id: []const u8) !?zqlite.Row {
        return try self.repo.findById(id);
    }

    pub fn consumeDownload(self: *App, id: []const u8) !i64 {
        return try self.repo.incrementDownloadCount(id);
    }

    /// Streams decrypted chunks of a paste/file into `sink` (which must have `write([]const u8) !void`).
    pub fn streamPasteContent(self: *App, id: []const u8, paste: Paste, arena: std.mem.Allocator, sink: anytype) !void {
        if (paste.is_file) {
            const blob_path = try self.blobPathAlloc(arena, id);
            var file = try Io.Dir.cwd().openFile(self.io, blob_path, .{});
            defer file.close(self.io);

            try utils.decryptStream(
                self.io,
                arena,
                id,
                self.config.encryption_key,
                file,
                sink,
            );
            return;
        }

        // Legacy inline DB paste fallback
        if (!paste.encrypted) {
            try sink.write(paste.content);
            return;
        }

        const raw_buf = try arena.alloc(u8, paste.content.len / 2);
        const raw = try utils.hexToBytes(paste.content, raw_buf);
        const pt_buf = try arena.alloc(u8, raw.len - utils.overhead);
        const pt = try utils.decryptContent(raw, self.config.encryption_key, pt_buf);
        try sink.write(pt);
    }

    /// Deletes a single paste from both disk and SQLite.
    pub fn deletePaste(self: *App, id: []const u8, arena: std.mem.Allocator) void {
        const blob_path = self.blobPathAlloc(arena, id) catch return;
        Io.Dir.cwd().deleteFile(self.io, blob_path) catch {};
        self.repo.deleteById(id) catch {};
    }

    /// Purges all expired pastes and their encrypted files from disk and SQLite.
    pub fn purgeExpired(self: *App) !void {
        const now = utils.nowMs(self.io);
        var ids = try self.repo.collectExpiredIds(now, self.allocator);
        defer {
            for (ids.items) |id| self.allocator.free(id);
            ids.deinit(self.allocator);
        }

        for (ids.items) |id| {
            const blob_path = self.blobPathAlloc(self.allocator, id) catch continue;
            defer self.allocator.free(blob_path);
            Io.Dir.cwd().deleteFile(self.io, blob_path) catch {};
        }

        try self.repo.deleteExpired(now);
        self.rate_limiter.cleanup(now);

        // Cleanup stale pending uploads (abandoned chunked sessions).
        self.uploads_mutex.lockUncancelable(self.io);
        defer self.uploads_mutex.unlock(self.io);
        var stale: std.ArrayList([]const u8) = .empty;
        defer stale.deinit(self.allocator);
        var it = self.pending_uploads.iterator();
        while (it.next()) |entry| {
            // Drop sessions older than 1 hour or already past expires_at.
            if ((now - entry.value_ptr.created_at) > 60 * 60 * 1000 or now >= entry.value_ptr.expires_at) {
                stale.append(self.allocator, entry.key_ptr.*) catch continue;
            }
        }
        for (stale.items) |key| {
            if (self.pending_uploads.fetchRemove(key)) |removed| {
                const v = removed.value;
                const blob_path = self.blobPathAlloc(self.allocator, v.id) catch null;
                if (blob_path) |p| {
                    Io.Dir.cwd().deleteFile(self.io, p) catch {};
                    self.allocator.free(p);
                }
                self.allocator.free(v.id);
                if (v.filename) |f| self.allocator.free(f);
                self.allocator.free(v.kind);
            }
        }
    }

    fn blobPathAlloc(self: *App, allocator: std.mem.Allocator, id: []const u8) ![]u8 {
        return std.fmt.allocPrint(allocator, "{s}/{s}.kbin", .{ self.config.storage_dir, id });
    }
};

// ─── Tests ──────────────────────────────────────────────────────────────────


test "Policy: resolveMaxDownloads accepts range" {
    try std.testing.expectEqual(@as(?i64, null), try App.resolveMaxDownloads(null));
    try std.testing.expectEqual(@as(?i64, 1), try App.resolveMaxDownloads(1));
    try std.testing.expectEqual(@as(?i64, 10000), try App.resolveMaxDownloads(10000));
    try std.testing.expectError(error.InvalidMaxDownloads, App.resolveMaxDownloads(0));
    try std.testing.expectError(error.InvalidMaxDownloads, App.resolveMaxDownloads(-1));
    try std.testing.expectError(error.InvalidMaxDownloads, App.resolveMaxDownloads(10001));
}

test "Policy: normalizeKind maps unknown to file" {
    try std.testing.expectEqualStrings("text", App.normalizeKind("text"));
    try std.testing.expectEqualStrings("image", App.normalizeKind("image"));
    try std.testing.expectEqualStrings("audio", App.normalizeKind("audio"));
    try std.testing.expectEqualStrings("video", App.normalizeKind("video"));
    try std.testing.expectEqualStrings("file", App.normalizeKind("file"));
    try std.testing.expectEqualStrings("file", App.normalizeKind("exe"));
}
test "Policy: resolveTimestamps enforces 24h TTL and < 24h delay" {
    const now: i64 = 1_700_000_000_000;
    const ok = try App.resolveTimestamps(now, 3_600_000, null);
    try std.testing.expectEqual(@as(?i64, now + 3_600_000), ok.available_at);
    try std.testing.expectEqual(now + utils.MAX_TTL_MS, ok.expires_at);

    // Delay >= 24h must fail
    try std.testing.expectError(error.InvalidDelay, App.resolveTimestamps(now, utils.MAX_TTL_MS, null));
    try std.testing.expectError(error.InvalidDelay, App.resolveTimestamps(now, utils.MAX_TTL_MS + 1, null));
    try std.testing.expectError(error.InvalidDelay, App.resolveTimestamps(now, -1, null));
}

test "App: createFromReader and streamPasteContent roundtrip" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const dir_path = try std.fmt.allocPrint(std.testing.allocator, ".zig-cache/tmp/{s}/blobs", .{tmp.sub_path});
    defer std.testing.allocator.free(dir_path);

    var app = try App.init(std.testing.io, .{
        .db_path = ":memory:",
        .storage_dir = dir_path,
        .encryption_key = utils.deriveKey("test-master-key"),
    }, std.testing.allocator);
    defer app.deinit();

    var arena_impl = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();

    const payload = "Hello Kawaiibin! "**5000; // > 64 KiB
    var reader = Io.Reader.fixed(payload);
    var id_buf: [utils.ID_LENGTH]u8 = undefined;

    const paste = try app.createFromReader(.{
        .filename = "hello.txt",
        .password = "secret123",
        .delay_ms = 60_000,
    }, &reader, &id_buf, arena);

    try std.testing.expectEqual(@as(u64, payload.len), paste.size_bytes);
    try std.testing.expect(paste.isProtected());

    var row = (try app.getPaste(paste.id)) orelse return error.TestUnexpectedResult;
    defer row.deinit();
    const fetched = Paste.fromRow(&row);
    try std.testing.expect(utils.verifyPassword("secret123", fetched.password_hash.?));

    const Sink = struct {
        buf: std.ArrayList(u8) = .empty,
        alloc: std.mem.Allocator,
        pub fn write(self: *@This(), chunk: []const u8) !void {
            try self.buf.appendSlice(self.alloc, chunk);
        }
    };
    var sink = Sink{ .alloc = arena };
    try app.streamPasteContent(paste.id, fetched, arena, &sink);
    try std.testing.expectEqualStrings(payload, sink.buf.items);
}

test "App: chunked upload initUpload + appendUploadChunk + streamPasteContent roundtrip" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const dir_path = try std.fmt.allocPrint(std.testing.allocator, ".zig-cache/tmp/{s}/blobs_chunked", .{tmp.sub_path});
    defer std.testing.allocator.free(dir_path);

    var app = try App.init(std.testing.io, .{
        .db_path = ":memory:",
        .storage_dir = dir_path,
        .encryption_key = utils.deriveKey("test-chunked-key"),
    }, std.testing.allocator);
    defer app.deinit();

    var arena_impl = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_impl.deinit();
    const arena = arena_impl.allocator();

    const upload_id = try app.initUpload(.{
        .filename = "big.bin",
        .delay_ms = 5_000,
    });

    const chunk0 = "A"**70_000; // > 64 KiB (2 frames inside 1 client chunk)
    const chunk1 = "B"**30_000;

    try std.testing.expect((try app.appendUploadChunk(upload_id, 0, false, chunk0, arena)) == null);
    const paste = (try app.appendUploadChunk(upload_id, 1, true, chunk1, arena)) orelse return error.TestUnexpectedResult;

    try std.testing.expectEqual(@as(u64, chunk0.len + chunk1.len), paste.size_bytes);

    var row = (try app.getPaste(paste.id)) orelse return error.TestUnexpectedResult;
    defer row.deinit();
    const fetched = Paste.fromRow(&row);

    const Sink = struct {
        buf: std.ArrayList(u8) = .empty,
        alloc: std.mem.Allocator,
        pub fn write(self: *@This(), chunk: []const u8) !void {
            try self.buf.appendSlice(self.alloc, chunk);
        }
    };
    var sink = Sink{ .alloc = arena };
    try app.streamPasteContent(paste.id, fetched, arena, &sink);
    try std.testing.expectEqualStrings(chunk0 ++ chunk1, sink.buf.items);
}
