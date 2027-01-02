const std = @import("std");
const Io = std.Io;
const zqlite = @import("zqlite");

pub const db = @import("db.zig");
pub const utils = @import("utils.zig");
pub const sessions = @import("sessions.zig");
pub const rate_limiter = @import("rate_limiter.zig");

pub const RateLimiter = rate_limiter.RateLimiter;
pub const PasteRepository = db.PasteRepository;
pub const SessionHub = sessions.SessionHub;

pub const Config = struct {
    port: u16 = 5882,
    db_path: [:0]const u8 = "zigbin.db",
    storage_dir: []const u8 = "storage",
    encryption_key: [32]u8 = utils.deriveKey("kawaiibin-default-key-change-me"),
    cors_origin: ?[]const u8 = null,
    trust_forwarded_for: bool = false,
    rate_limit_max_tokens: u32 = 30,
    rate_limit_refill_rate: f64 = 0.5,
    rate_limit_window_ms: i64 = 60_000,
    max_file_size: usize = utils.MAX_FILE_SIZE,
};

pub const Paste = struct {
    id: []const u8 = "",
    content: []const u8 = "",
    filename: ?[]const u8 = null,
    password_hash: ?[]const u8 = null,
    encrypted: bool = true,
    is_file: bool = true,
    size_bytes: u64 = 0,
    created_at: i64 = 0,
    available_at: ?i64 = null,
    expires_at: ?i64 = null,
    max_downloads: ?u32 = null,
    download_count: u32 = 0,
    kind: []const u8 = "file",

    pub fn fromRow(row: *const zqlite.Row) Paste {
        return .{
            .id = "",
            .content = row.text(0),
            .filename = row.nullableText(1),
            .password_hash = row.nullableText(2),
            .encrypted = row.boolean(3),
            .is_file = row.boolean(4),
            .size_bytes = @intCast(@max(0, row.int(5))),
            .created_at = row.int(6),
            .available_at = if (row.nullableInt(7)) |v| v else null,
            .expires_at = if (row.nullableInt(8)) |v| v else null,
            .max_downloads = if (row.nullableInt(9)) |v| @as(?u32, @intCast(@max(0, v))) else null,
            .download_count = @intCast(@max(0, row.int(10))),
            .kind = row.nullableText(11) orelse "file",
        };
    }

    pub fn isProtected(self: Paste) bool { return self.password_hash != null; }
    pub fn isExpired(self: Paste, now_ms: i64) bool { return if (self.expires_at) |exp| now_ms >= exp else false; }
    pub fn isNotYetAvailable(self: Paste, now_ms: i64) bool { return if (self.available_at) |av| now_ms < av else false; }
    pub fn hasDownloadLimitReached(self: Paste) bool { return if (self.max_downloads) |md| self.download_count >= md else false; }
};

pub const CreateArgs = struct {
    filename: ?[]const u8 = null,
    password: ?[]const u8 = null,
    delay_ms: ?i64 = null,
    available_at: ?i64 = null,
    max_downloads: ?i64 = null,
    kind: []const u8 = "file",
};

pub const PendingUpload = struct {
    filename: ?[]u8 = null,
    password_hash: ?[]u8 = null,
    kind: []u8,
    size_bytes: u64 = 0,
    next_chunk: u64 = 0,
    created_at: i64 = 0,
    available_at: ?i64 = null,
    expires_at: i64 = 0,
    max_downloads: ?u32 = null,
    file: Io.File,
    blob_path: []u8,
    id: []u8,
};

pub const App = struct {
    io: Io,
    repo: PasteRepository,
    config: Config,
    rate_limiter: RateLimiter,
    allocator: std.mem.Allocator,
    uploads_mutex: Io.Mutex = .init,
    pending_uploads: std.StringHashMap(PendingUpload),
    sessions: SessionHub,

    pub fn init(io: Io, config: Config, allocator: std.mem.Allocator) !App {
        // ensure storage dir exists
        Io.Dir.cwd().createDirPath(io, config.storage_dir) catch |err| switch (err) {
            error.PathAlreadyExists => {},
            else => return err,
        };
        Io.Dir.cwd().createDirPath(io, try std.fmt.allocPrint(allocator, "{s}/sessions", .{config.storage_dir})) catch |err| switch (err) {
            error.PathAlreadyExists => {},
            else => {},
        };

        var app = App{
            .io = io,
            .repo = try PasteRepository.init(io, config.db_path),
            .config = config,
            .rate_limiter = RateLimiter.init(io, allocator, @floatFromInt(config.rate_limit_max_tokens), config.rate_limit_refill_rate, config.rate_limit_window_ms),
            .allocator = allocator,
            .pending_uploads = std.StringHashMap(PendingUpload).init(allocator),
            .sessions = SessionHub.init(io, allocator, config.storage_dir),
        };
        app.sessions.loadFromDisk(utils.nowMs(io));
        return app;
    }

    pub fn deinit(self: *App) void {
        // cleanup pending uploads
        var it = self.pending_uploads.iterator();
        while (it.next()) |entry| {
            entry.value_ptr.file.close(self.io);
            Io.Dir.cwd().deleteFile(self.io, entry.value_ptr.blob_path) catch {};
            self.allocator.free(entry.key_ptr.*);
            self.allocator.free(entry.value_ptr.blob_path);
            self.allocator.free(entry.value_ptr.id);
            if (entry.value_ptr.filename) |f| self.allocator.free(f);
            if (entry.value_ptr.password_hash) |p| self.allocator.free(p);
            self.allocator.free(entry.value_ptr.kind);
        }
        self.pending_uploads.deinit();
        self.rate_limiter.cleanupAll();
        self.rate_limiter.deinit();
        self.repo.deinit();
        self.sessions.deinit();
    }

    pub fn resolveAvailableAt(self: *App, args: CreateArgs, now: i64) !i64 {
        _ = self;
        var avail = now;
        if (args.delay_ms) |d| {
            if (d < 0 or d >= utils.MAX_TTL_MS) return error.InvalidDelay;
            avail = now + d;
        }
        if (args.available_at) |a| {
            if (a < now or a - now >= utils.MAX_TTL_MS) return error.InvalidDelay;
            avail = a;
        }
        if (avail - now >= utils.MAX_TTL_MS) return error.InvalidDelay;
        return avail;
    }

    pub fn resolveMaxDownloads(_: *App, args: CreateArgs) !?u32 {
        if (args.max_downloads) |md| {
            if (md < 1 or md > 10_000) return error.InvalidMaxDownloads;
            return @intCast(md);
        }
        return null;
    }

    pub fn normalizeKind(kind: []const u8) []const u8 {
        if (std.mem.eql(u8, kind, "text")) return "text";
        if (std.mem.eql(u8, kind, "image")) return "image";
        if (std.mem.eql(u8, kind, "audio")) return "audio";
        if (std.mem.eql(u8, kind, "video")) return "video";
        return "file";
    }

    fn blobPathAlloc(self: *App, allocator: std.mem.Allocator, id: []const u8) ![]u8 {
        return std.fmt.allocPrint(allocator, "{s}/{s}.kbin", .{ self.config.storage_dir, id });
    }

    pub fn createFromReader(self: *App, args: CreateArgs, reader: *std.Io.Reader, id_buf: *[utils.ID_LENGTH]u8, arena: std.mem.Allocator) !Paste {
        const now = utils.nowMs(self.io);
        const available_at = try self.resolveAvailableAt(args, now);
        const max_downloads = try self.resolveMaxDownloads(args);
        const id = utils.generateId(self.io, id_buf);
        const blob_path = try self.blobPathAlloc(arena, id);
        var file = try Io.Dir.cwd().createFile(self.io, blob_path, .{});
        errdefer { file.close(self.io); Io.Dir.cwd().deleteFile(self.io, blob_path) catch {}; }

        const size_bytes = try utils.encryptStream(self.io, arena, id, self.config.encryption_key, reader, file);
        file.close(self.io);

        var name_buf: [255]u8 = undefined;
        const filename: ?[]const u8 = if (args.filename) |f| try arena.dupe(u8, utils.sanitizeFilename(f, &name_buf)) else null;
        const kind = normalizeKind(args.kind);

        var pw_hash_buf: [utils.PW_HASH_LEN]u8 = undefined;
        const pw_hash: ?[]const u8 = if (args.password) |pw| blk: {
            if (pw.len == 0) break :blk null;
            const h = utils.hashPassword(self.io, pw, &pw_hash_buf);
            break :blk try arena.dupe(u8, h);
        } else null;

        const paste = Paste{
            .id = try arena.dupe(u8, id),
            .content = "",
            .filename = filename,
            .password_hash = pw_hash,
            .encrypted = true,
            .is_file = true,
            .size_bytes = size_bytes,
            .created_at = now,
            .available_at = available_at,
            .expires_at = now + utils.MAX_TTL_MS,
            .max_downloads = max_downloads,
            .download_count = 0,
            .kind = kind,
        };

        try self.repo.insert(.{
            .id = id,
            .content = "",
            .filename = filename,
            .password_hash = pw_hash,
            .encrypted = true,
            .is_file = true,
            .size_bytes = size_bytes,
            .created_at = now,
            .available_at = available_at,
            .expires_at = now + utils.MAX_TTL_MS,
            .max_downloads = max_downloads,
            .download_count = 0,
            .kind = kind,
        });

        return paste;
    }

    pub fn initUpload(self: *App, args: CreateArgs) ![]const u8 {
        const now = utils.nowMs(self.io);
        const available_at = try self.resolveAvailableAt(args, now);
        const max_downloads = try self.resolveMaxDownloads(args);

        self.uploads_mutex.lockUncancelable(self.io);
        defer self.uploads_mutex.unlock(self.io);
        if (self.pending_uploads.count() >= 64) return error.TooManyPendingUploads;

        var id_buf: [utils.ID_LENGTH]u8 = undefined;
        const id = utils.generateId(self.io, &id_buf);
        const id_owned = try self.allocator.dupe(u8, id);
        errdefer self.allocator.free(id_owned);
        const blob_path = try std.fmt.allocPrint(self.allocator, "{s}/{s}.upload.part", .{ self.config.storage_dir, id_owned });
        errdefer self.allocator.free(blob_path);
        const file = try Io.Dir.cwd().createFile(self.io, blob_path, .{});
        errdefer { file.close(self.io); Io.Dir.cwd().deleteFile(self.io, blob_path) catch {}; }

        var name_buf: [255]u8 = undefined;
        const filename: ?[]u8 = if (args.filename) |f| try self.allocator.dupe(u8, utils.sanitizeFilename(f, &name_buf)) else null;
        errdefer if (filename) |f| self.allocator.free(f);

        var pw_hash: ?[]u8 = null;
        if (args.password) |pw| {
            if (pw.len > 0) {
                var hb: [utils.PW_HASH_LEN]u8 = undefined;
                const h = utils.hashPassword(self.io, pw, &hb);
                pw_hash = try self.allocator.dupe(u8, h);
            }
        }
        errdefer if (pw_hash) |p| self.allocator.free(p);

        const kind = try self.allocator.dupe(u8, normalizeKind(args.kind));
        errdefer self.allocator.free(kind);

        try self.pending_uploads.put(id_owned, .{
            .filename = filename,
            .password_hash = pw_hash,
            .kind = kind,
            .size_bytes = 0,
            .next_chunk = 0,
            .created_at = now,
            .available_at = available_at,
            .expires_at = now + utils.MAX_TTL_MS,
            .max_downloads = max_downloads,
            .file = file,
            .blob_path = blob_path,
            .id = id_owned,
        });
        return id_owned;
    }

    pub fn appendUploadChunk(self: *App, id: []const u8, chunk_index: u64, is_final: bool, body: []const u8, arena: std.mem.Allocator) !?Paste {
        self.uploads_mutex.lockUncancelable(self.io);
        const entry = self.pending_uploads.getPtr(id) orelse {
            self.uploads_mutex.unlock(self.io);
            return error.UploadNotFound;
        };
        if (chunk_index != entry.next_chunk) {
            self.uploads_mutex.unlock(self.io);
            return error.InvalidChunkOrder;
        }
        if (entry.size_bytes + body.len > utils.MAX_FILE_SIZE) {
            self.uploads_mutex.unlock(self.io);
            return error.PayloadTooLarge;
        }

        // write encrypted chunk framing: [u32 len][bytes] is handled by utils.encryptStream normally,
        // but chunked path in this codebase expects raw append? keep simple: write body as-is to a plain temp and encrypt at finalize.
        // Simpler: store plaintext temp then encrypt on finalize.
        // To avoid format mismatch, we use a dedicated ".part" file and encrypt on finalization.
        entry.file.writeStreamingAll(self.io, body) catch |err| {
            self.uploads_mutex.unlock(self.io);
            return err;
        };
        entry.size_bytes += body.len;
        entry.next_chunk += 1;

        if (!is_final) {
            self.uploads_mutex.unlock(self.io);
            return null;
        }

        // finalize: read temp file, encrypt to final .kbin
        const pending = self.pending_uploads.fetchRemove(id).?.value;
        self.uploads_mutex.unlock(self.io);
        defer {
            pending.file.close(self.io);
            Io.Dir.cwd().deleteFile(self.io, pending.blob_path) catch {};
            self.allocator.free(pending.blob_path);
            self.allocator.free(pending.id);
            self.allocator.free(pending.kind);
            if (pending.filename) |f| self.allocator.free(f);
            if (pending.password_hash) |p| self.allocator.free(p);
        }

        // reopen temp for read
        var src = try Io.Dir.cwd().openFile(self.io, pending.blob_path, .{});
        defer src.close(self.io);

        const final_path = try std.fmt.allocPrint(arena, "{s}/{s}.kbin", .{ self.config.storage_dir, id });
        const out_path = try std.fmt.allocPrint(arena, "{s}/{s}.upload.enc", .{ self.config.storage_dir, id });
        var out = try Io.Dir.cwd().createFile(self.io, out_path, .{});
        errdefer { out.close(self.io); Io.Dir.cwd().deleteFile(self.io, out_path) catch {}; }

        var rbuf: [utils.CHUNK_SIZE]u8 = undefined;
        var reader = src.reader(self.io, &rbuf);
        const size_bytes = try utils.encryptStream(self.io, arena, id, self.config.encryption_key, &reader.interface, out);
        out.close(self.io);

        // rename to final
        Io.Dir.cwd().rename(out_path, Io.Dir.cwd(), final_path, self.io) catch {
            // fallback: if rename fails, try delete final and rename again
            Io.Dir.cwd().deleteFile(self.io, final_path) catch {};
            Io.Dir.cwd().rename(out_path, Io.Dir.cwd(), final_path, self.io) catch {};
        };

        const filename = if (pending.filename) |f| try arena.dupe(u8, f) else null;
        const pw_hash = if (pending.password_hash) |p| try arena.dupe(u8, p) else null;
        const kind = normalizeKind(pending.kind);

        try self.repo.insert(.{
            .id = id,
            .content = "",
            .filename = filename,
            .password_hash = pw_hash,
            .encrypted = true,
            .is_file = true,
            .size_bytes = size_bytes,
            .created_at = pending.created_at,
            .available_at = pending.available_at,
            .expires_at = pending.expires_at,
            .max_downloads = pending.max_downloads,
            .download_count = 0,
            .kind = kind,
        });

        return Paste{
            .id = try arena.dupe(u8, id),
            .filename = filename,
            .password_hash = pw_hash,
            .encrypted = true,
            .is_file = true,
            .size_bytes = size_bytes,
            .created_at = pending.created_at,
            .available_at = pending.available_at,
            .expires_at = pending.expires_at,
            .max_downloads = pending.max_downloads,
            .download_count = 0,
            .kind = kind,
        };
    }

    pub fn getPaste(self: *App, id: []const u8) !?zqlite.Row {
        return self.repo.findById(id);
    }

    pub fn consumeDownload(self: *App, id: []const u8) !i64 {
        return self.repo.incrementDownloadCount(id);
    }

    pub fn deletePaste(self: *App, id: []const u8, arena: std.mem.Allocator) void {
        self.repo.deleteById(id) catch {};
        const path = self.blobPathAlloc(arena, id) catch return;
        Io.Dir.cwd().deleteFile(self.io, path) catch {};
        // also try legacy upload temp names
        const up = std.fmt.allocPrint(arena, "{s}/{s}.upload.kbin", .{ self.config.storage_dir, id }) catch return;
        Io.Dir.cwd().deleteFile(self.io, up) catch {};
    }

    pub fn streamPasteContent(self: *App, id: []const u8, paste: Paste, arena: std.mem.Allocator, sink: anytype) !void {
        _ = paste;
        const path = try self.blobPathAlloc(arena, id);
        var file = try Io.Dir.cwd().openFile(self.io, path, .{});
        defer file.close(self.io);
        try utils.decryptStream(self.io, arena, id, self.config.encryption_key, file, sink);
    }

    pub fn purgeExpired(self: *App) !void {
        const now = utils.nowMs(self.io);
        self.rate_limiter.cleanup(now);
        self.sessions.cleanupExpired(now);
        self.cleanupExpiredUploads(now);

        var ids = try self.repo.collectExpiredIds(now, self.allocator);
        defer {
            for (ids.items) |item| self.allocator.free(item);
            ids.deinit(self.allocator);
        }
        for (ids.items) |id| {
            const path = try std.fmt.allocPrint(self.allocator, "{s}/{s}.kbin", .{ self.config.storage_dir, id });
            defer self.allocator.free(path);
            Io.Dir.cwd().deleteFile(self.io, path) catch {};
        }
        try self.repo.deleteExpired(now);
    }

    fn cleanupExpiredUploads(self: *App, now: i64) void {
        self.uploads_mutex.lockUncancelable(self.io);
        defer self.uploads_mutex.unlock(self.io);
        var stale: std.ArrayList([]const u8) = .empty;
        defer stale.deinit(self.allocator);
        var it = self.pending_uploads.iterator();
        while (it.next()) |entry| {
            if (now - entry.value_ptr.created_at > utils.MAX_TTL_MS) {
                stale.append(self.allocator, entry.key_ptr.*) catch {};
            }
        }
        for (stale.items) |key| {
            if (self.pending_uploads.fetchRemove(key)) |kv| {
                var p = kv.value;
                p.file.close(self.io);
                Io.Dir.cwd().deleteFile(self.io, p.blob_path) catch {};
                self.allocator.free(kv.key);
                self.allocator.free(p.blob_path);
                self.allocator.free(p.id);
                self.allocator.free(p.kind);
                if (p.filename) |f| self.allocator.free(f);
                if (p.password_hash) |ph| self.allocator.free(ph);
            }
        }
    }
};
