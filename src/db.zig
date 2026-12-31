const std = @import("std");
const zqlite = @import("zqlite");
const Io = std.Io;
const Paste = @import("root.zig").Paste;

// ─── Paste Repository (Thread-Safe Data Access Layer) ───────────────────────

pub const PasteRepository = struct {
    io: Io,
    mutex: Io.Mutex = .init,
    conn: zqlite.Conn,

    const create_table_sql =
        \\ CREATE TABLE IF NOT EXISTS pastes (
        \\     id            TEXT PRIMARY KEY,
        \\     content       TEXT    NOT NULL,
        \\     filename      TEXT,
        \\     password_hash TEXT,
        \\     encrypted     INTEGER DEFAULT 0,
        \\     is_file       INTEGER DEFAULT 0,
        \\     size_bytes    INTEGER DEFAULT 0,
        \\     created_at    INTEGER NOT NULL,
        \\     available_at  INTEGER,
        \\     expires_at    INTEGER,
        \\     max_downloads INTEGER,
        \\     download_count INTEGER DEFAULT 0,
        \\     kind          TEXT DEFAULT 'file'
        \\ )
    ;

    pub fn init(io: Io, db_path: [:0]const u8) !PasteRepository {
        const flags = zqlite.OpenFlags.Create | zqlite.OpenFlags.EXResCode | zqlite.OpenFlags.FullMutex;
        const conn = try zqlite.open(db_path, flags);

        // Enable WAL mode for high concurrency and set busy timeout
        conn.exec("PRAGMA journal_mode=WAL;", .{}) catch {};
        conn.exec("PRAGMA synchronous=NORMAL;", .{}) catch {};
        conn.exec("PRAGMA busy_timeout=5000;", .{}) catch {};

        try conn.exec(create_table_sql, .{});

        // Safe schema migrations for existing databases
        conn.exec("ALTER TABLE pastes ADD COLUMN is_file INTEGER DEFAULT 0;", .{}) catch {};
        conn.exec("ALTER TABLE pastes ADD COLUMN size_bytes INTEGER DEFAULT 0;", .{}) catch {};
        conn.exec("ALTER TABLE pastes ADD COLUMN max_downloads INTEGER;", .{}) catch {};
        conn.exec("ALTER TABLE pastes ADD COLUMN download_count INTEGER DEFAULT 0;", .{}) catch {};
        conn.exec("ALTER TABLE pastes ADD COLUMN kind TEXT DEFAULT 'file';", .{}) catch {};
        conn.exec("CREATE INDEX IF NOT EXISTS idx_pastes_expires_at ON pastes(expires_at);", .{}) catch {};

        return .{ .io = io, .conn = conn };
    }

    pub fn deinit(self: *PasteRepository) void {
        self.conn.close();
    }

    pub fn insert(self: *PasteRepository, paste: Paste) !void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        try self.conn.exec(
            "INSERT INTO pastes (id, content, filename, password_hash, encrypted, is_file, size_bytes, created_at, available_at, expires_at, max_downloads, download_count, kind) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            .{
                paste.id,
                paste.content,
                paste.filename,
                paste.password_hash,
                paste.encrypted,
                paste.is_file,
                @as(i64, @intCast(paste.size_bytes)),
                paste.created_at,
                paste.available_at,
                paste.expires_at,
                paste.max_downloads,
                @as(i64, @intCast(paste.download_count)),
                paste.kind,
            },
        );
    }

    /// Looks up a paste by its ID. Returns `null` when not found.
    /// Caller owns the returned row and must call `row.deinit()`.
    pub fn findById(self: *PasteRepository, id: []const u8) !?zqlite.Row {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        return try self.conn.row(
            "SELECT content, filename, password_hash, encrypted, is_file, size_bytes, created_at, available_at, expires_at, max_downloads, download_count, kind FROM pastes WHERE id = ?1",
            .{id},
        );
    }

    /// Deletes a single paste by ID.
    pub fn deleteById(self: *PasteRepository, id: []const u8) !void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        try self.conn.exec("DELETE FROM pastes WHERE id = ?1", .{id});
    }

    /// Atomically increments download count and returns the new count.
    pub fn incrementDownloadCount(self: *PasteRepository, id: []const u8) !i64 {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        try self.conn.exec("UPDATE pastes SET download_count = COALESCE(download_count,0) + 1 WHERE id = ?1", .{id});
        if (try self.conn.row("SELECT download_count FROM pastes WHERE id = ?1", .{id})) |row| {
            defer row.deinit();
            return row.int(0);
        }
        return 0;
    }

    /// Collects IDs of expired pastes (up to `limit` at a time) so their blobs can be deleted.
    pub fn collectExpiredIds(self: *PasteRepository, now_ms: i64, allocator: std.mem.Allocator) !std.ArrayList([]u8) {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        var ids: std.ArrayList([]u8) = .empty;
        errdefer {
            for (ids.items) |item| allocator.free(item);
            ids.deinit(allocator);
        }

        var rows = try self.conn.rows(
            "SELECT id FROM pastes WHERE expires_at IS NOT NULL AND expires_at <= ?1 LIMIT 500",
            .{now_ms},
        );
        defer rows.deinit();

        while (rows.next()) |row| {
            const id_copy = try allocator.dupe(u8, row.text(0));
            try ids.append(allocator, id_copy);
        }
        if (rows.err) |err| return err;

        return ids;
    }

    /// Deletes expired pastes from the database.
    pub fn deleteExpired(self: *PasteRepository, now_ms: i64) !void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        try self.conn.exec(
            "DELETE FROM pastes WHERE expires_at IS NOT NULL AND expires_at <= ?1",
            .{now_ms},
        );
    }
};

// ─── Tests ──────────────────────────────────────────────────────────────────

test "PasteRepository: init, insert, findById, deleteById" {
    var repo = try PasteRepository.init(std.testing.io, ":memory:");
    defer repo.deinit();

    const paste: Paste = .{
        .id = "abc12345",
        .content = "",
        .filename = "readme.txt",
        .password_hash = null,
        .encrypted = true,
        .is_file = true,
        .size_bytes = 1234,
        .created_at = 42,
        .available_at = null,
        .expires_at = 86_400_042,
    };
    try repo.insert(paste);

    var row = try repo.findById("abc12345") orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("readme.txt", row.text(1));
    try std.testing.expect(row.boolean(3)); // encrypted
    try std.testing.expect(row.boolean(4)); // is_file
    try std.testing.expectEqual(@as(i64, 1234), row.int(5));
    row.deinit();

    try repo.deleteById("abc12345");
    try std.testing.expect((try repo.findById("abc12345")) == null);
}

test "PasteRepository: collectExpiredIds and deleteExpired" {
    var repo = try PasteRepository.init(std.testing.io, ":memory:");
    defer repo.deinit();

    try repo.insert(.{
        .id = "old00001", .content = "", .filename = null,
        .password_hash = null, .encrypted = true, .is_file = true,
        .size_bytes = 10, .created_at = 100, .available_at = null, .expires_at = 500,
    });
    try repo.insert(.{
        .id = "new00001", .content = "", .filename = null,
        .password_hash = null, .encrypted = true, .is_file = true,
        .size_bytes = 10, .created_at = 100, .available_at = null, .expires_at = 9999,
    });

    var ids = try repo.collectExpiredIds(600, std.testing.allocator);
    defer {
        for (ids.items) |id| std.testing.allocator.free(id);
        ids.deinit(std.testing.allocator);
    }
    try std.testing.expectEqual(@as(usize, 1), ids.items.len);
    try std.testing.expectEqualStrings("old00001", ids.items[0]);

    try repo.deleteExpired(600);
    try std.testing.expect((try repo.findById("old00001")) == null);
    var row = try repo.findById("new00001") orelse return error.TestUnexpectedResult;
    row.deinit();
}
