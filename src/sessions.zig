const std = @import("std");
const Io = std.Io;
const utils = @import("utils.zig");

pub const MAX_SESSIONS: usize = 256;
pub const MAX_ITEMS_PER_SESSION: usize = 200;
pub const MAX_SSE_CLIENTS_PER_SESSION: usize = 64;
pub const MAX_SSE_CLIENTS_TOTAL: usize = 512;
pub const DEFAULT_SESSION_TTL_MS: i64 = 60 * 60 * 1000; // 1h
pub const MAX_SESSION_TTL_MS: i64 = 24 * 60 * 60 * 1000; // 24h
pub const SESSION_TOKEN_LEN: usize = 32;
pub const VIEWER_TOKEN_TTL_MS: i64 = 24 * 60 * 60 * 1000;

pub const SessionItem = struct {
    id: []u8,
    kind: []u8, // text|image|file
    name: []u8,
    mime_type: []u8,
    size_bytes: u64,
    storage_ref: []u8, // blob file id on disk
    preview_text: ?[]u8 = null,
    password_hash: ?[]u8 = null,
    max_downloads: ?u32 = null,
    downloads_used: u32 = 0,
    created_at: i64,
    updated_at: i64,
};

pub const Session = struct {
    id: []u8,
    owner_token_hash: []u8,
    password_hash: ?[]u8 = null,
    title: []u8,
    created_at: i64,
    expires_at: i64,
    rev: u64 = 0,
    closed: bool = false,
    items: std.ArrayList(SessionItem) = .empty,
};

pub const SseClient = struct {
    stream: std.Io.net.Stream,
    session_id: []u8,
};

pub const SessionHub = struct {
    io: Io,
    allocator: std.mem.Allocator,
    mutex: Io.Mutex = .init,
    sessions: std.StringHashMap(Session),
    clients: std.ArrayList(SseClient) = .empty,
    storage_dir: []const u8 = "storage",

    pub fn init(io: Io, allocator: std.mem.Allocator, storage_dir: []const u8) SessionHub {
        return .{
            .io = io,
            .allocator = allocator,
            .sessions = std.StringHashMap(Session).init(allocator),
            .storage_dir = storage_dir,
        };
    }

    fn sessionsDirAlloc(self: *SessionHub) ![]u8 {
        return std.fmt.allocPrint(self.allocator, "{s}/sessions", .{self.storage_dir});
    }

    fn sessionPathAlloc(self: *SessionHub, id: []const u8) ![]u8 {
        return std.fmt.allocPrint(self.allocator, "{s}/sessions/{s}.json", .{ self.storage_dir, id });
    }

    pub fn saveSessionLocked(self: *SessionHub, session: *Session) void {
        self.saveSessionLockedInner(session) catch {};
    }

    fn saveSessionLockedInner(self: *SessionHub, session: *Session) !void {
        const dir = try self.sessionsDirAlloc();
        defer self.allocator.free(dir);
        Io.Dir.cwd().createDirPath(self.io, dir) catch |err| switch (err) {
            error.PathAlreadyExists => {},
            else => return err,
        };
        const path = try self.sessionPathAlloc(session.id);
        defer self.allocator.free(path);
        const tmp = try std.fmt.allocPrint(self.allocator, "{s}.tmp", .{path});
        defer self.allocator.free(tmp);

        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(self.allocator);
        try out.appendSlice(self.allocator, "{\"id\":");
        try appendJsonString(self.allocator, &out, session.id);
        try out.appendSlice(self.allocator, ",\"owner_token_hash\":");
        try appendJsonString(self.allocator, &out, session.owner_token_hash);
        try out.appendSlice(self.allocator, ",\"password_hash\":");
        if (session.password_hash) |p| try appendJsonString(self.allocator, &out, p) else try out.appendSlice(self.allocator, "null");
        try out.appendSlice(self.allocator, ",\"title\":");
        try appendJsonString(self.allocator, &out, session.title);
        try out.appendSlice(self.allocator, ",\"created_at\":");
        try appendInt(self.allocator, &out, session.created_at);
        try out.appendSlice(self.allocator, ",\"expires_at\":");
        try appendInt(self.allocator, &out, session.expires_at);
        try out.appendSlice(self.allocator, ",\"rev\":");
        try appendUint(self.allocator, &out, session.rev);
        try out.appendSlice(self.allocator, ",\"closed\":");
        try out.appendSlice(self.allocator, if (session.closed) "true" else "false");
        try out.appendSlice(self.allocator, ",\"items\":[");
        for (session.items.items, 0..) |item, idx| {
            if (idx > 0) try out.append(self.allocator, ',');
            try out.appendSlice(self.allocator, "{\"id\":");
            try appendJsonString(self.allocator, &out, item.id);
            try out.appendSlice(self.allocator, ",\"kind\":");
            try appendJsonString(self.allocator, &out, item.kind);
            try out.appendSlice(self.allocator, ",\"name\":");
            try appendJsonString(self.allocator, &out, item.name);
            try out.appendSlice(self.allocator, ",\"mime_type\":");
            try appendJsonString(self.allocator, &out, item.mime_type);
            try out.appendSlice(self.allocator, ",\"size_bytes\":");
            try appendUint(self.allocator, &out, item.size_bytes);
            try out.appendSlice(self.allocator, ",\"storage_ref\":");
            try appendJsonString(self.allocator, &out, item.storage_ref);
            try out.appendSlice(self.allocator, ",\"preview_text\":");
            if (item.preview_text) |p| try appendJsonString(self.allocator, &out, p) else try out.appendSlice(self.allocator, "null");
            try out.appendSlice(self.allocator, ",\"password_hash\":");
            if (item.password_hash) |p| try appendJsonString(self.allocator, &out, p) else try out.appendSlice(self.allocator, "null");
            try out.appendSlice(self.allocator, ",\"max_downloads\":");
            if (item.max_downloads) |md| try appendUint(self.allocator, &out, md) else try out.appendSlice(self.allocator, "null");
            try out.appendSlice(self.allocator, ",\"downloads_used\":");
            try appendUint(self.allocator, &out, item.downloads_used);
            try out.appendSlice(self.allocator, ",\"created_at\":");
            try appendInt(self.allocator, &out, item.created_at);
            try out.appendSlice(self.allocator, ",\"updated_at\":");
            try appendInt(self.allocator, &out, item.updated_at);
            try out.append(self.allocator, '}');
        }
        try out.appendSlice(self.allocator, "]}");

        var file = try Io.Dir.cwd().createFile(self.io, tmp, .{ .truncate = true });
        defer file.close(self.io);
        try file.writeStreamingAll(self.io, out.items);
        Io.Dir.cwd().rename(tmp, Io.Dir.cwd(), path, self.io) catch {};
    }

    pub fn deleteSessionFile(self: *SessionHub, id: []const u8) void {
        const path = self.sessionPathAlloc(id) catch return;
        defer self.allocator.free(path);
        Io.Dir.cwd().deleteFile(self.io, path) catch {};
    }

    pub fn loadFromDisk(self: *SessionHub, now: i64) void {
        self.loadFromDiskInner(now) catch {};

    }

    fn loadFromDiskInner(self: *SessionHub, now: i64) !void {
        const dir_path = try self.sessionsDirAlloc();
        defer self.allocator.free(dir_path);
        Io.Dir.cwd().createDirPath(self.io, dir_path) catch {};
        var dir = Io.Dir.cwd().openDir(self.io, dir_path, .{ .iterate = true }) catch return;
        defer dir.close(self.io);
        var it = dir.iterate();
        while (try it.next(self.io)) |ent| {
            if (ent.kind != .file) continue;
            if (std.mem.endsWith(u8, ent.name, ".json.tmp")) {
                const tmp_full = try std.fmt.allocPrint(self.allocator, "{s}/{s}", .{ dir_path, ent.name });
                Io.Dir.cwd().deleteFile(self.io, tmp_full) catch {};
                self.allocator.free(tmp_full);
                continue;
            }
            if (!std.mem.endsWith(u8, ent.name, ".json")) continue;
            const full = try std.fmt.allocPrint(self.allocator, "{s}/{s}", .{ dir_path, ent.name });
            defer self.allocator.free(full);
            self.loadSessionFile(full, now) catch {
                Io.Dir.cwd().deleteFile(self.io, full) catch {};
            };
        }
    }

    fn loadSessionFile(self: *SessionHub, path: []const u8, now: i64) !void {
        var file = try Io.Dir.cwd().openFile(self.io, path, .{});
        defer file.close(self.io);
        // read all
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(self.allocator);
        var tmp: [8192]u8 = undefined;
        while (true) {
            const n = file.readStreaming(self.io, &.{&tmp}) catch |err| switch (err) {
                error.EndOfStream => 0,
                else => return err,
            };
            if (n == 0) break;
            try buf.appendSlice(self.allocator, tmp[0..n]);
            if (buf.items.len > 4 * 1024 * 1024) return error.TooLarge;
        }
        var parsed = try std.json.parseFromSlice(std.json.Value, self.allocator, buf.items, .{});
        defer parsed.deinit();
        const root = parsed.value.object;

        const id = root.get("id").?.string;
        const expires_at = @as(i64, @intCast(root.get("expires_at").?.integer));
        const closed = root.get("closed").?.bool;
        if (closed or now >= expires_at) {
            // cleanup expired/closed persisted session and blobs
            if (root.get("items")) |items_v| {
                for (items_v.array.items) |itv| {
                    const o = itv.object;
                    if (o.get("storage_ref")) |sr| {
                        deleteBlobFile(self.io, self.allocator, sr.string);
                    }
                }
            }
            Io.Dir.cwd().deleteFile(self.io, path) catch {};
            return;
        }

        const session = Session{
            .id = try self.allocator.dupe(u8, id),
            .owner_token_hash = try self.allocator.dupe(u8, root.get("owner_token_hash").?.string),
            .password_hash = if (root.get("password_hash")) |v| (if (v == .string) try self.allocator.dupe(u8, v.string) else null) else null,
            .title = try self.allocator.dupe(u8, if (root.get("title")) |v| v.string else "live session"),
            .created_at = @intCast(root.get("created_at").?.integer),
            .expires_at = expires_at,
            .rev = @intCast(root.get("rev").?.integer),
            .closed = closed,
            .items = .empty,
        };
        // push
        var sess = session;
        errdefer {
            for (sess.items.items) |*it| self.freeItem(it);
            sess.items.deinit(self.allocator);
            self.allocator.free(sess.id); self.allocator.free(sess.owner_token_hash); if (sess.password_hash) |p| self.allocator.free(p); self.allocator.free(sess.title);
        }
        if (root.get("items")) |items_v| {
            for (items_v.array.items) |itv| {
                const o = itv.object;
                const item = SessionItem{
                    .id = try self.allocator.dupe(u8, o.get("id").?.string),
                    .kind = try self.allocator.dupe(u8, o.get("kind").?.string),
                    .name = try self.allocator.dupe(u8, o.get("name").?.string),
                    .mime_type = try self.allocator.dupe(u8, o.get("mime_type").?.string),
                    .size_bytes = @intCast(o.get("size_bytes").?.integer),
                    .storage_ref = try self.allocator.dupe(u8, o.get("storage_ref").?.string),
                    .preview_text = if (o.get("preview_text")) |v| (if (v == .string) try self.allocator.dupe(u8, v.string) else null) else null,
                    .password_hash = if (o.get("password_hash")) |v| (if (v == .string) try self.allocator.dupe(u8, v.string) else null) else null,
                    .max_downloads = if (o.get("max_downloads")) |v| (if (v == .integer) @as(?u32, @intCast(v.integer)) else null) else null,
                    .downloads_used = @intCast(if (o.get("downloads_used")) |v| v.integer else 0),
                    .created_at = @intCast(o.get("created_at").?.integer),
                    .updated_at = @intCast(o.get("updated_at").?.integer),
                };
                try sess.items.append(self.allocator, item);
            }
        }

        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        // don't overwrite existing
        if (self.sessions.contains(sess.id)) {
            // free loaded
            for (sess.items.items) |*it| self.freeItem(it);
            sess.items.deinit(self.allocator);
            self.allocator.free(sess.id); self.allocator.free(sess.owner_token_hash); if (sess.password_hash) |p| self.allocator.free(p); self.allocator.free(sess.title);
            return;
        }
        const key = try self.allocator.dupe(u8, sess.id);
        try self.sessions.put(key, sess);
    }

    pub fn deinit(self: *SessionHub) void {
        var sit = self.sessions.iterator();
        while (sit.next()) |entry| {
            self.freeSession(entry.value_ptr);
            self.allocator.free(entry.key_ptr.*);
        }
        self.sessions.deinit();
        for (self.clients.items) |c| {
            self.allocator.free(c.session_id);
            c.stream.close(self.io);
        }
        self.clients.deinit(self.allocator);
    }

    fn freeItem(self: *SessionHub, item: *SessionItem) void {
        self.allocator.free(item.id);
        self.allocator.free(item.kind);
        self.allocator.free(item.name);
        self.allocator.free(item.mime_type);
        self.allocator.free(item.storage_ref);
        if (item.preview_text) |p| self.allocator.free(p);
        if (item.password_hash) |p| self.allocator.free(p);
    }

    fn freeSession(self: *SessionHub, session: *Session) void {
        self.allocator.free(session.id);
        self.allocator.free(session.owner_token_hash);
        if (session.password_hash) |p| self.allocator.free(p);
        self.allocator.free(session.title);
        for (session.items.items) |*it| self.freeItem(it);
        session.items.deinit(self.allocator);
    }

    pub fn createSession(self: *SessionHub, title: []const u8, ttl_ms: i64, password: ?[]const u8, now: i64) !struct { id: []u8, owner_token: []u8, expires_at: i64 } {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.cleanupExpiredLocked(now);
        if (self.sessions.count() >= MAX_SESSIONS) return error.TooManySessions;

        var id_buf: [utils.ID_LENGTH]u8 = undefined;
        const id_slice = utils.generateId(self.io, &id_buf);
        const id = try self.allocator.dupe(u8, id_slice);
        errdefer self.allocator.free(id);

        var owner_buf: [SESSION_TOKEN_LEN]u8 = undefined;
        fillToken(self.io, &owner_buf);
        const owner_token = try self.allocator.dupe(u8, &owner_buf);
        errdefer self.allocator.free(owner_token);
        const owner_hash = try hashTokenHex(self.io, self.allocator, owner_token);
        errdefer self.allocator.free(owner_hash);

        var pw_hash: ?[]u8 = null;
        if (password) |pw| {
            if (pw.len > 0) {
                var hash_buf: [utils.PW_HASH_LEN]u8 = undefined;
                const h = utils.hashPassword(self.io, pw, &hash_buf);
                pw_hash = try self.allocator.dupe(u8, h);
            }
        }
        errdefer if (pw_hash) |p| self.allocator.free(p);

        const safe_title = if (title.len > 0) title[0..@min(title.len, 80)] else "live session";
        const title_owned = try self.allocator.dupe(u8, safe_title);
        errdefer self.allocator.free(title_owned);

        try self.sessions.put(id, .{
            .id = id,
            .owner_token_hash = owner_hash,
            .password_hash = pw_hash,
            .title = title_owned,
            .created_at = now,
            .expires_at = std.math.add(i64, now, ttl_ms) catch std.math.maxInt(i64),
            .rev = 0,
            .closed = false,
            .items = .empty,
        });
        if (self.sessions.getPtr(id)) |sp| self.saveSessionLocked(sp);
        const exp = std.math.add(i64, now, ttl_ms) catch std.math.maxInt(i64);
        return .{ .id = id, .owner_token = owner_token, .expires_at = exp };
    }

    pub fn getSessionPtrLocked(self: *SessionHub, id: []const u8) ?*Session {
        return self.sessions.getPtr(id);
    }

    pub fn isOwner(_: *SessionHub, session: *Session, owner_token: []const u8) bool {
        var token_hash: [64]u8 = undefined;
        const h = sha256Hex(owner_token, &token_hash);
        if (session.owner_token_hash.len != h.len) return false;
        return std.crypto.timing_safe.eql([64]u8, session.owner_token_hash[0..64].*, h[0..64].*);
    }

    pub fn isPasswordOk(self: *SessionHub, session: *Session, password: []const u8) bool {
        _ = self;
        if (session.password_hash) |ph| {
            return utils.verifyPassword(password, ph);
        }
        return true;
    }

    pub fn hasPassword(session: *Session) bool {
        return session.password_hash != null;
    }

    pub fn viewerCountLocked(self: *SessionHub, session_id: []const u8) usize {
        var n: usize = 0;
        for (self.clients.items) |c| {
            if (std.mem.eql(u8, c.session_id, session_id)) n += 1;
        }
        return n;
    }

    pub fn addClient(self: *SessionHub, session_id: []const u8, stream: std.Io.net.Stream, now: i64) !usize {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        _ = now;
        if (self.clients.items.len >= MAX_SSE_CLIENTS_TOTAL) return error.TooManyClients;
        const count = self.viewerCountLocked(session_id);
        if (count >= MAX_SSE_CLIENTS_PER_SESSION) return error.TooManyClients;
        const sid = try self.allocator.dupe(u8, session_id);
        errdefer self.allocator.free(sid);
        try self.clients.append(self.allocator, .{ .stream = stream, .session_id = sid });
        return count + 1;
    }

    pub fn removeClient(self: *SessionHub, stream_handle: std.posix.socket_t) usize {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        var i: usize = 0;
        var removed_session: ?[]u8 = null;
        while (i < self.clients.items.len) {
            if (self.clients.items[i].stream.handle == stream_handle) {
                removed_session = self.clients.items[i].session_id;
                self.clients.items[i].stream.close(self.io);
                _ = self.clients.swapRemove(i);
                break;
            }
            i += 1;
        }
        if (removed_session) |sid| {
            const count = self.viewerCountLocked(sid);
            self.allocator.free(sid);
            return count;
        }
        return 0;
    }

    pub fn removeClientBySessionAndHandle(self: *SessionHub, session_id: []const u8, stream_handle: std.posix.socket_t) usize {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        var i: usize = 0;
        while (i < self.clients.items.len) {
            if (self.clients.items[i].stream.handle == stream_handle and std.mem.eql(u8, self.clients.items[i].session_id, session_id)) {
                const sid = self.clients.items[i].session_id;
                self.clients.items[i].stream.close(self.io);
                _ = self.clients.swapRemove(i);
                const count = self.viewerCountLocked(sid);
                self.allocator.free(sid);
                return count;
            }
            i += 1;
        }
        return 0;
    }

    pub fn broadcast(self: *SessionHub, session_id: []const u8, event: []const u8, data_json: []const u8) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        var msg_buf: [8192]u8 = undefined;
        const msg = std.fmt.bufPrint(&msg_buf, "event: {s}\ndata: {s}\n\n", .{ event, data_json }) catch return;
        var i: usize = 0;
        while (i < self.clients.items.len) {
            if (!std.mem.eql(u8, self.clients.items[i].session_id, session_id)) {
                i += 1;
                continue;
            }
            const s = self.clients.items[i].stream;
            var wbuf: [4096]u8 = undefined;
            var writer = s.writer(self.io, &wbuf);
            writer.interface.writeAll(msg) catch {
                const sid = self.clients.items[i].session_id;
                s.close(self.io);
                _ = self.clients.swapRemove(i);
                self.allocator.free(sid);
                continue;
            };
            writer.interface.flush() catch {
                const sid = self.clients.items[i].session_id;
                s.close(self.io);
                _ = self.clients.swapRemove(i);
                self.allocator.free(sid);
                continue;
            };
            i += 1;
        }
    }

    pub fn broadcastRaw(self: *SessionHub, session_id: []const u8, payload: []const u8) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        var i: usize = 0;
        while (i < self.clients.items.len) {
            if (!std.mem.eql(u8, self.clients.items[i].session_id, session_id)) {
                i += 1;
                continue;
            }
            const s = self.clients.items[i].stream;
            var wbuf: [1024]u8 = undefined;
            var writer = s.writer(self.io, &wbuf);
            writer.interface.writeAll(payload) catch {
                const sid = self.clients.items[i].session_id;
                s.close(self.io);
                _ = self.clients.swapRemove(i);
                self.allocator.free(sid);
                continue;
            };
            writer.interface.flush() catch {
                const sid = self.clients.items[i].session_id;
                s.close(self.io);
                _ = self.clients.swapRemove(i);
                self.allocator.free(sid);
                continue;
            };
            i += 1;
        }
    }

    pub fn addItemLocked(self: *SessionHub, session: *Session, item: SessionItem, now: i64) !void {
        if (session.closed or now >= session.expires_at) return error.SessionClosed;
        if (session.items.items.len >= MAX_ITEMS_PER_SESSION) return error.TooManyItems;
        try session.items.append(self.allocator, item);
        session.rev +%= 1;
        self.saveSessionLocked(session);
    }

    pub fn addItem(self: *SessionHub, session_id: []const u8, item: SessionItem, now: i64) !void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const session = self.sessions.getPtr(session_id) orelse return error.NotFound;
        return self.addItemLocked(session, item, now);
    }

    pub fn removeItemLocked(self: *SessionHub, session: *Session, item_id: []const u8, now: i64) !SessionItem {
        if (session.closed or now >= session.expires_at) return error.SessionClosed;
        for (session.items.items, 0..) |it, idx| {
            if (std.mem.eql(u8, it.id, item_id)) {
                const removed = session.items.swapRemove(idx);
                session.rev +%= 1;
                self.saveSessionLocked(session);
                return removed;
            }
        }
        return error.NotFound;
    }

    pub fn removeItem(self: *SessionHub, session_id: []const u8, item_id: []const u8, now: i64) !SessionItem {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const session = self.sessions.getPtr(session_id) orelse return error.NotFound;
        return self.removeItemLocked(session, item_id, now);
    }

    pub fn closeSession(self: *SessionHub, session_id: []const u8) !void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const session = self.sessions.getPtr(session_id) orelse return error.NotFound;
        session.closed = true;
        session.rev +%= 1;
        self.saveSessionLocked(session);
    }

    pub fn takeSession(self: *SessionHub, session_id: []const u8) ?Session {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.sessions.fetchRemove(session_id)) |kv| {
            self.allocator.free(kv.key);
            return kv.value;
        }
        return null;
    }

    pub fn removeClientsForSessionLocked(self: *SessionHub, session_id: []const u8) void {
        var i: usize = 0;
        while (i < self.clients.items.len) {
            if (std.mem.eql(u8, self.clients.items[i].session_id, session_id)) {
                const sid = self.clients.items[i].session_id;
                self.clients.items[i].stream.close(self.io);
                _ = self.clients.swapRemove(i);
                self.allocator.free(sid);
                continue;
            }
            i += 1;
        }
    }

    pub fn cleanupExpiredLocked(self: *SessionHub, now: i64) void {
        // close expired sessions and remove their clients
        var to_delete: std.ArrayList([]const u8) = .empty;
        defer to_delete.deinit(self.allocator);
        var it = self.sessions.iterator();
        while (it.next()) |entry| {
            if (entry.value_ptr.closed or now >= entry.value_ptr.expires_at) {
                to_delete.append(self.allocator, entry.key_ptr.*) catch {};
            }
        }
        // remove clients for deleted sessions
        var i: usize = 0;
        while (i < self.clients.items.len) {
            const sid = self.clients.items[i].session_id;
            var should_drop = false;
            for (to_delete.items) |d| { if (std.mem.eql(u8, sid, d)) { should_drop = true; break; } }
            if (should_drop) {
                self.clients.items[i].stream.close(self.io);
                self.allocator.free(sid);
                _ = self.clients.swapRemove(i);
                continue;
            }
            i += 1;
        }
        for (to_delete.items) |key| {
            if (self.sessions.fetchRemove(key)) |kv| {
                var s = kv.value;
                // also delete item blobs
                for (s.items.items) |*item| {
                    deleteBlobFile(self.io, self.allocator, item.storage_ref);
                }
                const id_copy = self.allocator.dupe(u8, s.id) catch null;
                self.freeSession(&s);
                self.allocator.free(kv.key);
                if (id_copy) |ic| { self.deleteSessionFile(ic); self.allocator.free(ic); }
            }
        }
    }

    pub fn cleanupExpired(self: *SessionHub, now: i64) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.cleanupExpiredLocked(now);
    }

    pub fn removeClientHandle(self: *SessionHub, session_id: []const u8, handle: std.posix.socket_t) usize {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        var i: usize = 0;
        while (i < self.clients.items.len) {
            const c = self.clients.items[i];
            if (c.stream.handle == handle and std.mem.eql(u8, c.session_id, session_id)) {
                self.allocator.free(c.session_id);
                c.stream.close(self.io);
                _ = self.clients.swapRemove(i);
                continue;
            }
            i += 1;
        }
        return self.viewerCountLocked(session_id);
    }

    pub fn sessionJsonLocked(self: *SessionHub, arena: std.mem.Allocator, session: *Session) ![]u8 {
        // manual JSON (small, no extra deps)
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(arena);
        try out.appendSlice(arena, "{\"id\":\"");
        try out.appendSlice(arena, session.id);
        try out.appendSlice(arena, "\",\"title\":");
        try appendJsonString(arena, &out, session.title);
        try out.appendSlice(arena, ",\"expires_at\":");
        try appendInt(arena, &out, session.expires_at);
        try out.appendSlice(arena, ",\"rev\":");
        try appendUint(arena, &out, session.rev);
        try out.appendSlice(arena, ",\"closed\":");
        try out.appendSlice(arena, if (session.closed) "true" else "false");
        try out.appendSlice(arena, ",\"has_password\":");
        try out.appendSlice(arena, if (session.password_hash != null) "true" else "false");
        try out.appendSlice(arena, ",\"viewers\":");
        try appendUint(arena, &out, self.viewerCountLocked(session.id));
        try out.appendSlice(arena, ",\"items\":[");
        for (session.items.items, 0..) |item, idx| {
            if (idx > 0) try out.append(arena, ',');
            try appendItemJson(arena, &out, item);
        }
        try out.appendSlice(arena, "]}");
        return out.items;
    }

    pub fn appendItemJson(arena: std.mem.Allocator, out: *std.ArrayList(u8), item: SessionItem) !void {
        try out.appendSlice(arena, "{\"id\":\"");
        try out.appendSlice(arena, item.id);
        try out.appendSlice(arena, "\",\"kind\":\"");
        try out.appendSlice(arena, item.kind);
        try out.appendSlice(arena, "\",\"name\":");
        try appendJsonString(arena, out, item.name);
        try out.appendSlice(arena, ",\"mime_type\":");
        try appendJsonString(arena, out, item.mime_type);
        try out.appendSlice(arena, ",\"size_bytes\":");
        try appendUint(arena, out, item.size_bytes);
        try out.appendSlice(arena, ",\"locked\":");
        try out.appendSlice(arena, if (item.password_hash != null) "true" else "false");
        try out.appendSlice(arena, ",\"max_downloads\":");
        if (item.max_downloads) |md| try appendUint(arena, out, md) else try out.appendSlice(arena, "null");
        try out.appendSlice(arena, ",\"downloads_used\":");
        try appendUint(arena, out, item.downloads_used);
        try out.appendSlice(arena, ",\"created_at\":");
        try appendInt(arena, out, item.created_at);
        try out.appendSlice(arena, ",\"updated_at\":");
        try appendInt(arena, out, item.updated_at);
        try out.appendSlice(arena, ",\"preview_text\":");
        if (item.password_hash == null) {
            if (item.preview_text) |p| try appendJsonString(arena, out, p) else try out.appendSlice(arena, "null");
        } else {
            try out.appendSlice(arena, "null");
        }
        try out.appendSlice(arena, "}");
    }
};

fn appendInt(arena: std.mem.Allocator, out: *std.ArrayList(u8), v: i64) !void {
    var buf: [32]u8 = undefined;
    const s = std.fmt.bufPrint(&buf, "{d}", .{v}) catch return;
    try out.appendSlice(arena, s);
}
fn appendUint(arena: std.mem.Allocator, out: *std.ArrayList(u8), v: anytype) !void {
    var buf: [32]u8 = undefined;
    const s = std.fmt.bufPrint(&buf, "{d}", .{v}) catch return;
    try out.appendSlice(arena, s);
}
fn appendJsonString(arena: std.mem.Allocator, out: *std.ArrayList(u8), s: []const u8) !void {
    try out.append(arena, '"');
    for (s) |c| {
        switch (c) {
            '"' => try out.appendSlice(arena, "\\\""),
            '\\' => try out.appendSlice(arena, "\\\\"),
            '\n' => try out.appendSlice(arena, "\\n"),
            '\r' => try out.appendSlice(arena, "\\r"),
            '\t' => try out.appendSlice(arena, "\\t"),
            else => {
                if (c < 0x20) {
                    var b: [6]u8 = undefined;
                    const esc = std.fmt.bufPrint(&b, "\\u00{x:0>2}", .{c}) catch continue;
                    try out.appendSlice(arena, esc);
                } else {
                    try out.append(arena, c);
                }
            },
        }
    }
    try out.append(arena, '"');
}

pub fn fillToken(io: Io, buf: []u8) void {
    const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
    const source: std.Random.IoSource = .{ .io = io };
    const random = source.interface();
    for (buf) |*c| c.* = charset[random.intRangeAtMost(usize, 0, charset.len - 1)];
}

pub fn sha256Hex(input: []const u8, out: *[64]u8) []const u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(input, &digest, .{});
    return utils.bytesToHex(&digest, out);
}

pub fn hashTokenHex(io: Io, allocator: std.mem.Allocator, token: []const u8) ![]u8 {
    _ = io;
    var out: [64]u8 = undefined;
    const h = sha256Hex(token, &out);
    return try allocator.dupe(u8, h);
}

pub fn generateItemId(io: Io, allocator: std.mem.Allocator) ![]u8 {
    var buf: [12]u8 = undefined;
    const source: std.Random.IoSource = .{ .io = io };
    const random = source.interface();
    const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    for (&buf) |*c| c.* = charset[random.intRangeAtMost(usize, 0, charset.len - 1)];
    return try allocator.dupe(u8, &buf);
}

pub fn deleteBlobFile(io: Io, allocator: std.mem.Allocator, storage_ref: []const u8) void {
    // storage_ref is a relative/absolute path managed by caller; ignore errors
    _ = allocator;
    Io.Dir.cwd().deleteFile(io, storage_ref) catch {};
}

test "SessionHub persists and reloads sessions" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    // make a fake storage dir path under tmp by using cwd-like relative path is tricky;
    // instead use ./zig-cache/tmp style via allocator path
    // We'll use a temp dir in /tmp
    var name_buf: [64]u8 = undefined;
    const dir_name = try std.fmt.bufPrint(&name_buf, "/tmp/kawaiibin-sess-test-{d}", .{std.testing.random_seed});
    Io.Dir.cwd().createDirPath(std.testing.io, dir_name) catch {};
    defer {
        // cleanup files
        var dir = Io.Dir.cwd().openDir(std.testing.io, dir_name, .{ .iterate = true }) catch null;
        if (dir) |*d| {
            var it = d.iterate();
            while (it.next(std.testing.io) catch null) |ent| {
                if (ent.kind == .file) {
                    var pbuf: [256]u8 = undefined;
                    const p = std.fmt.bufPrint(&pbuf, "{s}/{s}", .{ dir_name, ent.name }) catch continue;
                    Io.Dir.cwd().deleteFile(std.testing.io, p) catch {};
                }
            }
            d.close(std.testing.io);
        }
        Io.Dir.cwd().deleteDir(std.testing.io, dir_name) catch {};
    }

    var hub = SessionHub.init(std.testing.io, std.testing.allocator, dir_name);
    defer hub.deinit();
    const now = utils.nowMs(std.testing.io);
    const created = try hub.createSession("test", 60_000, "pw", now);
    std.testing.allocator.free(created.owner_token);

    // reload
    var hub2 = SessionHub.init(std.testing.io, std.testing.allocator, dir_name);
    defer hub2.deinit();
    hub2.loadFromDisk(utils.nowMs(std.testing.io));

    hub2.mutex.lockUncancelable(std.testing.io);
    const s = hub2.sessions.getPtr(created.id);
    try std.testing.expect(s != null);
    try std.testing.expectEqualStrings("test", s.?.title);
    try std.testing.expect(s.?.password_hash != null);
    try std.testing.expect(hub2.isOwner(s.?, created.owner_token));
    try std.testing.expect(!hub2.isOwner(s.?, "wrong-token"));
    try std.testing.expect(hub2.isPasswordOk(s.?, "pw"));
    try std.testing.expect(!hub2.isPasswordOk(s.?, "bad"));
    hub2.mutex.unlock(std.testing.io);
}

fn testSessionDir(comptime name: []const u8) []const u8 {
    _ = name;
    return "/tmp/kawaiibin-sess-test";
}

fn makeTestItem(allocator: std.mem.Allocator, storage_ref: []const u8, pw_hash: ?[]const u8, max_downloads: ?u32, now: i64) !SessionItem {
    return .{
        .id = try allocator.dupe(u8, "ItEm123456"),
        .kind = try allocator.dupe(u8, "text"),
        .name = try allocator.dupe(u8, "note.txt"),
        .mime_type = try allocator.dupe(u8, "text/plain"),
        .size_bytes = 6,
        .storage_ref = try allocator.dupe(u8, storage_ref),
        .preview_text = if (pw_hash == null) try allocator.dupe(u8, "secret") else null,
        .password_hash = if (pw_hash) |p| try allocator.dupe(u8, p) else null,
        .max_downloads = max_downloads,
        .downloads_used = 0,
        .created_at = now,
        .updated_at = now,
    };
}

fn freeTestItem(allocator: std.mem.Allocator, item: *SessionItem) void {
    allocator.free(item.id);
    allocator.free(item.kind);
    allocator.free(item.name);
    allocator.free(item.mime_type);
    allocator.free(item.storage_ref);
    if (item.preview_text) |p| allocator.free(p);
    if (item.password_hash) |p| allocator.free(p);
}

fn writeTestBlob(io: Io, path: []const u8) !void {
    var f = try Io.Dir.cwd().createFile(io, path, .{ .truncate = true });
    defer f.close(io);
    try f.writeStreamingAll(io, "blob-data");
}

fn fileExists(io: Io, path: []const u8) bool {
    var f = Io.Dir.cwd().openFile(io, path, .{}) catch return false;
    f.close(io);
    return true;
}

test "SessionHub reload preserves item password and max_downloads" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const dir = testSessionDir("item-reload");
    Io.Dir.cwd().createDirPath(io, dir) catch {};
    defer Io.Dir.cwd().deleteDir(io, dir) catch {};
    const sess_dir = try std.fmt.allocPrint(allocator, "{s}/sessions", .{dir});
    defer allocator.free(sess_dir);
    Io.Dir.cwd().createDirPath(io, sess_dir) catch {};
    defer Io.Dir.cwd().deleteDir(io, sess_dir) catch {};
    const blob = try std.fmt.allocPrint(allocator, "{s}/ItEm123456.kbin", .{dir});
    defer allocator.free(blob);
    defer Io.Dir.cwd().deleteFile(io, blob) catch {};
    try writeTestBlob(io, blob);

    const now = utils.nowMs(io);
    var hub = SessionHub.init(io, allocator, dir);
    defer hub.deinit();
    const created = try hub.createSession("locked", 60_000, "sesspw", now);
    defer allocator.free(created.id);
    defer allocator.free(created.owner_token);
    var item_hash_buf: [utils.PW_HASH_LEN]u8 = undefined;
    const item_hash = utils.hashPassword(io, "itempw", &item_hash_buf);
    var item = try makeTestItem(allocator, blob, item_hash, 1, now);
    hub.mutex.lockUncancelable(io);
    try hub.addItemLocked(hub.sessions.getPtr(created.id).?, item, now);
    hub.mutex.unlock(io);
    freeTestItem(allocator, &item);

    var hub2 = SessionHub.init(io, allocator, dir);
    defer hub2.deinit();
    hub2.loadFromDisk(now);

    hub2.mutex.lockUncancelable(io);
    const s = hub2.sessions.getPtr(created.id).?;
    try std.testing.expectEqual(@as(usize, 1), s.items.items.len);
    const loaded = s.items.items[0];
    try std.testing.expectEqual(@as(?u32, 1), loaded.max_downloads);
    try std.testing.expect(loaded.password_hash != null);
    try std.testing.expect(utils.verifyPassword("itempw", loaded.password_hash.?));
    try std.testing.expect(!utils.verifyPassword("nope", loaded.password_hash.?));
    hub2.mutex.unlock(io);
}

test "SessionHub cleans expired sessions and orphan blobs on load" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const dir = testSessionDir("expired-cleanup");
    Io.Dir.cwd().createDirPath(io, dir) catch {};
    defer Io.Dir.cwd().deleteDir(io, dir) catch {};
    const sess_dir = try std.fmt.allocPrint(allocator, "{s}/sessions", .{dir});
    defer allocator.free(sess_dir);
    Io.Dir.cwd().createDirPath(io, sess_dir) catch {};
    defer Io.Dir.cwd().deleteDir(io, sess_dir) catch {};

    const blob = try std.fmt.allocPrint(allocator, "{s}/OrphanBlob.kbin", .{dir});
    defer allocator.free(blob);
    try writeTestBlob(io, blob);

    const expired_json = try std.fmt.allocPrint(allocator,
        "{{\"id\":\"EXPIRED1\",\"owner_token_hash\":\"{s}\",\"password_hash\":null,\"title\":\"old\",\"created_at\":1,\"expires_at\":2,\"rev\":0,\"closed\":false,\"items\":[{{\"id\":\"ItEm123456\",\"kind\":\"text\",\"name\":\"note.txt\",\"mime_type\":\"text/plain\",\"size_bytes\":6,\"storage_ref\":\"{s}\",\"preview_text\":null,\"password_hash\":null,\"max_downloads\":1,\"downloads_used\":0,\"created_at\":1,\"updated_at\":1}}]}}",
        .{ "0"**64, blob });
    defer allocator.free(expired_json);
    const expired_path = try std.fmt.allocPrint(allocator, "{s}/sessions/EXPIRED1.json", .{dir});
    defer allocator.free(expired_path);
    var f = try Io.Dir.cwd().createFile(io, expired_path, .{ .truncate = true });
    try f.writeStreamingAll(io, expired_json);
    f.close(io);

    var hub = SessionHub.init(io, allocator, dir);
    defer hub.deinit();
    hub.loadFromDisk(utils.nowMs(io));

    try std.testing.expectEqual(@as(usize, 0), hub.sessions.count());
    try std.testing.expect(!fileExists(io, expired_path));
    try std.testing.expect(!fileExists(io, blob));
}

test "SessionHub cleanupExpiredLocked deletes active expired session and blobs" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const dir = testSessionDir("expired-active");
    Io.Dir.cwd().createDirPath(io, dir) catch {};
    defer Io.Dir.cwd().deleteDir(io, dir) catch {};
    const sess_dir = try std.fmt.allocPrint(allocator, "{s}/sessions", .{dir});
    defer allocator.free(sess_dir);
    Io.Dir.cwd().createDirPath(io, sess_dir) catch {};
    defer Io.Dir.cwd().deleteDir(io, sess_dir) catch {};
    const blob = try std.fmt.allocPrint(allocator, "{s}/ActiveBlob.kbin", .{dir});
    defer allocator.free(blob);
    defer Io.Dir.cwd().deleteFile(io, blob) catch {};
    try writeTestBlob(io, blob);

    const now = utils.nowMs(io);
    var hub = SessionHub.init(io, allocator, dir);
    defer hub.deinit();
    const created = try hub.createSession("soon-expired", 60_000, null, now);
    defer allocator.free(created.id);
    defer allocator.free(created.owner_token);
    var item = try makeTestItem(allocator, blob, null, null, now);
    hub.mutex.lockUncancelable(io);
    const s = hub.sessions.getPtr(created.id).?;
    s.expires_at = now - 1;
    try hub.addItemLocked(s, item, now);
    hub.cleanupExpiredLocked(now);
    hub.mutex.unlock(io);
    freeTestItem(allocator, &item);

    try std.testing.expectEqual(@as(usize, 0), hub.sessions.count());
    try std.testing.expect(!fileExists(io, blob));
    try std.testing.expect(!fileExists(io, try std.fmt.allocPrint(allocator, "{s}/sessions/{s}.json", .{ dir, created.id }) catch unreachable));
}
