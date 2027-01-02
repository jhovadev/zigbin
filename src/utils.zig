const std = @import("std");
const Io = std.Io;

// ─── Comptime Policy Constants & Invariants ──────────────────────────────────

pub const MAX_TTL_MS: i64 = 24 * 60 * 60 * 1000; // 24 hours (strict global TTL)
pub const MAX_FILE_SIZE: usize = 5 * 1024 * 1024 * 1024; // 5 GiB maximum payload/file size
pub const ID_LENGTH: usize = 8;
pub const CHUNK_SIZE: usize = 64 * 1024; // 64 KiB streaming chunk size
pub const STREAM_MAGIC: [8]u8 = "KBIN01\x00\x01".*;

pub const PBKDF2_ROUNDS: u32 = 60_000;
pub const SALT_LEN: usize = 16;
pub const DK_LEN: usize = 32;
pub const PW_HASH_LEN: usize = 7 + SALT_LEN * 2 + 1 + DK_LEN * 2; // "pbkdf2$" + 32 + "$" + 64 = 104

comptime {
    std.debug.assert(MAX_TTL_MS == 86_400_000);
    std.debug.assert(MAX_FILE_SIZE == 5_368_709_120);
    std.debug.assert(CHUNK_SIZE >= 4096);
    std.debug.assert(PW_HASH_LEN == 104);
}

// ─── ID Generation & Validation ──────────────────────────────────────────────

const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

const id_char_table: [256]bool = blk: {
    var table: [256]bool = @splat(false);
    for (charset) |c| {
        table[c] = true;
    }
    break :blk table;
};

/// Fills `buf` with cryptographically secure random alphanumeric characters.
pub fn generateId(io: Io, buf: []u8) []const u8 {
    return fillRandom(io, buf);
}

/// Validates that `id` is exact length `ID_LENGTH` and contains only alphanumeric chars.
pub fn isValidId(id: []const u8) bool {
    if (id.len != ID_LENGTH) return false;
    for (id) |c| {
        if (!id_char_table[c]) return false;
    }
    return true;
}

fn fillRandom(io: Io, buf: []u8) []const u8 {
    const source: std.Random.IoSource = .{ .io = io };
    const random = source.interface();

    for (buf) |*c| {
        c.* = charset[random.intRangeAtMost(usize, 0, charset.len - 1)];
    }
    return buf;
}

// ─── Filename Sanitization ───────────────────────────────────────────────────

/// Sanitizes an untrusted filename to prevent path traversal and HTTP header injection.
/// Strips directory components, control chars, quotes, and semicolons.
pub fn sanitizeFilename(raw: []const u8, out: []u8) []const u8 {
    // Take only the basename after any '/' or '\'
    var base = raw;
    if (std.mem.lastIndexOfAny(u8, base, "/\\")) |idx| {
        base = base[idx + 1 ..];
    }

    var pos: usize = 0;
    const max_len = @min(out.len, 255);
    for (base) |c| {
        if (pos >= max_len) break;
        if (c == '\r' or c == '\n') break;
        if (c < 0x20 or c == 0x7f or c == '"' or c == '\'' or c == ';' or c == '\\' or c == '/') {
            continue;
        }
        out[pos] = c;
        pos += 1;
    }

    const result = std.mem.trim(u8, out[0..pos], " .");
    if (result.len == 0 or std.mem.eql(u8, result, ".") or std.mem.eql(u8, result, "..")) {
        const fallback = "file.bin";
        const n = @min(out.len, fallback.len);
        @memcpy(out[0..n], fallback[0..n]);
        return out[0..n];
    }
    return result;
}

// ─── Password Hashing (Salted PBKDF2-HMAC-SHA256 + Timing-Safe Verify) ──────

/// Hashes a password with a random 16-byte salt using PBKDF2-HMAC-SHA256.
/// Format: "pbkdf2$<32-char hex salt>$<64-char hex dk>" (104 bytes).
pub fn hashPassword(io: Io, password: []const u8, out: *[PW_HASH_LEN]u8) []const u8 {
    var salt: [SALT_LEN]u8 = undefined;
    io.random(&salt);

    var dk: [DK_LEN]u8 = undefined;
    std.crypto.pwhash.pbkdf2(
        &dk,
        password,
        &salt,
        PBKDF2_ROUNDS,
        std.crypto.auth.hmac.sha2.HmacSha256,
    ) catch unreachable;

    @memcpy(out[0..7], "pbkdf2$");
    _ = bytesToHex(&salt, out[7..39]);
    out[39] = '$';
    _ = bytesToHex(&dk, out[40..104]);
    return out[0..PW_HASH_LEN];
}

/// Verifies a plaintext password against a stored PBKDF2 hash (constant-time).
/// Also supports legacy 64-char SHA-256 hex hashes in constant time.
pub fn verifyPassword(password: []const u8, stored_hash: []const u8) bool {
    if (stored_hash.len == PW_HASH_LEN and
        std.mem.startsWith(u8, stored_hash, "pbkdf2$") and
        stored_hash[39] == '$')
    {
        var salt: [SALT_LEN]u8 = undefined;
        _ = hexToBytes(stored_hash[7..39], &salt) catch return false;

        var expected_dk: [DK_LEN]u8 = undefined;
        _ = hexToBytes(stored_hash[40..104], &expected_dk) catch return false;

        var computed_dk: [DK_LEN]u8 = undefined;
        std.crypto.pwhash.pbkdf2(
            &computed_dk,
            password,
            &salt,
            PBKDF2_ROUNDS,
            std.crypto.auth.hmac.sha2.HmacSha256,
        ) catch return false;

        return std.crypto.timing_safe.eql([DK_LEN]u8, computed_dk, expected_dk);
    }

    // Legacy 64-char SHA-256 hex fallback (constant-time)
    if (stored_hash.len == 64) {
        var expected: [32]u8 = undefined;
        _ = hexToBytes(stored_hash, &expected) catch return false;
        var computed: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(password, &computed, .{});
        return std.crypto.timing_safe.eql([32]u8, computed, expected);
    }

    return false;
}

// ─── Hex Encoding / Decoding ────────────────────────────────────────────────

const hex_chars = "0123456789abcdef";

pub fn bytesToHex(data: []const u8, out: []u8) []const u8 {
    for (data, 0..) |byte, i| {
        out[i * 2] = hex_chars[byte >> 4];
        out[i * 2 + 1] = hex_chars[byte & 0x0f];
    }
    return out[0 .. data.len * 2];
}

fn hexCharToNibble(c: u8) !u4 {
    return switch (c) {
        '0'...'9' => @intCast(c - '0'),
        'a'...'f' => @intCast(c - 'a' + 10),
        'A'...'F' => @intCast(c - 'A' + 10),
        else => error.InvalidHexChar,
    };
}

pub fn hexToBytes(hex: []const u8, out: []u8) ![]const u8 {
    if (hex.len % 2 != 0) return error.InvalidHexLength;
    const len = hex.len / 2;
    for (0..len) |i| {
        const hi: u8 = @intCast(try hexCharToNibble(hex[i * 2]));
        const lo: u8 = @intCast(try hexCharToNibble(hex[i * 2 + 1]));
        out[i] = (hi << 4) | lo;
    }
    return out[0..len];
}

// ─── Content Encryption (AES-256-GCM Chunked Streaming) ─────────────────────

const Aes256Gcm = std.crypto.aead.aes_gcm.Aes256Gcm;

pub const nonce_len = Aes256Gcm.nonce_length; // 12
pub const tag_len = Aes256Gcm.tag_length; // 16
pub const overhead = nonce_len + tag_len; // 28

/// Derives a 32-byte encryption key from a passphrase using SHA-256.
pub fn deriveKey(passphrase: []const u8) [32]u8 {
    var key: [32]u8 = undefined;
    // SHA256 at comptime may exceed branch quota on Zig 0.17 for some inputs.
    if (@inComptime()) {
        @setEvalBranchQuota(10000);
    }
    std.crypto.hash.sha2.Sha256.hash(passphrase, &key, .{});
    return key;
}

fn deriveChunkNonce(base_nonce: [nonce_len]u8, chunk_index: u64) [nonce_len]u8 {
    var nonce = base_nonce;
    var idx_bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &idx_bytes, chunk_index, .little);
    for (0..8) |i| {
        nonce[4 + i] ^= idx_bytes[i];
    }
    return nonce;
}

fn buildChunkAad(paste_id: []const u8, chunk_index: u64, is_final: bool, out: *[17]u8) []const u8 {
    @memset(out, 0);
    const copy_len = @min(paste_id.len, 8);
    @memcpy(out[0..copy_len], paste_id[0..copy_len]);
    std.mem.writeInt(u64, out[8..16], chunk_index, .little);
    out[16] = if (is_final) 1 else 0;
    return out[0..17];
}

/// Writes the `.kbin` stream header (`STREAM_MAGIC || base_nonce`) at offset 0.
pub fn writeStreamHeader(io: Io, out_file: Io.File) ![nonce_len]u8 {
    var base_nonce: [nonce_len]u8 = undefined;
    io.random(&base_nonce);

    var header: [8 + nonce_len]u8 = undefined;
    @memcpy(header[0..8], &STREAM_MAGIC);
    @memcpy(header[8..20], &base_nonce);
    try out_file.writePositionalAll(io, &header, 0);
    return base_nonce;
}

/// Encrypts a single chunk and writes its frame at `offset`, returning the next offset.
pub fn writeEncryptedChunkAt(
    io: Io,
    paste_id: []const u8,
    key: [32]u8,
    base_nonce: [nonce_len]u8,
    chunk_index: u64,
    is_final: bool,
    plaintext: []const u8,
    ct_buf: []u8,
    out_file: Io.File,
    offset: u64,
) !u64 {
    if (plaintext.len > CHUNK_SIZE or ct_buf.len < plaintext.len) return error.ChunkTooLarge;

    const nonce = deriveChunkNonce(base_nonce, chunk_index);
    var aad_buf: [17]u8 = undefined;
    const aad = buildChunkAad(paste_id, chunk_index, is_final, &aad_buf);

    var tag: [tag_len]u8 = undefined;
    Aes256Gcm.encrypt(
        ct_buf[0..plaintext.len],
        &tag,
        plaintext,
        aad,
        nonce,
        key,
    );

    var frame_hdr: [5]u8 = undefined;
    std.mem.writeInt(u32, frame_hdr[0..4], @intCast(plaintext.len), .little);
    frame_hdr[4] = if (is_final) 1 else 0;

    var pos = offset;
    try out_file.writePositionalAll(io, &frame_hdr, pos);
    pos += frame_hdr.len;
    if (plaintext.len > 0) {
        try out_file.writePositionalAll(io, ct_buf[0..plaintext.len], pos);
        pos += plaintext.len;
    }
    try out_file.writePositionalAll(io, &tag, pos);
    pos += tag.len;
    return pos;
}

/// Streams plaintext from `reader` (any `*std.Io.Reader`), encrypts in 64 KiB
/// AES-256-GCM chunks, and writes to `out_file`. O(1) memory regardless of file size.
/// Returns total plaintext bytes encrypted.
pub fn encryptStream(
    io: Io,
    allocator: std.mem.Allocator,
    paste_id: []const u8,
    key: [32]u8,
    reader: *std.Io.Reader,
    out_file: Io.File,
) !u64 {
    const pt_buf = try allocator.alloc(u8, CHUNK_SIZE);
    defer allocator.free(pt_buf);
    const ct_buf = try allocator.alloc(u8, CHUNK_SIZE);
    defer allocator.free(ct_buf);

    const base_nonce = try writeStreamHeader(io, out_file);
    var file_offset: u64 = 8 + nonce_len;

    var total_bytes: u64 = 0;
    var chunk_index: u64 = 0;

    // Pre-fill first chunk so we know whether each chunk is the final one
    var filled = try readFullOrEof(reader, pt_buf);
    while (true) {
        var next_buf_peek: [1]u8 = undefined;
        const has_more = if (filled == CHUNK_SIZE) blk: {
            const n = reader.readSliceShort(&next_buf_peek) catch |err| return err;
            break :blk n > 0;
        } else false;

        const is_final = !has_more;
        file_offset = try writeEncryptedChunkAt(
            io,
            paste_id,
            key,
            base_nonce,
            chunk_index,
            is_final,
            pt_buf[0..filled],
            ct_buf,
            out_file,
            file_offset,
        );

        total_bytes += filled;
        chunk_index += 1;

        if (is_final) break;

        // Seed next chunk with the 1 peeked byte + rest of chunk
        pt_buf[0] = next_buf_peek[0];
        const rest = try readFullOrEof(reader, pt_buf[1..]);
        filled = 1 + rest;
    }

    return total_bytes;
}

fn readFullOrEof(reader: *std.Io.Reader, buf: []u8) !usize {
    var total: usize = 0;
    while (total < buf.len) {
        const n = try reader.readSliceShort(buf[total..]);
        if (n == 0) break;
        total += n;
    }
    return total;
}

/// Streams encrypted chunks from `enc_file`, verifies AES-256-GCM tags,
/// and invokes `sink.write(plaintext_chunk)` for each chunk. O(1) memory.
pub fn decryptStream(
    io: Io,
    allocator: std.mem.Allocator,
    paste_id: []const u8,
    key: [32]u8,
    enc_file: Io.File,
    sink: anytype,
) !void {
    const ct_buf = try allocator.alloc(u8, CHUNK_SIZE);
    defer allocator.free(ct_buf);
    const pt_buf = try allocator.alloc(u8, CHUNK_SIZE);
    defer allocator.free(pt_buf);

    var read_buf: [8192]u8 = undefined;
    var f_reader = enc_file.reader(io, &read_buf);
    const r = &f_reader.interface;

    var header: [8 + nonce_len]u8 = undefined;
    r.readSliceAll(&header) catch return error.InvalidEncryptedData;
    if (!std.mem.eql(u8, header[0..8], &STREAM_MAGIC)) {
        return error.InvalidEncryptedData;
    }
    const base_nonce: [nonce_len]u8 = header[8..20].*;

    var chunk_index: u64 = 0;
    while (true) {
        var frame_hdr: [5]u8 = undefined;
        r.readSliceAll(&frame_hdr) catch return error.InvalidEncryptedData;
        const chunk_len = std.mem.readInt(u32, frame_hdr[0..4], .little);
        const is_final = frame_hdr[4] == 1;
        if (chunk_len > CHUNK_SIZE) return error.InvalidEncryptedData;

        if (chunk_len > 0) {
            r.readSliceAll(ct_buf[0..chunk_len]) catch return error.InvalidEncryptedData;
        }
        var tag: [tag_len]u8 = undefined;
        r.readSliceAll(&tag) catch return error.InvalidEncryptedData;

        const nonce = deriveChunkNonce(base_nonce, chunk_index);
        var aad_buf: [17]u8 = undefined;
        const aad = buildChunkAad(paste_id, chunk_index, is_final, &aad_buf);

        Aes256Gcm.decrypt(
            pt_buf[0..chunk_len],
            ct_buf[0..chunk_len],
            tag,
            aad,
            nonce,
            key,
        ) catch return error.DecryptionFailed;

        if (chunk_len > 0) {
            try sink.write(pt_buf[0..chunk_len]);
        }

        chunk_index += 1;
        if (is_final) break;
    }
}

/// Legacy single-buffer AES-256-GCM decrypt (for backward compatibility).
pub fn decryptContent(encrypted: []const u8, key: [32]u8, out: []u8) ![]const u8 {
    if (encrypted.len < overhead) return error.InvalidEncryptedData;

    const ct_len = encrypted.len - overhead;
    const nonce: [nonce_len]u8 = encrypted[0..nonce_len].*;
    const ciphertext = encrypted[nonce_len .. nonce_len + ct_len];
    const tag: [tag_len]u8 = encrypted[nonce_len + ct_len ..][0..tag_len].*;

    Aes256Gcm.decrypt(
        out[0..ct_len],
        ciphertext,
        tag,
        "",
        nonce,
        key,
    ) catch return error.DecryptionFailed;

    return out[0..ct_len];
}

// ─── Timestamp & Policy Helpers ─────────────────────────────────────────────

/// Returns the current wall-clock Unix time in milliseconds.
pub fn nowMs(io: Io) i64 {
    return Io.Timestamp.now(io, Io.Clock.real).toMilliseconds();
}

/// Parses a string containing a decimal integer. Returns null on failure.
pub fn parseInt(s: []const u8) ?i64 {
    return std.fmt.parseInt(i64, s, 10) catch null;
}

// ─── Tests ──────────────────────────────────────────────────────────────────

test "isValidId validates 8-char alphanumeric IDs" {
    try std.testing.expect(isValidId("abc123XY"));
    try std.testing.expect(!isValidId("short"));
    try std.testing.expect(!isValidId("toolong12"));
    try std.testing.expect(!isValidId("../etc/p"));
    try std.testing.expect(!isValidId("abc-1234"));
}

test "sanitizeFilename strips traversal and header injection" {
    var buf: [255]u8 = undefined;
    try std.testing.expectEqualStrings("secret.txt", sanitizeFilename("../../etc/secret.txt", &buf));
    try std.testing.expectEqualStrings("test.bin", sanitizeFilename("C:\\Users\\test\\test.bin\r\nX-Evil: 1", &buf));
    try std.testing.expectEqualStrings("file.bin", sanitizeFilename("...", &buf));
    try std.testing.expectEqualStrings("file.bin", sanitizeFilename("", &buf));
}

test "hashPassword and verifyPassword with PBKDF2" {
    var out: [PW_HASH_LEN]u8 = undefined;
    const hash = hashPassword(std.testing.io, "correct-horse-battery", &out);
    try std.testing.expectEqual(PW_HASH_LEN, hash.len);
    try std.testing.expect(verifyPassword("correct-horse-battery", hash));
    try std.testing.expect(!verifyPassword("wrong-password", hash));
}

test "verifyPassword supports legacy SHA-256 hex" {
    const legacy_hello = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
    try std.testing.expect(verifyPassword("hello", legacy_hello));
    try std.testing.expect(!verifyPassword("world", legacy_hello));
}

test "encryptStream and decryptStream roundtrip" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const key = deriveKey("stream-test-key");
    const payload = blk: {
        var b: [35 * 3000]u8 = undefined;
        const unit = "Kawaiibin streaming test payload! ";
        for (0..3000) |i| {
            @memcpy(b[i * unit.len ..][0..unit.len], unit);
        }
        break :blk b[0..];
    };
    var reader = std.Io.Reader.fixed(payload);

    {
        var f = try tmp.dir.createFile(std.testing.io, "test.kbin", .{});
        defer f.close(std.testing.io);
        const written = try encryptStream(std.testing.io, std.testing.allocator, "id123456", key, &reader, f);
        try std.testing.expectEqual(@as(u64, payload.len), written);
    }

    const Sink = struct {
        list: std.ArrayList(u8) = .empty,
        alloc: std.mem.Allocator,
        pub fn write(self: *@This(), chunk: []const u8) !void {
            try self.list.appendSlice(self.alloc, chunk);
        }
    };
    var sink = Sink{ .alloc = std.testing.allocator };
    defer sink.list.deinit(std.testing.allocator);

    {
        var f = try tmp.dir.openFile(std.testing.io, "test.kbin", .{});
        defer f.close(std.testing.io);
        try decryptStream(std.testing.io, std.testing.allocator, "id123456", key, f, &sink);
    }

    try std.testing.expectEqualStrings(payload, sink.list.items);
}

test "encryptStream and decryptStream empty file" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const key = deriveKey("empty-test-key");
    var reader = std.Io.Reader.fixed("");

    {
        var f = try tmp.dir.createFile(std.testing.io, "empty.kbin", .{});
        defer f.close(std.testing.io);
        const written = try encryptStream(std.testing.io, std.testing.allocator, "empty123", key, &reader, f);
        try std.testing.expectEqual(@as(u64, 0), written);
    }

    const Sink = struct {
        count: usize = 0,
        pub fn write(self: *@This(), chunk: []const u8) !void {
            self.count += chunk.len;
        }
    };
    var sink = Sink{};

    {
        var f = try tmp.dir.openFile(std.testing.io, "empty.kbin", .{});
        defer f.close(std.testing.io);
        try decryptStream(std.testing.io, std.testing.allocator, "empty123", key, f, &sink);
    }

    try std.testing.expectEqual(@as(usize, 0), sink.count);
}


pub fn isSafeKind(kind: []const u8) bool {
    return std.mem.eql(u8, kind, "text") or std.mem.eql(u8, kind, "image") or
        std.mem.eql(u8, kind, "audio") or std.mem.eql(u8, kind, "video") or std.mem.eql(u8, kind, "file");
}

test "isSafeKind accepts known kinds" {
    try std.testing.expect(isSafeKind("text"));
    try std.testing.expect(isSafeKind("image"));
    try std.testing.expect(isSafeKind("audio"));
    try std.testing.expect(isSafeKind("video"));
    try std.testing.expect(isSafeKind("file"));
    try std.testing.expect(!isSafeKind("exe"));
}
