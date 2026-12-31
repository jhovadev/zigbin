const std = @import("std");
const Io = std.Io;

// ─── Thread-Safe Token Bucket Rate Limiter ──────────────────────────────────

const TokenBucket = struct {
    tokens: f64,
    last_refill_ms: i64,
};

pub const MAX_BUCKETS: usize = 10_000;

/// Thread-safe in-memory rate limiter using the token bucket algorithm.
pub const RateLimiter = struct {
    io: Io,
    mutex: Io.Mutex = .init,
    buckets: std.StringHashMap(TokenBucket),
    allocator: std.mem.Allocator,
    max_tokens: f64,
    refill_rate: f64,
    window_ms: i64,

    pub fn init(io: Io, allocator: std.mem.Allocator, max_tokens: f64, refill_rate: f64, window_ms: i64) RateLimiter {
        return .{
            .io = io,
            .buckets = std.StringHashMap(TokenBucket).init(allocator),
            .allocator = allocator,
            .max_tokens = max_tokens,
            .refill_rate = refill_rate,
            .window_ms = window_ms,
        };
    }

    pub fn deinit(self: *RateLimiter) void {
        var it = self.buckets.iterator();
        while (it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
        }
        self.buckets.deinit();
    }

    /// Checks if a request from `ip` is allowed. Thread-safe.
    pub fn check(self: *RateLimiter, ip: []const u8, now_ms: i64) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        if (self.buckets.getPtr(ip)) |bucket| {
            const elapsed_ms = now_ms - bucket.last_refill_ms;
            if (elapsed_ms > 0) {
                const refill = @as(f64, @floatFromInt(elapsed_ms)) * self.refill_rate;
                bucket.tokens = @min(self.max_tokens, bucket.tokens + refill);
                bucket.last_refill_ms = now_ms;
            }

            if (bucket.tokens >= 1.0) {
                bucket.tokens -= 1.0;
                return true;
            }
            return false;
        } else {
            // Evict stale entries if we hit the bucket cap
            if (self.buckets.count() >= MAX_BUCKETS) {
                self.cleanupLocked(now_ms);
                if (self.buckets.count() >= MAX_BUCKETS) {
                    return false;
                }
            }

            const owned_ip = self.allocator.dupe(u8, ip) catch return true;
            self.buckets.put(owned_ip, .{
                .tokens = self.max_tokens - 1.0,
                .last_refill_ms = now_ms,
            }) catch {
                self.allocator.free(owned_ip);
                return true;
            };
            return true;
        }
    }

    /// Removes entries that have been inactive for longer than `window_ms`. Thread-safe.
    pub fn cleanup(self: *RateLimiter, now_ms: i64) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.cleanupLocked(now_ms);
    }

    pub fn cleanupAll(self: *RateLimiter) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        var it = self.buckets.iterator();
        while (it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
        }
        self.buckets.clearRetainingCapacity();
    }

    fn cleanupLocked(self: *RateLimiter, now_ms: i64) void {
        var to_remove: std.ArrayList([]const u8) = .empty;
        defer to_remove.deinit(self.allocator);

        var it = self.buckets.iterator();
        while (it.next()) |entry| {
            if (now_ms - entry.value_ptr.last_refill_ms > self.window_ms) {
                to_remove.append(self.allocator, entry.key_ptr.*) catch continue;
            }
        }

        for (to_remove.items) |key| {
            _ = self.buckets.fetchRemove(key);
            self.allocator.free(key);
        }
    }
};

// ─── Tests ──────────────────────────────────────────────────────────────────

test "RateLimiter: new IP is allowed" {
    var rl = RateLimiter.init(std.testing.io, std.testing.allocator, 10.0, 0.01, 60_000);
    defer rl.deinit();

    try std.testing.expect(rl.check("192.168.1.1", 1000));
}

test "RateLimiter: exhausting tokens causes rate limiting" {
    var rl = RateLimiter.init(std.testing.io, std.testing.allocator, 3.0, 0.0, 60_000);
    defer rl.deinit();

    try std.testing.expect(rl.check("10.0.0.1", 1000));
    try std.testing.expect(rl.check("10.0.0.1", 1000));
    try std.testing.expect(rl.check("10.0.0.1", 1000));
    try std.testing.expect(!rl.check("10.0.0.1", 1000));
}

test "RateLimiter: tokens refill over time" {
    var rl = RateLimiter.init(std.testing.io, std.testing.allocator, 2.0, 0.001, 60_000);
    defer rl.deinit();

    try std.testing.expect(rl.check("10.0.0.2", 0));
    try std.testing.expect(rl.check("10.0.0.2", 0));
    try std.testing.expect(!rl.check("10.0.0.2", 0));

    try std.testing.expect(rl.check("10.0.0.2", 1000));
    try std.testing.expect(!rl.check("10.0.0.2", 1000));
}

test "RateLimiter: cleanup removes old entries" {
    var rl = RateLimiter.init(std.testing.io, std.testing.allocator, 10.0, 0.01, 5_000);
    defer rl.deinit();

    _ = rl.check("old-ip", 1000);
    _ = rl.check("new-ip", 8000);

    rl.cleanup(10_000);

    try std.testing.expect(rl.buckets.get("old-ip") == null);
    try std.testing.expect(rl.buckets.get("new-ip") != null);
}
