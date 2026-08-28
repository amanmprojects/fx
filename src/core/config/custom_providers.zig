const std = @import("std");
const io_mod = @import("../shared/io.zig");
const model_provider = @import("model_provider.zig");
const profile_paths = @import("../shared/profile_paths.zig");
const debug_trace = @import("../shared/debug_trace.zig");
const secret = @import("../auth/secret.zig");

const Allocator = std.mem.Allocator;

pub const max_name_bytes = 64;
pub const max_base_url_bytes = 2048;
pub const max_api_key_env_bytes = 128;
pub const max_entries = 16;
const max_stored_key_bytes = 8 * 1024;

/// The admitted wire dialects for user-defined providers. One value today;
/// the field keeps settings forward-compatible with future transports.
pub const WireFormat = enum {
    openai_chat_completions,

    pub fn parse(raw: []const u8) ?WireFormat {
        if (std.ascii.eqlIgnoreCase(raw, "openai-chat-completions")) return .openai_chat_completions;
        return null;
    }
};

pub const Entry = struct {
    name: []u8,
    base_url: []u8,
    api_key_env: []u8,
    wire: WireFormat,

    pub fn deinit(self: *Entry, alloc: Allocator) void {
        alloc.free(self.name);
        alloc.free(self.base_url);
        alloc.free(self.api_key_env);
        self.* = undefined;
    }
};

pub const Entries = std.ArrayList(Entry);

pub fn deinitEntries(alloc: Allocator, entries: *Entries) void {
    for (entries.items) |*entry| entry.deinit(alloc);
    entries.deinit(alloc);
}

pub fn find(entries: []const Entry, name: []const u8) ?*const Entry {
    for (entries) |*entry| {
        if (std.mem.eql(u8, entry.name, name)) return entry;
    }
    return null;
}

/// Parses the `customProviders` settings object: a map of entry name to
/// `{baseUrl, apiKeyEnv, wire}`. Unknown per-entry fields are ignored, matching
/// how the settings store treats unknown top-level keys.
pub fn parseEntries(alloc: Allocator, value: std.json.Value) !Entries {
    var entries: Entries = .empty;
    errdefer deinitEntries(alloc, &entries);
    if (value != .object) return error.InvalidCustomProvidersType;
    if (value.object.count() > max_entries) return error.TooManyCustomProviders;

    var iterator = value.object.iterator();
    while (iterator.next()) |item| {
        const name = item.key_ptr.*;
        try validateName(name);
        const spec = item.value_ptr.*;
        if (spec != .object) return error.InvalidCustomProviderEntry;

        const base_url_value = spec.object.get("baseUrl") orelse return error.CustomProviderBaseUrlMissing;
        if (base_url_value != .string) return error.InvalidCustomProviderBaseUrl;
        try validateBaseUrl(base_url_value.string);

        const api_key_env_value = spec.object.get("apiKeyEnv") orelse return error.CustomProviderApiKeyEnvMissing;
        if (api_key_env_value != .string) return error.InvalidCustomProviderApiKeyEnv;
        try validateApiKeyEnv(api_key_env_value.string);

        const wire_value = spec.object.get("wire") orelse return error.CustomProviderWireMissing;
        if (wire_value != .string) return error.InvalidCustomProviderWire;
        const wire = WireFormat.parse(wire_value.string) orelse return error.UnknownCustomProviderWire;

        const owned_name = try alloc.dupe(u8, name);
        errdefer alloc.free(owned_name);
        const owned_base_url = try alloc.dupe(u8, base_url_value.string);
        errdefer alloc.free(owned_base_url);
        const owned_api_key_env = try alloc.dupe(u8, api_key_env_value.string);
        errdefer alloc.free(owned_api_key_env);
        try entries.append(alloc, .{
            .name = owned_name,
            .base_url = owned_base_url,
            .api_key_env = owned_api_key_env,
            .wire = wire,
        });
    }
    return entries;
}

pub fn validateName(raw: []const u8) !void {
    if (raw.len == 0 or raw.len > max_name_bytes) return error.InvalidCustomProviderName;
    for (raw) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and byte != '-' and byte != '_') {
            return error.InvalidCustomProviderName;
        }
    }
    // A name matching a built-in class slug would be shadowed by
    // `model_provider.parse` when read back from settings.
    if (model_provider.parse(raw) != null) return error.CustomProviderNameShadowsBuiltin;
}

pub fn validateBaseUrl(raw: []const u8) !void {
    if (raw.len == 0 or raw.len > max_base_url_bytes) return error.InvalidCustomProviderBaseUrl;
    const uri = std.Uri.parse(raw) catch return error.InvalidCustomProviderBaseUrl;
    if (uri.host == null) return error.InvalidCustomProviderBaseUrl;
    // The request carries the bearer key; only https or an explicit loopback
    // http endpoint may hold it.
    const scheme_https = std.ascii.eqlIgnoreCase(uri.scheme, "https");
    const scheme_http = std.ascii.eqlIgnoreCase(uri.scheme, "http");
    if (!scheme_https and !scheme_http) return error.InvalidCustomProviderBaseUrl;
    if (scheme_http and !isLoopbackHost(raw)) return error.InsecureCustomProviderBaseUrl;
}

fn isLoopbackHost(url: []const u8) bool {
    const authority_start = (std.mem.find(u8, url, "://") orelse return false) + 3;
    var authority_end = authority_start;
    while (authority_end < url.len and url[authority_end] != '/' and url[authority_end] != '?' and url[authority_end] != '#') {
        authority_end += 1;
    }
    const authority = url[authority_start..authority_end];
    if (std.mem.findScalar(u8, authority, '@') != null) return false;
    const host = if (std.mem.startsWith(u8, authority, "[")) blk: {
        const close = std.mem.findScalar(u8, authority, ']') orelse return false;
        break :blk authority[1..close];
    } else blk2: {
        const colon = std.mem.findScalar(u8, authority, ':') orelse authority.len;
        break :blk2 authority[0..colon];
    };
    return std.ascii.eqlIgnoreCase(host, "localhost") or
        std.mem.eql(u8, host, "127.0.0.1") or
        std.mem.eql(u8, host, "::1");
}

pub fn validateApiKeyEnv(raw: []const u8) !void {
    if (raw.len == 0 or raw.len > max_api_key_env_bytes) return error.InvalidCustomProviderApiKeyEnv;
    for (raw, 0..) |byte, index| {
        const valid_start = index == 0 and (std.ascii.isAlphabetic(byte) or byte == '_');
        const valid_rest = std.ascii.isAlphanumeric(byte) or byte == '_';
        if (!(valid_start or (index > 0 and valid_rest))) return error.InvalidCustomProviderApiKeyEnv;
    }
}

/// Reads the env var named by the entry. The env NAME is safe to log; the
/// value never is.
pub fn readApiKey(entry: *const Entry) ?[]const u8 {
    const value = io_mod.getenv(entry.api_key_env) orelse return null;
    if (value.len == 0) return null;
    return value;
}

pub const StoredKeyError = error{
    OutOfMemory,
    StoredKeyUnreadable,
    StoredKeyInsecure,
    StoredKeyWriteFailed,
};

/// Reads the key saved for this entry by the interactive login flow, or null
/// when none was saved. The caller must zero and free a returned secret with
/// the allocator passed here. Read failures stay distinct from absence so a
/// locked or unreadable store never silently downgrades to the env var.
pub fn readStoredApiKey(alloc: Allocator, entry: *const Entry) StoredKeyError!?[]u8 {
    const home = io_mod.getenv("HOME") orelse {
        debug_trace.logf("custom_keys", "load failed step=home err=HomeNotSet", .{});
        return error.StoredKeyUnreadable;
    };
    var home_dir = std.Io.Dir.openDirAbsolute(io_mod.getIo(), home, .{ .iterate = true }) catch |err| {
        debug_trace.logf("custom_keys", "load failed step=open_home err={s}", .{@errorName(err)});
        return error.StoredKeyUnreadable;
    };
    defer home_dir.close(io_mod.getIo());

    var fx_dir = home_dir.openDir(io_mod.getIo(), profile_paths.root_dir_name, .{
        .iterate = true,
        .follow_symlinks = false,
    }) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => {
            debug_trace.logf("custom_keys", "load failed step=open_profile err={s}", .{@errorName(err)});
            return error.StoredKeyUnreadable;
        },
    };
    defer fx_dir.close(io_mod.getIo());

    var keys_dir = fx_dir.openDir(io_mod.getIo(), profile_paths.custom_keys_dir_name, .{
        .iterate = true,
        .follow_symlinks = false,
    }) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => {
            debug_trace.logf("custom_keys", "load failed step=open_dir err={s}", .{@errorName(err)});
            return error.StoredKeyUnreadable;
        },
    };
    defer keys_dir.close(io_mod.getIo());

    var file = keys_dir.openFile(io_mod.getIo(), entry.name, .{
        .mode = .read_only,
        .allow_directory = false,
        .follow_symlinks = false,
        .resolve_beneath = true,
    }) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => {
            debug_trace.logf("custom_keys", "load failed step=open_file err={s}", .{@errorName(err)});
            return error.StoredKeyUnreadable;
        },
    };
    defer file.close(io_mod.getIo());

    const stat = file.stat(io_mod.getIo()) catch {
        return error.StoredKeyUnreadable;
    };
    if (stat.kind != .file or stat.permissions.toMode() & 0o077 != 0) {
        debug_trace.logf("custom_keys", "load failed step=permissions err=StoredKeyInsecure", .{});
        return error.StoredKeyInsecure;
    }

    const bytes = io_mod.readFileToEnd(alloc, &file, max_stored_key_bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.StoredKeyUnreadable,
    };
    var borrowed = false;
    defer if (!borrowed) secret.zeroAndFree(alloc, bytes);

    const trimmed = std.mem.trim(u8, bytes, "\r\n");
    if (trimmed.len == 0) return null;
    if (trimmed.len == bytes.len) {
        borrowed = true;
        return bytes;
    }
    return try alloc.dupe(u8, trimmed);
}

/// Saves the key typed in the login flow for this entry at mode 0600, using
/// the same verified durable replace as the gateway stored key.
pub fn writeStoredApiKey(alloc: Allocator, entry: *const Entry, value: []const u8) StoredKeyError!void {
    if (value.len == 0) return error.StoredKeyWriteFailed;
    const home = io_mod.getenv("HOME") orelse return error.StoredKeyWriteFailed;
    var home_dir = io_mod.VerifiedDir{
        .dir = std.Io.Dir.openDirAbsolute(io_mod.getIo(), home, .{ .iterate = true }) catch
            return error.StoredKeyWriteFailed,
    };
    defer home_dir.close();

    var fx_dir = io_mod.openOrCreateVerifiedPrivateDir(&home_dir, profile_paths.root_dir_name) catch
        return error.StoredKeyWriteFailed;
    defer fx_dir.close();

    var keys_dir = io_mod.openOrCreateVerifiedPrivateDir(&fx_dir, profile_paths.custom_keys_dir_name) catch
        return error.StoredKeyWriteFailed;
    defer keys_dir.close();

    io_mod.durableReplaceVerified(alloc, &keys_dir, entry.name, value) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.StoredKeyWriteFailed,
    };
}

/// Resolution order for an active custom entry: the key saved through the
/// login flow wins over the env var named by `apiKeyEnv`. Returns an owned
/// token the caller must zero and free, or null when no source has one.
pub fn resolveApiKey(alloc: Allocator, entry: *const Entry) StoredKeyError!?[]u8 {
    if (try readStoredApiKey(alloc, entry)) |stored| return stored;
    const from_env = readApiKey(entry) orelse return null;
    return try alloc.dupe(u8, from_env);
}

/// Allocation-free structural check used by the settings store's write
/// validator. Mirrors `parseEntries` without owning anything.
pub fn validateEntriesShaped(value: std.json.Value) !void {
    if (value != .object) return error.InvalidCustomProvidersType;
    if (value.object.count() > max_entries) return error.TooManyCustomProviders;
    var iterator = value.object.iterator();
    while (iterator.next()) |item| {
        try validateName(item.key_ptr.*);
        const spec = item.value_ptr.*;
        if (spec != .object) return error.InvalidCustomProviderEntry;
        const base_url_value = spec.object.get("baseUrl") orelse return error.CustomProviderBaseUrlMissing;
        if (base_url_value != .string) return error.InvalidCustomProviderBaseUrl;
        try validateBaseUrl(base_url_value.string);
        const api_key_env_value = spec.object.get("apiKeyEnv") orelse return error.CustomProviderApiKeyEnvMissing;
        if (api_key_env_value != .string) return error.InvalidCustomProviderApiKeyEnv;
        try validateApiKeyEnv(api_key_env_value.string);
        const wire_value = spec.object.get("wire") orelse return error.CustomProviderWireMissing;
        if (wire_value != .string) return error.InvalidCustomProviderWire;
        if (WireFormat.parse(wire_value.string) == null) return error.UnknownCustomProviderWire;
    }
}

test "entry parsing accepts a valid map and fills defaults-free entries" {
    const json_text =
        \\{"myproxy":{"baseUrl":"https://api.example.com/v1","apiKeyEnv":"MY_KEY","wire":"openai-chat-completions"},
        \\ "loop":{"baseUrl":"http://127.0.0.1:8080/v1","apiKeyEnv":"LOOP_KEY","wire":"OPENAI-CHAT-COMPLETIONS","extra":true}}
    ;
    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, json_text, .{});
    defer parsed.deinit();
    var entries = try parseEntries(std.testing.allocator, parsed.value);
    defer deinitEntries(std.testing.allocator, &entries);

    try std.testing.expectEqual(@as(usize, 2), entries.items.len);
    const found = find(entries.items, "myproxy") orelse return error.TestExpectedEntry;
    try std.testing.expectEqualStrings("https://api.example.com/v1", found.base_url);
    try std.testing.expectEqualStrings("MY_KEY", found.api_key_env);
    try std.testing.expectEqual(WireFormat.openai_chat_completions, found.wire);
    try std.testing.expect(find(entries.items, "missing") == null);
}

test "entry parsing rejects invalid shapes" {
    const cases = [_]struct { json: []const u8, expected: anyerror }{
        .{ .json = "[]", .expected = error.InvalidCustomProvidersType },
        .{ .json = "{\"a\":1}", .expected = error.InvalidCustomProviderEntry },
        .{ .json = "{\"a\":{\"apiKeyEnv\":\"K\",\"wire\":\"openai-chat-completions\"}}", .expected = error.CustomProviderBaseUrlMissing },
        .{ .json = "{\"a\":{\"baseUrl\":\"ftp://x\",\"apiKeyEnv\":\"K\",\"wire\":\"openai-chat-completions\"}}", .expected = error.InvalidCustomProviderBaseUrl },
        .{ .json = "{\"a\":{\"baseUrl\":\"http://api.example.com\",\"apiKeyEnv\":\"K\",\"wire\":\"openai-chat-completions\"}}", .expected = error.InsecureCustomProviderBaseUrl },
        .{ .json = "{\"a\":{\"baseUrl\":\"https://x.test\",\"wire\":\"openai-chat-completions\"}}", .expected = error.CustomProviderApiKeyEnvMissing },
        .{ .json = "{\"a\":{\"baseUrl\":\"https://x.test\",\"apiKeyEnv\":\"9BAD\",\"wire\":\"openai-chat-completions\"}}", .expected = error.InvalidCustomProviderApiKeyEnv },
        .{ .json = "{\"a\":{\"baseUrl\":\"https://x.test\",\"apiKeyEnv\":\"K\"}}", .expected = error.CustomProviderWireMissing },
        .{ .json = "{\"a\":{\"baseUrl\":\"https://x.test\",\"apiKeyEnv\":\"K\",\"wire\":\"responses\"}}", .expected = error.UnknownCustomProviderWire },
        .{ .json = "{\"gateway\":{\"baseUrl\":\"https://x.test\",\"apiKeyEnv\":\"K\",\"wire\":\"openai-chat-completions\"}}", .expected = error.CustomProviderNameShadowsBuiltin },
        .{ .json = "{\"bad name\":{\"baseUrl\":\"https://x.test\",\"apiKeyEnv\":\"K\",\"wire\":\"openai-chat-completions\"}}", .expected = error.InvalidCustomProviderName },
    };
    for (cases) |case| {
        var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, case.json, .{});
        defer parsed.deinit();
        try std.testing.expectError(
            case.expected,
            parseEntriesGuarded(std.testing.allocator, parsed.value),
        );
    }
}

fn parseEntriesGuarded(alloc: Allocator, value: std.json.Value) !Entries {
    var entries = parseEntries(alloc, value) catch |err| return err;
    errdefer deinitEntries(alloc, &entries);
    return entries;
}

const EnvEntry = struct { key: []const u8, value: []const u8 };

var stable_test_environ: ?*std.process.Environ.Map = null;

fn stableEmptyTestEnviron() !*const std.process.Environ.Map {
    if (stable_test_environ) |map| return map;

    // The map outlives individual tests, so it avoids the leak-detected
    // testing allocator.
    const alloc = std.heap.page_allocator;
    const map = try alloc.create(std.process.Environ.Map);
    map.* = std.process.Environ.Map.init(alloc);
    stable_test_environ = map;
    return map;
}

const TestEnv = struct {
    alloc: Allocator,
    map: std.process.Environ.Map,

    fn install(alloc: Allocator, entries: []const EnvEntry) !*TestEnv {
        _ = try stableEmptyTestEnviron();

        const self = try alloc.create(TestEnv);
        errdefer alloc.destroy(self);

        self.* = .{
            .alloc = alloc,
            .map = std.process.Environ.Map.init(alloc),
        };
        errdefer self.map.deinit();

        for (entries) |entry| {
            try self.map.put(entry.key, entry.value);
        }

        io_mod.setEnvironMap(&self.map);
        return self;
    }

    fn deinit(self: *TestEnv) void {
        if (stable_test_environ) |map| {
            io_mod.setEnvironMap(map);
        }
        self.map.deinit();
        const alloc = self.alloc;
        alloc.destroy(self);
    }
};

test "loopback http and remote https base urls are admitted" {
    try validateBaseUrl("http://127.0.0.1:43123/v1");
    try validateBaseUrl("http://localhost:8080");
    try validateBaseUrl("http://[::1]:9000/v1");
    try validateBaseUrl("https://opencode.ai/zen/go/v1");
    try std.testing.expectError(error.InsecureCustomProviderBaseUrl, validateBaseUrl("http://[fe80::1]/v1"));
    try std.testing.expectError(error.InvalidCustomProviderBaseUrl, validateBaseUrl("not a url"));
}

test "stored key round-trips at mode 0600 and resolution prefers it over env" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const home = try io_mod.dirRealpathAlloc(std.testing.allocator, tmp.dir, ".");
    defer std.testing.allocator.free(home);
    var env = try TestEnv.install(std.testing.allocator, &.{
        .{ .key = "HOME", .value = home },
        .{ .key = "CP_TEST_KEY", .value = "from-env" },
    });
    defer env.deinit();

    const entry = Entry{
        .name = try std.testing.allocator.dupe(u8, "roundtrip"),
        .base_url = try std.testing.allocator.dupe(u8, "http://127.0.0.1:9/v1"),
        .api_key_env = try std.testing.allocator.dupe(u8, "CP_TEST_KEY"),
        .wire = .openai_chat_completions,
    };
    defer {
        var mutable = entry;
        mutable.deinit(std.testing.allocator);
    }

    // No stored key yet: resolution falls through to the env var.
    {
        const resolved = (try resolveApiKey(std.testing.allocator, &entry)) orelse
            return error.TestUnexpectedMissingApiKey;
        defer secret.zeroAndFree(std.testing.allocator, resolved);
        try std.testing.expectEqualStrings("from-env", resolved);
    }

    try writeStoredApiKey(std.testing.allocator, &entry, "from-store\n");

    const stat = try tmp.dir.statFile(std.testing.io, ".fx/custom-keys/roundtrip", .{});
    try std.testing.expect(stat.permissions.toMode() & 0o777 == 0o600);

    // Stored key wins over the env var once saved.
    const resolved = (try resolveApiKey(std.testing.allocator, &entry)) orelse
        return error.TestUnexpectedMissingApiKey;
    defer secret.zeroAndFree(std.testing.allocator, resolved);
    try std.testing.expectEqualStrings("from-store", resolved);
}

test "stored key refusal stays distinguishable from absence" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const home = try io_mod.dirRealpathAlloc(std.testing.allocator, tmp.dir, ".");
    defer std.testing.allocator.free(home);
    var env = try TestEnv.install(std.testing.allocator, &.{.{ .key = "HOME", .value = home }});
    defer env.deinit();

    const entry = Entry{
        .name = try std.testing.allocator.dupe(u8, "perms"),
        .base_url = try std.testing.allocator.dupe(u8, "https://x.test"),
        .api_key_env = try std.testing.allocator.dupe(u8, "CP_UNUSED"),
        .wire = .openai_chat_completions,
    };
    defer {
        var mutable = entry;
        mutable.deinit(std.testing.allocator);
    }
    try writeStoredApiKey(std.testing.allocator, &entry, "secret");
    for ([_]std.posix.mode_t{ 0o640, 0o644 }) |mode| {
        var file = try tmp.dir.openFile(std.testing.io, ".fx/custom-keys/perms", .{ .mode = .read_write });
        try file.setPermissions(std.testing.io, std.Io.File.Permissions.fromMode(mode));
        file.close(std.testing.io);
        try std.testing.expectError(
            error.StoredKeyInsecure,
            readStoredApiKey(std.testing.allocator, &entry),
        );
    }
}
