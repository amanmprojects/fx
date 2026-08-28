const std = @import("std");
const model_catalog = @import("../core/gateway/model_catalog.zig");
const gateway_provider = @import("../core/gateway/gateway_provider.zig");
const io_mod = @import("../core/shared/io.zig");

const Allocator = std.mem.Allocator;
const max_models_response_bytes: usize = 4 * 1024 * 1024;
const max_model_entries: usize = 512;
const max_model_id_bytes: usize = 1024;

/// Best-effort `GET {base_url}/models`. Any transport or parse failure yields
/// an empty catalog so manual model ids remain usable; only allocation errors
/// propagate.
pub fn fetchModelEntries(
    alloc: Allocator,
    base_url: []const u8,
    bearer_credential: ?[]const u8,
    cancel_flag: ?*std.atomic.Value(bool),
) Allocator.Error!std.ArrayList(model_catalog.ModelCatalogEntry) {
    if (cancel_flag) |flag| if (flag.load(.seq_cst)) return .empty;
    const body = fetchModelsBody(alloc, base_url, bearer_credential) catch return .empty;
    defer alloc.free(body);
    return parseModelEntries(alloc, body);
}

fn fetchModelsBody(
    alloc: Allocator,
    base_url: []const u8,
    bearer_credential: ?[]const u8,
) ![]u8 {
    const trimmed = std.mem.trimEnd(u8, base_url, "/");
    const url = try std.fmt.allocPrint(alloc, "{s}/models", .{trimmed});
    defer alloc.free(url);

    var authorization: ?[]u8 = null;
    defer if (authorization) |value| alloc.free(value);
    if (bearer_credential) |credential| {
        authorization = try std.fmt.allocPrint(alloc, "Bearer {s}", .{credential});
    }

    var client: std.http.Client = .{ .allocator = alloc, .io = io_mod.getIo() };
    defer client.deinit();

    const response_buffer = try alloc.alloc(u8, max_models_response_bytes + 1);
    defer alloc.free(response_buffer);
    var response_writer = std.Io.Writer.fixed(response_buffer);

    const result = client.fetch(.{
        .location = .{ .url = url },
        .method = .GET,
        .headers = .{
            .authorization = if (authorization) |value|
                .{ .override = value }
            else
                .default,
            .user_agent = .{ .override = "fx" },
            .accept_encoding = .omit,
        },
        .redirect_behavior = .unhandled,
        .response_writer = &response_writer,
    }) catch |err| return err;
    if (result.status != .ok) return error.ModelsRequestFailed;
    const body = response_writer.buffered();
    if (body.len > max_models_response_bytes) return error.ModelsResponseTooLarge;
    return try alloc.dupe(u8, body);
}

fn parseModelEntries(
    alloc: Allocator,
    json_text: []const u8,
) Allocator.Error!std.ArrayList(model_catalog.ModelCatalogEntry) {
    var entries: std.ArrayList(model_catalog.ModelCatalogEntry) = .empty;
    errdefer {
        for (entries.items) |*entry| {
            alloc.free(@constCast(entry.id));
            alloc.free(@constCast(entry.model_type));
        }
        entries.deinit(alloc);
    }
    var parsed = std.json.parseFromSlice(std.json.Value, alloc, json_text, .{}) catch
        return .empty;
    defer parsed.deinit();
    if (parsed.value != .object) return .empty;
    const data = parsed.value.object.get("data") orelse return .empty;
    if (data != .array) return .empty;

    for (data.array.items) |item| {
        if (entries.items.len >= max_model_entries) break;
        if (item != .object) continue;
        const id_value = item.object.get("id") orelse continue;
        if (id_value != .string) continue;
        const id = id_value.string;
        if (id.len == 0 or id.len > max_model_id_bytes) continue;
        const owned_id = try alloc.dupe(u8, id);
        errdefer alloc.free(owned_id);
        const owned_type = try alloc.dupe(u8, "language");
        errdefer alloc.free(owned_type);
        try entries.append(alloc, .{
            .id = owned_id,
            .model_type = owned_type,
        });
    }
    return entries;
}

/// Process-wide endpoint for the active custom entry. Installed at startup and
/// on provider switches; fixed buffers keep the provider handles allocation-free.
pub const CatalogContext = struct {
    base_url_buf: [max_base_url_bytes]u8 = undefined,
    base_url_len: usize = 0,
    api_key_env_buf: [max_api_key_env_name_bytes]u8 = undefined,
    api_key_env_len: usize = 0,
    /// Key saved through the login flow for the active entry; consulted
    /// before the env var so a stored-only setup can still list models.
    api_key_buf: [max_installed_api_key_bytes]u8 = undefined,
    api_key_len: usize = 0,

    fn baseUrl(self: *const CatalogContext) []const u8 {
        return self.base_url_buf[0..self.base_url_len];
    }

    fn apiKeyEnv(self: *const CatalogContext) []const u8 {
        return self.api_key_env_buf[0..self.api_key_env_len];
    }

    fn apiKey(self: *const CatalogContext) ?[]const u8 {
        if (self.api_key_len > 0) return self.api_key_buf[0..self.api_key_len];
        return null;
    }
};

const max_base_url_bytes = 2048;
const max_api_key_env_name_bytes = 128;
const max_installed_api_key_bytes = 512;

var installed_catalog_context = CatalogContext{};

pub fn installCatalogContext(
    base_url: []const u8,
    api_key_env: []const u8,
    api_key: ?[]const u8,
) void {
    const key_len = if (api_key) |value| value.len else 0;
    if (base_url.len > max_base_url_bytes or api_key_env.len > max_api_key_env_name_bytes or
        key_len > max_installed_api_key_bytes) return;
    @memcpy(installed_catalog_context.base_url_buf[0..base_url.len], base_url);
    installed_catalog_context.base_url_len = base_url.len;
    @memcpy(installed_catalog_context.api_key_env_buf[0..api_key_env.len], api_key_env);
    installed_catalog_context.api_key_env_len = api_key_env.len;
    installed_catalog_context.api_key_len = key_len;
    if (key_len > 0) {
        @memset(&installed_catalog_context.api_key_buf, 0);
        @memcpy(installed_catalog_context.api_key_buf[0..key_len], api_key.?);
    }
}

pub fn clearCatalogContext() void {
    installed_catalog_context = .{};
}

fn catalogFetch(
    _: ?*anyopaque,
    alloc: Allocator,
    input: model_catalog.FetchInput,
) Allocator.Error!model_catalog.ProviderResult {
    if (input.cancel_flag) |flag| {
        if (flag.load(.seq_cst)) return .{ .failure = .{ .category = .cancellation } };
    }
    if (installed_catalog_context.base_url_len == 0) {
        return .{ .failure = .{ .category = .transport } };
    }
    // The saved login key wins over the env var, matching request-time
    // resolution in custom_providers.resolveApiKey.
    const credential = installed_catalog_context.apiKey() orelse
        io_mod.getenv(installed_catalog_context.apiKeyEnv());
    var entries = fetchModelEntries(
        alloc,
        installed_catalog_context.baseUrl(),
        if (credential) |value| value else null,
        input.cancel_flag,
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
    };
    errdefer {
        for (entries.items) |*entry| {
            alloc.free(@constCast(entry.id));
            alloc.free(@constCast(entry.model_type));
        }
        entries.deinit(alloc);
    }
    return .{ .catalog = entries };
}

/// Endpoint-aware catalog handle for custom providers; reads whichever entry
/// was installed most recently.
pub const model_catalog_provider = model_catalog.Provider{
    .context = null,
    .fetch_fn = catalogFetch,
};

pub const cli_model_catalog_provider = gateway_provider.CliModelCatalogProvider{
    .fetch_fn = fetchCliModelCatalog,
};

fn fetchCliModelCatalog(
    _: ?*anyopaque,
    alloc: Allocator,
    input: gateway_provider.CliModelCatalogInput,
) gateway_provider.CliModelCatalogResult {
    return switch (model_catalog.fetchWithPublicFallback(model_catalog_provider, alloc, .{
        .access = input.access,
        .endpoint = input.endpoint,
        .cancel_flag = input.cancel_flag,
        .view = .full,
    })) {
        .loaded => |loaded| blk: {
            var catalog = loaded.catalog;
            defer model_catalog.freeModelCatalog(alloc, &catalog);
            const ids = model_catalog.projectModelIds(alloc, catalog.items) catch return .{ .failure = .{
                .access = loaded.provenance.access,
                .anonymous_fallback_used = false,
                .failure = .{ .category = .resource_exhausted },
            } };
            break :blk .{ .loaded = .{
                .ids = ids,
                .provenance = loaded.provenance,
            } };
        },
        .failed => |failure| .{ .failure = failure },
    };
}

test "models parser accepts OpenAI-style listing and skips malformed entries" {
    const json_text =
        \\{"object":"list","data":[
        \\  {"id":"ox-alpha-free","object":"model","owned_by":"zen"},
        \\  {"object":"model"},
        \\  {"id":"","object":"model"},
        \\  {"id":"gpt-5.4","object":"model"}
        \\]}
    ;
    var entries = try parseModelEntries(std.testing.allocator, json_text);
    defer {
        for (entries.items) |*entry| {
            std.testing.allocator.free(@constCast(entry.id));
            std.testing.allocator.free(@constCast(entry.model_type));
        }
        entries.deinit(std.testing.allocator);
    }

    try std.testing.expectEqual(@as(usize, 2), entries.items.len);
    try std.testing.expectEqualStrings("ox-alpha-free", entries.items[0].id);
    try std.testing.expectEqualStrings("language", entries.items[0].model_type);
    try std.testing.expectEqualStrings("gpt-5.4", entries.items[1].id);
}

test "models parser returns empty catalog for junk payloads" {
    for ([_][]const u8{ "", "not json", "[]", "{\"data\":42}" }) |json_text| {
        var entries = try parseModelEntries(std.testing.allocator, json_text);
        defer entries.deinit(std.testing.allocator);
        try std.testing.expectEqual(@as(usize, 0), entries.items.len);
    }
}
