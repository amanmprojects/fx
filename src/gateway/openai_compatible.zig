const std = @import("std");
const secret = @import("../core/auth/secret.zig");
const stream_provider = @import("../core/agent/stream_provider.zig");
const io_mod = @import("../core/shared/io.zig");
const types = @import("../core/shared/types.zig");
const gateway_client = @import("client.zig");

const Allocator = std.mem.Allocator;
const max_error_body_bytes: usize = 1024 * 1024;
const max_sse_line_bytes: usize = 32 * 1024 * 1024;
const max_sse_aggregate_bytes: usize = 64 * 1024 * 1024;
const max_sse_events: usize = 100_000;
const max_tool_calls: usize = 128;
const max_tool_identity_bytes: usize = 1024;
const max_tool_arguments_bytes: usize = 4 * 1024 * 1024;
const transfer_buffer_bytes: usize = 256 * 1024;
const connect_timeout_ms: i64 = 30_000;
/// Loopback-only endpoint override for deterministic E2E runs.
pub const e2e_endpoint_env = "FX_E2E_OPENAI_COMPATIBLE_CHAT_URL";

pub const Limits = struct {
    aggregate_bytes: usize = max_sse_aggregate_bytes,
    events: usize = max_sse_events,
    tool_calls: usize = max_tool_calls,
    tool_identity_bytes: usize = max_tool_identity_bytes,
    tool_arguments_bytes: usize = max_tool_arguments_bytes,
};

pub const agent_stream_provider = stream_provider.Provider{
    .build_fn = buildRequest,
    .stream_fn = streamCompletion,
};

fn validateModel(model: []const u8) !void {
    if (model.len == 0 or model.len > 1024) return error.InvalidOpenAICompatibleModel;
    for (model) |byte| {
        if (byte <= 0x20 or byte == 0x7f) return error.InvalidOpenAICompatibleModel;
    }
}

fn validateReplayMessage(message: types.ChatMessage, limits: Limits) !void {
    if (message.provider_state_json) |state_json| {
        if (state_json.len > 0) return error.OpenAICompatibleProviderStateUnsupported;
    }
    if (message.tool_calls.len > limits.tool_calls) return error.OpenAICompatibleToolCallLimitExceeded;
    for (message.tool_calls) |call| {
        if (call.id.len == 0 or call.id.len > limits.tool_identity_bytes or
            call.name.len == 0 or call.name.len > limits.tool_identity_bytes)
        {
            return error.OpenAICompatibleToolCallLimitExceeded;
        }
        if (call.arguments_json.len > limits.tool_arguments_bytes) {
            return error.OpenAICompatibleToolArgumentsTooLarge;
        }
    }
}

pub fn buildRequest(
    _: ?*anyopaque,
    alloc: Allocator,
    request: stream_provider.BuildRequest,
) ![]u8 {
    try validateModel(request.model);
    if (request.budget) |budget| {
        if (budget.cancel_flag) |flag| if (flag.load(.seq_cst)) return error.Cancelled;
    }
    // Structured output and image input ride gateway-specific contracts today;
    // custom endpoints get an explicit refusal instead of a guessed payload.
    if (request.response_format != null or request.verified_images != null) {
        return error.OpenAICompatibleUnsupportedFeature;
    }

    var out: std.Io.Writer.Allocating = .init(alloc);
    errdefer out.deinit();
    const writer = &out.writer;

    try writer.writeAll("{\"model\":");
    try std.json.Stringify.value(request.model, .{}, writer);
    try writer.writeAll(",\"stream\":true,\"stream_options\":{\"include_usage\":true},\"messages\":[");

    var first_message = true;
    for (request.messages) |message| {
        try writeComma(writer, &first_message);
        switch (message.role) {
            .system => {
                try writer.writeAll("{\"role\":\"system\",\"content\":");
                try std.json.Stringify.value(message.content orelse "", .{}, writer);
                try writer.writeByte('}');
            },
            .user => {
                try writer.writeAll("{\"role\":\"user\",\"content\":");
                try std.json.Stringify.value(message.content orelse "", .{}, writer);
                try writer.writeByte('}');
            },
            .assistant => {
                try validateReplayMessage(message, .{});
                try writer.writeAll("{\"role\":\"assistant\"");
                if (message.content) |content| if (content.len > 0) {
                    try writer.writeAll(",\"content\":");
                    try std.json.Stringify.value(content, .{}, writer);
                };
                if (message.tool_calls.len > 0) {
                    try writer.writeAll(",\"tool_calls\":[");
                    var first_call = true;
                    for (message.tool_calls) |call| {
                        try writeComma(writer, &first_call);
                        try writer.writeAll("{\"id\":");
                        try std.json.Stringify.value(call.id, .{}, writer);
                        try writer.writeAll(",\"type\":\"function\",\"function\":{\"name\":");
                        try std.json.Stringify.value(call.name, .{}, writer);
                        try writer.writeAll(",\"arguments\":");
                        try std.json.Stringify.value(call.arguments_json, .{}, writer);
                        try writer.writeAll("}}");
                    }
                    try writer.writeByte(']');
                }
                try writer.writeByte('}');
            },
            .tool => {
                try writer.writeAll("{\"role\":\"tool\",\"tool_call_id\":");
                try std.json.Stringify.value(message.tool_call_id orelse "", .{}, writer);
                try writer.writeAll(",\"content\":");
                try std.json.Stringify.value(message.content orelse "", .{}, writer);
                try writer.writeByte('}');
            },
        }
    }
    try writer.writeByte(']');

    try writeTools(writer, alloc, request.serialized_tools, request.selected_dynamic_tool_schemas);

    try writer.writeAll(",\"tool_choice\":");
    try std.json.Stringify.value(request.tool_choice.label(), .{}, writer);

    if (request.max_output_tokens) |limit| {
        try writer.print(",\"max_completion_tokens\":{d}", .{limit});
    }
    if (request.provider_options.reasoning) |effort| {
        try writer.writeAll(",\"reasoning_effort\":");
        try std.json.Stringify.value(effort.label(), .{}, writer);
    }

    try writer.writeByte('}');
    return out.toOwnedSlice();
}

/// Remaps AI SDK-style schemas `{type,name,description,inputSchema}` into the
/// chat-completions nesting `{type:"function",function:{name,description,parameters}}`.
fn writeTools(
    writer: *std.Io.Writer,
    alloc: Allocator,
    serialized_tools: []const u8,
    selected_dynamic_schemas: []const []const u8,
) !void {
    var tools_out: std.Io.Writer.Allocating = .init(alloc);
    defer tools_out.deinit();
    try tools_out.writer.writeByte('[');
    var count: usize = 0;

    var parsed = std.json.parseFromSlice(std.json.Value, alloc, serialized_tools, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidToolSchema,
    };
    defer parsed.deinit();
    if (parsed.value != .array) return error.InvalidToolSchema;
    for (parsed.value.array.items) |tool| {
        if (try writeFunctionTool(&tools_out.writer, tool, count != 0)) count += 1;
    }
    for (selected_dynamic_schemas) |schema_json| {
        var selected = std.json.parseFromSlice(std.json.Value, alloc, schema_json, .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidToolSchema,
        };
        defer selected.deinit();
        if (try writeFunctionTool(&tools_out.writer, selected.value, count != 0)) count += 1;
    }

    if (count > 0) {
        try tools_out.writer.writeByte(']');
        try writer.print(",\"tools\":{s}", .{tools_out.written()});
    }
}

fn writeFunctionTool(writer: *std.Io.Writer, value: std.json.Value, comma: bool) !bool {
    if (value != .object) return false;
    const kind = value.object.get("type") orelse return false;
    if (kind != .string or !std.mem.eql(u8, kind.string, "function")) return false;
    const name = value.object.get("name") orelse return false;
    if (name != .string or name.string.len == 0) return false;
    const parameters = value.object.get("inputSchema") orelse value.object.get("parameters") orelse return false;
    if (parameters != .object) return false;
    if (comma) try writer.writeByte(',');
    try writer.writeAll("{\"type\":\"function\",\"function\":{\"name\":");
    try std.json.Stringify.value(name.string, .{}, writer);
    if (value.object.get("description")) |description| if (description == .string) {
        try writer.writeAll(",\"description\":");
        try std.json.Stringify.value(description.string, .{}, writer);
    };
    try writer.writeAll(",\"parameters\":");
    try std.json.Stringify.value(parameters, .{}, writer);
    try writer.writeAll("}}");
    return true;
}

fn writeComma(writer: *std.Io.Writer, first: *bool) !void {
    if (!first.*) try writer.writeByte(',');
    first.* = false;
}

fn streamCompletion(
    _: ?*anyopaque,
    alloc: Allocator,
    request: stream_provider.Request,
) !stream_provider.Result {
    return streamCompletionCore(alloc, request) catch |err| {
        if (request.cancel_flag.load(.seq_cst)) return error.Cancelled;
        request.attempt_evidence.network_failure = gateway_client.networkFailureEvidence(err, request.delivery.load());
        return err;
    };
}

const OpenedRequest = struct {
    request: ?std.http.Client.Request,

    pub fn deinit(self: *OpenedRequest, _: Allocator) void {
        if (self.request) |*request| request.deinit();
        self.request = null;
    }

    pub fn take(self: *OpenedRequest) std.http.Client.Request {
        const request = self.request.?;
        self.request = null;
        return request;
    }
};

const OpenRequestOperation = struct {
    client: *std.http.Client,
    uri: std.Uri,
    auth_header: []const u8,

    pub fn run(self: *@This()) !OpenedRequest {
        return .{ .request = try self.client.request(.POST, self.uri, .{
            .headers = .{
                .content_type = .{ .override = "application/json" },
                .authorization = .{ .override = self.auth_header },
                .accept_encoding = .omit,
                .user_agent = .{ .override = gateway_client.user_agent },
            },
            .extra_headers = &.{
                .{ .name = "accept", .value = "text/event-stream" },
            },
            .keep_alive = false,
            .redirect_behavior = .unhandled,
        }) };
    }
};

fn streamCompletionCore(alloc: Allocator, request: stream_provider.Request) !stream_provider.Result {
    if (request.cancel_flag.load(.seq_cst)) return error.Cancelled;
    if (request.credential_source != .custom_api_key) {
        return error.CustomApiKeyCredentialRequired;
    }
    if (request.api_key.len == 0) return error.CustomApiKeyMissing;
    try validateModel(request.model);
    if (request.chat_url.len == 0) return error.InvalidOpenAICompatibleEndpoint;
    const request_endpoint = if (io_mod.getenv(e2e_endpoint_env)) |override| endpoint: {
        if (!gateway_client.isLoopbackHttpUrl(override)) return error.InvalidE2EOpenAICompatibleEndpoint;
        break :endpoint override;
    } else request.chat_url;
    const uri = try std.Uri.parse(request_endpoint);

    const auth_header = try std.fmt.allocPrint(alloc, "Bearer {s}", .{request.api_key});
    defer secret.zeroAndFree(alloc, auth_header);

    var client: std.http.Client = .{ .allocator = alloc, .io = io_mod.getIo() };
    defer client.deinit();
    var open_operation = OpenRequestOperation{
        .client = &client,
        .uri = uri,
        .auth_header = auth_header,
    };
    const connect_deadline = std.Io.Clock.Timestamp.fromNow(io_mod.getIo(), .{
        .clock = .awake,
        .raw = .fromMilliseconds(connect_timeout_ms),
    });
    var opened = try gateway_client.runBoundedHttpOperation(
        OpenedRequest,
        alloc,
        request.cancel_flag,
        connect_deadline,
        &open_operation,
    );
    var http_request = opened.take();
    defer http_request.deinit();
    var cancel_watch_done = std.atomic.Value(bool).init(false);
    const cancel_watcher = if (http_request.connection) |connection|
        try gateway_client.spawnHttpCancelWatcher(
            &cancel_watch_done,
            request.cancel_flag,
            connection.stream_writer.stream,
        )
    else
        null;
    defer {
        cancel_watch_done.store(true, .seq_cst);
        if (cancel_watcher) |thread| thread.join();
    }
    if (request.cancel_flag.load(.seq_cst)) return error.Cancelled;

    http_request.transfer_encoding = .{ .content_length = request.payload.len };
    var send_buffer: [8192]u8 = undefined;
    request.delivery.markPossiblySent();
    var body_writer = try http_request.sendBodyUnflushed(&send_buffer);
    try body_writer.writer.writeAll(request.payload);
    try body_writer.end();
    if (http_request.connection) |connection| try connection.flush();
    if (request.cancel_flag.load(.seq_cst)) return error.Cancelled;

    var response = try http_request.receiveHead(&.{});
    if (response.head.status != .ok) {
        var transfer: [16 * 1024]u8 = undefined;
        const reader = response.reader(&transfer);
        const body = reader.allocRemaining(alloc, .limited(max_error_body_bytes)) catch |err| switch (err) {
            error.StreamTooLong => try alloc.dupe(u8, "OpenAI-compatible error response exceeded the local limit"),
            else => return err,
        };
        return .{
            .status = response.head.status,
            .err_body = body,
            .ownership = .owned,
        };
    }

    var transfer_buffer: [transfer_buffer_bytes]u8 = undefined;
    const reader = response.reader(&transfer_buffer);
    const completion = try consumeSse(
        alloc,
        reader,
        request.callback_ctx,
        request.on_content_chunk,
        request.on_tool_start,
        request.on_reasoning_chunk,
        request.on_tool_input_chunk,
        request.cancel_flag,
        request.content_capture_limit,
        .{},
    );
    return .{
        .status = .ok,
        .completion = completion,
        .generation_origin = "",
        .reconcile_generation_usage = false,
        .ownership = .owned,
    };
}

const ToolAccumulator = struct {
    index: i64,
    id: std.ArrayList(u8) = .empty,
    name: std.ArrayList(u8) = .empty,
    arguments: std.ArrayList(u8) = .empty,
    announced: bool = false,

    fn deinit(self: *ToolAccumulator, alloc: Allocator) void {
        self.id.deinit(alloc);
        self.name.deinit(alloc);
        self.arguments.deinit(alloc);
        self.* = undefined;
    }
};

const SseReader = struct {
    pending_line: std.ArrayList(u8) = .empty,
    done_sentinel_seen: bool = false,

    fn deinit(self: *SseReader, alloc: Allocator) void {
        self.pending_line.deinit(alloc);
    }

    fn release(self: *SseReader) void {
        self.pending_line.clearRetainingCapacity();
    }

    /// Returns one `data:` payload per call, null at end of stream. Sets
    /// `done_sentinel_seen` when the null came from a `[DONE]` sentinel.
    fn next(self: *SseReader, alloc: Allocator, reader: anytype) !?[]const u8 {
        while (true) {
            const line = try self.readLine(alloc, reader) orelse return null;
            const trimmed = std.mem.trim(u8, line, " \t\r");
            if (trimmed.len == 0 or trimmed[0] == ':') {
                self.release();
                continue;
            }
            if (!std.mem.startsWith(u8, trimmed, "data:")) {
                self.release();
                continue;
            }
            const data = std.mem.trim(u8, trimmed["data:".len..], " \t");
            if (data.len == 0) {
                self.release();
                continue;
            }
            if (std.mem.eql(u8, data, "[DONE]")) {
                self.done_sentinel_seen = true;
                self.release();
                return null;
            }
            return data;
        }
    }

    fn readLine(self: *SseReader, alloc: Allocator, reader: anytype) !?[]const u8 {
        while (true) {
            const fragment = reader.takeDelimiter('\n') catch |err| switch (err) {
                error.StreamTooLong => {
                    const buffered = reader.buffered();
                    if (buffered.len == 0) return error.OpenAICompatibleSseReadStalled;
                    if (buffered.len > max_sse_line_bytes - self.pending_line.items.len) {
                        return error.OpenAICompatibleSseEventTooLarge;
                    }
                    try self.pending_line.appendSlice(alloc, buffered);
                    reader.tossBuffered();
                    continue;
                },
                error.ReadFailed => return error.ReadFailed,
            } orelse {
                if (self.pending_line.items.len > 0) return self.pending_line.items;
                return null;
            };
            if (fragment.len > max_sse_line_bytes - self.pending_line.items.len) {
                return error.OpenAICompatibleSseEventTooLarge;
            }
            if (self.pending_line.items.len == 0) return fragment;
            try self.pending_line.appendSlice(alloc, fragment);
            return self.pending_line.items;
        }
    }
};

fn consumeSse(
    alloc: Allocator,
    reader: anytype,
    callback_ctx: *anyopaque,
    on_content_chunk: stream_provider.StreamCallback,
    on_tool_start: ?stream_provider.ToolStartCallback,
    on_reasoning_chunk: ?stream_provider.StreamCallback,
    on_tool_input_chunk: ?stream_provider.StreamCallback,
    cancel_flag: *std.atomic.Value(bool),
    content_capture_limit: ?usize,
    limits: Limits,
) !types.GatewayCompletion {
    var content: std.ArrayList(u8) = .empty;
    errdefer content.deinit(alloc);
    var tools: std.ArrayList(ToolAccumulator) = .empty;
    defer {
        for (tools.items) |*tool| tool.deinit(alloc);
        tools.deinit(alloc);
    }
    var sse = SseReader{};
    defer sse.deinit(alloc);
    var finish_reason: ?types.ProviderFinishReason = null;
    var usage: types.Usage = .{};
    var generation_id: ?[]u8 = null;
    errdefer if (generation_id) |id| alloc.free(id);
    var saw_finish_reason = false;
    var event_count: usize = 0;
    var aggregate_bytes: usize = 0;

    while (try sse.next(alloc, reader)) |json_text| {
        defer sse.release();
        if (cancel_flag.load(.seq_cst)) return error.Cancelled;
        event_count = checkedAccumulatedSize(event_count, 1, limits.events) catch
            return error.OpenAICompatibleResourceLimitExceeded;
        aggregate_bytes = checkedAccumulatedSize(aggregate_bytes, json_text.len, limits.aggregate_bytes) catch
            return error.OpenAICompatibleResourceLimitExceeded;
        var parsed = std.json.parseFromSlice(std.json.Value, alloc, json_text, .{}) catch
            return error.InvalidOpenAICompatibleSseEvent;
        defer parsed.deinit();
        if (parsed.value != .object) continue;
        const root = parsed.value.object;

        if (root.get("error")) |error_value| {
            if (error_value == .object or error_value == .string) return error.OpenAICompatibleResponseFailed;
            continue;
        }
        if (generation_id == null) {
            if (stringField(root, "id")) |id| if (id.len > 0 and id.len <= max_tool_identity_bytes) {
                generation_id = try alloc.dupe(u8, id);
            };
        }
        if (root.get("usage")) |usage_value| {
            if (usage_value == .object) {
                usage = .{
                    .input_tokens = unsignedField(usage_value.object, "prompt_tokens"),
                    .output_tokens = unsignedField(usage_value.object, "completion_tokens"),
                };
            }
        }

        const choices_value = root.get("choices") orelse continue;
        if (choices_value != .array or choices_value.array.items.len == 0) continue;
        const choice = choices_value.array.items[0];
        if (choice != .object) continue;
        const choice_object = choice.object;

        if (choice_object.get("finish_reason")) |reason_value| {
            if (reason_value == .string) {
                if (parseFinishReason(reason_value.string)) |reason| {
                    finish_reason = reason;
                    saw_finish_reason = true;
                }
            }
        }

        const delta = choice_object.get("delta") orelse continue;
        if (delta != .object) continue;
        const delta_object = delta.object;

        if (delta_object.get("content")) |content_value| {
            if (content_value == .string and content_value.string.len > 0) {
                on_content_chunk(callback_ctx, content_value.string);
                try appendCaptured(alloc, &content, content_value.string, content_capture_limit);
            }
        }
        const reasoning_delta = stringField(delta_object, "reasoning_content") orelse
            stringField(delta_object, "reasoning");
        if (reasoning_delta) |reasoning| {
            if (reasoning.len > 0) {
                if (on_reasoning_chunk) |callback| callback(callback_ctx, reasoning);
            }
        }
        if (delta_object.get("tool_calls")) |tool_calls| {
            if (tool_calls == .array) {
                for (tool_calls.array.items) |entry| {
                    if (entry != .object) continue;
                    try accumulateToolCall(
                        alloc,
                        &tools,
                        entry.object,
                        callback_ctx,
                        on_tool_start,
                        on_tool_input_chunk,
                        limits,
                    );
                }
            }
        }
    }
    if (cancel_flag.load(.seq_cst)) return error.Cancelled;
    // The OpenAI spec ends streams with a `[DONE]` sentinel, but several
    // compatible servers close the connection after the finish-reason chunk
    // instead. Accept either as terminal; reject a stream that had neither.
    if (!(sse.done_sentinel_seen or saw_finish_reason)) return error.OpenAICompatibleStreamIncomplete;

    const owned_content: ?[]const u8 = if (content.items.len > 0) try content.toOwnedSlice(alloc) else null;
    errdefer if (owned_content) |value| alloc.free(@constCast(value));
    const owned_tools: []types.ToolCall = if (tools.items.len > 0)
        try alloc.alloc(types.ToolCall, tools.items.len)
    else
        &.{};
    errdefer if (owned_tools.len > 0) alloc.free(owned_tools);
    var initialized: usize = 0;
    errdefer for (owned_tools[0..initialized]) |call| {
        alloc.free(call.id);
        alloc.free(call.name);
        alloc.free(call.arguments_json);
    };
    for (tools.items, 0..) |*tool, index| {
        const arguments = if (tool.arguments.items.len > 0)
            try tool.arguments.toOwnedSlice(alloc)
        else
            try alloc.dupe(u8, "{}");
        tool.arguments = .empty;
        owned_tools[index] = .{
            .id = try tool.id.toOwnedSlice(alloc),
            .name = try tool.name.toOwnedSlice(alloc),
            .arguments_json = arguments,
        };
        tool.id = .empty;
        tool.name = .empty;
        initialized += 1;
    }
    return .{
        .content = owned_content,
        .tool_calls = owned_tools,
        .generation_id = generation_id,
        .finish_reason = finish_reason orelse if (owned_tools.len > 0) .tool_calls else .stop,
        .usage = usage,
    };
}

fn accumulateToolCall(
    alloc: Allocator,
    tools: *std.ArrayList(ToolAccumulator),
    entry: std.json.ObjectMap,
    callback_ctx: *anyopaque,
    on_tool_start: ?stream_provider.ToolStartCallback,
    on_tool_input_chunk: ?stream_provider.StreamCallback,
    limits: Limits,
) !void {
    const index = integerField(entry, "index") orelse return;
    var tool: *ToolAccumulator = for (tools.items) |*existing| {
        if (existing.index == index) break existing;
    } else blk: {
        if (tools.items.len >= limits.tool_calls) return error.OpenAICompatibleToolCallLimitExceeded;
        try tools.append(alloc, .{ .index = index });
        break :blk &tools.items[tools.items.len - 1];
    };

    if (stringField(entry, "id")) |id| {
        if (id.len > 0 and tool.id.items.len == 0) {
            if (id.len > limits.tool_identity_bytes) return error.OpenAICompatibleToolCallLimitExceeded;
            try tool.id.appendSlice(alloc, id);
        }
    }
    const function_value = entry.get("function") orelse return;
    if (function_value != .object) return;
    const function = function_value.object;
    if (stringField(function, "name")) |name| {
        if (name.len > 0 and tool.name.items.len == 0) {
            if (name.len > limits.tool_identity_bytes) return error.OpenAICompatibleToolCallLimitExceeded;
            try tool.name.appendSlice(alloc, name);
        }
    }
    if (!tool.announced and tool.name.items.len > 0) {
        tool.announced = true;
        if (on_tool_start) |callback| {
            callback(callback_ctx, tool.id.items, tool.name.items, null);
        }
    }
    if (stringField(function, "arguments")) |arguments| {
        if (arguments.len > 0) {
            // Most servers send pure argument deltas; some resend accumulated
            // fragments, so accept a resync when the incoming text extends what
            // was already collected.
            if (tool.arguments.items.len > 0 and std.mem.startsWith(u8, arguments, tool.arguments.items)) {
                try appendToolArguments(alloc, tool, arguments[tool.arguments.items.len..], limits.tool_arguments_bytes);
            } else {
                try appendToolArguments(alloc, tool, arguments, limits.tool_arguments_bytes);
            }
            if (on_tool_input_chunk) |callback| callback(callback_ctx, arguments);
        }
    }
}

fn appendToolArguments(
    alloc: Allocator,
    tool: *ToolAccumulator,
    delta: []const u8,
    maximum: usize,
) !void {
    _ = checkedAccumulatedSize(tool.arguments.items.len, delta.len, maximum) catch
        return error.OpenAICompatibleToolArgumentsTooLarge;
    try tool.arguments.appendSlice(alloc, delta);
}

fn parseFinishReason(raw: []const u8) ?types.ProviderFinishReason {
    if (std.mem.eql(u8, raw, "function_call")) return .tool_calls;
    if (types.ProviderFinishReason.parse_legacy(raw)) |reason| return reason;
    return .other;
}

fn checkedAccumulatedSize(current: usize, additional: usize, maximum: usize) !usize {
    const next = std.math.add(usize, current, additional) catch
        return error.OpenAICompatibleResourceLimitExceeded;
    if (next > maximum) return error.OpenAICompatibleResourceLimitExceeded;
    return next;
}

fn appendCaptured(
    alloc: Allocator,
    content: *std.ArrayList(u8),
    delta: []const u8,
    limit: ?usize,
) !void {
    const remaining = if (limit) |maximum| maximum -| @min(maximum, content.items.len) else delta.len;
    try content.appendSlice(alloc, delta[0..@min(delta.len, remaining)]);
}

fn stringField(object: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const value = object.get(key) orelse return null;
    if (value != .string) return null;
    return value.string;
}

fn integerField(object: std.json.ObjectMap, key: []const u8) ?i64 {
    const value = object.get(key) orelse return null;
    if (value != .integer) return null;
    return value.integer;
}

fn unsignedField(object: std.json.ObjectMap, key: []const u8) ?u64 {
    const value = integerField(object, key) orelse return null;
    if (value < 0) return null;
    return @intCast(value);
}

const testing_import = struct {
    fn freeCompletion(alloc: Allocator, completion: types.GatewayCompletion) void {
        if (completion.content) |value| alloc.free(@constCast(value));
        types.freeToolCallSlice(alloc, @constCast(completion.tool_calls));
        if (completion.generation_id) |value| alloc.free(@constCast(value));
    }
};

test "request payload uses chat completions shape and remaps AI SDK tool schemas" {
    const messages = [_]types.ChatMessage{
        .{ .role = .system, .content = "Be concise." },
        .{ .role = .user, .content = "Read it." },
        .{
            .role = .assistant,
            .content = "Opening it.",
            .tool_calls = &.{.{ .id = "call_1", .name = "read_file", .arguments_json = "{\"path\":\"README.md\"}" }},
        },
        .{ .role = .tool, .tool_call_id = "call_1", .tool_name = "read_file", .content = "contents" },
    };
    const body = try agent_stream_provider.build(std.testing.allocator, .{
        .model = "ox-alpha-free",
        .serialized_tools = "[{\"type\":\"function\",\"name\":\"read_file\",\"description\":\"Read\",\"inputSchema\":{\"type\":\"object\"}}]",
        .messages = &messages,
        .tool_choice = .auto,
        .provider_options = .{},
        .max_output_tokens = 4096,
    });
    defer std.testing.allocator.free(body);

    try std.testing.expect(std.mem.find(u8, body, "\"model\":\"ox-alpha-free\"") != null);
    try std.testing.expect(std.mem.find(u8, body, "\"stream\":true") != null);
    try std.testing.expect(std.mem.find(u8, body, "\"include_usage\":true") != null);
    try std.testing.expect(std.mem.find(u8, body, "{\"role\":\"system\",\"content\":\"Be concise.\"}") != null);
    try std.testing.expect(std.mem.find(u8, body, "{\"role\":\"tool\",\"tool_call_id\":\"call_1\",\"content\":\"contents\"}") != null);
    try std.testing.expect(std.mem.find(u8, body, "\"arguments\":\"{\\\"path\\\":\\\"README.md\\\"}\"") != null);
    try std.testing.expect(std.mem.find(u8, body, "\"parameters\":{\"type\":\"object\"}") != null);
    try std.testing.expect(std.mem.find(u8, body, "\"tool_choice\":\"auto\"") != null);
    try std.testing.expect(std.mem.find(u8, body, "\"max_completion_tokens\":4096") != null);
    try std.testing.expect(std.mem.find(u8, body, "\"reasoning_effort\"") == null);
}

test "request payload emits reasoning effort only when resolved options carry one" {
    const messages = [_]types.ChatMessage{.{ .role = .user, .content = "Hello." }};
    const body = try agent_stream_provider.build(std.testing.allocator, .{
        .model = "m",
        .serialized_tools = "[]",
        .messages = &messages,
        .tool_choice = .none,
        .provider_options = .{ .reasoning = types.ReasoningEffort.literal("high") },
    });
    defer std.testing.allocator.free(body);
    try std.testing.expect(std.mem.find(u8, body, "\"reasoning_effort\":\"high\"") != null);
}

test "request payload rejects structured output and image contracts" {
    const messages = [_]types.ChatMessage{.{ .role = .user, .content = "Hello." }};
    const result = agent_stream_provider.build(std.testing.allocator, .{
        .model = "m",
        .serialized_tools = "[]",
        .messages = &messages,
        .tool_choice = .auto,
        .provider_options = .{},
        .verified_images = &.{},
    });
    try std.testing.expectError(error.OpenAICompatibleUnsupportedFeature, result);

    const structured = agent_stream_provider.build(std.testing.allocator, .{
        .model = "m",
        .serialized_tools = "[]",
        .messages = &messages,
        .tool_choice = .auto,
        .provider_options = .{},
        .response_format = .{ .name = "out", .description = "", .schema_json = "{}" },
    });
    try std.testing.expectError(error.OpenAICompatibleUnsupportedFeature, structured);
}

fn consumeTestSse(sse_text: []const u8, limits: Limits) !types.GatewayCompletion {
    const Capture = struct {
        content: std.ArrayList(u8) = .empty,
        reasoning: std.ArrayList(u8) = .empty,
        tool_names: std.ArrayList([]u8) = .empty,

        fn contentChunk(raw: *anyopaque, chunk: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            self.content.appendSlice(std.testing.allocator, chunk) catch unreachable;
        }
        fn reasoningChunk(raw: *anyopaque, chunk: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            self.reasoning.appendSlice(std.testing.allocator, chunk) catch unreachable;
        }
        fn toolStart(raw: *anyopaque, _: []const u8, name: []const u8, _: ?[]const u8) void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            self.tool_names.append(std.testing.allocator, std.testing.allocator.dupe(u8, name) catch unreachable) catch unreachable;
        }
    };
    var capture: Capture = .{};
    defer capture.content.deinit(std.testing.allocator);
    defer capture.reasoning.deinit(std.testing.allocator);
    defer {
        for (capture.tool_names.items) |name| std.testing.allocator.free(name);
        capture.tool_names.deinit(std.testing.allocator);
    }
    var reader: std.Io.Reader = .fixed(sse_text);
    var cancelled = std.atomic.Value(bool).init(false);
    const completion = try consumeSse(
        std.testing.allocator,
        &reader,
        &capture,
        Capture.contentChunk,
        Capture.toolStart,
        Capture.reasoningChunk,
        null,
        &cancelled,
        null,
        limits,
    );
    errdefer testing_import.freeCompletion(std.testing.allocator, completion);
    return completion;
}

test "stream maps deltas, reasoning, tool calls, finish reason, and usage" {
    const sse =
        \\data: {"id":"chatcmpl-1","choices":[{"index":0,"delta":{"role":"assistant","content":"hel"},"finish_reason":null}]}
        \\
        \\data: {"choices":[{"index":0,"delta":{"content":"lo"},"finish_reason":null}]}
        \\
        \\data: {"choices":[{"index":0,"delta":{"reasoning_content":"thin"},"finish_reason":null}]}
        \\
        \\data: {"choices":[{"index":0,"delta":{"reasoning_content":"king"},"finish_reason":null}]}
        \\
        \\data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"read_file","arguments":""}}]},"finish_reason":null}]}
        \\
        \\data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"pa"}}]},"finish_reason":null}]}
        \\
        \\data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"th\":\"x\"}"}}]},"finish_reason":null}]}
        \\
        \\data: {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}],"usage":null}
        \\
        \\data: {"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":5}}
        \\
        \\data: [DONE]
        \\
    ;
    const completion = try consumeTestSse(sse, .{});
    defer testing_import.freeCompletion(std.testing.allocator, completion);

    try std.testing.expectEqualStrings("hello", completion.content.?);
    try std.testing.expectEqual(@as(usize, 1), completion.tool_calls.len);
    try std.testing.expectEqualStrings("call_1", completion.tool_calls[0].id);
    try std.testing.expectEqualStrings("read_file", completion.tool_calls[0].name);
    try std.testing.expectEqualStrings("{\"path\":\"x\"}", completion.tool_calls[0].arguments_json);
    try std.testing.expectEqual(types.ProviderFinishReason.tool_calls, completion.finish_reason.?);
    try std.testing.expectEqual(@as(?u64, 10), completion.usage.input_tokens);
    try std.testing.expectEqual(@as(?u64, 5), completion.usage.output_tokens);
    try std.testing.expectEqualStrings("chatcmpl-1", completion.generation_id.?);
}

test "stream accepts a resyncing arguments fragment and a missing DONE sentinel" {
    const sse =
        \\data: {"choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":null}]}
        \\
        \\data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c","function":{"name":"f","arguments":"{\"a\":"}}]},"finish_reason":null}]}
        \\
        \\data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"a\":1}"}}]},"finish_reason":null}]}
        \\
        \\data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}
        \\
    ;
    const completion = try consumeTestSse(sse, .{});
    defer testing_import.freeCompletion(std.testing.allocator, completion);
    try std.testing.expectEqualStrings("{\"a\":1}", completion.tool_calls[0].arguments_json);
    try std.testing.expectEqual(types.ProviderFinishReason.stop, completion.finish_reason.?);
}

test "stream without terminal marker or finish reason is incomplete" {
    const sse = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"partial\"},\"finish_reason\":null}]}\n\n";
    const result = consumeTestSse(sse, .{});
    try std.testing.expectError(error.OpenAICompatibleStreamIncomplete, result);
}

test "mid-stream error object fails the stream" {
    const sse =
        \\data: {"choices":[{"index":0,"delta":{"content":"so far"},"finish_reason":null}]}
        \\
        \\data: {"error":{"message":"overloaded","code":503}}
        \\
    ;
    const result = consumeTestSse(sse, .{});
    try std.testing.expectError(error.OpenAICompatibleResponseFailed, result);
}

test "cumulative event limit rejects runaway streams" {
    const chunk = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"x\"},\"finish_reason\":null}]}\n\n";
    const buffered = try std.testing.allocator.alloc(u8, chunk.len * 4);
    defer std.testing.allocator.free(buffered);
    var stream: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer stream.deinit();
    for (0..4) |_| try stream.writer.writeAll(chunk);
    @memcpy(buffered[0..stream.written().len], stream.written());

    const result = consumeTestSse(stream.written(), .{ .events = 3, .aggregate_bytes = max_sse_aggregate_bytes });
    try std.testing.expectError(error.OpenAICompatibleResourceLimitExceeded, result);
}
