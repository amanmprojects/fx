const std = @import("std");
const types = @import("../shared/types.zig");

pub const ProviderId = enum {
    gateway,
    codex,
    grok,
    /// A user-defined provider from the settings `customProviders` map. The
    /// active entry's NAME travels beside the class in `ProviderSelection`
    /// and `provider_runtime.Runtime`; this variant carries only the class.
    custom,
};

pub const ProviderSelection = struct {
    provider: ProviderId,
    model: []const u8,
};

pub fn parse(value: []const u8) ?ProviderId {
    if (std.ascii.eqlIgnoreCase(value, "gateway")) return .gateway;
    if (std.ascii.eqlIgnoreCase(value, "codex")) return .codex;
    if (std.ascii.eqlIgnoreCase(value, "grok")) return .grok;
    if (std.ascii.eqlIgnoreCase(value, "custom")) return .custom;
    return null;
}

pub fn label(provider: ProviderId) []const u8 {
    return switch (provider) {
        .gateway => "Vercel AI Gateway",
        .codex => "Codex subscription",
        .grok => "Grok subscription",
        .custom => "Custom provider",
    };
}

pub fn authorizesCredential(provider: ProviderId, source: ?types.CredentialSource) bool {
    const selected = source orelse return false;
    return switch (provider) {
        .gateway => selected != .chatgpt_subscription and
            selected != .grok_subscription and
            selected != .custom_api_key,
        .codex => selected == .chatgpt_subscription,
        .grok => selected == .grok_subscription,
        // The runtime marker never persists; it only ever appears in memory
        // while a custom endpoint holds a resolved env-var key.
        .custom => selected == .custom_api_key,
    };
}

pub fn usesGatewayAuxiliaries(provider: ProviderId) bool {
    return provider == .gateway;
}

/// Full route identity: class plus the custom entry name when the class is
/// `.custom`. Two different configured entries share a class and must not
/// compare equal anywhere a route (endpoint + credential) is implied.
pub fn sameRoute(
    provider_a: ProviderId,
    custom_name_a: ?[]const u8,
    provider_b: ProviderId,
    custom_name_b: ?[]const u8,
) bool {
    if (provider_a != provider_b) return false;
    if (provider_a != .custom) return true;
    const name_a = custom_name_a orelse return custom_name_b == null;
    const name_b = custom_name_b orelse return false;
    return std.mem.eql(u8, name_a, name_b);
}

test "explicit providers authorize only their own credential origins" {
    try std.testing.expect(authorizesCredential(.gateway, .ai_gateway_api_key));
    try std.testing.expect(authorizesCredential(.gateway, .fx_login));
    try std.testing.expect(!authorizesCredential(.gateway, .chatgpt_subscription));
    try std.testing.expect(authorizesCredential(.codex, .chatgpt_subscription));
    try std.testing.expect(!authorizesCredential(.codex, .ai_gateway_api_key));
    try std.testing.expect(!authorizesCredential(.codex, null));
    try std.testing.expect(authorizesCredential(.grok, .grok_subscription));
    try std.testing.expect(!authorizesCredential(.grok, .chatgpt_subscription));
    try std.testing.expect(!authorizesCredential(.gateway, .grok_subscription));
}

test "custom provider authorizes only the runtime api key marker" {
    try std.testing.expect(authorizesCredential(.custom, .custom_api_key));
    try std.testing.expect(!authorizesCredential(.custom, .ai_gateway_api_key));
    try std.testing.expect(!authorizesCredential(.custom, .fx_login));
    try std.testing.expect(!authorizesCredential(.custom, null));
    try std.testing.expect(!authorizesCredential(.gateway, .custom_api_key));
}

test "provider parsing exposes gateway codex grok and custom classes" {
    try std.testing.expectEqual(ProviderId.gateway, parse("gateway").?);
    try std.testing.expectEqual(ProviderId.codex, parse("CODEX").?);
    try std.testing.expectEqual(ProviderId.grok, parse("GROK").?);
    try std.testing.expectEqual(ProviderId.custom, parse("Custom").?);
    try std.testing.expect(parse("openai-codex") == null);
    try std.testing.expect(parse("") == null);
}

test "sameRoute distinguishes custom entries sharing the class" {
    try std.testing.expect(sameRoute(.gateway, null, .gateway, null));
    try std.testing.expect(sameRoute(.codex, null, .codex, null));
    try std.testing.expect(!sameRoute(.gateway, null, .custom, "a"));
    try std.testing.expect(sameRoute(.custom, "a", .custom, "a"));
    try std.testing.expect(!sameRoute(.custom, "a", .custom, "b"));
    try std.testing.expect(!sameRoute(.custom, "a", .custom, null));
    try std.testing.expect(sameRoute(.custom, null, .custom, null));
}
