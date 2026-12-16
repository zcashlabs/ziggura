//! Request decoding, service queries and checked JSON responses.

pub const addresses = @import("addresses.zig");
pub const control = @import("control/root.zig");
pub const server = @import("server.zig");
pub const wire = @import("wire/root.zig");

test {
    _ = server;
    _ = wire;
}
