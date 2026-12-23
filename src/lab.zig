//! The lab executable delegates argument parsing and resource ownership to lab/root.zig.
pub const main = @import("lab/root.zig").main;
