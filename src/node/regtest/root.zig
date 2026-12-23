//! Private-chain block candidates and templates for ordinary and modern Regtest.

const ordinary = @import("candidate.zig");
const modern = @import("modern.zig");

pub const CandidateError = ordinary.CandidateError;
pub const Error = ordinary.Error;
pub const Params = ordinary.Params;
pub const TemplateSource = ordinary.TemplateSource;
pub const Workspace = ordinary.Workspace;
pub const candidate = ordinary.candidate;
pub const header_size = ordinary.header_size;
pub const max_parents_per_tx = ordinary.max_parents_per_tx;
pub const max_pool_txs = ordinary.max_pool_txs;
pub const next_timestamp = ordinary.next_timestamp;
pub const parents_all_included = ordinary.parents_all_included;
pub const template = ordinary.template;
pub const write_header = ordinary.write_header;
pub const modern_candidate = modern.modern_candidate;
pub const modern_candidate_with = modern.modern_candidate_with;
pub const modern_template = modern.modern_template;
pub const modern_template_with = modern.modern_template_with;

test "regtest template and modern_candidate test suite" {
    _ = @import("template_test.zig");
    _ = @import("modern_test.zig");
}
