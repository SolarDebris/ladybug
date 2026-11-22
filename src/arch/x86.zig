//! x86 (16-, 32- and 64-bit; PLAN.md M14): the decoder and the
//! disassembler. The KVM half's boot state lives in x86_64.zig.

pub const decode = @import("x86/decode.zig");
pub const disas = @import("x86/disas.zig");

test {
    _ = decode;
    _ = disas;
}
