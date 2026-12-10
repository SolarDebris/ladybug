//! ladybug's intermediate representation.
//!
//! Guest code can be *lifted* into this rather than only being watched. KVM
//! runs a guest on the real CPU, which is fast but nearly opaque: you see the
//! exits and nothing in between. Lifting to an IR costs you native speed and
//! buys total visibility -- every value an instruction computes, every byte it
//! touches, and the ability to rewrite a block before it runs.
//!
//! The two are meant to be used together: KVM to reach an interesting state
//! quickly, a snapshot to hand over, and the IR to study what happens there.
//!
//! The design follows QEMU's TCG closely enough that its `-d op` output and
//! ladybug's read the same way. See `op.zig` for why the instruction set looks
//! the way it does.

pub const op = @import("ir/op.zig");
pub const print = @import("ir/print.zig");
pub const interp = @import("ir/interp.zig");
pub const taint = @import("ir/taint.zig");
pub const cmplog = @import("ir/cmplog.zig");
pub const sym = @import("ir/sym.zig");
pub const vec = @import("ir/vec.zig");
pub const opt = @import("ir/opt.zig");
pub const @"defer" = @import("ir/defer.zig");
pub const fast = @import("ir/fast.zig");
pub const trace = @import("ir/trace.zig");
pub const jit = @import("ir/jit.zig");

const block_mod = @import("ir/block.zig");

// The names worth having at the top level.
pub const Block = block_mod.Block;
pub const Temp = block_mod.Temp;
pub const TempKind = block_mod.TempKind;
pub const Label = block_mod.Label;
pub const BlockError = block_mod.Error;

pub const Opcode = op.Opcode;
pub const Inst = op.Inst;
pub const Type = op.Type;
pub const Cond = op.Cond;
pub const MemOp = op.MemOp;
pub const rmw_imm = op.rmw_imm;
pub const Field = op.Field;
pub const Vece = op.Vece;
pub const TempRef = op.TempRef;
pub const LabelRef = op.LabelRef;

pub const writeBlock = print.writeBlock;
pub const writeBlockAt = print.writeBlockAt;
pub const writeInst = print.writeInst;

test {
    _ = op;
    _ = block_mod;
    _ = print;
    _ = vec;
    _ = opt;
    _ = @"defer";
    _ = fast;
    _ = trace;
    _ = jit;
    _ = interp;
    _ = taint;
    _ = cmplog;
}
