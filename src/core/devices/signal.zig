//! What a device can ask the machine to do.
//!
//! Its own file so that the device implementations and the bus that holds them
//! can both refer to it without importing each other.

/// Something a device wants the VM loop to act on, raised from a port write.
pub const Signal = union(enum) {
    /// Stop the machine with this status.
    shutdown: u32,
    /// Start or stop instruction tracing.
    set_trace: bool,
    /// Print the register file.
    dump_regs,
    /// Stop and hand control to the debugger.
    breakpoint,
};
