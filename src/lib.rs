//! ladybug -- a KVM-backed hypervisor for reverse engineering and security
//! research.
//!
//! The library half is deliberately usable on its own: build a [`machine::Machine`],
//! point it at some bytes, and drive it. The binary is a thin CLI over it.

pub mod arch;
pub mod cli;
pub mod debugger;
pub mod devices;
pub mod disas;
pub mod kvm;
pub mod loader;
pub mod machine;
pub mod mem;
pub mod snapshot;
