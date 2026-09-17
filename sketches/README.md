# Sketches

The original ptrace-based debugger outline, from before ladybug became a
hypervisor. These files are pseudo-code -- they do not compile and are not part
of the crate -- but they record the shape the process-level debugger was meant
to have, and the ptrace request and event enums are still worth having when
that side gets built for real. See "Roadmap" in the top-level README.

They live here rather than under `src/` so that `cargo` does not have to be told
to ignore them.
