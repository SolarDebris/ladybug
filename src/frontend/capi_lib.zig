//! The C API's library root (`include/ladybug.h`): the exports, and
//! nothing else. `src/frontend/capi.zig` is the implementation; this file exists
//! so the shared and static libraries carry only the C surface.

const capi = @import("ladybug").capi;

comptime {
    _ = capi;
}
