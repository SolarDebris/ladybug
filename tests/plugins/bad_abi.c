/* A plugin that claims a future ABI version. The loader must refuse it,
 * naming both versions, rather than call through a struct it cannot trust. */
#include "ladybug_plugin.h"

static const lb_plugin plugin = {
    .abi_version = 99,
    .struct_size = sizeof(lb_plugin),
    .name = "bad-abi",
    .num_peripherals = 0,
    .peripherals = 0,
    .hooks = 0,
};

LB_EXPORT const lb_plugin *ladybug_plugin_init(void) { return &plugin; }
