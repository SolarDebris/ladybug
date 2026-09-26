/*
 * ladybug_plugin.h -- the C ABI for ladybug peripheral plugins.
 *
 * A plugin is a shared object that exports one function,
 * `ladybug_plugin_init`, returning a description of the peripheral models it
 * provides. ladybug loads it with dlopen at run time, so a machine can use a
 * peripheral that was never compiled into ladybug -- the thing QEMU cannot do.
 *
 * Stability rules:
 *
 *   - LB_PLUGIN_ABI_VERSION changes whenever a struct here changes shape or a
 *     function changes meaning. ladybug refuses a plugin built against another
 *     version, naming both, rather than calling through a mismatched struct.
 *   - Every struct ladybug hands a plugin, and every struct a plugin hands
 *     back, carries its own size. A later ABI may append fields; a reader
 *     checks the size before touching anything past what it knows.
 *   - All callbacks run on ladybug's thread, one at a time. A plugin needs no
 *     locking unless it starts threads of its own.
 *
 * Values cross the ABI as the logical value of the access: a 4-byte read of a
 * register returns the register's value, whatever the guest's endianness.
 */
#ifndef LADYBUG_PLUGIN_H
#define LADYBUG_PLUGIN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LB_PLUGIN_ABI_VERSION 1u

/* Services ladybug provides to a peripheral. Passed to `create`; valid until
 * `destroy` returns. `host` is ladybug's context for this device instance and
 * is the first argument of every call. */
typedef struct lb_host_api {
    uint32_t abi_version;
    uint32_t struct_size;
    void *host;

    /* Raise (level != 0) or lower an interrupt line on the machine's
     * interrupt controller. For Cortex-M, `irq` is the external interrupt
     * number (IRQ0 is exception 16). */
    void (*irq_set)(void *host, uint32_t irq, int level);

    /* Output the guest meant for a human: a UART's TX, a debug console.
     * ladybug routes it to its own stdout, so it stays in order with
     * everything else ladybug prints. */
    void (*console_write)(void *host, const uint8_t *data, size_t len);

    /* A diagnostic line from the plugin, shown on ladybug's stderr. */
    void (*log)(void *host, const char *message);

    /* The next `size` bytes of the fuzz input, little-endian, into *out.
     * Returns 0 on success and nonzero once the input is exhausted -- the
     * way a peripheral model lets a fuzzer decide what it returns. */
    int (*fuzz_input)(void *host, uint32_t size, uint64_t *out);
} lb_host_api;

/* One peripheral model. A plugin may provide several. */
typedef struct lb_peripheral {
    uint32_t struct_size;
    /* The name a machine file uses to ask for this model. */
    const char *name;

    /* Make an instance. `args_json` is the peripheral's "args" object from
     * the machine file, serialised, or "{}" if it had none. Return NULL to
     * refuse; ladybug reports that and does not start the machine. */
    void *(*create)(const lb_host_api *host, const char *args_json);
    void (*destroy)(void *dev);
    /* Return to power-on state. May be NULL. */
    void (*reset)(void *dev);

    /* An access at `offset` bytes into the device's region. `size` is 1, 2,
     * 4 or 8. */
    uint64_t (*read)(void *dev, uint64_t offset, uint32_t size);
    void (*write)(void *dev, uint64_t offset, uint32_t size, uint64_t value);
} lb_peripheral;

/* Optional instrumentation a plugin may attach to the whole machine. */
typedef struct lb_hooks {
    uint32_t struct_size;
    void *ctx;
    /* Called on entry to every translated block. May be NULL. */
    void (*on_block)(void *ctx, uint64_t pc);
} lb_hooks;

/* What `ladybug_plugin_init` returns. Must stay valid until the plugin is
 * unloaded; a static const struct is the usual answer. */
typedef struct lb_plugin {
    uint32_t abi_version; /* LB_PLUGIN_ABI_VERSION as the plugin saw it */
    uint32_t struct_size; /* sizeof(lb_plugin) as the plugin saw it */
    const char *name;
    uint32_t num_peripherals;
    const lb_peripheral *peripherals;
    /* May be NULL. */
    const lb_hooks *hooks;
} lb_plugin;

/* The one symbol ladybug looks up. */
typedef const lb_plugin *(*lb_plugin_init_fn)(void);
#define LB_PLUGIN_INIT_SYMBOL "ladybug_plugin_init"

const lb_plugin *ladybug_plugin_init(void);

#ifdef __cplusplus
}
#endif

#endif /* LADYBUG_PLUGIN_H */
