/*
 * ladybug_plugin.h -- the C ABI for ladybug peripheral plugins.
 *
 * A plugin is a shared object that exports one function,
 * `ladybug_plugin_init`, returning a description of the peripheral models it
 * provides. ladybug loads it with dlopen at run time, so a machine can use a
 * peripheral that was never compiled into ladybug -- the thing QEMU cannot do.
 *
 * Compatibility:
 *
 *   - LB_PLUGIN_ABI_VERSION grows only by appending fields to the end of the
 *     structs below. The host accepts any plugin from LB_PLUGIN_ABI_MIN_COMPAT
 *     up to its own version, reading only the plugin's struct_size bytes and
 *     treating later fields as absent. A future incompatible change (a field
 *     that moves or changes meaning) would bump MIN_COMPAT too.
 *   - Within a version, structs only grow at the end. Every struct carries
 *     its own size, and whoever reads one touches only the fields that size
 *     covers: an older plugin's shorter `lb_peripheral` is read correctly by
 *     a newer ladybug, and an older ladybug ignores fields it does not know.
 *     The `peripherals` array is strided by its first element's
 *     `struct_size`, not by the reader's sizeof, for the same reason.
 *   - All callbacks run on ladybug's thread, one at a time. A plugin needs no
 *     locking unless it starts threads of its own.
 *
 * Lifetimes:
 *
 *   - The `lb_plugin` returned by `ladybug_plugin_init`, and everything it
 *     points to (names, the peripherals array, hooks), must stay valid until
 *     the plugin is unloaded; a static const struct is the usual answer.
 *   - `args_json` is valid only for the duration of `create`. Copy what you
 *     need.
 *   - The `lb_host_api` passed to `create` is valid until `destroy` returns.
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

/* The current ABI version. Versions only ever append fields to the end of the
 * structs below, so a host accepts any plugin from LB_PLUGIN_ABI_MIN_COMPAT up
 * to its own version: it reads only the plugin's struct_size bytes and treats
 * later fields as absent. A future incompatible change bumps both. */
#define LB_PLUGIN_ABI_VERSION 3u
#define LB_PLUGIN_ABI_MIN_COMPAT 1u

/* Mark the init function visible even under -fvisibility=hidden, which
 * would otherwise hide it from dlsym. */
#if defined(_WIN32)
#define LB_EXPORT __declspec(dllexport)
#else
#define LB_EXPORT __attribute__((visibility("default")))
#endif

/* Services ladybug provides to a peripheral. Passed to `create`; valid until
 * `destroy` returns. `host` is ladybug's context for this device instance and
 * is the first argument of every call. */
typedef struct lb_host_api {
    uint32_t abi_version;
    uint32_t struct_size;
    void *host;

    /* Raise (level != 0) or lower one of this device's interrupt lines.
     * `line` is the device's own numbering: 0 is its first line. The machine
     * file maps each line to an interrupt on the machine's controller
     * ("irq": 5 for one line, "irqs": [5, 6] for several), so a model never
     * needs to know which IRQ it is wired to. A line the machine file did
     * not map is ignored. */
    void (*irq_set)(void *host, uint32_t line, int level);

    /* Output the guest meant for a human: a UART's TX, a debug console.
     * ladybug routes it to its own stdout, so it stays in order with
     * everything else ladybug prints. */
    void (*console_write)(void *host, const uint8_t *data, size_t len);

    /* A diagnostic line from the plugin, shown on ladybug's stderr. */
    void (*log)(void *host, const char *message);

    /* The next `size` bytes (1 to 8) of the fuzz input, little-endian, into
     * *out. Returns 0 on success and nonzero once the input is exhausted --
     * which also ends the run at the next block boundary, so a model need
     * not handle it beyond returning something. */
    int (*fuzz_input)(void *host, uint32_t size, uint64_t *out);

    /* DMA: read or write guest physical memory (RAM and ROM only, not other
     * devices; no hooks fire). Return 0 on success, nonzero if any byte of
     * the range is not memory. */
    int (*mem_read)(void *host, uint64_t addr, void *buf, size_t len);
    int (*mem_write)(void *host, uint64_t addr, const void *buf, size_t len);

    /* Guest instructions retired so far: the machine's clock. A timer model
     * computes elapsed time from differences in this. */
    uint64_t (*icount)(void *host);

    /* Ask to be called back through the peripheral's `tick` when the clock
     * (icount) reaches `deadline`. Replaces any earlier request from this
     * device. A timer peripheral that fires every N instructions calls this
     * with icount()+N, raises its IRQ from `tick`, and schedules the next
     * one. The callback fires even while the CPU is in WFI -- ladybug jumps
     * the clock forward to it -- so a firmware that sleeps waiting for a
     * timer still makes progress. Pass 0 to cancel. */
    void (*schedule)(void *host, uint64_t deadline);

    /* One byte of console receive data (from --console-in) into *out.
     * Returns 0 on success, nonzero when none is available -- which, unlike
     * fuzz_input, does not end the run. For a UART whose rx is "console".
     * Added in ABI 3; guard with struct_size before calling. */
    int (*console_read)(void *host, uint8_t *out);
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

    /* Snapshot support, for fuzzing: a restored machine must be exactly the
     * machine that was saved, device state included. `save` writes the
     * device's state into `buf` (up to `cap` bytes) and returns how many
     * bytes it needs -- called with cap 0 to ask. `restore` puts a saved
     * state back and returns 0, or nonzero if the blob is not one it wrote.
     * Both may be NULL for a device with no state worth saving; ladybug
     * then resets it on restore instead. */
    size_t (*save)(void *dev, void *buf, size_t cap);
    int (*restore)(void *dev, const void *buf, size_t len);

    /* The scheduled callback (see host `schedule`). `now` is the clock value
     * that triggered it, which is at or past the requested deadline. May be
     * NULL for a device with no timers. */
    void (*tick)(void *dev, uint64_t now);
} lb_peripheral;

/* Optional instrumentation a plugin may attach to the whole machine. */
typedef struct lb_hooks {
    uint32_t struct_size;
    void *ctx;
    /* Called on entry to every translated block. May be NULL. */
    void (*on_block)(void *ctx, uint64_t pc);
} lb_hooks;

/* What `ladybug_plugin_init` returns. */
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

LB_EXPORT const lb_plugin *ladybug_plugin_init(void);

#ifdef __cplusplus
}
#endif

#endif /* LADYBUG_PLUGIN_H */
