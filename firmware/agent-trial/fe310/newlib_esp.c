/* What the SDK's own toolchain (riscv64-unknown-elf, a stock newlib) gives
 * and Espressif's newlib, built for ESP-IDF, does not:
 *
 * - __getreent: ESP's newlib is built with __DYNAMIC_REENT__ (ESP-IDF supplies
 *   one reent per task); a single-threaded bare-metal program has one,
 *   newlib's global one.
 * - _init from __libc_init_array: a stock newlib calls _init (the BSP's
 *   clock, UART and trap setup, bsp/env/freedom-e300-hifive1/init.c) before
 *   the constructors; ESP's is built without HAVE_INIT_FINI. A constructor
 *   of the highest priority calls it in the same place.
 */
#include <reent.h>

struct _reent *__getreent(void)
{
    return _GLOBAL_REENT;
}

extern void _init(void);

static void __attribute__((constructor(101))) call_bsp_init(void)
{
    _init();
}
