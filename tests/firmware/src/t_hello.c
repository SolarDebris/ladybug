/*
 * t_hello: the smallest end-to-end check. Boots from the vector table, prints
 * a line over UART and finishes. If this one fails nothing else will pass.
 */
#include "common.h"

int main(void) {
    puts_("hello from ladybug cortex-m\n");
    report("hello", "const", 0x600dcafeu);
    return 0;
}
