/* t_hello: the UART and the output contract. */
#include "common.h"

int main(void) {
    puts_("hello from rv32imac\n");
    report("t_hello", "magic", 0xc0ffee00u);
    return 0;
}
