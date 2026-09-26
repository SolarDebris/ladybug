/* t_hello: boot, print, finish. */
#include "common.h"
int main(void) {
    puts_("hello from ladybug mips32\n");
    report("hello", "const", 0x600dcafeu);
    return 0;
}
