/* t_hello: boot on Cortex-M0, print, finish. */
#include "rt.h"
int main(void) { puts_("hello from ladybug cortex-m0\n"); report("hello", "const", 0x600dcafeu); return 0; }
