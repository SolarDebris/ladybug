/*
 * heap.c -- FZ-4's sanitizer target (PLAN.md M28): heap bugs that do not
 * crash, for `ladybug fuzz --sanitize` to find.
 *
 * A packet of 48 bytes, read as target.c reads it (a status poll, then a
 * byte at a time from an unmodelled device: FZ_MMIO=ADDR, or FZ_CM for
 * the Cortex-M build's own vector table), is a list of commands:
 *
 *   'N' len bytes...  name: copy `len` bytes into a 12-byte allocation.
 *                     `len` is checked against the packet, not the
 *                     allocation -- the planted heap overflow. Up to four
 *                     bytes over land in the slack the allocator rounds up
 *                     to: no crash, nothing to see (more overwrite the next
 *                     block's header, which the free after may trip on).
 *   'O' v             open a session (an allocation) holding v
 *   'C'               close it: freed, but `cur` is not cleared -- the
 *                     planted use-after-free, with
 *   'V'               view it: add the session's value to a total (a read
 *                     of freed memory: no crash, the bytes are still there)
 *   anything else     ends the packet
 *
 * The allocator is FreeRTOS's API (pvPortMalloc/vPortFree) over a small
 * first-fit heap with block headers in the style of heap_4.c -- written
 * for this test, not FreeRTOS's code -- so the sanitizer's FreeRTOS hooks
 * are what find the bugs.
 */
#include <stddef.h>
#include <stdint.h>

#if defined(FZ_CM)
#define FZ_MMIO 0x40004000u
#endif
#define FZ_DATA (*(volatile uint8_t *)(FZ_MMIO))
#define FZ_STATUS (*(volatile uint32_t *)(FZ_MMIO + 4))

#define PACKET 48
#define HEAP_SIZE 2048

/* -- the allocator --------------------------------------------------------- */

typedef struct block {
    struct block *next; /* the next free block, by address */
    size_t size;        /* the whole block, header included */
} block_t;

static uint8_t heap[HEAP_SIZE] __attribute__((aligned(8)));
static block_t start, *end_marker;
static int heap_ready;

static void heap_init(void) {
    block_t *first = (block_t *)heap;
    end_marker = (block_t *)(heap + HEAP_SIZE - sizeof(block_t));
    end_marker->size = 0;
    end_marker->next = NULL;
    first->size = (size_t)((uint8_t *)end_marker - heap);
    first->next = end_marker;
    start.next = first;
    start.size = 0;
    heap_ready = 1;
}

__attribute__((noinline)) void *pvPortMalloc(size_t want) {
    if (!heap_ready) heap_init();
    if (want == 0) return NULL;
    size_t need = (want + sizeof(block_t) + 7u) & ~(size_t)7u;
    block_t *prev = &start, *b = start.next;
    while (b->size < need && b->next != NULL) {
        prev = b;
        b = b->next;
    }
    if (b == end_marker) return NULL;
    if (b->size - need > 2 * sizeof(block_t)) {
        block_t *rest = (block_t *)((uint8_t *)b + need);
        rest->size = b->size - need;
        rest->next = b->next;
        b->size = need;
        prev->next = rest;
    } else {
        prev->next = b->next;
    }
    b->next = NULL;
    return (uint8_t *)b + sizeof(block_t);
}

__attribute__((noinline)) void vPortFree(void *pv) {
    if (pv == NULL) return;
    block_t *b = (block_t *)((uint8_t *)pv - sizeof(block_t));
    /* Back into the free list in address order, joined to its neighbours. */
    block_t *it = &start;
    while (it->next < b) it = it->next;
    if (it != &start && (uint8_t *)it + it->size == (uint8_t *)b) {
        it->size += b->size;
        b = it;
    } else {
        b->next = it->next;
        it->next = b;
    }
    if (b->next != end_marker && (uint8_t *)b + b->size == (uint8_t *)b->next) {
        b->size += b->next->size;
        b->next = b->next->next;
    }
}

/* -- the parser ------------------------------------------------------------ */

struct session {
    uint32_t magic;
    uint32_t value;
};
static struct session *cur;
volatile uint32_t total;

__attribute__((noinline)) void parse(const uint8_t *p, unsigned n) {
    unsigned i = 0;
    while (i < n) {
        uint8_t cmd = p[i++];
        if (cmd == 'N') {
            if (i >= n) return;
            unsigned len = p[i++];
            if (len > n - i) return; /* the bug: the packet's bound, not the 12 bytes' */
            uint8_t *name = pvPortMalloc(12);
            if (!name) return;
            for (unsigned k = 0; k < len; k++) name[k] = p[i + k];
            total += name[0];
            vPortFree(name);
            i += len;
        } else if (cmd == 'O') {
            if (i >= n) return;
            if (!cur) {
                cur = pvPortMalloc(sizeof *cur);
                if (!cur) return;
                cur->magic = 0x5e55;
            }
            cur->value = p[i++];
        } else if (cmd == 'C') {
            if (cur) vPortFree(cur); /* the bug: `cur` stays */
        } else if (cmd == 'V') {
            if (cur) total += cur->value;
        } else {
            return;
        }
    }
}

static void wait_ready(void) {
    while ((FZ_STATUS & 1) == 0) {
    }
}

int main(void) {
    uint8_t packet[PACKET];
    for (;;) {
        wait_ready();
        for (int i = 0; i < PACKET; i++) packet[i] = FZ_DATA;
        parse(packet, PACKET);
    }
}

#if defined(FZ_CM)
/* The Cortex-M build's own vectors, as fuzz/src/parser.c's: no runtime,
 * no .data (nothing here is initialised but to zero, and the machine's
 * RAM starts zeroed). A fault stops at the udf. */
void Reset_Handler(void) { main(); }
__attribute__((naked)) void HardFault_Handler(void) { __asm__ volatile("udf #0"); }
extern uint32_t _estack;
__attribute__((section(".isr_vector"), used)) void (*const vt[16])(void) = {
    (void (*)(void))&_estack, Reset_Handler, HardFault_Handler, HardFault_Handler, HardFault_Handler,
    HardFault_Handler, HardFault_Handler, 0, 0, 0, 0, 0, 0, 0, 0, 0,
};
#endif
