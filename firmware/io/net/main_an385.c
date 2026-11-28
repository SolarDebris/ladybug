/* The MPS2-AN385 (Cortex-M3) board for firmware/io/net/app.c, as QEMU's
 * mps2-an385 lays it out: UART0 (CMSDK) at 0x40004000 for the console, the
 * LAN9118 at 0x40200000 (IRQ 13, unused: the netif polls), SysTick at the
 * 25 MHz core clock for lwIP's millisecond clock.
 *
 * The LAN9118 driver is the PIO one of the datasheet (SMSC LAN9118, rev
 * 1.5): soft reset, the MAC address the EEPROM loaded, MAC_CR TXEN|RXEN|
 * FDPX, TX_CFG TX_ON; a frame out is TX command A (first and last
 * segment, the length), command B (tag, length), then the data words; a
 * frame in is an RX status word (length including the CRC) and the data
 * words, the CRC dropped.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "lwip/etharp.h"
#include "lwip/pbuf.h"
#include "lwip/sys.h"
#include "netif/ethernet.h"
#include "app.h"

#define REG(a) (*(volatile uint32_t *)(a))

/* ---- console: CMSDK UART0 ---- */
#define UART0 0x40004000u
int _write(int fd, const char *p, int n)
{
    (void)fd;
    for (int i = 0; i < n; i++) {
        while (REG(UART0 + 0x4) & 1)    /* STATE.TXFULL */
            ;
        REG(UART0 + 0x0) = (uint8_t)p[i];
    }
    return n;
}

/* ---- the clock ---- */
static volatile uint32_t ms;
void SysTick_Handler(void) { ms++; }
u32_t sys_now(void) { return ms; }

/* ---- LAN9118 ---- */
#define ETH 0x40200000u
#define RX_DATA (ETH + 0x00)
#define TX_DATA (ETH + 0x20)
#define RX_STATUS (ETH + 0x40)
#define TX_STATUS (ETH + 0x48)
#define ID_REV (ETH + 0x50)
#define INT_STS (ETH + 0x58)
#define BYTE_TEST (ETH + 0x64)
#define RX_CFG (ETH + 0x6c)
#define TX_CFG (ETH + 0x70)
#define HW_CFG (ETH + 0x74)
#define RX_FIFO_INF (ETH + 0x7c)
#define TX_FIFO_INF (ETH + 0x80)
#define PMT_CTRL (ETH + 0x84)
#define MAC_CSR_CMD (ETH + 0xa4)
#define MAC_CSR_DATA (ETH + 0xa8)
#define E2P_CMD (ETH + 0xb0)

static uint32_t mac_read(int reg)
{
    REG(MAC_CSR_CMD) = 0xc0000000u | reg;
    while (REG(MAC_CSR_CMD) & 0x80000000u)
        ;
    return REG(MAC_CSR_DATA);
}

static void mac_write(int reg, uint32_t v)
{
    REG(MAC_CSR_DATA) = v;
    REG(MAC_CSR_CMD) = 0x80000000u | reg;
    while (REG(MAC_CSR_CMD) & 0x80000000u)
        ;
}

static uint16_t phy_read(int reg)
{
    mac_write(6, (1u << 11) | ((uint32_t)reg << 6) | 1); /* MII_ACC: PHY 1, read, busy */
    while (mac_read(6) & 1)
        ;
    return (uint16_t)mac_read(7);
}

static uint8_t frame[1536];

static err_t lan_output(struct netif *nif, struct pbuf *p)
{
    (void)nif;
    uint16_t len = pbuf_copy_partial(p, frame, sizeof frame, 0);
    static uint16_t tag;
    tag++;
    REG(TX_DATA) = (1u << 13) | (1u << 12) | len;          /* first, last segment */
    REG(TX_DATA) = ((uint32_t)tag << 16) | len;
    for (uint16_t i = 0; i < len; i += 4) {
        uint32_t w = frame[i] | frame[i + 1] << 8 | frame[i + 2] << 16 | (uint32_t)frame[i + 3] << 24;
        REG(TX_DATA) = w;
    }
    while (REG(TX_FIFO_INF) & 0x00ff0000u)                   /* drain the TX status FIFO */
        (void)REG(TX_STATUS);
    return ERR_OK;
}

err_t board_netif_init(struct netif *nif)
{
    if (REG(BYTE_TEST) != 0x87654321u) {
        printf("lan9118: no BYTE_TEST (0x%08lx)\n", (unsigned long)REG(BYTE_TEST));
        return ERR_IF;
    }
    REG(HW_CFG) = 1;                                       /* SRST */
    while (REG(HW_CFG) & 1)
        ;
    while (!(REG(PMT_CTRL) & 1))                           /* READY */
        ;
    uint32_t lo = mac_read(3), hi = mac_read(2);
    nif->hwaddr[0] = lo; nif->hwaddr[1] = lo >> 8; nif->hwaddr[2] = lo >> 16; nif->hwaddr[3] = lo >> 24;
    nif->hwaddr[4] = hi; nif->hwaddr[5] = hi >> 8;
    nif->hwaddr_len = 6;
    nif->mtu = 1500;
    nif->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_ETHERNET | NETIF_FLAG_LINK_UP;
    nif->name[0] = 'e';
    nif->name[1] = '0';
    nif->output = etharp_output;
    nif->linkoutput = lan_output;
    uint16_t bsr = phy_read(1);
    mac_write(1, (1u << 20) | (1u << 3) | (1u << 2));      /* MAC_CR: FDPX, TXEN, RXEN */
    REG(TX_CFG) = 1u << 1;                                 /* TX_ON */
    REG(RX_CFG) = 0;
    printf("lan9118: id %08lx, eeprom %s, phy %04x%04x, link %s\n", (unsigned long)REG(ID_REV),
           (REG(E2P_CMD) & 0x100) ? "mac loaded" : "empty", phy_read(2), phy_read(3), (bsr & 4) ? "up" : "down");
    return ERR_OK;
}

void board_netif_poll(struct netif *nif)
{
    while (REG(RX_FIFO_INF) & 0x00ff0000u) {
        uint32_t st = REG(RX_STATUS);
        uint32_t len = (st >> 16) & 0x3fff;                /* with the CRC */
        uint32_t words = (len + 3) / 4;
        struct pbuf *p = (len > 4 && !(st & 0x8000)) ? pbuf_alloc(PBUF_RAW, len - 4, PBUF_POOL) : NULL;
        for (uint32_t i = 0; i < words; i++) {
            uint32_t w = REG(RX_DATA);
            if (i * 4 < sizeof frame) {
                frame[i * 4] = w; frame[i * 4 + 1] = w >> 8; frame[i * 4 + 2] = w >> 16; frame[i * 4 + 3] = w >> 24;
            }
        }
        if (p) {
            pbuf_take(p, frame, len - 4);
            if (nif->input(p, nif) != ERR_OK)
                pbuf_free(p);
        }
    }
}

/* ---- startup ---- */
extern uint32_t _sidata, _sdata, _edata, _sbss, _ebss, _estack;
int main(void);
void Reset_Handler(void)
{
    uint32_t *s = &_sidata, *d = &_sdata;
    while (d < &_edata)
        *d++ = *s++;
    for (d = &_sbss; d < &_ebss;)
        *d++ = 0;
    main();
    for (;;) {
    }
}
static void Default_Handler(void)
{
    printf("fault\n");
    for (;;) {
    }
}
__attribute__((section(".isr_vector"), used)) static void (*const vectors[16 + 32])(void) = {
    (void (*)(void))&_estack, Reset_Handler, Default_Handler, Default_Handler, Default_Handler,
    Default_Handler, Default_Handler, 0, 0, 0, 0, Default_Handler, Default_Handler, 0, Default_Handler,
    SysTick_Handler,
};

int main(void)
{
    REG(UART0 + 0x10) = 16;                                /* BAUDDIV */
    REG(UART0 + 0x8) = 1;                                  /* CTRL: TX enable */
    REG(0xe000e014) = 25000 - 1;                           /* SysTick: 1 ms at 25 MHz */
    REG(0xe000e018) = 0;
    REG(0xe000e010) = 7;
    printf("\nio-net: MPS2-AN385, LAN9118, lwIP 2.2.1\n");
    app_run();
    return 0;
}
