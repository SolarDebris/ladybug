/* PLAN.md M30 CV-3: an nRF52840 application on nrfx 3.4's SPIM driver
 * (BSD-3-Clause) using SPIM3's hardware chip select (use_hw_ss: PSEL.CSN,
 * CSNPOL, IFTIMING.CSNDUR) on a W25Q32 whose select is P0.20 -- no GPIO
 * toggled by software. It prints the registers nrfx wrote, the flash's
 * JEDEC ID, a 256-byte page programmed and read back (EasyDMA, one
 * transfer each), and then, with the polarity turned active-high, the ID
 * read again: the flash is selected only between transfers and answers
 * nothing (ff ff ff). The console is UARTE0 (P0.06). No QEMU has an nRF52:
 * the check is the device's own.
 */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include "nrfx_spim.h"

static char txbuf[128];

static void uarte_init(void)
{
    NRF_UARTE0->PSEL.TXD = 6;
    NRF_UARTE0->BAUDRATE = UARTE_BAUDRATE_BAUDRATE_Baud115200;
    NRF_UARTE0->ENABLE = UARTE_ENABLE_ENABLE_Enabled;
}

static void say(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(txbuf, sizeof txbuf, fmt, ap);
    va_end(ap);
    if (n > (int)sizeof txbuf - 1)
        n = sizeof txbuf - 1;
    NRF_UARTE0->EVENTS_ENDTX = 0;
    NRF_UARTE0->TXD.PTR = (uint32_t)txbuf;
    NRF_UARTE0->TXD.MAXCNT = (uint32_t)n;
    NRF_UARTE0->TASKS_STARTTX = 1;
    while (!NRF_UARTE0->EVENTS_ENDTX) {
    }
}

static int failures;

static void check(const char *what, int ok)
{
    say("%s: %s\r\n", what, ok ? "ok" : "FAILED");
    if (!ok)
        failures++;
}

static const nrfx_spim_t spim = NRFX_SPIM_INSTANCE(3);

static int spi(uint8_t *tx, size_t tn, uint8_t *rx, size_t rn)
{
    nrfx_spim_xfer_desc_t d = NRFX_SPIM_XFER_TRX(tx, tn, rx, rn);
    return nrfx_spim_xfer(&spim, &d, 0) == NRFX_SUCCESS;
}

static int init(bool active_high)
{
    nrfx_spim_config_t sc = NRFX_SPIM_DEFAULT_CONFIG(31, 30, 29, 20);
    sc.use_hw_ss = true;
    sc.ss_active_high = active_high;
    sc.ss_duration = 0x10;
    return nrfx_spim_init(&spim, &sc, NULL, NULL) == NRFX_SUCCESS;
}

static uint8_t tx[4 + 256], rx[4 + 300];

int main(void)
{
    uarte_init();
    say("spim3: start\r\n");

    check("spim3 init (hardware chip select)", init(false));
    say("spim3: psel.csn %08lx csnpol %lu csndur %lu\r\n", (unsigned long)NRF_SPIM3->PSEL.CSN,
        (unsigned long)NRF_SPIM3->CSNPOL, (unsigned long)NRF_SPIM3->IFTIMING.CSNDUR);
    check("csn registers", NRF_SPIM3->PSEL.CSN == 20 && NRF_SPIM3->CSNPOL == 0 && NRF_SPIM3->IFTIMING.CSNDUR == 0x10);

    tx[0] = 0x9f;
    spi(tx, 1, rx, 4);
    say("flash: jedec %02x %02x %02x\r\n", rx[1], rx[2], rx[3]);
    check("flash selected by the hardware chip select", rx[1] == 0xef && rx[2] == 0x40 && rx[3] == 0x16);

    tx[0] = 0x06;                                             /* WREN */
    spi(tx, 1, NULL, 0);
    tx[0] = 0x20; tx[1] = 0x00; tx[2] = 0x30; tx[3] = 0x00;   /* sector erase at 0x3000 */
    spi(tx, 4, NULL, 0);
    tx[0] = 0x06;
    spi(tx, 1, NULL, 0);
    tx[0] = 0x02; tx[1] = 0x00; tx[2] = 0x30; tx[3] = 0x00;   /* page program */
    for (int i = 0; i < 256; i++)
        tx[4 + i] = (uint8_t)(i * 7 + 1);
    spi(tx, sizeof tx, NULL, 0);
    tx[0] = 0x03;                                             /* read 300 bytes */
    memset(rx, 0, sizeof rx);
    spi(tx, 4, rx, sizeof rx);
    int same = 1;
    for (int i = 0; i < 256; i++)
        same &= rx[4 + i] == (uint8_t)(i * 7 + 1);
    say("flash: read %02x %02x .. %02x, then %02x\r\n", rx[4], rx[5], rx[4 + 255], rx[4 + 256]);
    check("flash page read back", same && rx[4 + 256] == 0xff && rx[4 + 299] == 0xff);

    nrfx_spim_uninit(&spim);
    check("spim3 init (active high)", init(true));
    say("spim3: csnpol %lu\r\n", (unsigned long)NRF_SPIM3->CSNPOL);
    tx[0] = 0x9f;
    memset(rx, 0, 4);
    spi(tx, 1, rx, 4);
    say("flash: jedec %02x %02x %02x\r\n", rx[1], rx[2], rx[3]);
    check("flash not selected while the active-high select is up", rx[1] == 0xff && rx[2] == 0xff && rx[3] == 0xff);

    say("spim3: done, %d failed\r\n", failures);
    for (;;) {
        __WFE();
    }
}
