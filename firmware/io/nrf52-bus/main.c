/* PLAN.md M29 CV-2: an nRF52840 application on nrfx 3.4's TWIM and SPIM
 * drivers (BSD-3-Clause) -- TWIM0 with its event handler (interrupt-driven)
 * on a 24C32 EEPROM at 0x50 and a TMP102-style sensor at 0x48, SPIM1
 * (blocking, its chip select on P0.25) on a W25Q32 -- printing what it reads
 * back. The console is UARTE0 (P0.06) by EasyDMA. No QEMU has an nRF52 to
 * compare with: the check is the devices' own (the boot counter written
 * back to the EEPROM's file, the page and the flash read back as written).
 */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include "nrfx_twim.h"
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

/* ---- TWIM0, interrupt-driven ---- */
static const nrfx_twim_t twim = NRFX_TWIM_INSTANCE(0);
static volatile int twim_done;
static volatile nrfx_twim_evt_type_t twim_result;

static void twim_handler(nrfx_twim_evt_t const *evt, void *ctx)
{
    (void)ctx;
    twim_result = evt->type;
    twim_done = 1;
}

/* nrfx_irqs_nrf52840.h names nrfx_twim_0_irq_handler the vector table's handler. */

/* One transfer, waited for; the driver's event, or -1 if it refused it. */
static int i2c(nrfx_twim_xfer_desc_t const *desc)
{
    twim_done = 0;
    if (nrfx_twim_xfer(&twim, desc, 0) != NRFX_SUCCESS)
        return -1;
    while (!twim_done) {
        __WFE();
    }
    return twim_result;
}

static int i2c_write(uint8_t addr, uint8_t *buf, size_t n)
{
    nrfx_twim_xfer_desc_t d = NRFX_TWIM_XFER_DESC_TX(addr, buf, n);
    return i2c(&d);
}

static int i2c_txrx(uint8_t addr, uint8_t *tx, size_t tn, uint8_t *rx, size_t rn)
{
    nrfx_twim_xfer_desc_t d = NRFX_TWIM_XFER_DESC_TXRX(addr, tx, tn, rx, rn);
    return i2c(&d);
}

static void eeprom(void)
{
    uint8_t a[2] = { 0x00, 0x00 }, b[4];
    int r = i2c_txrx(0x50, a, 2, b, 2);
    unsigned boots = (b[0] == 0xff && b[1] == 0xff) ? 0 : (b[0] | b[1] << 8);
    boots++;
    say("eeprom: read %s, boot %u\r\n", r == NRFX_TWIM_EVT_DONE ? "done" : "error", boots);
    uint8_t w[4] = { 0x00, 0x00, boots & 0xff, boots >> 8 };
    check("eeprom counter written", i2c_write(0x50, w, 4) == NRFX_TWIM_EVT_DONE);

    static uint8_t page[2 + 32], back[32];
    page[0] = 0x01;
    page[1] = 0x00;
    for (int i = 0; i < 32; i++)
        page[2 + i] = (uint8_t)(i * 7 + 3);
    check("eeprom page written", i2c_write(0x50, page, sizeof page) == NRFX_TWIM_EVT_DONE);
    memset(back, 0, sizeof back);
    i2c_txrx(0x50, page, 2, back, sizeof back);
    check("eeprom page read back", memcmp(back, page + 2, 32) == 0);

    uint8_t z = 0;
    r = i2c_write(0x51, &z, 1);
    say("absent 0x51: %s\r\n", r == NRFX_TWIM_EVT_ADDRESS_NACK ? "address nack" :
                               r == NRFX_TWIM_EVT_DONE ? "done" : "other");
}

static void sensor(void)
{
    for (int i = 0; i < 3; i++) {
        uint8_t reg = 0x00, t[2] = { 0, 0 };
        int r = i2c_txrx(0x48, &reg, 1, t, 2);
        int raw = (t[0] << 4) | (t[1] >> 4);
        say("sensor: %s, %d.%02d C\r\n", r == NRFX_TWIM_EVT_DONE ? "done" : "error", raw / 16,
            (raw % 16) * 100 / 16);
    }
}

/* ---- SPIM1, blocking ---- */
static const nrfx_spim_t spim = NRFX_SPIM_INSTANCE(1);

static int spi(uint8_t *tx, size_t tn, uint8_t *rx, size_t rn)
{
    nrfx_spim_xfer_desc_t d = NRFX_SPIM_XFER_TRX(tx, tn, rx, rn);
    return nrfx_spim_xfer(&spim, &d, 0) == NRFX_SUCCESS;
}

static uint8_t flash_status(void)
{
    uint8_t c[1] = { 0x05 }, r[2];
    spi(c, 1, r, 2);
    return r[1];
}

static void flash(void)
{
    uint8_t c[4] = { 0x9f }, r[4];
    spi(c, 1, r, 4);
    say("flash: jedec %02x %02x %02x\r\n", r[1], r[2], r[3]);
    uint8_t wren[1] = { 0x06 };
    spi(wren, 1, NULL, 0);
    say("flash: status %02x after WREN\r\n", flash_status());
    uint8_t se[4] = { 0x20, 0x00, 0x10, 0x00 };
    spi(se, 4, NULL, 0);
    static uint8_t pp[4 + 16] = { 0x02, 0x00, 0x10, 0x00 };
    memcpy(pp + 4, "hello from spim!", 16);
    spi(wren, 1, NULL, 0);
    spi(pp, sizeof pp, NULL, 0);
    static uint8_t rd[4] = { 0x03, 0x00, 0x10, 0x00 }, got[4 + 20];
    memset(got, 0, sizeof got);
    spi(rd, 4, got, sizeof got);
    say("flash: read \"%.16s\" then %02x\r\n", (char *)got + 4, got[4 + 16]);
    check("flash page read back", memcmp(got + 4, "hello from spim!", 16) == 0 && got[4 + 16] == 0xff);
}

int main(void)
{
    uarte_init();
    say("bus: start\r\n");

    nrfx_twim_config_t tc = NRFX_TWIM_DEFAULT_CONFIG(27, 26);
    int ok = nrfx_twim_init(&twim, &tc, twim_handler, NULL) == NRFX_SUCCESS;
    nrfx_twim_enable(&twim);
    check("twim init", ok);
    eeprom();
    sensor();

    nrfx_spim_config_t sc = NRFX_SPIM_DEFAULT_CONFIG(31, 30, 29, 25);
    check("spim init", nrfx_spim_init(&spim, &sc, NULL, NULL) == NRFX_SUCCESS);
    flash();

    say("bus: done, %d failed\r\n", failures);
    for (;;) {
        __WFE();
    }
}
