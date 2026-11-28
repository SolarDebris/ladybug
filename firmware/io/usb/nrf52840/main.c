/* PLAN.md M28 IO-3: a CDC-ACM echo on an nRF52840's USBD through TinyUSB
 * 0.19.0's dcd_nrf5x and CDC class (MIT), on nrfx 3.4's MDK (BSD-3) --
 * TinyUSB's cdc_msc example minus the MSC, with its nRF BSP's start-up
 * (the HFXO for the USBD, the USB power events) done here by hand. The
 * console is UARTE0 (P0.06) by EasyDMA.
 */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include "nrf.h"
#include "tusb.h"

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

static volatile uint32_t ticks;
uint32_t tusb_time_millis_api(void) { return ticks++ / 1000; }
void USBD_IRQHandler(void) { tud_int_handler(0); }

/* ---- descriptors ---- */
static const tusb_desc_device_t device = {
    .bLength = sizeof(tusb_desc_device_t), .bDescriptorType = TUSB_DESC_DEVICE, .bcdUSB = 0x0200,
    .bDeviceClass = TUSB_CLASS_MISC, .bDeviceSubClass = MISC_SUBCLASS_COMMON, .bDeviceProtocol = MISC_PROTOCOL_IAD,
    .bMaxPacketSize0 = CFG_TUD_ENDPOINT0_SIZE, .idVendor = 0xCafe, .idProduct = 0x4002, .bcdDevice = 0x0100,
    .iManufacturer = 1, .iProduct = 2, .iSerialNumber = 3, .bNumConfigurations = 1,
};

const uint8_t *tud_descriptor_device_cb(void) { return (const uint8_t *)&device; }

enum { ITF_CDC, ITF_CDC_DATA, ITF_TOTAL };
#define CONFIG_LEN (TUD_CONFIG_DESC_LEN + TUD_CDC_DESC_LEN)
static const uint8_t config[] = {
    TUD_CONFIG_DESCRIPTOR(1, ITF_TOTAL, 0, CONFIG_LEN, 0x00, 100),
    TUD_CDC_DESCRIPTOR(ITF_CDC, 4, 0x81, 8, 0x02, 0x82, 64),
};

const uint8_t *tud_descriptor_configuration_cb(uint8_t index) { (void)index; return config; }

static const char *strings[] = { NULL, "TinyUSB", "ladybug nRF52840 CDC", "LB0003", "TinyUSB CDC" };
static uint16_t str_buf[32];

const uint16_t *tud_descriptor_string_cb(uint8_t index, uint16_t langid)
{
    (void)langid;
    size_t n;
    if (index == 0) {
        str_buf[1] = 0x0409;
        n = 1;
    } else {
        if (index >= sizeof strings / sizeof strings[0])
            return NULL;
        const char *s = strings[index];
        n = strlen(s);
        if (n > 31)
            n = 31;
        for (size_t i = 0; i < n; i++)
            str_buf[1 + i] = (uint8_t)s[i];
    }
    str_buf[0] = (uint16_t)((TUSB_DESC_STRING << 8) | (2 * n + 2));
    return str_buf;
}

void tud_mount_cb(void) { say("usb: configured\n"); }
void tud_umount_cb(void) { say("usb: unconfigured\n"); }

void tud_cdc_line_coding_cb(uint8_t itf, cdc_line_coding_t const *lc)
{
    (void)itf;
    say("cdc: line coding %lu %u%c%u\n", (unsigned long)lc->bit_rate, lc->data_bits, "NOEMS"[lc->parity % 5],
        lc->stop_bits == 0 ? 1 : 2);
}

extern void tusb_hal_nrf_power_event(uint32_t event);

void __attribute__((noinline)) usb_idle(void) { __asm volatile("" ::: "memory"); }

int main(void)
{
    uarte_init();
    say("\nio-usb: nRF52840 USBD, TinyUSB dcd_nrf5x CDC-ACM\n");
    tusb_rhport_init_t init = { .role = TUSB_ROLE_DEVICE, .speed = TUSB_SPEED_AUTO };
    if (!tusb_init(0, &init)) {
        say("usb: tusb_init failed\n");
        for (;;) {
        }
    }
    /* What TinyUSB's nRF BSP does from POWER's USB events: this board's
     * VBUS is always there, so the regulator is detected and ready. */
    NVIC_SetPriority(USBD_IRQn, 2);
    tusb_hal_nrf_power_event(0); /* USB_EVT_DETECTED */
    tusb_hal_nrf_power_event(2); /* USB_EVT_READY */
    say("usb: started\n");

    uint32_t echoed = 0;
    for (;;) {
        usb_idle();
        tud_task();
        if (tud_cdc_available()) {
            uint8_t buf[64];
            uint32_t n = tud_cdc_read(buf, sizeof buf);
            tud_cdc_write(buf, n);
            tud_cdc_write_flush();
            echoed += n;
            say("cdc: echoed %lu bytes (%lu total)\n", (unsigned long)n, (unsigned long)echoed);
        }
    }
}
