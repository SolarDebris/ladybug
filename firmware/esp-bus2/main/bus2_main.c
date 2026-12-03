/* The ESP32-C3/S3 second bus app (PLAN.md M30, CV-3): ESP-IDF's spi_master
 * on SPI2 with DMA (GDMA's channel for SPI2) and a W25Q32 on CS0, moving a
 * 256-byte page -- more than the 64 bytes of W0-W15 -- out and back; then
 * its i2c_slave driver (v1) on I2C0 at 0x28, answering a master on the bus
 * (plugins/lib/esp_bus.lua's peer) with what it was sent, upper-cased.
 * Espressif's QEMU fork has neither controller on these chips: the check is
 * the devices' own (the page read back as written, the master's read).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "esp_err.h"
#include "esp_heap_caps.h"
#include "driver/spi_master.h"
#include "driver/i2c_slave.h"

static int failures;

static void check(const char *what, int ok)
{
    printf("%s: %s\n", what, ok ? "ok" : "FAILED");
    if (!ok) {
        failures++;
    }
}

static spi_device_handle_t flash;

static esp_err_t spi(const uint8_t *tx, uint8_t *rx, size_t n)
{
    spi_transaction_t t = {
        .length = n * 8,
        .tx_buffer = tx,
        .rx_buffer = rx,
    };
    return spi_device_polling_transmit(flash, &t);
}

static unsigned sum(const uint8_t *p, size_t n)
{
    unsigned s = 0;
    for (size_t i = 0; i < n; i++) {
        s = s * 31 + p[i];
    }
    return s;
}

static void spi_dma_part(void)
{
    spi_bus_config_t buscfg = {
        .miso_io_num = 2,
        .mosi_io_num = 6,
        .sclk_io_num = 7,
        .quadwp_io_num = -1,
        .quadhd_io_num = -1,
        .max_transfer_sz = 4096,
    };
    check("spi bus (dma)", spi_bus_initialize(SPI2_HOST, &buscfg, SPI_DMA_CH_AUTO) == ESP_OK);
    spi_device_interface_config_t devcfg = {
        .clock_speed_hz = 10 * 1000 * 1000,
        .mode = 0,
        .spics_io_num = 10,
        .queue_size = 1,
    };
    check("spi device", spi_bus_add_device(SPI2_HOST, &devcfg, &flash) == ESP_OK);

    uint8_t *tx = heap_caps_calloc(1, 512, MALLOC_CAP_DMA);
    uint8_t *rx = heap_caps_calloc(1, 512, MALLOC_CAP_DMA);
    tx[0] = 0x9f;
    esp_err_t r = spi(tx, rx, 4);
    printf("flash: %s, jedec %02x %02x %02x\n", esp_err_to_name(r), rx[1], rx[2], rx[3]);

    tx[0] = 0x06;                                             /* WREN */
    spi(tx, NULL, 1);
    tx[0] = 0x20; tx[1] = 0x00; tx[2] = 0x20; tx[3] = 0x00;   /* sector erase at 0x2000 */
    spi(tx, NULL, 4);
    tx[0] = 0x06;
    spi(tx, NULL, 1);
    tx[0] = 0x02; tx[1] = 0x00; tx[2] = 0x20; tx[3] = 0x00;   /* page program, 256 bytes */
    for (int i = 0; i < 256; i++) {
        tx[4 + i] = (uint8_t) (i * 11 + 5);
    }
    r = spi(tx, NULL, 4 + 256);
    printf("flash: page program %s, sum %08x\n", esp_err_to_name(r), sum(tx + 4, 256));

    memset(tx, 0, 512);
    tx[0] = 0x03; tx[1] = 0x00; tx[2] = 0x20; tx[3] = 0x00;   /* read 300 bytes */
    memset(rx, 0, 512);
    r = spi(tx, rx, 4 + 300);
    int same = 1;
    for (int i = 0; i < 256; i++) {
        same &= rx[4 + i] == (uint8_t) (i * 11 + 5);
    }
    printf("flash: read %s, sum %08x, then %02x %02x\n", esp_err_to_name(r), sum(rx + 4, 256),
           rx[4 + 256], rx[4 + 299]);
    check("flash page read back by dma", same && rx[4 + 256] == 0xff && rx[4 + 299] == 0xff);
    free(tx);
    free(rx);
}

static SemaphoreHandle_t got;

static bool on_recv(i2c_slave_dev_handle_t s, const i2c_slave_rx_done_event_data_t *e, void *arg)
{
    BaseType_t woken = pdFALSE;
    xSemaphoreGiveFromISR(got, &woken);
    return woken == pdTRUE;
}

static void i2c_slave_part(void)
{
    i2c_slave_config_t cfg = {
        .i2c_port = I2C_NUM_0,
        .sda_io_num = 4,
        .scl_io_num = 5,
        .clk_source = I2C_CLK_SRC_DEFAULT,
        .send_buf_depth = 256,
        .slave_addr = 0x28,
        .addr_bit_len = I2C_ADDR_BIT_LEN_7,
    };
    i2c_slave_dev_handle_t slave;
    check("i2c slave", i2c_new_slave_device(&cfg, &slave) == ESP_OK);
    got = xSemaphoreCreateBinary();
    i2c_slave_event_callbacks_t cbs = { .on_recv_done = on_recv };
    check("i2c slave callbacks", i2c_slave_register_event_callbacks(slave, &cbs, NULL) == ESP_OK);

    static uint8_t buf[17], reply[16];
    memset(buf, 0, sizeof(buf));
    check("i2c slave receive", i2c_slave_receive(slave, buf, 16) == ESP_OK);
    int ok = xSemaphoreTake(got, pdMS_TO_TICKS(1000)) == pdTRUE;
    printf("slave: %s \"%s\"\n", ok ? "received" : "timed out", (char *) buf);
    check("i2c slave received", ok && strcmp((char *) buf, "hello, i2c slave") == 0);
    for (int i = 0; i < 16; i++) {
        reply[i] = (uint8_t) toupper(buf[i]);
    }
    check("i2c slave transmit", i2c_slave_transmit(slave, reply, 16, 1000) == ESP_OK);
    vTaskDelay(pdMS_TO_TICKS(20));
    printf("slave: reply sent\n");
}

void app_main(void)
{
    printf("bus2: start\n");
    spi_dma_part();
    i2c_slave_part();
    printf("bus2: done, %d failed\n", failures);
    for (;;) {
        vTaskDelay(1000 / portTICK_PERIOD_MS);
    }
}
