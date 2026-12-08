/* The ESP32-C3/S3 bus app (PLAN.md M29, CV-2): ESP-IDF's i2c_master driver
 * on I2C0 with a 24C32 EEPROM at 0x50 and a TMP102-style sensor at 0x48,
 * and its spi_master driver on SPI2 (CPU mode, no DMA) with a W25Q32 on CS0,
 * printing what it reads back. Espressif's QEMU fork has neither controller
 * on these chips: the check is the devices' own (pages and flash read back
 * as written, the sensor's values, an absent address NACKed).
 */
#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_err.h"
#include "driver/i2c_master.h"
#include "driver/spi_master.h"

static int failures;

static void check(const char *what, int ok)
{
    printf("%s: %s\n", what, ok ? "ok" : "FAILED");
    if (!ok) {
        failures++;
    }
}

static void i2c_part(void)
{
    i2c_master_bus_config_t bus_config = {
        .i2c_port = I2C_NUM_0,
        .sda_io_num = 4,
        .scl_io_num = 5,
        .clk_source = I2C_CLK_SRC_DEFAULT,
        .glitch_ignore_cnt = 7,
        .flags.enable_internal_pullup = true,
    };
    i2c_master_bus_handle_t bus;
    check("i2c bus", i2c_new_master_bus(&bus_config, &bus) == ESP_OK);
    i2c_device_config_t ee_config = {
        .dev_addr_length = I2C_ADDR_BIT_LEN_7,
        .device_address = 0x50,
        .scl_speed_hz = 100000,
    };
    i2c_master_dev_handle_t ee, sensor;
    check("eeprom device", i2c_master_bus_add_device(bus, &ee_config, &ee) == ESP_OK);
    i2c_device_config_t sensor_config = ee_config;
    sensor_config.device_address = 0x48;
    check("sensor device", i2c_master_bus_add_device(bus, &sensor_config, &sensor) == ESP_OK);

    uint8_t a[2] = { 0x00, 0x00 }, b[2] = { 0, 0 };
    esp_err_t r = i2c_master_transmit_receive(ee, a, 2, b, 2, 100);
    unsigned boots = (b[0] == 0xff && b[1] == 0xff) ? 0 : (b[0] | b[1] << 8);
    printf("eeprom: %s, boot %u\n", esp_err_to_name(r), boots + 1);
    boots++;
    uint8_t w[4] = { 0x00, 0x00, boots & 0xff, boots >> 8 };
    check("eeprom counter written", i2c_master_transmit(ee, w, 4, 100) == ESP_OK);

    static uint8_t page[2 + 32], back[32];
    page[0] = 0x01;
    page[1] = 0x00;
    for (int i = 0; i < 32; i++) {
        page[2 + i] = (uint8_t) (i * 7 + 3);
    }
    check("eeprom page written", i2c_master_transmit(ee, page, sizeof(page), 100) == ESP_OK);
    memset(back, 0, sizeof(back));
    r = i2c_master_transmit_receive(ee, page, 2, back, sizeof(back), 100);
    check("eeprom page read back", r == ESP_OK && memcmp(back, page + 2, 32) == 0);

    for (int i = 0; i < 3; i++) {
        uint8_t reg = 0x00, t[2] = { 0, 0 };
        r = i2c_master_transmit_receive(sensor, &reg, 1, t, 2, 100);
        int raw = (t[0] << 4) | (t[1] >> 4);
        printf("sensor: %s, %d.%02d C\n", esp_err_to_name(r), raw / 16, (raw % 16) * 100 / 16);
    }

    r = i2c_master_probe(bus, 0x51, 100);
    printf("probe 0x51: %s\n", esp_err_to_name(r));
    r = i2c_master_probe(bus, 0x50, 100);
    printf("probe 0x50: %s\n", esp_err_to_name(r));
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

static void spi_part(void)
{
    spi_bus_config_t buscfg = {
        .miso_io_num = 2,
        .mosi_io_num = 6,
        .sclk_io_num = 7,
        .quadwp_io_num = -1,
        .quadhd_io_num = -1,
        .max_transfer_sz = 64,
    };
    check("spi bus", spi_bus_initialize(SPI2_HOST, &buscfg, SPI_DMA_DISABLED) == ESP_OK);
    spi_device_interface_config_t devcfg = {
        .clock_speed_hz = 10 * 1000 * 1000,
        .mode = 0,
        .spics_io_num = 10,
        .queue_size = 1,
    };
    check("spi device", spi_bus_add_device(SPI2_HOST, &devcfg, &flash) == ESP_OK);

    uint8_t id_tx[4] = { 0x9f, 0, 0, 0 }, id_rx[4] = { 0 };
    esp_err_t r = spi(id_tx, id_rx, 4);
    printf("flash: %s, jedec %02x %02x %02x\n", esp_err_to_name(r), id_rx[1], id_rx[2], id_rx[3]);
    uint8_t wren[1] = { 0x06 };
    spi(wren, NULL, 1);
    uint8_t st_tx[2] = { 0x05, 0 }, st_rx[2] = { 0 };
    spi(st_tx, st_rx, 2);
    printf("flash: status %02x after WREN\n", st_rx[1]);
    uint8_t se[4] = { 0x20, 0x00, 0x10, 0x00 };
    spi(se, NULL, 4);
    static uint8_t pp[4 + 16] = { 0x02, 0x00, 0x10, 0x00 };
    memcpy(pp + 4, "hello from spi2!", 16);
    spi(wren, NULL, 1);
    spi(pp, NULL, sizeof(pp));
    static uint8_t rd[4 + 20] = { 0x03, 0x00, 0x10, 0x00 }, got[4 + 20];
    memset(got, 0, sizeof(got));
    r = spi(rd, got, sizeof(got));
    printf("flash: %s, read \"%.16s\" then %02x\n", esp_err_to_name(r), (char *) got + 4, got[4 + 16]);
    check("flash page read back", memcmp(got + 4, "hello from spi2!", 16) == 0 && got[4 + 16] == 0xff);
}

void app_main(void)
{
    printf("bus: start\n");
    i2c_part();
    spi_part();
    printf("bus: done, %d failed\n", failures);
    for (;;) {
        vTaskDelay(1000 / portTICK_PERIOD_MS);
    }
}
