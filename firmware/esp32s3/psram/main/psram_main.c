/* The ESP32-S3 PSRAM app (PLAN.md M29, CV-2): ESP-IDF with quad PSRAM on
 * SPI1's CS1 and the cache -- its own start-up (the chip's ID, the memory
 * test through the data cache window, the heap), then a buffer from the
 * PSRAM heap written and read back through the window, and GDMA copying
 * into and out of PSRAM (esp_async_memcpy). It prints what it finds and
 * then idles: the console is the comparison.
 */
#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "esp_err.h"
#include "esp_heap_caps.h"
#include "esp_psram.h"
#include "esp_async_memcpy.h"

static int failures;

static void check(const char *what, int ok)
{
    printf("%s: %s\n", what, ok ? "ok" : "FAILED");
    if (!ok) {
        failures++;
    }
}

static uint32_t sum(const uint8_t *p, size_t n)
{
    uint32_t s = 0;
    for (size_t i = 0; i < n; i++) {
        s = s * 31 + p[i];
    }
    return s;
}

static SemaphoreHandle_t copied;

static bool IRAM_ATTR copy_done(async_memcpy_handle_t mcp, async_memcpy_event_t *event, void *arg)
{
    BaseType_t woken = pdFALSE;
    xSemaphoreGiveFromISR(copied, &woken);
    return woken == pdTRUE;
}

void app_main(void)
{
    printf("psram: start\n");
    printf("psram size: %u\n", (unsigned) esp_psram_get_size());
    printf("spiram heap: %u free\n", (unsigned) heap_caps_get_free_size(MALLOC_CAP_SPIRAM));

    /* A pattern through the window, word and byte stores, read back. */
    const size_t n = 192 * 1024;
    uint32_t *w = heap_caps_malloc(n, MALLOC_CAP_SPIRAM);
    printf("buffer in psram: %s\n", esp_ptr_external_ram(w) ? "yes" : "no");
    for (size_t i = 0; i < n / 4; i++) {
        w[i] = (uint32_t) (i * 2654435761u);
    }
    uint8_t *b = (uint8_t *) w;
    for (size_t i = 0; i < n; i += 4099) {
        b[i] ^= 0x5a;
    }
    uint32_t s = sum(b, n);
    printf("pattern sum: %08x\n", (unsigned) s);
    int ok = 1;
    for (size_t i = 0; i < n / 4; i++) {
        uint32_t want = (uint32_t) (i * 2654435761u);
        for (int k = 0; k < 4; k++) {
            if ((i * 4 + k) % 4099 == 0) {
                want ^= 0x5au << (8 * k);
            }
        }
        ok &= w[i] == want;
    }
    check("pattern", ok);

    /* GDMA into and out of PSRAM. */
    async_memcpy_config_t config = ASYNC_MEMCPY_DEFAULT_CONFIG();
    config.dma_burst_size = 32;
    async_memcpy_handle_t mcp = NULL;
    copied = xSemaphoreCreateBinary();
    esp_err_t r = esp_async_memcpy_install(&config, &mcp);
    printf("async memcpy: %s\n", esp_err_to_name(r));
    uint8_t *ext = heap_caps_aligned_alloc(64, 8192, MALLOC_CAP_SPIRAM);
    uint8_t *in = heap_caps_aligned_alloc(64, 8192, MALLOC_CAP_INTERNAL | MALLOC_CAP_DMA);
    for (int i = 0; i < 8192; i++) {
        in[i] = (uint8_t) (i * 13 + 1);
    }
    memset(ext, 0, 8192);
    esp_err_t e = esp_async_memcpy(mcp, ext, in, 4096, copy_done, NULL);
    int took = e == ESP_OK && xSemaphoreTake(copied, pdMS_TO_TICKS(1000)) == pdTRUE;
    printf("dma to psram: %s, %s, sum %08x\n", esp_err_to_name(e), took ? "done" : "no interrupt",
           (unsigned) sum(ext, 4096));
    check("dma to psram", took && memcmp(ext, in, 4096) == 0);
    memset(in, 0, 8192);
    e = esp_async_memcpy(mcp, in, ext, 2048, copy_done, NULL);
    took = e == ESP_OK && xSemaphoreTake(copied, pdMS_TO_TICKS(1000)) == pdTRUE;
    printf("dma from psram: %s, %s, sum %08x\n", esp_err_to_name(e), took ? "done" : "no interrupt",
           (unsigned) sum(in, 4096));
    check("dma from psram", took && in[0] == 1 && in[2047] == (uint8_t) (2047 * 13 + 1) && in[2048] == 0);
    printf("ext sum: %08x\n", (unsigned) sum(ext, 8192));

    heap_caps_free(w);
    printf("spiram heap: %u free\n", (unsigned) heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
    printf("psram: done, %d failed\n", failures);
    for (;;) {
        vTaskDelay(1000 / portTICK_PERIOD_MS);
    }
}
