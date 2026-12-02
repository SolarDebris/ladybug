/* The ESP32-S3 crypto app (PLAN.md M29, CV-2): firmware/esp32c3/crypto's
 * tests on the S3's blocks -- mbedTLS's own self-tests on the hardware AES,
 * SHA (here with SHA-384 and SHA-512) and MPI (the AES, SHA and RSA blocks
 * and GDMA), the SHA-512 variants the S3 adds (512/224, 512/256, 512/t),
 * GDMA's memory-to-memory channel through esp_async_memcpy, then the HMAC
 * peripheral and the Digital Signature peripheral (4096 bits here) on
 * ESP-IDF's own test vectors, their keys burned into the eFuse image first.
 * It prints what it finds and then idles: the console is the comparison.
 */
#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "esp_err.h"
#include "esp_efuse.h"
#include "esp_hmac.h"
#include "esp_ds.h"
#include "esp_async_memcpy.h"
#include "esp32s3/rom/digital_signature.h"
#include "mbedtls/aes.h"
#include "mbedtls/sha1.h"
#include "mbedtls/sha256.h"
#include "mbedtls/sha512.h"
#include "mbedtls/gcm.h"
#include "mbedtls/bignum.h"
#include "mbedtls/rsa.h"
#include "mbedtls/md5.h"
#include "sha512_alt.h"

#include "hmac_test_cases.h"

#define NUM_RESULTS 10
#define DS_MAX_BITS 4096 /* the S3's ROM header has no ETS_DS_MAX_BITS */
typedef struct {
    uint8_t iv[ETS_DS_IV_LEN];
    ets_ds_p_data_t p_data;
    uint8_t expected_c[ETS_DS_C_LEN];
    uint8_t hmac_key_idx;
    uint32_t expected_results[NUM_RESULTS][DS_MAX_BITS / 32];
} encrypt_testcase_t;
#include "digital_signature_test_cases_4096.h"

static int failures;

static void check(const char *what, int ok)
{
    printf("%s: %s\n", what, ok ? "ok" : "FAILED");
    if (!ok) {
        failures++;
    }
}

static void hex(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        printf("%02x", p[i]);
    }
    printf("\n");
}

static void selftests(void)
{
    check("md5 self-test", mbedtls_md5_self_test(1) == 0);
    check("sha1 self-test", mbedtls_sha1_self_test(1) == 0);
    check("sha256 self-test", mbedtls_sha256_self_test(1) == 0);
    check("sha512 self-test", mbedtls_sha512_self_test(1) == 0);
    check("aes self-test", mbedtls_aes_self_test(1) == 0);
    check("gcm self-test", mbedtls_gcm_self_test(1) == 0);
    check("mpi self-test", mbedtls_mpi_self_test(1) == 0);
    check("rsa self-test", mbedtls_rsa_self_test(1) == 0);
}

/* The SHA-512 family's other modes, over a message long enough for several
 * blocks (GDMA) and a short one (the CPU's block registers). */
static void sha512_modes(void)
{
    static uint8_t msg[600];
    for (int i = 0; i < sizeof(msg); i++) {
        msg[i] = (uint8_t) (i * 7 + 3);
    }
    const struct { const char *name; esp_sha_type type; uint16_t t; } modes[] = {
        { "sha384", SHA2_384, 0 },
        { "sha512/224", SHA2_512224, 0 },
        { "sha512/256", SHA2_512256, 0 },
        { "sha512/200", SHA2_512T, 200 },
        { "sha512/8", SHA2_512T, 8 },
    };
    const size_t lens[] = { 3, sizeof(msg) };
    for (int m = 0; m < sizeof(modes) / sizeof(modes[0]); m++) {
        for (int l = 0; l < 2; l++) {
            mbedtls_sha512_context ctx;
            uint8_t out[64];
            memset(out, 0, sizeof(out));
            mbedtls_sha512_init(&ctx);
            mbedtls_sha512_starts(&ctx, 0);
            esp_sha512_set_mode(&ctx, modes[m].type);
            esp_sha512_set_t(&ctx, modes[m].t);
            int r = mbedtls_sha512_update(&ctx, msg, lens[l]);
            r |= mbedtls_sha512_finish(&ctx, out);
            mbedtls_sha512_free(&ctx);
            printf("%s(%d): %s ", modes[m].name, (int) lens[l], r == 0 ? "ok" : "FAILED");
            hex(out, 64);
            if (r != 0) {
                failures++;
            }
        }
    }
}

static SemaphoreHandle_t copied;

static bool IRAM_ATTR copy_done(async_memcpy_handle_t mcp, async_memcpy_event_t *event, void *arg)
{
    BaseType_t woken = pdFALSE;
    xSemaphoreGiveFromISR(copied, &woken);
    return woken == pdTRUE;
}

/* GDMA's memory-to-memory channel. */
static void dma_copy(void)
{
    async_memcpy_config_t config = ASYNC_MEMCPY_DEFAULT_CONFIG();
    async_memcpy_handle_t mcp = NULL;
    copied = xSemaphoreCreateBinary();
    esp_err_t r = esp_async_memcpy_install(&config, &mcp);
    printf("async memcpy: %s\n", esp_err_to_name(r));
    static DRAM_ATTR uint8_t src[4096] __attribute__((aligned(4)));
    static DRAM_ATTR uint8_t dst[4096] __attribute__((aligned(4)));
    const size_t sizes[] = { 4, 64, 1000, 4096 };
    for (int k = 0; k < 4; k++) {
        for (int i = 0; i < sizeof(src); i++) {
            src[i] = (uint8_t) (i ^ (k * 37));
        }
        memset(dst, 0xee, sizeof(dst));
        int ok = r == ESP_OK && esp_async_memcpy(mcp, dst, src, sizes[k], copy_done, NULL) == ESP_OK;
        ok = ok && xSemaphoreTake(copied, pdMS_TO_TICKS(1000)) == pdTRUE;
        ok = ok && memcmp(dst, src, sizes[k]) == 0 && (sizes[k] == sizeof(dst) || dst[sizes[k]] == 0xee);
        char what[32];
        snprintf(what, sizeof(what), "dma copy %d", (int) sizes[k]);
        check(what, ok);
    }
    if (mcp) {
        esp_async_memcpy_uninstall(mcp);
    }
}

static void hmac(void)
{
    esp_err_t r = esp_efuse_write_key(EFUSE_BLK_KEY5, ESP_EFUSE_KEY_PURPOSE_HMAC_UP, key_data, sizeof(key_data));
    printf("hmac key: %s\n", esp_err_to_name(r));
    uint8_t mac[32];
    const uint8_t zeroes[128] = { 0 };
    int ok = 1;
    for (int i = 0; i < sizeof(zero_results) / sizeof(hmac_result); i++) {
        ok &= esp_hmac_calculate(HMAC_KEY5, zeroes, zero_results[i].msglen, mac) == ESP_OK;
        ok &= memcmp(mac, zero_results[i].result, 32) == 0;
    }
    check("hmac zeroes", ok);
    ok = 1;
    for (int i = 0; i < sizeof(results) / sizeof(hmac_result); i++) {
        ok &= esp_hmac_calculate(HMAC_KEY5, message, results[i].msglen, mac) == ESP_OK;
        ok &= memcmp(mac, results[i].result, 32) == 0;
    }
    check("hmac message", ok);
    hex(mac, 32);
}

static void ds(void)
{
    for (int i = 0; i < NUM_HMAC_KEYS; i++) {
        esp_err_t r = esp_efuse_write_key(EFUSE_BLK_KEY1 + i, ESP_EFUSE_KEY_PURPOSE_HMAC_DOWN_DIGITAL_SIGNATURE,
                                          test_hmac_keys[i], 32);
        printf("ds key %d: %s\n", i, esp_err_to_name(r));
    }
    for (int i = 0; i < 2; i++) {
        const encrypt_testcase_t *t = &test_cases[i];
        static esp_ds_p_data_t p_data;
        memcpy(p_data.Y, t->p_data.Y, DS_MAX_BITS / 8);
        memcpy(p_data.M, t->p_data.M, DS_MAX_BITS / 8);
        memcpy(p_data.Rb, t->p_data.Rb, DS_MAX_BITS / 8);
        p_data.M_prime = t->p_data.M_prime;
        p_data.length = t->p_data.length;
        static esp_ds_data_t enc;
        memset(&enc, 0, sizeof(enc));
        esp_err_t r = esp_ds_encrypt_params(&enc, t->iv, &p_data, test_hmac_keys[t->hmac_key_idx]);
        char what[48];
        snprintf(what, sizeof(what), "ds encrypt %d", i);
        check(what, r == ESP_OK && memcmp(enc.c, t->expected_c, ETS_DS_C_LEN) == 0);

        static esp_ds_data_t ds_data;
        memset(&ds_data, 0, sizeof(ds_data));
        memcpy(ds_data.iv, t->iv, ETS_DS_IV_LEN);
        memcpy(ds_data.c, t->expected_c, ETS_DS_C_LEN);
        ds_data.rsa_length = t->p_data.length;
        static uint8_t sig[DS_MAX_BITS / 8];
        memset(sig, 0, sizeof(sig));
        r = esp_ds_sign(test_messages[0], &ds_data, t->hmac_key_idx + 1, sig);
        snprintf(what, sizeof(what), "ds sign %d", i);
        check(what, r == ESP_OK && memcmp(sig, t->expected_results[0], sizeof(sig)) == 0);
    }
}

void app_main(void)
{
    printf("crypto: start\n");
    selftests();
    sha512_modes();
    dma_copy();
    hmac();
    ds();
    printf("crypto: done, %d failed\n", failures);
    for (;;) {
        vTaskDelay(1000 / portTICK_PERIOD_MS);
    }
}
