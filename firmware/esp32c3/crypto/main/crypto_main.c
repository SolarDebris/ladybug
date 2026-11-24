/* The ESP32-C3 crypto app (PLAN.md M23, E1-1): mbedTLS's own self-tests on
 * the hardware-accelerated AES, SHA and MPI (the AES, SHA and RSA blocks
 * and GDMA), then the HMAC peripheral and the Digital Signature peripheral
 * on ESP-IDF's own test vectors (components/esp_security/test_apps/
 * crypto_drivers), their keys burned into the eFuse image first. It prints
 * what it finds and then idles: the console is the comparison.
 */
#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_err.h"
#include "esp_efuse.h"
#include "esp_hmac.h"
#include "esp_ds.h"
#include "esp32c3/rom/digital_signature.h"
#include "mbedtls/aes.h"
#include "mbedtls/sha1.h"
#include "mbedtls/sha256.h"
#include "mbedtls/sha512.h"
#include "mbedtls/gcm.h"
#include "mbedtls/bignum.h"
#include "mbedtls/rsa.h"
#include "mbedtls/md5.h"

#include "hmac_test_cases.h"

#define NUM_RESULTS 10
#define DS_MAX_BITS (ETS_DS_MAX_BITS)
typedef struct {
    uint8_t iv[ETS_DS_IV_LEN];
    ets_ds_p_data_t p_data;
    uint8_t expected_c[ETS_DS_C_LEN];
    uint8_t hmac_key_idx;
    uint32_t expected_results[NUM_RESULTS][DS_MAX_BITS / 32];
} encrypt_testcase_t;
#include "digital_signature_test_cases_3072.h"

static int failures;

static void check(const char *what, int ok)
{
    printf("%s: %s\n", what, ok ? "ok" : "FAILED");
    if (!ok) {
        failures++;
    }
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
    for (int i = 0; i < 32; i++) {
        printf("%02x", mac[i]);
    }
    printf("\n");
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
    hmac();
    ds();
    printf("crypto: done, %d failed\n", failures);
    for (;;) {
        vTaskDelay(1000 / portTICK_PERIOD_MS);
    }
}
