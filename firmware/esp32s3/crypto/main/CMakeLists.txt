idf_component_register(SRCS "crypto_main.c"
                       INCLUDE_DIRS "$ENV{IDF_PATH}/components/esp_security/test_apps/crypto_drivers/main"
                       REQUIRES mbedtls efuse esp_security)
