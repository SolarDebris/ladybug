idf_component_register(SRCS "wifi_main.c"
                       REQUIRES esp_wifi esp_netif esp_event lwip nvs_flash)
