/* The ESP32-C3 Wi-Fi station app (PLAN.md M33, FT-12 stage 6, second half):
 * ESP-IDF's examples/wifi/getting_started/station -- NVS, the default event
 * loop, esp_netif's default station, esp_wifi_init/set_mode/set_config/
 * start, esp_wifi_connect on WIFI_EVENT_STA_START, the address on
 * IP_EVENT_STA_GOT_IP -- with what firmware/esp32c3/openeth serves on
 * Ethernet: a static address (192.168.7.2/24, so the address comes from
 * esp_netif at the connection, with no DHCP server to script), a TCP echo
 * on port 7 and a UDP "pong" on 7777; lwIP answers ARP and pings. It is an
 * ordinary application: it links Espressif's Wi-Fi libraries and nothing
 * in it knows of an emulator. On ladybug the libraries are replaced at
 * their API by plugins/hle/esp_wifi.lua (docs/hle.md).
 *
 * When the first TCP connection has closed it asks for what a station on
 * real hardware could also have -- a scan, the soft-AP, promiscuous mode,
 * ESP-NOW, modem sleep, the soft-AP's address -- printing what each call
 * returned, reads back its mode, power save, configuration and RSSI, leaves
 * the access point, tries to transmit (as esp_netif's driver does, through
 * esp_private/wifi.h's calls) when it has left and when it has stopped,
 * stops Wi-Fi, changes its address, tries to start in WIFI_MODE_NULL and
 * deinitialises. Nothing it prints itself tells the time.
 */
#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/event_groups.h"
#include "esp_err.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "esp_private/wifi.h"
#include "esp_now.h"
#include "nvs_flash.h"
#include "lwip/sockets.h"

#define WIFI_SSID "ladybug"
#define WIFI_PASS "ladybug-psk"

#define GOT_IP_BIT BIT0
#define SERVED_BIT BIT1
#define LEFT_BIT   BIT2
#define STOPPED_BIT BIT3

static EventGroupHandle_t s_events;
static bool s_leaving;

static void on_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        printf("wifi: started\n");
        esp_wifi_connect();
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_CONNECTED) {
        wifi_event_sta_connected_t *e = data;
        printf("wifi: connected to %.*s, channel %d, bssid %02x:%02x:%02x:%02x:%02x:%02x\n", e->ssid_len, (char *) e->ssid,
               e->channel, e->bssid[0], e->bssid[1], e->bssid[2], e->bssid[3], e->bssid[4], e->bssid[5]);
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        wifi_event_sta_disconnected_t *e = data;
        printf("wifi: disconnected from %.*s, reason %d\n", e->ssid_len, (char *) e->ssid, e->reason);
        if (s_leaving) {
            xEventGroupSetBits(s_events, LEFT_BIT);
        } else {
            esp_wifi_connect();
        }
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_STOP) {
        printf("wifi: stopped\n");
        xEventGroupSetBits(s_events, STOPPED_BIT);
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *e = data;
        printf("wifi: got ip " IPSTR "\n", IP2STR(&e->ip_info.ip));
        xEventGroupSetBits(s_events, GOT_IP_BIT);
    }
}

static void tcp_echo(void *arg)
{
    int s = socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(7), .sin_addr.s_addr = htonl(INADDR_ANY) };
    bind(s, (struct sockaddr *) &a, sizeof(a));
    listen(s, 1);
    for (;;) {
        int c = accept(s, NULL, NULL);
        if (c < 0) {
            vTaskDelay(1);
            continue;
        }
        printf("tcp: connected\n");
        char buf[128];
        int n, total = 0;
        while ((n = recv(c, buf, sizeof(buf), 0)) > 0) {
            send(c, buf, n, 0);
            total += n;
        }
        printf("tcp: echoed %d bytes, closed\n", total);
        close(c);
        xEventGroupSetBits(s_events, SERVED_BIT);
    }
}

static void udp_pong(void *arg)
{
    int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_IP);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(7777), .sin_addr.s_addr = htonl(INADDR_ANY) };
    bind(s, (struct sockaddr *) &a, sizeof(a));
    for (;;) {
        char buf[64];
        struct sockaddr_in from;
        socklen_t fl = sizeof(from);
        int n = recvfrom(s, buf, sizeof(buf), 0, (struct sockaddr *) &from, &fl);
        if (n >= 0) {
            sendto(s, "pong", 4, 0, (struct sockaddr *) &from, fl);
            printf("udp: pong\n");
        } else {
            vTaskDelay(1);
        }
    }
}

void app_main(void)
{
    printf("wifi: start\n");
    esp_err_t r = nvs_flash_init();
    if (r == ESP_ERR_NVS_NO_FREE_PAGES || r == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        r = nvs_flash_init();
    }
    printf("wifi: nvs %s\n", esp_err_to_name(r));
    s_events = xEventGroupCreate();
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_t *netif = esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    r = esp_wifi_init(&cfg);
    printf("wifi: init %s\n", esp_err_to_name(r));
    if (r != ESP_OK) {
        return;
    }
    ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_event, NULL, NULL));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP, on_event, NULL, NULL));

    esp_netif_dhcpc_stop(netif);
    esp_netif_ip_info_t ip = { 0 };
    ip.ip.addr = ESP_IP4TOADDR(192, 168, 7, 2);
    ip.netmask.addr = ESP_IP4TOADDR(255, 255, 255, 0);
    ip.gw.addr = ESP_IP4TOADDR(192, 168, 7, 1);
    ESP_ERROR_CHECK(esp_netif_set_ip_info(netif, &ip));

    wifi_config_t wifi_config = {
        .sta = {
            .ssid = WIFI_SSID,
            .password = WIFI_PASS,
            .threshold.authmode = WIFI_AUTH_WPA2_PSK,
        },
    };
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wifi_config));
    ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE));
    ESP_ERROR_CHECK(esp_wifi_start());

    xEventGroupWaitBits(s_events, GOT_IP_BIT, pdFALSE, pdFALSE, portMAX_DELAY);
    uint8_t m[6] = { 0 };
    ESP_ERROR_CHECK(esp_wifi_get_mac(WIFI_IF_STA, m));
    wifi_ap_record_t ap = { 0 };
    r = esp_wifi_sta_get_ap_info(&ap);
    printf("wifi: station %02x:%02x:%02x:%02x:%02x:%02x, ap %s (%s)\n", m[0], m[1], m[2], m[3], m[4], m[5],
           (char *) ap.ssid, esp_err_to_name(r));
    xTaskCreate(tcp_echo, "tcp_echo", 4096, NULL, 5, NULL);
    xTaskCreate(udp_pong, "udp_pong", 4096, NULL, 5, NULL);
    printf("wifi: ready\n");

    /* One connection served and its close on its way. */
    xEventGroupWaitBits(s_events, SERVED_BIT, pdFALSE, pdFALSE, portMAX_DELAY);
    vTaskDelay(pdMS_TO_TICKS(100));
    printf("wifi: scan %s\n", esp_err_to_name(esp_wifi_scan_start(NULL, false)));
    printf("wifi: soft-AP %s\n", esp_err_to_name(esp_wifi_set_mode(WIFI_MODE_APSTA)));
    printf("wifi: promiscuous %s\n", esp_err_to_name(esp_wifi_set_promiscuous(true)));
    printf("wifi: esp-now %s\n", esp_err_to_name(esp_now_init()));
    printf("wifi: modem sleep %s\n", esp_err_to_name(esp_wifi_set_ps(WIFI_PS_MAX_MODEM)));
    printf("wifi: soft-AP mac %s\n", esp_err_to_name(esp_wifi_get_mac(WIFI_IF_AP, m)));
    /* What the station has, read back. */
    wifi_mode_t mode = WIFI_MODE_MAX;
    wifi_ps_type_t ps = WIFI_PS_MAX_MODEM;
    wifi_config_t back = { 0 };
    int rssi = 0;
    r = esp_wifi_get_mode(&mode);
    printf("wifi: mode %d (%s)\n", (int) mode, esp_err_to_name(r));
    r = esp_wifi_get_ps(&ps);
    printf("wifi: ps %d (%s)\n", (int) ps, esp_err_to_name(r));
    r = esp_wifi_get_config(WIFI_IF_STA, &back);
    printf("wifi: config %s, %s (%s)\n", (char *) back.sta.ssid,
           memcmp(&back, &wifi_config, sizeof(back)) == 0 ? "as set" : "not as set", esp_err_to_name(r));
    r = esp_wifi_sta_get_rssi(&rssi);
    printf("wifi: rssi %d (%s)\n", rssi, esp_err_to_name(r));
    s_leaving = true;
    printf("wifi: disconnect %s\n", esp_err_to_name(esp_wifi_disconnect()));
    xEventGroupWaitBits(s_events, LEFT_BIT, pdFALSE, pdFALSE, portMAX_DELAY);
    /* A frame from a station that has left, then from one that has stopped. */
    static uint8_t frame[42] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x52, 0x54, 0x00, 0x12, 0x34, 0x56, 0x88, 0xb5 };
    printf("wifi: tx when left %s\n", esp_err_to_name(esp_wifi_internal_tx(WIFI_IF_STA, frame, sizeof(frame))));
    printf("wifi: tx by ref when left %s\n",
           esp_err_to_name(esp_wifi_internal_tx_by_ref(WIFI_IF_STA, frame, sizeof(frame), NULL)));
    printf("wifi: stop %s\n", esp_err_to_name(esp_wifi_stop()));
    xEventGroupWaitBits(s_events, STOPPED_BIT, pdFALSE, pdFALSE, portMAX_DELAY);
    printf("wifi: tx when stopped %s\n", esp_err_to_name(esp_wifi_internal_tx(WIFI_IF_STA, frame, sizeof(frame))));
    static const uint8_t other[6] = { 0x02, 0x00, 0x5e, 0x10, 0x20, 0x30 };
    r = esp_wifi_set_mac(WIFI_IF_STA, other);
    memset(m, 0, sizeof(m));
    esp_wifi_get_mac(WIFI_IF_STA, m);
    printf("wifi: set mac %02x:%02x:%02x:%02x:%02x:%02x (%s)\n", m[0], m[1], m[2], m[3], m[4], m[5], esp_err_to_name(r));
    printf("wifi: mode null %s\n", esp_err_to_name(esp_wifi_set_mode(WIFI_MODE_NULL)));
    printf("wifi: start in mode null %s\n", esp_err_to_name(esp_wifi_start()));
    printf("wifi: deinit %s\n", esp_err_to_name(esp_wifi_deinit()));
    printf("wifi: mode after deinit %s\n", esp_err_to_name(esp_wifi_get_mode(&mode)));
    printf("wifi: done\n");
}
