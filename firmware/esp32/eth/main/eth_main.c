/* The ESP32 Ethernet app (PLAN.md M29, CV-2): ESP-IDF's esp_eth on the
 * ESP32's internal EMAC with a LAN87xx PHY at address 1 (RMII, the clock
 * from GPIO0), lwIP through esp_netif with a static address -- 192.168.7.2/24,
 * MAC 52:54:00:12:34:56, the host of tests/firmware/io/netpeer.py at .1 --
 * a TCP echo on port 7 and a UDP "pong" on 7777. lwIP answers ARP and
 * pings. It prints when the link comes up and what it served.
 */
#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_err.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_eth.h"
#include "esp_eth_mac_esp.h"
#include "lwip/sockets.h"

static void on_eth(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (id == ETHERNET_EVENT_CONNECTED) {
        printf("eth: link up\n");
    } else if (id == ETHERNET_EVENT_DISCONNECTED) {
        printf("eth: link down\n");
    } else if (id == ETHERNET_EVENT_START) {
        printf("eth: started\n");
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
        }
    }
}

void app_main(void)
{
    printf("eth: start\n");
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    ESP_ERROR_CHECK(esp_event_handler_register(ETH_EVENT, ESP_EVENT_ANY_ID, on_eth, NULL));

    eth_mac_config_t mac_config = ETH_MAC_DEFAULT_CONFIG();
    eth_esp32_emac_config_t emac_config = ETH_ESP32_EMAC_DEFAULT_CONFIG();
    esp_eth_mac_t *mac = esp_eth_mac_new_esp32(&emac_config, &mac_config);
    eth_phy_config_t phy_config = ETH_PHY_DEFAULT_CONFIG();
    phy_config.phy_addr = 1;
    phy_config.reset_gpio_num = -1;
    esp_eth_phy_t *phy = esp_eth_phy_new_lan87xx(&phy_config);
    esp_eth_config_t config = ETH_DEFAULT_CONFIG(mac, phy);
    esp_eth_handle_t eth = NULL;
    esp_err_t r = esp_eth_driver_install(&config, &eth);
    printf("eth: driver %s\n", esp_err_to_name(r));
    if (r != ESP_OK) {
        return;
    }
    uint8_t mac_addr[6] = { 0x52, 0x54, 0x00, 0x12, 0x34, 0x56 };
    ESP_ERROR_CHECK(esp_eth_ioctl(eth, ETH_CMD_S_MAC_ADDR, mac_addr));

    esp_netif_config_t cfg = ESP_NETIF_DEFAULT_ETH();
    esp_netif_t *netif = esp_netif_new(&cfg);
    esp_netif_dhcpc_stop(netif);
    esp_netif_ip_info_t ip = { 0 };
    ip.ip.addr = ESP_IP4TOADDR(192, 168, 7, 2);
    ip.netmask.addr = ESP_IP4TOADDR(255, 255, 255, 0);
    ip.gw.addr = ESP_IP4TOADDR(192, 168, 7, 1);
    ESP_ERROR_CHECK(esp_netif_set_ip_info(netif, &ip));
    ESP_ERROR_CHECK(esp_netif_attach(netif, esp_eth_new_netif_glue(eth)));
    ESP_ERROR_CHECK(esp_eth_start(eth));

    xTaskCreate(tcp_echo, "tcp_echo", 4096, NULL, 5, NULL);
    xTaskCreate(udp_pong, "udp_pong", 4096, NULL, 5, NULL);
    printf("eth: ready\n");
}
