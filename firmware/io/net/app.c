/* PLAN.md M28 IO-1's acceptance application, on lwIP 2.2.1 (NO_SYS, the
 * raw API), shared by the boards in this directory (main_an385.c: the
 * MPS2-AN385's LAN9118; main_f407.c: an STM32F407's ETH on ST's HAL).
 *
 *   192.168.7.2/24   answers ARP and ICMP echo (lwIP's own)
 *   TCP port 7       echo: what arrives goes back
 *   UDP port 7777    a command parser: [cmd][len][data...]
 *                      cmd 0  ping -> "pong"
 *                      cmd 1  set the device name from data
 *                    with a PLANTED BUG: cmd 1 copies `len` bytes into a
 *                    16-byte stack buffer without checking it -- what the
 *                    packet fuzzing check must find.
 *
 * The board file provides the netif's init (board_netif_init), its poll
 * (board_netif_poll), sys_now() and the console.
 */
#include <stdio.h>
#include <string.h>

#include "lwip/init.h"
#include "lwip/netif.h"
#include "lwip/tcp.h"
#include "lwip/udp.h"
#include "lwip/timeouts.h"
#include "netif/ethernet.h"
#include "app.h"

static struct netif nif;

/* ---- TCP echo ---- */
static err_t echo_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{
    (void)arg;
    if (p == NULL) {
        printf("tcp: closed\n");
        tcp_close(pcb);
        return ERR_OK;
    }
    if (err != ERR_OK) {
        pbuf_free(p);
        return err;
    }
    for (struct pbuf *q = p; q; q = q->next)
        tcp_write(pcb, q->payload, q->len, TCP_WRITE_FLAG_COPY);
    tcp_output(pcb);
    tcp_recved(pcb, p->tot_len);
    printf("tcp: echoed %u bytes\n", p->tot_len);
    pbuf_free(p);
    return ERR_OK;
}

static err_t echo_accept(void *arg, struct tcp_pcb *pcb, err_t err)
{
    (void)arg;
    if (err != ERR_OK || pcb == NULL)
        return ERR_VAL;
    printf("tcp: connection from %s:%u\n", ipaddr_ntoa(&pcb->remote_ip), pcb->remote_port);
    tcp_recv(pcb, echo_recv);
    return ERR_OK;
}

/* ---- the UDP command port, and its planted bug ---- */
static char device_name[16] = "ladybug";

__attribute__((noinline)) static void set_name(const unsigned char *src, unsigned len)
{
    char name[16];
    memcpy(name, src, len);         /* PLANTED: len comes from the packet */
    name[sizeof name - 1] = 0;
    strcpy(device_name, name);
    printf("udp: name %s\n", device_name);
}

static void cmd_recv(void *arg, struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *addr, u16_t port)
{
    (void)arg;
    const unsigned char *d = p->payload;
    if (p->len >= 2) {
        if (d[0] == 0) {
            struct pbuf *r = pbuf_alloc(PBUF_TRANSPORT, 4, PBUF_RAM);
            if (r) {
                memcpy(r->payload, "pong", 4);
                udp_sendto(pcb, r, addr, port);
                pbuf_free(r);
            }
            printf("udp: ping from %s\n", ipaddr_ntoa(addr));
        } else if (d[0] == 1) {
            set_name(d + 2, d[1]);
        }
    }
    pbuf_free(p);
}

void app_run(void)
{
    ip4_addr_t ip, mask, gw;
    lwip_init();
    IP4_ADDR(&ip, 192, 168, 7, 2);
    IP4_ADDR(&mask, 255, 255, 255, 0);
    IP4_ADDR(&gw, 192, 168, 7, 1);
    if (!netif_add(&nif, &ip, &mask, &gw, NULL, board_netif_init, ethernet_input)) {
        printf("net: netif_add failed\n");
        for (;;) {
        }
    }
    netif_set_default(&nif);
    netif_set_up(&nif);
    netif_set_link_up(&nif);

    struct tcp_pcb *t = tcp_new();
    tcp_bind(t, IP_ADDR_ANY, 7);
    t = tcp_listen(t);
    tcp_accept(t, echo_accept);
    struct udp_pcb *u = udp_new();
    udp_bind(u, IP_ADDR_ANY, 7777);
    udp_recv(u, cmd_recv, NULL);

    printf("net: up %s, mac %02x:%02x:%02x:%02x:%02x:%02x, tcp echo 7, udp 7777\n", ip4addr_ntoa(&ip),
           nif.hwaddr[0], nif.hwaddr[1], nif.hwaddr[2], nif.hwaddr[3], nif.hwaddr[4], nif.hwaddr[5]);
    for (;;) {
        board_netif_poll(&nif);
        sys_check_timeouts();
        net_idle();
    }
}

/* Called once per main-loop turn: the fuzzing start point. */
__attribute__((noinline)) void net_idle(void)
{
    __asm volatile("" ::: "memory");
}
