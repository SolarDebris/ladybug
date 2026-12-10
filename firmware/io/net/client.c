/* PLAN.md M33 FT-12's echo client: the other end of app.c's server, on
 * lwIP 2.2.1 (NO_SYS, the raw API), for two boards on one Ethernet link.
 * Built in app.c's place (build_io.sh an385netc: main_an385.c's board,
 * and -DLWIP_RAW=1 for the ping), so it starts talking on its own:
 *
 *   192.168.7.3/24   pings 192.168.7.2 once (ARP first, lwIP's own),
 *                    then connects to its TCP port 7 and sends LINES lines
 *                    in lockstep -- each from the receive callback that
 *                    took the last one's whole echo, so the ACK rides on
 *                    the next line and no delayed ACK or timer reaches
 *                    the wire -- then shuts its side, waits for the
 *                    server's FIN, and exits by semihosting (SYS_EXIT).
 *
 * What it prints says nothing of timing, so a QEMU pair prints the same.
 */
#include <stdio.h>
#include <string.h>

#include "lwip/icmp.h"
#include "lwip/inet_chksum.h"
#include "lwip/init.h"
#include "lwip/ip.h"
#include "lwip/netif.h"
#include "lwip/prot/ip4.h"
#include "lwip/raw.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"
#include "netif/ethernet.h"
#include "app.h"

#define LINES 4
#define PING_ID 0x1ad7
#define PING_LEN 32

static struct netif nif;
static ip4_addr_t server;
static volatile int pinged, finished, failed;

static void semihost_exit(unsigned code)
{
    register unsigned r0 __asm__("r0") = 0x18;              /* SYS_EXIT */
    register unsigned r1 __asm__("r1") = code ? 0x20024 : 0x20026; /* RunTimeErrorUnknown, ApplicationExit */
    __asm__ volatile("bkpt 0xab" : : "r"(r0), "r"(r1) : "memory");
    for (;;) {
    }
}

/* ---- the ping ---- */
static u8_t ping_recv(void *arg, struct raw_pcb *pcb, struct pbuf *p, const ip_addr_t *addr)
{
    (void)arg;
    (void)pcb;
    const struct ip_hdr *iph = p->payload;
    u16_t hl = IPH_HL_BYTES(iph);
    struct icmp_echo_hdr h;
    if (p->tot_len >= hl + sizeof h && pbuf_copy_partial(p, &h, sizeof h, hl) == sizeof h &&
        h.type == ICMP_ER && h.id == PP_HTONS(PING_ID)) {
        printf("client: ping reply from %s, %u bytes\n", ipaddr_ntoa(addr), (unsigned)(p->tot_len - hl - sizeof h));
        pinged = 1;
        pbuf_free(p);
        return 1;
    }
    return 0;
}

static void ping_send(struct raw_pcb *pcb)
{
    struct pbuf *p = pbuf_alloc(PBUF_IP, sizeof(struct icmp_echo_hdr) + PING_LEN, PBUF_RAM);
    if (!p)
        return;
    struct icmp_echo_hdr *h = p->payload;
    ICMPH_TYPE_SET(h, ICMP_ECHO);
    ICMPH_CODE_SET(h, 0);
    h->chksum = 0;
    h->id = PP_HTONS(PING_ID);
    h->seqno = PP_HTONS(1);
    for (int i = 0; i < PING_LEN; i++)
        ((u8_t *)(h + 1))[i] = (u8_t)('a' + i % 26);
    h->chksum = inet_chksum(h, p->len);
    ip_addr_t to;
    ip_addr_copy_from_ip4(to, server);
    raw_sendto(pcb, p, &to);
    pbuf_free(p);
}

/* ---- the TCP echo, in lockstep ---- */
static char line[32];
static u16_t line_len, got;
static char echo[32];
static int sent_lines;

static void send_line(struct tcp_pcb *pcb)
{
    line_len = (u16_t)snprintf(line, sizeof line, "hello %d\n", sent_lines);
    got = 0;
    tcp_write(pcb, line, line_len, TCP_WRITE_FLAG_COPY);
    tcp_output(pcb);
}

static err_t client_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{
    (void)arg;
    if (p == NULL) {
        /* The server's FIN: our side is shut already. */
        printf("client: the server closed\n");
        tcp_recv(pcb, NULL);
        tcp_close(pcb);
        finished = 1;
        return ERR_OK;
    }
    if (err != ERR_OK) {
        pbuf_free(p);
        return err;
    }
    u16_t n = pbuf_copy_partial(p, echo + got, (u16_t)(sizeof echo - got), 0);
    got = (u16_t)(got + n);
    tcp_recved(pcb, p->tot_len);
    pbuf_free(p);
    if (got < line_len)
        return ERR_OK;
    if (got != line_len || memcmp(echo, line, line_len) != 0) {
        printf("client: a wrong echo (%u bytes)\n", got);
        failed = 1;
        return ERR_OK;
    }
    echo[line_len - 1] = 0;
    printf("client: echo '%s'\n", echo);
    if (++sent_lines < LINES) {
        send_line(pcb);
    } else {
        printf("client: shut down\n");
        tcp_shutdown(pcb, 0, 1);
    }
    return ERR_OK;
}

static void client_err(void *arg, err_t err)
{
    (void)arg;
    printf("client: tcp error %d\n", err);
    failed = 1;
}

static err_t client_connected(void *arg, struct tcp_pcb *pcb, err_t err)
{
    (void)arg;
    if (err != ERR_OK) {
        printf("client: connect failed %d\n", err);
        failed = 1;
        return err;
    }
    printf("client: connected to %s:%u from port %u\n", ipaddr_ntoa(&pcb->remote_ip), pcb->remote_port,
           pcb->local_port);
    tcp_recv(pcb, client_recv);
    send_line(pcb);
    return ERR_OK;
}

static void poll_once(void)
{
    board_netif_poll(&nif);
    sys_check_timeouts();
    net_idle();
}

void app_run(void)
{
    ip4_addr_t ip, mask, gw;
    lwip_init();
    IP4_ADDR(&ip, 192, 168, 7, 3);
    IP4_ADDR(&mask, 255, 255, 255, 0);
    IP4_ADDR(&gw, 192, 168, 7, 1);
    IP4_ADDR(&server, 192, 168, 7, 2);
    if (!netif_add(&nif, &ip, &mask, &gw, NULL, board_netif_init, ethernet_input)) {
        printf("net: netif_add failed\n");
        semihost_exit(1);
    }
    netif_set_default(&nif);
    netif_set_up(&nif);
    netif_set_link_up(&nif);
    char me[16], peer[16];  /* ip4addr_ntoa's buffer is one, shared */
    printf("net: up %s, mac %02x:%02x:%02x:%02x:%02x:%02x, echo client of %s\n", ip4addr_ntoa_r(&ip, me, sizeof me),
           nif.hwaddr[0], nif.hwaddr[1], nif.hwaddr[2], nif.hwaddr[3], nif.hwaddr[4], nif.hwaddr[5],
           ip4addr_ntoa_r(&server, peer, sizeof peer));

    struct raw_pcb *rp = raw_new(IP_PROTO_ICMP);
    raw_recv(rp, ping_recv, NULL);
    ping_send(rp);
    while (!pinged)
        poll_once();
    raw_remove(rp);

    struct tcp_pcb *t = tcp_new();
    tcp_err(t, client_err);
    ip_addr_t to;
    ip_addr_copy_from_ip4(to, server);
    tcp_connect(t, &to, 7, client_connected);
    while (!finished && !failed)
        poll_once();
    if (failed)
        printf("client: failed\n");
    else
        printf("client: done\n");
    semihost_exit(failed);
}

/* Called once per main-loop turn, as app.c's. */
__attribute__((noinline)) void net_idle(void)
{
    __asm volatile("" ::: "memory");
}
