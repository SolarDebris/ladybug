#ifndef IO_NET_APP_H
#define IO_NET_APP_H
#include "lwip/netif.h"

/* The board's part (main_an385.c, main_f407.c). */
err_t board_netif_init(struct netif *nif);
void board_netif_poll(struct netif *nif);

/* app.c */
void app_run(void);
void net_idle(void);

#endif
