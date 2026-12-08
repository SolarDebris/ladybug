/* lwIP options for firmware/io/net: NO_SYS, the raw API, IPv4, polling. */
#ifndef LWIPOPTS_H
#define LWIPOPTS_H

#define NO_SYS                  1
#define SYS_LIGHTWEIGHT_PROT    0
#define LWIP_SOCKET             0
#define LWIP_NETCONN            0
#define LWIP_IPV4               1
#define LWIP_IPV6               0
#define LWIP_ARP                1
#define LWIP_ETHERNET           1
#define LWIP_ICMP               1
#define LWIP_UDP                1
#define LWIP_TCP                1
#define LWIP_DHCP               0
#define LWIP_AUTOIP             0
#define LWIP_ACD                0
#define LWIP_IGMP               0
#define LWIP_DNS                0
#define LWIP_STATS              0
#define LWIP_NETIF_LINK_CALLBACK 0

#define MEM_ALIGNMENT           4
#define MEM_SIZE                (16 * 1024)
#define MEMP_NUM_PBUF           16
#define MEMP_NUM_TCP_PCB        4
#define MEMP_NUM_TCP_SEG        16
#define PBUF_POOL_SIZE          16
#define PBUF_POOL_BUFSIZE       1536
#define TCP_MSS                 536
#define TCP_SND_BUF             (4 * TCP_MSS)
#define TCP_WND                 (4 * TCP_MSS)
#define ETH_PAD_SIZE            0

/* As a port to a MAC that checks them in hardware does (the STM32 ETH's
 * checksum offload): IP, UDP and ICMP checksums are not checked on
 * receive. TCP's still are. Generated checksums are always computed. */
#define CHECKSUM_CHECK_IP       0
#define CHECKSUM_CHECK_UDP      0
#define CHECKSUM_CHECK_ICMP     0

#define LWIP_RAND()             ((u32_t)0x1234567)
#define LWIP_DEBUG              0

#endif
