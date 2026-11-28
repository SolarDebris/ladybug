/* An STM32F407 board for firmware/io/net/app.c on ST's STM32F4 HAL: the
 * Ethernet MAC through HAL_ETH (RMII, a LAN8742A at PHY address 0, four
 * enhanced DMA descriptors each way, chained), the MAC address read from a
 * 24AA02-style EEPROM on I2C1 (PB6/PB7) at 0xfa as boards with a 24AA02E48
 * do, USART2 (PA2) for the console, 168 MHz from the HSI through the PLL.
 * The netif polls (HAL_ETH_ReadData) from the main loop.
 */
#include <stdio.h>
#include <string.h>
#include "stm32f4xx_hal.h"

#include "lwip/etharp.h"
#include "lwip/pbuf.h"
#include "lwip/sys.h"
#include "netif/ethernet.h"
#include "app.h"

UART_HandleTypeDef huart2;
I2C_HandleTypeDef hi2c1;
ETH_HandleTypeDef heth;

static ETH_DMADescTypeDef rx_desc[ETH_RX_DESC_CNT], tx_desc[ETH_TX_DESC_CNT];
static uint8_t mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
#define RXBUFS 8
static uint8_t rx_buf[RXBUFS][1536] __attribute__((aligned(4)));
static unsigned rx_next;
static uint16_t rx_len;
static uint8_t tx_buf[1536] __attribute__((aligned(4)));

void Error_Handler(void);

int _write(int fd, char *p, int n)
{
    (void)fd;
    HAL_UART_Transmit(&huart2, (uint8_t *)p, (uint16_t)n, 0xffff);
    return n;
}

u32_t sys_now(void) { return HAL_GetTick(); }
void SysTick_Handler(void) { HAL_IncTick(); }

/* ---- the HAL's receive buffers: a ring of eight, copied out at once ---- */
void HAL_ETH_RxAllocateCallback(uint8_t **buff)
{
    *buff = rx_buf[rx_next];
    rx_next = (rx_next + 1) % RXBUFS;
}

void HAL_ETH_RxLinkCallback(void **pStart, void **pEnd, uint8_t *buff, uint16_t Length)
{
    if (*pStart == NULL) {
        *pStart = buff;
        rx_len = 0;
    }
    *pEnd = buff;
    rx_len += Length;
}

static err_t eth_output(struct netif *nif, struct pbuf *p)
{
    (void)nif;
    ETH_BufferTypeDef b = { .buffer = tx_buf, .len = pbuf_copy_partial(p, tx_buf, sizeof tx_buf, 0), .next = NULL };
    ETH_TxPacketConfigTypeDef tx = { 0 };
    tx.Attributes = ETH_TX_PACKETS_FEATURES_CSUM | ETH_TX_PACKETS_FEATURES_CRCPAD;
    tx.ChecksumCtrl = ETH_CHECKSUM_DISABLE;
    tx.CRCPadCtrl = ETH_CRC_PAD_INSERT;
    tx.Length = b.len;
    tx.TxBuffer = &b;
    return HAL_ETH_Transmit(&heth, &tx, 100) == HAL_OK ? ERR_OK : ERR_IF;
}

err_t board_netif_init(struct netif *nif)
{
    heth.Instance = ETH;
    heth.Init.MACAddr = mac;
    heth.Init.MediaInterface = HAL_ETH_RMII_MODE;
    heth.Init.TxDesc = tx_desc;
    heth.Init.RxDesc = rx_desc;
    heth.Init.RxBuffLen = 1536;
    if (HAL_ETH_Init(&heth) != HAL_OK) {
        printf("eth: HAL_ETH_Init failed\n");
        return ERR_IF;
    }
    uint32_t bsr = 0, id1 = 0, id2 = 0;
    HAL_ETH_ReadPHYRegister(&heth, 0, 1, &bsr);
    HAL_ETH_ReadPHYRegister(&heth, 0, 2, &id1);
    HAL_ETH_ReadPHYRegister(&heth, 0, 3, &id2);
    ETH_MACConfigTypeDef mc;
    HAL_ETH_GetMACConfig(&heth, &mc);
    mc.DuplexMode = ETH_FULLDUPLEX_MODE;
    mc.Speed = ETH_SPEED_100M;
    HAL_ETH_SetMACConfig(&heth, &mc);
    if (HAL_ETH_Start(&heth) != HAL_OK) {
        printf("eth: HAL_ETH_Start failed\n");
        return ERR_IF;
    }
    memcpy(nif->hwaddr, mac, 6);
    nif->hwaddr_len = 6;
    nif->mtu = 1500;
    nif->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_ETHERNET | NETIF_FLAG_LINK_UP;
    nif->name[0] = 'e';
    nif->name[1] = '0';
    nif->output = etharp_output;
    nif->linkoutput = eth_output;
    printf("eth: STM32 ETH, phy %04lx%04lx, link %s\n", id1, id2, (bsr & 4) ? "up" : "down");
    return ERR_OK;
}

void board_netif_poll(struct netif *nif)
{
    void *buf;
    while (HAL_ETH_ReadData(&heth, &buf) == HAL_OK) {
        struct pbuf *p = pbuf_alloc(PBUF_RAW, rx_len, PBUF_POOL);
        if (p) {
            pbuf_take(p, buf, rx_len);
            if (nif->input(p, nif) != ERR_OK)
                pbuf_free(p);
        }
    }
}

static void clock_config(void)
{
    RCC_OscInitTypeDef o = { 0 };
    RCC_ClkInitTypeDef c = { 0 };
    __HAL_RCC_PWR_CLK_ENABLE();
    __HAL_PWR_VOLTAGESCALING_CONFIG(PWR_REGULATOR_VOLTAGE_SCALE1);
    o.OscillatorType = RCC_OSCILLATORTYPE_HSI;
    o.HSIState = RCC_HSI_ON;
    o.HSICalibrationValue = RCC_HSICALIBRATION_DEFAULT;
    o.PLL.PLLState = RCC_PLL_ON;
    o.PLL.PLLSource = RCC_PLLSOURCE_HSI;
    o.PLL.PLLM = 16;
    o.PLL.PLLN = 336;
    o.PLL.PLLP = RCC_PLLP_DIV2;
    o.PLL.PLLQ = 7;
    if (HAL_RCC_OscConfig(&o) != HAL_OK)
        Error_Handler();
    c.ClockType = RCC_CLOCKTYPE_HCLK | RCC_CLOCKTYPE_SYSCLK | RCC_CLOCKTYPE_PCLK1 | RCC_CLOCKTYPE_PCLK2;
    c.SYSCLKSource = RCC_SYSCLKSOURCE_PLLCLK;
    c.AHBCLKDivider = RCC_SYSCLK_DIV1;
    c.APB1CLKDivider = RCC_HCLK_DIV4;
    c.APB2CLKDivider = RCC_HCLK_DIV2;
    if (HAL_RCC_ClockConfig(&c, FLASH_LATENCY_5) != HAL_OK)
        Error_Handler();
}

int main(void)
{
    HAL_Init();
    clock_config();
    huart2.Instance = USART2;
    huart2.Init.BaudRate = 115200;
    huart2.Init.WordLength = UART_WORDLENGTH_8B;
    huart2.Init.StopBits = UART_STOPBITS_1;
    huart2.Init.Parity = UART_PARITY_NONE;
    huart2.Init.Mode = UART_MODE_TX_RX;
    huart2.Init.HwFlowCtl = UART_HWCONTROL_NONE;
    huart2.Init.OverSampling = UART_OVERSAMPLING_16;
    if (HAL_UART_Init(&huart2) != HAL_OK)
        Error_Handler();
    printf("\nio-net: STM32F407, HAL ETH, lwIP 2.2.1\n");

    hi2c1.Instance = I2C1;
    hi2c1.Init.ClockSpeed = 100000;
    hi2c1.Init.DutyCycle = I2C_DUTYCYCLE_2;
    hi2c1.Init.AddressingMode = I2C_ADDRESSINGMODE_7BIT;
    if (HAL_I2C_Init(&hi2c1) != HAL_OK)
        Error_Handler();
    uint8_t eui[6];
    if (HAL_I2C_Mem_Read(&hi2c1, 0x50 << 1, 0xfa, I2C_MEMADD_SIZE_8BIT, eui, 6, 100) == HAL_OK
        && !(eui[0] == 0xff && eui[1] == 0xff)) {
        memcpy(mac, eui, 6);
        printf("eeprom: mac %02x:%02x:%02x:%02x:%02x:%02x\n", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    } else {
        printf("eeprom: no mac, using the default\n");
    }
    app_run();
    return 0;
}

void HAL_UART_MspInit(UART_HandleTypeDef *h)
{
    GPIO_InitTypeDef g = { 0 };
    (void)h;
    __HAL_RCC_USART2_CLK_ENABLE();
    __HAL_RCC_GPIOA_CLK_ENABLE();
    g.Pin = GPIO_PIN_2 | GPIO_PIN_3;
    g.Mode = GPIO_MODE_AF_PP;
    g.Speed = GPIO_SPEED_FREQ_VERY_HIGH;
    g.Alternate = GPIO_AF7_USART2;
    HAL_GPIO_Init(GPIOA, &g);
}

void HAL_I2C_MspInit(I2C_HandleTypeDef *h)
{
    GPIO_InitTypeDef g = { 0 };
    (void)h;
    __HAL_RCC_GPIOB_CLK_ENABLE();
    g.Pin = GPIO_PIN_6 | GPIO_PIN_7;
    g.Mode = GPIO_MODE_AF_OD;
    g.Pull = GPIO_PULLUP;
    g.Speed = GPIO_SPEED_FREQ_VERY_HIGH;
    g.Alternate = GPIO_AF4_I2C1;
    HAL_GPIO_Init(GPIOB, &g);
    __HAL_RCC_I2C1_CLK_ENABLE();
}

void HAL_ETH_MspInit(ETH_HandleTypeDef *h)
{
    GPIO_InitTypeDef g = { 0 };
    (void)h;
    __HAL_RCC_ETH_CLK_ENABLE();
    __HAL_RCC_GPIOA_CLK_ENABLE();
    __HAL_RCC_GPIOB_CLK_ENABLE();
    __HAL_RCC_GPIOC_CLK_ENABLE();
    /* RMII: PA1 REF_CLK, PA2 MDIO (here: PA7 CRS_DV), PC1 MDC, PC4/PC5 RXD, PB11-13 TX */
    g.Mode = GPIO_MODE_AF_PP;
    g.Speed = GPIO_SPEED_FREQ_VERY_HIGH;
    g.Alternate = GPIO_AF11_ETH;
    g.Pin = GPIO_PIN_1 | GPIO_PIN_7;
    HAL_GPIO_Init(GPIOA, &g);
    g.Pin = GPIO_PIN_1 | GPIO_PIN_4 | GPIO_PIN_5;
    HAL_GPIO_Init(GPIOC, &g);
    g.Pin = GPIO_PIN_11 | GPIO_PIN_12 | GPIO_PIN_13;
    HAL_GPIO_Init(GPIOB, &g);
}

void Error_Handler(void)
{
    printf("Error_Handler\n");
    __disable_irq();
    for (;;) {
    }
}
