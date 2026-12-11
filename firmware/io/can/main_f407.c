/* PLAN.md M33 FT-12: two STM32F407s on one CAN bus, ST's HAL CAN on
 * bxCAN's CAN1 (PB8/PB9) at 500 kb/s (APB1's 42 MHz, prescaler 6, 1 + 11
 * + 2 time quanta), USART2 (PA2) for the console, 168 MHz from the HSI
 * through the PLL. One image: PA0 says which node it is (low A, high B).
 *
 *   1. Both offer a frame at the same instruction (SysTick's fifth tick):
 *      A 0x123, B 0x0F0. B wins arbitration; A's goes after it.
 *   2. A pings B four times (0x101, i, 2i, 3i, 4i); B answers each
 *      (0x201, the bytes inverted).
 *   3. B stops CAN1 (initialisation mode), fills its three mailboxes --
 *      0x300, 0x100, 0x200 -- and starts it: the bus takes them by
 *      identifier, 0x100 first, so the mailboxes complete as 1, 2, 0.
 *   4. B sends an extended frame (0x18FF0001, eight bytes) that A's list
 *      filter puts in FIFO1; A sends a remote frame for 0x150 and B
 *      answers it with four bytes.
 *
 * Filters. A: bank 0 32-bit mask, standard frames only, FIFO0 (FMI 0);
 * bank 1 32-bit list, extended 0x18FF0001 and 0x18FF0002, FIFO1 (FMI 0,
 * 1). B: bank 0 16-bit list -- 0x123, 0x101, a remote 0x150, 0x7FF --
 * FIFO0 (FMI 0-3); bank 1 16-bit mask taking everything, FIFO1 (FMI 0,
 * 1): a list beats a mask, so the four go to FIFO0 and the rest to FIFO1.
 * Each node prints every frame it gets (FIFO, FMI) and exits by
 * semihosting (SYS_EXIT) with the number of checks that failed.
 */
#include <stdio.h>
#include <string.h>
#include "stm32f4xx_hal.h"

UART_HandleTypeDef huart2;
CAN_HandleTypeDef hcan1;

struct msg {
    uint32_t id;
    uint8_t ext, rtr, dlc, fifo, fmi;
    uint8_t d[8];
};
static struct msg ring[16];
static volatile unsigned rx_head, rx_tail;
static volatile unsigned tx_done;
static volatile uint8_t tx_order[8];
static unsigned failed;

void Error_Handler(void)
{
    printf("can: error\n");
    for (;;) {
    }
}

int _write(int fd, char *p, int n)
{
    (void)fd;
    HAL_UART_Transmit(&huart2, (uint8_t *)p, (uint16_t)n, 0xffff);
    return n;
}

void SysTick_Handler(void) { HAL_IncTick(); }
void CAN1_TX_IRQHandler(void) { HAL_CAN_IRQHandler(&hcan1); }
void CAN1_RX0_IRQHandler(void) { HAL_CAN_IRQHandler(&hcan1); }
void CAN1_RX1_IRQHandler(void) { HAL_CAN_IRQHandler(&hcan1); }

static void semihost_exit(unsigned code)
{
    register unsigned r0 __asm__("r0") = 0x18;              /* SYS_EXIT */
    register unsigned r1 __asm__("r1") = code ? 0x20024 : 0x20026; /* RunTimeError, ApplicationExit */
    __asm__ volatile("bkpt 0xab" : : "r"(r0), "r"(r1) : "memory");
    for (;;) {
    }
}

static void take(uint32_t fifo)
{
    CAN_RxHeaderTypeDef h;
    struct msg *m = &ring[rx_head % 16];
    if (HAL_CAN_GetRxMessage(&hcan1, fifo, &h, m->d) != HAL_OK)
        return;
    m->ext = h.IDE == CAN_ID_EXT;
    m->id = m->ext ? h.ExtId : h.StdId;
    m->rtr = h.RTR == CAN_RTR_REMOTE;
    m->dlc = (uint8_t)h.DLC;
    m->fifo = (uint8_t)fifo;
    m->fmi = (uint8_t)h.FilterMatchIndex;
    rx_head++;
}

void HAL_CAN_RxFifo0MsgPendingCallback(CAN_HandleTypeDef *h) { (void)h; take(CAN_RX_FIFO0); }
void HAL_CAN_RxFifo1MsgPendingCallback(CAN_HandleTypeDef *h) { (void)h; take(CAN_RX_FIFO1); }
void HAL_CAN_TxMailbox0CompleteCallback(CAN_HandleTypeDef *h) { (void)h; tx_order[tx_done++ % 8] = 0; }
void HAL_CAN_TxMailbox1CompleteCallback(CAN_HandleTypeDef *h) { (void)h; tx_order[tx_done++ % 8] = 1; }
void HAL_CAN_TxMailbox2CompleteCallback(CAN_HandleTypeDef *h) { (void)h; tx_order[tx_done++ % 8] = 2; }

void HAL_CAN_MspInit(CAN_HandleTypeDef *h)
{
    (void)h;
    GPIO_InitTypeDef g = { 0 };
    __HAL_RCC_CAN1_CLK_ENABLE();
    __HAL_RCC_GPIOB_CLK_ENABLE();
    g.Pin = GPIO_PIN_8 | GPIO_PIN_9;
    g.Mode = GPIO_MODE_AF_PP;
    g.Pull = GPIO_NOPULL;
    g.Speed = GPIO_SPEED_FREQ_VERY_HIGH;
    g.Alternate = GPIO_AF9_CAN1;
    HAL_GPIO_Init(GPIOB, &g);
    HAL_NVIC_EnableIRQ(CAN1_TX_IRQn);
    HAL_NVIC_EnableIRQ(CAN1_RX0_IRQn);
    HAL_NVIC_EnableIRQ(CAN1_RX1_IRQn);
}

/* The next frame received, printed; waits for it. */
static struct msg next(void)
{
    while (rx_tail == rx_head)
        __WFI();
    struct msg m = ring[rx_tail % 16];
    rx_tail++;
    printf("can: rx fifo%u fmi%u %s 0x%lx %s[%u]", m.fifo, m.fmi, m.ext ? "ext" : "std", (unsigned long)m.id,
           m.rtr ? "remote " : "", m.dlc);
    for (unsigned i = 0; !m.rtr && i < m.dlc; i++)
        printf(" %02x", m.d[i]);
    printf("\n");
    return m;
}

static void expect(int ok, const char *what)
{
    if (!ok) {
        printf("can: FAILED %s\n", what);
        failed++;
    }
}

static uint32_t send(uint32_t id, int ext, int rtr, const uint8_t *d, uint32_t dlc)
{
    CAN_TxHeaderTypeDef h = { 0 };
    uint32_t mb = 0;
    h.IDE = ext ? CAN_ID_EXT : CAN_ID_STD;
    h.StdId = ext ? 0 : id;
    h.ExtId = ext ? id : 0;
    h.RTR = rtr ? CAN_RTR_REMOTE : CAN_RTR_DATA;
    h.DLC = dlc;
    if (HAL_CAN_AddTxMessage(&hcan1, &h, (uint8_t *)d, &mb) != HAL_OK)
        Error_Handler();
    return mb;
}

/* Wait until `n` frames of this node's have been sent. */
static void sent(unsigned n)
{
    while (tx_done < n)
        __WFI();
}

static void filters(int node)
{
    CAN_FilterTypeDef f = { 0 };
    f.SlaveStartFilterBank = 14;
    f.FilterActivation = CAN_FILTER_ENABLE;
    if (node == 0) {
        f.FilterBank = 0; /* standard frames only: IDE in the mask, 0 */
        f.FilterMode = CAN_FILTERMODE_IDMASK;
        f.FilterScale = CAN_FILTERSCALE_32BIT;
        f.FilterMaskIdLow = 0x0004;
        f.FilterFIFOAssignment = CAN_FILTER_FIFO0;
        if (HAL_CAN_ConfigFilter(&hcan1, &f) != HAL_OK)
            Error_Handler();
        f.FilterBank = 1; /* two extended identifiers */
        f.FilterMode = CAN_FILTERMODE_IDLIST;
        f.FilterIdHigh = (0x18FF0001u << 3) >> 16;
        f.FilterIdLow = ((0x18FF0001u << 3) & 0xffff) | 4;
        f.FilterMaskIdHigh = (0x18FF0002u << 3) >> 16;
        f.FilterMaskIdLow = ((0x18FF0002u << 3) & 0xffff) | 4;
        f.FilterFIFOAssignment = CAN_FILTER_FIFO1;
    } else {
        f.FilterBank = 0; /* four standard identifiers, one a remote frame */
        f.FilterMode = CAN_FILTERMODE_IDLIST;
        f.FilterScale = CAN_FILTERSCALE_16BIT;
        /* HAL: FR1 = MaskIdLow << 16 | IdLow, FR2 = MaskIdHigh << 16 |
         * IdHigh; a 16-bit list's filters are FR1's halves, then FR2's. */
        f.FilterIdLow = 0x123 << 5;
        f.FilterMaskIdLow = 0x101 << 5;
        f.FilterIdHigh = (0x150 << 5) | 0x10;
        f.FilterMaskIdHigh = 0x7FF << 5;
        f.FilterFIFOAssignment = CAN_FILTER_FIFO0;
        if (HAL_CAN_ConfigFilter(&hcan1, &f) != HAL_OK)
            Error_Handler();
        f.FilterBank = 1; /* the rest: two 16-bit masks of nothing */
        f.FilterMode = CAN_FILTERMODE_IDMASK;
        f.FilterIdLow = f.FilterIdHigh = f.FilterMaskIdLow = f.FilterMaskIdHigh = 0;
        f.FilterFIFOAssignment = CAN_FILTER_FIFO1;
    }
    if (HAL_CAN_ConfigFilter(&hcan1, &f) != HAL_OK)
        Error_Handler();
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
    static const uint32_t first_id[2] = { 0x123, 0x0F0 };
    static const uint8_t first_data[2][4] = { { 0x11, 0x22, 0x33, 0x44 }, { 0xde, 0xad, 0xbe, 0xef } };
    GPIO_InitTypeDef g = { 0 };

    HAL_Init();
    clock_config();
    __HAL_RCC_GPIOA_CLK_ENABLE();
    g.Pin = GPIO_PIN_0;
    g.Mode = GPIO_MODE_INPUT;
    g.Pull = GPIO_NOPULL;
    HAL_GPIO_Init(GPIOA, &g);
    const int node = HAL_GPIO_ReadPin(GPIOA, GPIO_PIN_0) == GPIO_PIN_SET;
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
    printf("\nio-can: STM32F407, HAL CAN, node %c\n", 'A' + node);

    hcan1.Instance = CAN1;
    hcan1.Init.Prescaler = 6;
    hcan1.Init.Mode = CAN_MODE_NORMAL;
    hcan1.Init.SyncJumpWidth = CAN_SJW_1TQ;
    hcan1.Init.TimeSeg1 = CAN_BS1_11TQ;
    hcan1.Init.TimeSeg2 = CAN_BS2_2TQ;
    hcan1.Init.AutoRetransmission = ENABLE;
    if (HAL_CAN_Init(&hcan1) != HAL_OK)
        Error_Handler();
    filters(node);
    if (HAL_CAN_Start(&hcan1) != HAL_OK)
        Error_Handler();
    if (HAL_CAN_ActivateNotification(&hcan1, CAN_IT_RX_FIFO0_MSG_PENDING | CAN_IT_RX_FIFO1_MSG_PENDING |
                                                 CAN_IT_TX_MAILBOX_EMPTY) != HAL_OK)
        Error_Handler();
    printf("can: on the bus at 500 kb/s\n");

    /* 1. Both at SysTick's fifth tick, the same instruction on each. */
    while (HAL_GetTick() < 5)
        __WFI();
    send(first_id[node], 0, 0, first_data[node], 4);
    struct msg m = next();
    expect(m.id == first_id[!node] && !memcmp(m.d, first_data[!node], 4), "the other's first frame");
    sent(1);

    unsigned n = 1;
    if (node == 0) {
        /* 2. Pings. */
        for (unsigned i = 1; i <= 4; i++) {
            uint8_t d[4] = { (uint8_t)i, (uint8_t)(2 * i), (uint8_t)(3 * i), (uint8_t)(4 * i) };
            send(0x101, 0, 0, d, 4);
            m = next();
            expect(m.id == 0x201 && m.dlc == 4 && m.d[0] == (uint8_t)~i && m.d[3] == (uint8_t)~(4 * i), "a pong");
        }
        n += 4;
        /* 3. B's three mailboxes, by identifier. */
        static const uint32_t order[3] = { 0x100, 0x200, 0x300 };
        for (unsigned i = 0; i < 3; i++) {
            m = next();
            expect(m.id == order[i] && m.fifo == 0 && m.fmi == 0, "B's mailboxes by identifier");
        }
        /* 4. The extended frame in FIFO1; a remote frame answered. */
        m = next();
        expect(m.ext && m.id == 0x18FF0001 && m.fifo == 1 && m.fmi == 0 && m.dlc == 8 && m.d[7] == 8,
               "the extended frame in FIFO1");
        send(0x150, 0, 1, NULL, 4);
        n++;
        m = next();
        expect(m.id == 0x150 && !m.rtr && m.dlc == 4 && m.d[0] == 0xca, "the remote frame's answer");
    } else {
        for (unsigned i = 1; i <= 4; i++) {
            m = next();
            expect(m.id == 0x101 && m.fifo == 0 && m.fmi == 1 && m.d[0] == i, "a ping");
            uint8_t d[4];
            for (unsigned k = 0; k < 4; k++)
                d[k] = (uint8_t)~m.d[k];
            send(0x201, 0, 0, d, 4);
            sent(++n);
        }
        HAL_CAN_Stop(&hcan1);
        static const uint32_t ids[3] = { 0x300, 0x100, 0x200 };
        for (unsigned i = 0; i < 3; i++) {
            uint8_t d[1] = { (uint8_t)i };
            printf("can: mailbox %lu holds 0x%lx\n", (unsigned long)send(ids[i], 0, 0, d, 1) >> 1,
                   (unsigned long)ids[i]);
        }
        if (HAL_CAN_Start(&hcan1) != HAL_OK)
            Error_Handler();
        n += 3;
        sent(n);
        printf("can: mailboxes done in the order %u %u %u\n", tx_order[n - 3], tx_order[n - 2], tx_order[n - 1]);
        expect(tx_order[n - 3] == 1 && tx_order[n - 2] == 2 && tx_order[n - 1] == 0, "the bus took them by identifier");
        static const uint8_t ext[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        send(0x18FF0001, 1, 0, ext, 8);
        sent(++n);
        m = next();
        expect(m.id == 0x150 && m.rtr && m.fifo == 0 && m.fmi == 2 && m.dlc == 4, "the remote frame in FIFO0");
        static const uint8_t answer[4] = { 0xca, 0xfe, 0x00, 0x01 };
        send(0x150, 0, 0, answer, 4);
        n++;
    }
    sent(n);
    printf("can: done, %u sent, %u received, %u failed\n", tx_done, rx_tail, failed);
    semihost_exit(failed);
}
