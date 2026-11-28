/* PLAN.md M28 IO-3: a CDC-ACM echo on an STM32F407's OTG_FS, on ST's
 * STM32F4 HAL PCD and the STM32 USB Device library -- what STM32Cube's
 * CDC_Standalone example does, minus the UART bridge: whatever the host
 * writes to the data interface comes back. USART2 (PA2) is the console,
 * 168 MHz from the HSI through the PLL (48 MHz for the USB from PLLQ).
 *
 * The planted bug (for the fuzzing check): SEND_ENCAPSULATED_COMMAND's
 * data is a length byte and a command, and cdc_control trusts the length
 * into a 16-byte stack buffer -- a setup handler's bug, reachable only
 * through a class request with data.
 */
#include <stdio.h>
#include <string.h>
#include "stm32f4xx_hal.h"
#include "usbd_core.h"
#include "usbd_cdc.h"
#include "usbd_desc.h"

UART_HandleTypeDef huart2;
USBD_HandleTypeDef hUsbDeviceFS;

static uint8_t rx_buf[CDC_DATA_FS_MAX_PACKET_SIZE];
static uint8_t tx_buf[CDC_DATA_FS_MAX_PACKET_SIZE];
static volatile uint32_t rx_len;
static volatile int rx_ready, configured;
static uint8_t line_coding[7] = { 0x00, 0xc2, 0x01, 0x00, 0, 0, 8 }; /* 115200 8N1 */
static uint32_t echoed;

void Error_Handler(void);

int _write(int fd, char *p, int n)
{
    (void)fd;
    HAL_UART_Transmit(&huart2, (uint8_t *)p, (uint16_t)n, 0xffff);
    return n;
}

void SysTick_Handler(void) { HAL_IncTick(); }

/* ---- the CDC interface ---- */
static int8_t cdc_init(void)
{
    USBD_CDC_SetTxBuffer(&hUsbDeviceFS, tx_buf, 0);
    USBD_CDC_SetRxBuffer(&hUsbDeviceFS, rx_buf);
    configured = 1;
    return USBD_OK;
}

static int8_t cdc_deinit(void)
{
    configured = 0;
    return USBD_OK;
}

static void __attribute__((noinline)) run_command(const uint8_t *pbuf)
{
    char cmd[16];
    /* The bug: the length byte is the host's, the buffer is 16 bytes. */
    memcpy(cmd, pbuf + 1, pbuf[0]);
    cmd[sizeof cmd - 1] = 0;
    printf("cdc: command '%.*s'\n", pbuf[0] < 15 ? pbuf[0] : 15, cmd);
}

static int8_t cdc_control(uint8_t cmd, uint8_t *pbuf, uint16_t length)
{
    switch (cmd) {
    case CDC_SEND_ENCAPSULATED_COMMAND:
        if (length > 0)
            run_command(pbuf);
        break;
    case CDC_SET_LINE_CODING:
        if (length >= 7) {
            memcpy(line_coding, pbuf, 7);
            printf("cdc: line coding %lu %u%c%u\n",
                   (unsigned long)(pbuf[0] | pbuf[1] << 8 | pbuf[2] << 16 | (uint32_t)pbuf[3] << 24),
                   pbuf[6], "NOEMS"[pbuf[5] % 5], pbuf[4] == 0 ? 1 : 2);
        }
        break;
    case CDC_GET_LINE_CODING:
        memcpy(pbuf, line_coding, 7);
        break;
    case CDC_SET_CONTROL_LINE_STATE:
        printf("cdc: control line state %04x\n", ((USBD_SetupReqTypedef *)pbuf)->wValue);
        break;
    default:
        break;
    }
    return USBD_OK;
}

static int8_t cdc_receive(uint8_t *buf, uint32_t *len)
{
    (void)buf;
    rx_len = *len;
    rx_ready = 1;
    return USBD_OK;
}

static int8_t cdc_transmit_cplt(uint8_t *buf, uint32_t *len, uint8_t ep)
{
    (void)buf; (void)len; (void)ep;
    return USBD_OK;
}

static USBD_CDC_ItfTypeDef cdc_fops = { cdc_init, cdc_deinit, cdc_control, cdc_receive, cdc_transmit_cplt };

/* The fuzzer's start: the main loop with the device connected. */
void __attribute__((noinline)) usb_idle(void) { __asm volatile("" ::: "memory"); }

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
    printf("\nio-usb: STM32F407 OTG_FS, HAL PCD, USB Device library CDC-ACM\n");

    if (USBD_Init(&hUsbDeviceFS, &FS_Desc, DEVICE_FS) != USBD_OK
        || USBD_RegisterClass(&hUsbDeviceFS, &USBD_CDC) != USBD_OK
        || USBD_CDC_RegisterInterface(&hUsbDeviceFS, &cdc_fops) != USBD_OK
        || USBD_Start(&hUsbDeviceFS) != USBD_OK) {
        printf("usb: init failed\n");
        Error_Handler();
    }
    printf("usb: started, core %08lx\n", (unsigned long)*(volatile uint32_t *)(USB_OTG_FS_PERIPH_BASE + 0x40));

    int was_configured = 0;
    for (;;) {
        usb_idle();
        if (configured != was_configured) {
            was_configured = configured;
            printf("usb: %s\n", configured ? "configured" : "unconfigured");
        }
        if (rx_ready) {
            USBD_CDC_HandleTypeDef *c = (USBD_CDC_HandleTypeDef *)hUsbDeviceFS.pClassData;
            if (c != NULL && c->TxState == 0) {
                uint32_t n = rx_len;
                memcpy(tx_buf, rx_buf, n);
                rx_ready = 0;
                USBD_CDC_SetTxBuffer(&hUsbDeviceFS, tx_buf, n);
                USBD_CDC_TransmitPacket(&hUsbDeviceFS);
                USBD_CDC_ReceivePacket(&hUsbDeviceFS);
                echoed += n;
                printf("cdc: echoed %lu bytes (%lu total)\n", (unsigned long)n, (unsigned long)echoed);
            }
        }
    }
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

void Error_Handler(void)
{
    printf("Error_Handler\n");
    __disable_irq();
    for (;;) {
    }
}
