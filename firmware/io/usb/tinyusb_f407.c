/* PLAN.md M28 IO-3, the cross-check: the same STM32F407 board as
 * main_f407.c, its OTG_FS driven by another stack -- TinyUSB's dcd_dwc2
 * (MIT) and its CDC class, as TinyUSB's cdc_msc example does it, minus the
 * MSC -- so the DWC2 model answers two drivers written independently of
 * each other. A CDC echo; USART2 is the console. Clocks and GPIO come from
 * ST's HAL, as TinyUSB's own stm32f4 BSP does.
 */
#include <stdio.h>
#include <string.h>
#include "stm32f4xx_hal.h"
#include "tusb.h"

UART_HandleTypeDef huart2;
static volatile uint32_t ms;

int _write(int fd, char *p, int n)
{
    (void)fd;
    HAL_UART_Transmit(&huart2, (uint8_t *)p, (uint16_t)n, 0xffff);
    return n;
}

void SysTick_Handler(void) { HAL_IncTick(); }
uint32_t tusb_time_millis_api(void) { return HAL_GetTick(); }
void OTG_FS_IRQHandler(void) { tud_int_handler(0); }

/* ---- descriptors ---- */
static const tusb_desc_device_t device = {
    .bLength = sizeof(tusb_desc_device_t), .bDescriptorType = TUSB_DESC_DEVICE, .bcdUSB = 0x0200,
    .bDeviceClass = TUSB_CLASS_MISC, .bDeviceSubClass = MISC_SUBCLASS_COMMON, .bDeviceProtocol = MISC_PROTOCOL_IAD,
    .bMaxPacketSize0 = CFG_TUD_ENDPOINT0_SIZE, .idVendor = 0xCafe, .idProduct = 0x4001, .bcdDevice = 0x0100,
    .iManufacturer = 1, .iProduct = 2, .iSerialNumber = 3, .bNumConfigurations = 1,
};

const uint8_t *tud_descriptor_device_cb(void) { return (const uint8_t *)&device; }

enum { ITF_CDC, ITF_CDC_DATA, ITF_TOTAL };
#define CONFIG_LEN (TUD_CONFIG_DESC_LEN + TUD_CDC_DESC_LEN)
static const uint8_t config[] = {
    TUD_CONFIG_DESCRIPTOR(1, ITF_TOTAL, 0, CONFIG_LEN, 0x00, 100),
    TUD_CDC_DESCRIPTOR(ITF_CDC, 4, 0x81, 8, 0x02, 0x82, 64),
};

const uint8_t *tud_descriptor_configuration_cb(uint8_t index) { (void)index; return config; }

static const char *strings[] = { NULL, "TinyUSB", "ladybug TinyUSB CDC", "LB0002", "TinyUSB CDC" };
static uint16_t str_buf[32];

const uint16_t *tud_descriptor_string_cb(uint8_t index, uint16_t langid)
{
    (void)langid;
    size_t n;
    if (index == 0) {
        str_buf[1] = 0x0409;
        n = 1;
    } else {
        if (index >= sizeof strings / sizeof strings[0])
            return NULL;
        const char *s = strings[index];
        n = strlen(s);
        if (n > 31)
            n = 31;
        for (size_t i = 0; i < n; i++)
            str_buf[1 + i] = (uint8_t)s[i];
    }
    str_buf[0] = (uint16_t)((TUSB_DESC_STRING << 8) | (2 * n + 2));
    return str_buf;
}

void tud_mount_cb(void) { printf("usb: configured\n"); }
void tud_umount_cb(void) { printf("usb: unconfigured\n"); }

void tud_cdc_line_coding_cb(uint8_t itf, cdc_line_coding_t const *lc)
{
    (void)itf;
    printf("cdc: line coding %lu %u%c%u\n", (unsigned long)lc->bit_rate, lc->data_bits, "NOEMS"[lc->parity % 5],
           lc->stop_bits == 0 ? 1 : 2);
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
    HAL_RCC_OscConfig(&o);
    c.ClockType = RCC_CLOCKTYPE_HCLK | RCC_CLOCKTYPE_SYSCLK | RCC_CLOCKTYPE_PCLK1 | RCC_CLOCKTYPE_PCLK2;
    c.SYSCLKSource = RCC_SYSCLKSOURCE_PLLCLK;
    c.AHBCLKDivider = RCC_SYSCLK_DIV1;
    c.APB1CLKDivider = RCC_HCLK_DIV4;
    c.APB2CLKDivider = RCC_HCLK_DIV2;
    HAL_RCC_ClockConfig(&c, FLASH_LATENCY_5);
}

void __attribute__((noinline)) usb_idle(void) { __asm volatile("" ::: "memory"); }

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
    HAL_UART_Init(&huart2);
    printf("\nio-usb: STM32F407 OTG_FS, TinyUSB dcd_dwc2 CDC-ACM\n");

    GPIO_InitTypeDef g = { 0 };
    __HAL_RCC_GPIOA_CLK_ENABLE();
    g.Pin = GPIO_PIN_11 | GPIO_PIN_12;
    g.Mode = GPIO_MODE_AF_PP;
    g.Speed = GPIO_SPEED_FREQ_VERY_HIGH;
    g.Alternate = GPIO_AF10_OTG_FS;
    HAL_GPIO_Init(GPIOA, &g);
    __HAL_RCC_USB_OTG_FS_CLK_ENABLE();
    /* No VBUS pin on this board: the B-session is always valid. */
    USB_OTG_FS->GCCFG |= USB_OTG_GCCFG_NOVBUSSENS;
    USB_OTG_FS->GCCFG &= ~(USB_OTG_GCCFG_VBUSBSEN | USB_OTG_GCCFG_VBUSASEN);
    NVIC_SetPriority(OTG_FS_IRQn, 5);

    tusb_rhport_init_t init = { .role = TUSB_ROLE_DEVICE, .speed = TUSB_SPEED_AUTO };
    if (!tusb_init(0, &init)) {
        printf("usb: tusb_init failed\n");
        for (;;) {
        }
    }
    printf("usb: started\n");

    uint32_t echoed = 0;
    for (;;) {
        usb_idle();
        tud_task();
        if (tud_cdc_available()) {
            uint8_t buf[64];
            uint32_t n = tud_cdc_read(buf, sizeof buf);
            tud_cdc_write(buf, n);
            tud_cdc_write_flush();
            echoed += n;
            printf("cdc: echoed %lu bytes (%lu total)\n", (unsigned long)n, (unsigned long)echoed);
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
