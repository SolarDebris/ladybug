/* PLAN.md M33 FT-5's reference firmware: the M28 IO-2 board (a NUCLEO-G474RE
 * on ST's STM32G4 HAL, I2C1 and SPI1) with three bugs planted where a bus
 * device's reply reaches the code, each a task of its own so a fuzzing
 * campaign can start at it (`--start pc=<task>_task`) and end at the
 * "<task> done" line main prints once it has returned:
 *
 *   config_task   SPI1, a W25Q32: a config header at 0 ("CFG1", a u16
 *                 length) whose length is trusted -- the body is read into
 *                 a 64-byte stack buffer
 *   sample_task   a sensor's data-ready pin on EXTI0: the ISR appends to an
 *                 8-entry array with no bound, overflowing into the
 *                 function pointer the main loop calls when the pin comes
 *                 faster than the loop drains it
 *   sensor_task   I2C1, a sensor at 0x48: a FIFO count register (0x3a)
 *                 trusted -- the FIFO (0x3b) is read into a 16-byte stack
 *                 buffer
 *
 * Each bus is initialised by the task that uses it (SPI1 by config_task,
 * I2C1 by sensor_task, last), so a machine with that controller taken out
 * and "unmapped": "fuzz" in its place boots to the task's start without
 * reading it: the comparison of tests/firmware/fuzz_bus_check.py.
 *
 * Console: LPUART1 at 115200. Built by firmware/build_io.sh g474busfuzz.
 */
#include <stdio.h>
#include <string.h>
#include "stm32g4xx_hal.h"

UART_HandleTypeDef hlpuart1;
I2C_HandleTypeDef hi2c1;
SPI_HandleTypeDef hspi1;

static void SystemClock_Config(void);
static void MX_GPIO_Init(void);
static void MX_LPUART1_UART_Init(void);
static void MX_I2C1_Init(void);
static void MX_SPI1_Init(void);
void Error_Handler(void);

int _write(int fd, char *ptr, int len)
{
    (void)fd;
    HAL_UART_Transmit(&hlpuart1, (uint8_t *)ptr, (uint16_t)len, 0xFFFF);
    return len;
}

/* ---------------- SPI NOR flash: the config ---------------- */
static void cs(int on) { HAL_GPIO_WritePin(GPIOA, GPIO_PIN_4, on ? GPIO_PIN_RESET : GPIO_PIN_SET); }

static void nor_read(uint32_t a, uint8_t *p, int n)
{
    uint8_t c[4] = { 0x03, a >> 16, a >> 8, a };
    cs(1);
    HAL_SPI_Transmit(&hspi1, c, 4, 100);
    HAL_SPI_Receive(&hspi1, p, n, 100);
    cs(0);
}

__attribute__((noinline)) void config_task(void)
{
    uint8_t hdr[8];
    uint8_t body[64];
    MX_SPI1_Init();
    nor_read(0, hdr, sizeof hdr);
    if (memcmp(hdr, "CFG1", 4) != 0) {
        printf("config: none\r\n");
    } else {
        uint16_t len = hdr[4] | hdr[5] << 8;
        /* PLANTED: the header's length is trusted. */
        nor_read(sizeof hdr, body, len);
        uint32_t sum = 0;
        for (int i = 0; i < len; i++)
            sum = sum * 31 + body[i];
        printf("config: %u bytes, hash %08lx\r\n", len, sum);
    }
}

/* ---------------- the data-ready interrupt ---------------- */
static void report(uint32_t got, uint32_t sum)
{
    printf("drdy: %lu (%lu)\r\n", got, sum);
}

static struct {
    volatile uint32_t n;
    uint32_t samples[8];
    void (*report)(uint32_t, uint32_t);
} drdy;

void EXTI0_IRQHandler(void)
{
    uint32_t k = drdy.n;
    /* PLANTED: no bound -- the main loop is assumed to drain in time. */
    drdy.samples[k] = 4 * k + 4;
    drdy.n = k + 1;
}

__attribute__((noinline)) void sample_task(void)
{
    drdy.report = report;
    drdy.n = 0;
    HAL_NVIC_SetPriority(EXTI0_IRQn, 0, 0);
    HAL_NVIC_EnableIRQ(EXTI0_IRQn);
    for (int round = 0; round < 8; round++) {
        volatile uint32_t acc = 0;
        for (int i = 0; i < 400; i++)
            acc += i * round; /* the work between drains */
        __disable_irq();
        uint32_t got = drdy.n, sum = 0;
        for (uint32_t i = 0; i < got && i < 8; i++)
            sum += drdy.samples[i];
        drdy.n = 0;
        __enable_irq();
        drdy.report(got, sum);
    }
    HAL_NVIC_DisableIRQ(EXTI0_IRQn);
}

/* ---------------- I2C: the sensor's FIFO ---------------- */
#define SENS_ADDR (0x48 << 1)
#define FIFO_COUNT 0x3a
#define FIFO_DATA 0x3b

__attribute__((noinline)) void sensor_task(void)
{
    uint8_t n = 0, fifo[16];
    MX_I2C1_Init();
    HAL_I2C_Mem_Read(&hi2c1, SENS_ADDR, FIFO_COUNT, I2C_MEMADD_SIZE_8BIT, &n, 1, 100);
    /* PLANTED: the sensor's count is trusted. */
    HAL_I2C_Mem_Read(&hi2c1, SENS_ADDR, FIFO_DATA, I2C_MEMADD_SIZE_8BIT, fifo, n, 100);
    unsigned sum = 0;
    for (int i = 0; i < n; i++)
        sum += fifo[i];
    printf("sensor: %u samples, sum %u\r\n", n, sum);
}

int main(void)
{
    HAL_Init();
    SystemClock_Config();
    MX_GPIO_Init();
    MX_LPUART1_UART_Init();
    printf("\r\nio-busfuzz: STM32G474 I2C1 + SPI1, planted bugs\r\n");
    /* Each task's "done" after it has returned: a smashed frame shows. */
    config_task();
    printf("config done\r\n");
    sample_task();
    printf("sample done\r\n");
    sensor_task();
    printf("sensor done\r\n");
    printf("io-busfuzz done\r\n");
    for (;;)
        HAL_Delay(100);
}

static void SystemClock_Config(void)
{
    RCC_OscInitTypeDef RCC_OscInitStruct = {0};
    RCC_ClkInitTypeDef RCC_ClkInitStruct = {0};
    HAL_PWREx_ControlVoltageScaling(PWR_REGULATOR_VOLTAGE_SCALE1_BOOST);
    RCC_OscInitStruct.OscillatorType = RCC_OSCILLATORTYPE_HSI;
    RCC_OscInitStruct.HSIState = RCC_HSI_ON;
    RCC_OscInitStruct.HSICalibrationValue = RCC_HSICALIBRATION_DEFAULT;
    RCC_OscInitStruct.PLL.PLLState = RCC_PLL_ON;
    RCC_OscInitStruct.PLL.PLLSource = RCC_PLLSOURCE_HSI;
    RCC_OscInitStruct.PLL.PLLM = RCC_PLLM_DIV4;
    RCC_OscInitStruct.PLL.PLLN = 85;
    RCC_OscInitStruct.PLL.PLLP = RCC_PLLP_DIV2;
    RCC_OscInitStruct.PLL.PLLQ = RCC_PLLQ_DIV2;
    RCC_OscInitStruct.PLL.PLLR = RCC_PLLR_DIV2;
    if (HAL_RCC_OscConfig(&RCC_OscInitStruct) != HAL_OK)
        Error_Handler();
    RCC_ClkInitStruct.ClockType = RCC_CLOCKTYPE_HCLK | RCC_CLOCKTYPE_SYSCLK
                                | RCC_CLOCKTYPE_PCLK1 | RCC_CLOCKTYPE_PCLK2;
    RCC_ClkInitStruct.SYSCLKSource = RCC_SYSCLKSOURCE_PLLCLK;
    RCC_ClkInitStruct.AHBCLKDivider = RCC_SYSCLK_DIV1;
    RCC_ClkInitStruct.APB1CLKDivider = RCC_HCLK_DIV1;
    RCC_ClkInitStruct.APB2CLKDivider = RCC_HCLK_DIV1;
    if (HAL_RCC_ClockConfig(&RCC_ClkInitStruct, FLASH_LATENCY_4) != HAL_OK)
        Error_Handler();
}

static void MX_LPUART1_UART_Init(void)
{
    hlpuart1.Instance = LPUART1;
    hlpuart1.Init.BaudRate = 115200;
    hlpuart1.Init.WordLength = UART_WORDLENGTH_8B;
    hlpuart1.Init.StopBits = UART_STOPBITS_1;
    hlpuart1.Init.Parity = UART_PARITY_NONE;
    hlpuart1.Init.Mode = UART_MODE_TX_RX;
    hlpuart1.Init.HwFlowCtl = UART_HWCONTROL_NONE;
    hlpuart1.Init.OneBitSampling = UART_ONE_BIT_SAMPLE_DISABLE;
    hlpuart1.Init.ClockPrescaler = UART_PRESCALER_DIV1;
    hlpuart1.AdvancedInit.AdvFeatureInit = UART_ADVFEATURE_NO_INIT;
    if (HAL_UART_Init(&hlpuart1) != HAL_OK)
        Error_Handler();
    if (HAL_UARTEx_DisableFifoMode(&hlpuart1) != HAL_OK)
        Error_Handler();
}

static void MX_I2C1_Init(void)
{
    hi2c1.Instance = I2C1;
    hi2c1.Init.Timing = 0x30A0A7FB; /* CubeMX: 100 kHz from a 170 MHz PCLK1 */
    hi2c1.Init.OwnAddress1 = 0;
    hi2c1.Init.AddressingMode = I2C_ADDRESSINGMODE_7BIT;
    hi2c1.Init.DualAddressMode = I2C_DUALADDRESS_DISABLE;
    hi2c1.Init.OwnAddress2 = 0;
    hi2c1.Init.OwnAddress2Masks = I2C_OA2_NOMASK;
    hi2c1.Init.GeneralCallMode = I2C_GENERALCALL_DISABLE;
    hi2c1.Init.NoStretchMode = I2C_NOSTRETCH_DISABLE;
    if (HAL_I2C_Init(&hi2c1) != HAL_OK)
        Error_Handler();
}

static void MX_SPI1_Init(void)
{
    hspi1.Instance = SPI1;
    hspi1.Init.Mode = SPI_MODE_MASTER;
    hspi1.Init.Direction = SPI_DIRECTION_2LINES;
    hspi1.Init.DataSize = SPI_DATASIZE_8BIT;
    hspi1.Init.CLKPolarity = SPI_POLARITY_LOW;
    hspi1.Init.CLKPhase = SPI_PHASE_1EDGE;
    hspi1.Init.NSS = SPI_NSS_SOFT;
    hspi1.Init.BaudRatePrescaler = SPI_BAUDRATEPRESCALER_8;
    hspi1.Init.FirstBit = SPI_FIRSTBIT_MSB;
    hspi1.Init.TIMode = SPI_TIMODE_DISABLE;
    hspi1.Init.CRCCalculation = SPI_CRCCALCULATION_DISABLE;
    hspi1.Init.CRCPolynomial = 7;
    hspi1.Init.CRCLength = SPI_CRC_LENGTH_DATASIZE;
    hspi1.Init.NSSPMode = SPI_NSS_PULSE_DISABLE;
    if (HAL_SPI_Init(&hspi1) != HAL_OK)
        Error_Handler();
}

static void MX_GPIO_Init(void)
{
    GPIO_InitTypeDef g = {0};
    __HAL_RCC_GPIOA_CLK_ENABLE();
    __HAL_RCC_GPIOB_CLK_ENABLE();
    HAL_GPIO_WritePin(GPIOA, GPIO_PIN_4, GPIO_PIN_SET);
    g.Pin = GPIO_PIN_4;
    g.Mode = GPIO_MODE_OUTPUT_PP;
    g.Pull = GPIO_NOPULL;
    g.Speed = GPIO_SPEED_FREQ_HIGH;
    HAL_GPIO_Init(GPIOA, &g);
}

/* stm32g4xx_hal_msp.c, folded in */
void HAL_MspInit(void)
{
    __HAL_RCC_SYSCFG_CLK_ENABLE();
    __HAL_RCC_PWR_CLK_ENABLE();
    HAL_PWREx_DisableUCPDDeadBattery();
}

void HAL_UART_MspInit(UART_HandleTypeDef *huart)
{
    GPIO_InitTypeDef g = {0};
    RCC_PeriphCLKInitTypeDef p = {0};
    if (huart->Instance != LPUART1)
        return;
    p.PeriphClockSelection = RCC_PERIPHCLK_LPUART1;
    p.Lpuart1ClockSelection = RCC_LPUART1CLKSOURCE_PCLK1;
    if (HAL_RCCEx_PeriphCLKConfig(&p) != HAL_OK)
        Error_Handler();
    __HAL_RCC_LPUART1_CLK_ENABLE();
    __HAL_RCC_GPIOA_CLK_ENABLE();
    g.Pin = GPIO_PIN_2 | GPIO_PIN_3;
    g.Mode = GPIO_MODE_AF_PP;
    g.Pull = GPIO_NOPULL;
    g.Speed = GPIO_SPEED_FREQ_LOW;
    g.Alternate = GPIO_AF12_LPUART1;
    HAL_GPIO_Init(GPIOA, &g);
}

void HAL_I2C_MspInit(I2C_HandleTypeDef *hi2c)
{
    GPIO_InitTypeDef g = {0};
    RCC_PeriphCLKInitTypeDef p = {0};
    if (hi2c->Instance != I2C1)
        return;
    p.PeriphClockSelection = RCC_PERIPHCLK_I2C1;
    p.I2c1ClockSelection = RCC_I2C1CLKSOURCE_PCLK1;
    if (HAL_RCCEx_PeriphCLKConfig(&p) != HAL_OK)
        Error_Handler();
    __HAL_RCC_GPIOB_CLK_ENABLE();
    g.Pin = GPIO_PIN_8 | GPIO_PIN_9;
    g.Mode = GPIO_MODE_AF_OD;
    g.Pull = GPIO_NOPULL;
    g.Speed = GPIO_SPEED_FREQ_LOW;
    g.Alternate = GPIO_AF4_I2C1;
    HAL_GPIO_Init(GPIOB, &g);
    __HAL_RCC_I2C1_CLK_ENABLE();
}

void HAL_SPI_MspInit(SPI_HandleTypeDef *hspi)
{
    GPIO_InitTypeDef g = {0};
    if (hspi->Instance != SPI1)
        return;
    __HAL_RCC_SPI1_CLK_ENABLE();
    __HAL_RCC_GPIOA_CLK_ENABLE();
    g.Pin = GPIO_PIN_5 | GPIO_PIN_6 | GPIO_PIN_7;
    g.Mode = GPIO_MODE_AF_PP;
    g.Pull = GPIO_NOPULL;
    g.Speed = GPIO_SPEED_FREQ_HIGH;
    g.Alternate = GPIO_AF5_SPI1;
    HAL_GPIO_Init(GPIOA, &g);
}

void SysTick_Handler(void) { HAL_IncTick(); }

void Error_Handler(void)
{
    printf("Error_Handler\r\n");
    __disable_irq();
    for (;;) {
    }
}
