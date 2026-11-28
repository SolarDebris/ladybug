/* PLAN.md M28 IO-2's acceptance firmware: a NUCLEO-G474RE application on
 * ST's STM32G4 HAL talking to the devices a board would carry on its I2C
 * and SPI buses, through the HAL's own drivers:
 *
 *   I2C1 (PB8 SCL, PB9 SDA)   a 24C32 EEPROM at 0x50: a boot counter that
 *                             persists between runs, a page write read back;
 *                             a TMP102-style sensor at 0x48 (temperature
 *                             register sequence); an SSD1306 128x64 OLED at
 *                             0x3c, drawn on; a probe of an absent address
 *   SPI1 (PA5-7, CS PA4)      a W25Q32 NOR flash: its JEDEC ID; a FAT image
 *                             at 0 (HELLO.TXT read through the FAT); a
 *                             LittleFS partition at 1 MiB, formatted on the
 *                             first boot, whose boot_count persists
 *
 * Console: LPUART1 at 115200, as AG-7's trial firmware. Built by
 * firmware/build_io.sh; ladybug's bus models are plugins/lib/stm32.lua's
 * i2c/spi and plugins/lib/busdev.lua's devices.
 */
#include <stdio.h>
#include <string.h>
#include "stm32g4xx_hal.h"
#include "lfs.h"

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

static void hexdump(const char *what, const uint8_t *p, int n)
{
    printf("%s:", what);
    for (int i = 0; i < n; i++)
        printf(" %02x", p[i]);
    printf("\r\n");
}

/* ---------------- I2C: EEPROM, sensor, display ---------------- */
#define EE_ADDR (0x50 << 1)
#define TMP_ADDR (0x48 << 1)
#define OLED_ADDR (0x3c << 1)

static void eeprom(void)
{
    uint8_t buf[16];
    if (HAL_I2C_Mem_Read(&hi2c1, EE_ADDR, 0x0000, I2C_MEMADD_SIZE_16BIT, buf, 16, 100) != HAL_OK) {
        printf("eeprom: read failed\r\n");
        return;
    }
    hexdump("eeprom[0..15]", buf, 16);
    uint8_t c[4];
    HAL_I2C_Mem_Read(&hi2c1, EE_ADDR, 0x0010, I2C_MEMADD_SIZE_16BIT, c, 4, 100);
    uint32_t boots = c[0] | c[1] << 8 | c[2] << 16 | (uint32_t)c[3] << 24;
    if (boots == 0xffffffffu)
        boots = 0;
    boots++;
    c[0] = boots; c[1] = boots >> 8; c[2] = boots >> 16; c[3] = boots >> 24;
    HAL_I2C_Mem_Write(&hi2c1, EE_ADDR, 0x0010, I2C_MEMADD_SIZE_16BIT, c, 4, 100);
    HAL_I2C_IsDeviceReady(&hi2c1, EE_ADDR, 10, 100); /* the write cycle: ACK polling */
    printf("eeprom boots %lu\r\n", boots);

    /* A page write (32-byte pages) and a read across it. */
    uint8_t msg[32], back[32];
    for (int i = 0; i < 32; i++)
        msg[i] = (uint8_t)(0xa0 + i);
    HAL_I2C_Mem_Write(&hi2c1, EE_ADDR, 0x0040, I2C_MEMADD_SIZE_16BIT, msg, 32, 100);
    HAL_I2C_IsDeviceReady(&hi2c1, EE_ADDR, 10, 100);
    HAL_I2C_Mem_Read(&hi2c1, EE_ADDR, 0x0040, I2C_MEMADD_SIZE_16BIT, back, 32, 100);
    printf("eeprom page %s\r\n", memcmp(msg, back, 32) == 0 ? "ok" : "MISMATCH");

    HAL_StatusTypeDef absent = HAL_I2C_IsDeviceReady(&hi2c1, 0x51 << 1, 1, 10);
    printf("i2c 0x51 %s\r\n", absent == HAL_OK ? "present" : "absent");
}

static void sensor(void)
{
    for (int i = 0; i < 3; i++) {
        uint8_t t[2];
        HAL_I2C_Mem_Read(&hi2c1, TMP_ADDR, 0x00, I2C_MEMADD_SIZE_8BIT, t, 2, 100);
        int raw = (int16_t)(t[0] << 8 | t[1]) >> 4;  /* 12 bits, 0.0625 C */
        printf("tmp102 %d.%02d C\r\n", raw / 16, (raw % 16) * 100 / 16);
    }
    uint8_t cfg[2];
    HAL_I2C_Mem_Read(&hi2c1, TMP_ADDR, 0x01, I2C_MEMADD_SIZE_8BIT, cfg, 2, 100);
    hexdump("tmp102 config", cfg, 2);
}

static void oled_cmds(const uint8_t *c, int n)
{
    HAL_I2C_Mem_Write(&hi2c1, OLED_ADDR, 0x00, I2C_MEMADD_SIZE_8BIT, (uint8_t *)c, n, 100);
}

static uint8_t fb[8][128];

static void display(void)
{
    static const uint8_t init[] = {
        0xae, 0xd5, 0x80, 0xa8, 0x3f, 0xd3, 0x00, 0x40, 0x8d, 0x14, 0x20, 0x00,
        0xa1, 0xc8, 0xda, 0x12, 0x81, 0xcf, 0xd9, 0xf1, 0xdb, 0x40, 0xa4, 0xa6, 0xaf,
    };
    oled_cmds(init, sizeof init);
    /* A frame: a border, a diagonal, an 8x8 checkerboard in the corner. */
    memset(fb, 0, sizeof fb);
    for (int x = 0; x < 128; x++) {
        fb[0][x] |= 0x01;
        fb[7][x] |= 0x80;
    }
    for (int p = 0; p < 8; p++) {
        fb[p][0] = 0xff;
        fb[p][127] = 0xff;
    }
    for (int x = 0; x < 64; x++)
        fb[x / 8][32 + x] |= (uint8_t)(1 << (x % 8));
    for (int x = 0; x < 8; x++)
        fb[1][8 + x] = (x & 1) ? 0xaa : 0x55;
    static const uint8_t window[] = { 0x21, 0, 127, 0x22, 0, 7 };
    oled_cmds(window, sizeof window);
    for (int p = 0; p < 8; p++)
        HAL_I2C_Mem_Write(&hi2c1, OLED_ADDR, 0x40, I2C_MEMADD_SIZE_8BIT, fb[p], 128, 100);
    printf("ssd1306 drawn\r\n");
}

/* ---------------- SPI NOR flash ---------------- */
static void cs(int on) { HAL_GPIO_WritePin(GPIOA, GPIO_PIN_4, on ? GPIO_PIN_RESET : GPIO_PIN_SET); }

static void nor_cmd(const uint8_t *tx, int ntx, uint8_t *rx, int nrx)
{
    cs(1);
    HAL_SPI_Transmit(&hspi1, (uint8_t *)tx, ntx, 100);
    if (nrx)
        HAL_SPI_Receive(&hspi1, rx, nrx, 100);
    cs(0);
}

static void nor_read(uint32_t a, uint8_t *p, int n)
{
    uint8_t c[4] = { 0x03, a >> 16, a >> 8, a };
    nor_cmd(c, 4, p, n);
}

static void nor_wait(void)
{
    uint8_t c = 0x05, sr;
    do
        nor_cmd(&c, 1, &sr, 1);
    while (sr & 1);
}

static void nor_wren(void)
{
    uint8_t c = 0x06;
    nor_cmd(&c, 1, 0, 0);
}

static void nor_prog(uint32_t a, const uint8_t *p, int n)
{
    uint8_t c[4] = { 0x02, a >> 16, a >> 8, a };
    nor_wren();
    cs(1);
    HAL_SPI_Transmit(&hspi1, c, 4, 100);
    HAL_SPI_Transmit(&hspi1, (uint8_t *)p, n, 100);
    cs(0);
    nor_wait();
}

static void nor_erase(uint32_t a)
{
    uint8_t c[4] = { 0x20, a >> 16, a >> 8, a };
    nor_wren();
    nor_cmd(c, 4, 0, 0);
    nor_wait();
}

static uint8_t sec[512];

static void fat(void)
{
    nor_read(0, sec, 512);
    if (sec[510] != 0x55 || sec[511] != 0xaa) {
        printf("fat: no boot sector\r\n");
        return;
    }
    uint16_t bps = sec[11] | sec[12] << 8;
    uint8_t spc = sec[13];
    uint16_t rsv = sec[14] | sec[15] << 8;
    uint8_t nfat = sec[16];
    uint16_t nroot = sec[17] | sec[18] << 8;
    uint16_t spf = sec[22] | sec[23] << 8;
    printf("fat: %.8s, %u-byte sectors, %u per cluster, label %.11s\r\n", (char *)&sec[54], bps, spc, (char *)&sec[43]);
    uint32_t root = (uint32_t)(rsv + nfat * spf) * bps;
    uint32_t data = root + nroot * 32u;
    for (uint32_t e = 0; e < nroot; e++) {
        uint8_t d[32];
        nor_read(root + e * 32, d, 32);
        if (d[0] == 0)
            break;
        if (d[0] == 0xe5 || (d[11] & 0x08))
            continue;
        if (memcmp(d, "HELLO   TXT", 11) == 0) {
            uint16_t cl = d[26] | d[27] << 8;
            uint32_t size = d[28] | d[29] << 8 | d[30] << 16 | (uint32_t)d[31] << 24;
            if (size > sizeof sec - 1)
                size = sizeof sec - 1;
            nor_read(data + (uint32_t)(cl - 2) * spc * bps, sec, size);
            sec[size] = 0;
            printf("fat: HELLO.TXT (%lu bytes): %s", size, (char *)sec);
            return;
        }
    }
    printf("fat: HELLO.TXT not found\r\n");
}

/* LittleFS in the flash's second MiB. */
#define LFS_BASE 0x100000u
static int bd_read(const struct lfs_config *c, lfs_block_t b, lfs_off_t off, void *buf, lfs_size_t n)
{
    nor_read(LFS_BASE + b * c->block_size + off, buf, n);
    return 0;
}
static int bd_prog(const struct lfs_config *c, lfs_block_t b, lfs_off_t off, const void *buf, lfs_size_t n)
{
    uint32_t a = LFS_BASE + b * c->block_size + off;
    const uint8_t *p = buf;
    while (n) {
        uint32_t chunk = 256 - (a & 255);
        if (chunk > n)
            chunk = n;
        nor_prog(a, p, chunk);
        a += chunk; p += chunk; n -= chunk;
    }
    return 0;
}
static int bd_erase(const struct lfs_config *c, lfs_block_t b)
{
    nor_erase(LFS_BASE + b * c->block_size);
    return 0;
}
static int bd_sync(const struct lfs_config *c) { (void)c; return 0; }

static uint8_t rbuf[256], pbuf[256], labuf[16], fbuf[256];
static const struct lfs_config lcfg = {
    .read = bd_read, .prog = bd_prog, .erase = bd_erase, .sync = bd_sync,
    .read_size = 16, .prog_size = 256, .block_size = 4096, .block_count = 256,
    .block_cycles = 500, .cache_size = 256, .lookahead_size = 16,
    .read_buffer = rbuf, .prog_buffer = pbuf, .lookahead_buffer = labuf,
};

static void littlefs(void)
{
    static lfs_t lfs;
    static lfs_file_t f;
    static const struct lfs_file_config fcfg = { .buffer = fbuf };
    int err = lfs_mount(&lfs, &lcfg);
    if (err) {
        printf("lfs: no filesystem (%d), formatting\r\n", err);
        lfs_format(&lfs, &lcfg);
        err = lfs_mount(&lfs, &lcfg);
    }
    if (err) {
        printf("lfs: mount failed %d\r\n", err);
        return;
    }
    uint32_t boots = 0;
    lfs_file_opencfg(&lfs, &f, "boot_count", LFS_O_RDWR | LFS_O_CREAT, &fcfg);
    lfs_file_read(&lfs, &f, &boots, sizeof boots);
    boots++;
    lfs_file_rewind(&lfs, &f);
    lfs_file_write(&lfs, &f, &boots, sizeof boots);
    lfs_file_close(&lfs, &f);
    lfs_unmount(&lfs);
    printf("lfs boot_count %lu\r\n", boots);
}

static void flash(void)
{
    uint8_t c = 0x9f, id[3];
    nor_cmd(&c, 1, id, 3);
    hexdump("jedec", id, 3);
    fat();
    littlefs();
}

int main(void)
{
    HAL_Init();
    SystemClock_Config();
    MX_GPIO_Init();
    MX_LPUART1_UART_Init();
    MX_I2C1_Init();
    MX_SPI1_Init();
    printf("\r\nio-bus: STM32G474 I2C1 + SPI1\r\n");
    eeprom();
    sensor();
    display();
    flash();
    printf("io-bus done\r\n");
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
    if (HAL_I2CEx_ConfigAnalogFilter(&hi2c1, I2C_ANALOGFILTER_ENABLE) != HAL_OK)
        Error_Handler();
    if (HAL_I2CEx_ConfigDigitalFilter(&hi2c1, 0) != HAL_OK)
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
