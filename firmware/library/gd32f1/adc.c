/* The model library's ADC check on the GD32F10x (PLAN.md M33 FT-7):
 * GigaDevice's standard peripheral library calibrates ADC0, then converts
 * PA0, PA1, the temperature sensor and the reference by software trigger,
 * a channel at a time, then a left-aligned conversion of PA1 and a scanned
 * group of two (PA0, then PA1), each ending in the end-of-conversion
 * interrupt. It prints what it computes from the results (the difference
 * of the two pins, the left-aligned result shifted back), so the console
 * is not only the samples themselves. ladybug's own source: BSD-3-Clause
 * as the library it links. */
#include <stdio.h>
#include "gd32f10x.h"

static volatile uint32_t eoc_irqs;
static volatile uint16_t irq_value;

void ADC0_1_IRQHandler(void)
{
    if (SET == adc_interrupt_flag_get(ADC0, ADC_INT_FLAG_EOC)) {
        irq_value = adc_regular_data_read(ADC0); /* reading the data clears EOC */
        eoc_irqs++;
    }
}

int _write(int fd, char *p, int n)
{
    (void)fd;
    for (int i = 0; i < n; i++) {
        usart_data_transmit(USART0, (uint8_t)p[i]);
        while (RESET == usart_flag_get(USART0, USART_FLAG_TBE)) {
        }
    }
    return n;
}

static uint16_t sample(uint8_t channel)
{
    adc_regular_channel_config(ADC0, 0U, channel, ADC_SAMPLETIME_55POINT5);
    adc_software_trigger_enable(ADC0, ADC_REGULAR_CHANNEL);
    while (RESET == adc_flag_get(ADC0, ADC_FLAG_EOC)) {
    }
    return adc_regular_data_read(ADC0);
}

int main(void)
{
    rcu_periph_clock_enable(RCU_GPIOA);
    rcu_periph_clock_enable(RCU_USART0);
    rcu_periph_clock_enable(RCU_ADC0);
    rcu_adc_clock_config(RCU_CKADC_CKAPB2_DIV8);
    gpio_init(GPIOA, GPIO_MODE_AF_PP, GPIO_OSPEED_50MHZ, GPIO_PIN_9);
    gpio_init(GPIOA, GPIO_MODE_AIN, GPIO_OSPEED_50MHZ, GPIO_PIN_0 | GPIO_PIN_1);
    usart_deinit(USART0);
    usart_baudrate_set(USART0, 115200U);
    usart_transmit_config(USART0, USART_TRANSMIT_ENABLE);
    usart_enable(USART0);

    adc_deinit(ADC0);
    adc_mode_config(ADC_MODE_FREE);
    adc_data_alignment_config(ADC0, ADC_DATAALIGN_RIGHT);
    adc_channel_length_config(ADC0, ADC_REGULAR_CHANNEL, 1U);
    adc_external_trigger_source_config(ADC0, ADC_REGULAR_CHANNEL, ADC0_1_2_EXTTRIG_REGULAR_NONE);
    adc_external_trigger_config(ADC0, ADC_REGULAR_CHANNEL, ENABLE);
    adc_tempsensor_vrefint_enable();
    adc_enable(ADC0);
    for (volatile int i = 0; i < 1000; i++) {
    }
    adc_calibration_enable(ADC0);
    printf("GD32F10x ADC0 calibrated: STAT %lx CTL1 %06lx\r\n", (unsigned long)ADC_STAT(ADC0), (unsigned long)ADC_CTL1(ADC0));

    uint16_t pa0 = sample(ADC_CHANNEL_0), pa1 = sample(ADC_CHANNEL_1);
    printf("PA0 %u PA1 %u\r\n", pa0, pa1);
    printf("temperature %u reference %u\r\n", sample(ADC_CHANNEL_16), sample(ADC_CHANNEL_17));
    printf("PA0 again %u, STAT %lx\r\n", sample(ADC_CHANNEL_0), (unsigned long)ADC_STAT(ADC0));

    /* The interrupt, on a left-aligned conversion of PA1. */
    adc_data_alignment_config(ADC0, ADC_DATAALIGN_LEFT);
    adc_regular_channel_config(ADC0, 0U, ADC_CHANNEL_1, ADC_SAMPLETIME_55POINT5);
    adc_interrupt_enable(ADC0, ADC_INT_EOC);
    nvic_irq_enable(ADC0_1_IRQn, 1U, 0U);
    adc_software_trigger_enable(ADC0, ADC_REGULAR_CHANNEL);
    while (0U == eoc_irqs) {
    }
    printf("interrupts %lu, PA1 left-aligned %04x\r\n", (unsigned long)eoc_irqs, irq_value);
    printf("shifted back %u, less PA0 %d\r\n", irq_value >> 4, (int)(irq_value >> 4) - (int)pa0);

    /* A scanned group of two, PA0 then PA1, right-aligned: one end of
     * conversion for the group (the F1's and the GD32F10x's EOC), so one
     * more interrupt, and the data register holds the last, PA1. */
    adc_data_alignment_config(ADC0, ADC_DATAALIGN_RIGHT);
    adc_special_function_config(ADC0, ADC_SCAN_MODE, ENABLE);
    adc_channel_length_config(ADC0, ADC_REGULAR_CHANNEL, 2U);
    adc_regular_channel_config(ADC0, 0U, ADC_CHANNEL_0, ADC_SAMPLETIME_55POINT5);
    adc_regular_channel_config(ADC0, 1U, ADC_CHANNEL_1, ADC_SAMPLETIME_55POINT5);
    adc_software_trigger_enable(ADC0, ADC_REGULAR_CHANNEL);
    while (1U == eoc_irqs) {
    }
    printf("scan of two: interrupts %lu, last %u, CTL0 %lx RSQ0 %lx RSQ2 %lx STAT %lx\r\n", (unsigned long)eoc_irqs, irq_value,
           (unsigned long)ADC_CTL0(ADC0), (unsigned long)ADC_RSQ0(ADC0), (unsigned long)ADC_RSQ2(ADC0), (unsigned long)ADC_STAT(ADC0));
    printf("GD32 ADC test finished\r\n");
    for (;;) {
    }
}
