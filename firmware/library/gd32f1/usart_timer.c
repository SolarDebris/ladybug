/* The model library's GD32F10x check (PLAN.md M33 FT-7): GigaDevice's
 * startup file, SystemInit (108 MHz from the 8 MHz crystal: PREDV0 /2,
 * PLL x27 -- PLLMF's fifth bit, which an STM32F1 has not) and standard
 * peripheral library, on a GD32F103xB. USART0 prints what the library
 * computes from the registers; TIMER1's update interrupt at 1 kHz is
 * counted against SysTick's; PC13 is toggled; a received line is echoed.
 * ladybug's own source: BSD-3-Clause as the library it links. */
#include <stdio.h>
#include "gd32f10x.h"

static volatile uint32_t systicks, timer_ticks;

void SysTick_Handler(void) { systicks++; }

void TIMER1_IRQHandler(void)
{
    if (SET == timer_interrupt_flag_get(TIMER1, TIMER_INT_FLAG_UP)) {
        timer_interrupt_flag_clear(TIMER1, TIMER_INT_FLAG_UP);
        timer_ticks++;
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

static void delay_ms(uint32_t ms)
{
    uint32_t t0 = systicks;
    while (systicks - t0 < ms) {
    }
}

int main(void)
{
    timer_parameter_struct tp;

    setvbuf(stdout, NULL, _IONBF, 0);
    SysTick_Config(SystemCoreClock / 1000U);

    rcu_periph_clock_enable(RCU_GPIOA);
    rcu_periph_clock_enable(RCU_GPIOC);
    rcu_periph_clock_enable(RCU_USART0);
    rcu_periph_clock_enable(RCU_TIMER1);
    gpio_init(GPIOA, GPIO_MODE_AF_PP, GPIO_OSPEED_50MHZ, GPIO_PIN_9);
    gpio_init(GPIOA, GPIO_MODE_IN_FLOATING, GPIO_OSPEED_50MHZ, GPIO_PIN_10);
    gpio_init(GPIOC, GPIO_MODE_OUT_PP, GPIO_OSPEED_2MHZ, GPIO_PIN_13);

    usart_deinit(USART0);
    usart_baudrate_set(USART0, 115200U);
    usart_receive_config(USART0, USART_RECEIVE_ENABLE);
    usart_transmit_config(USART0, USART_TRANSMIT_ENABLE);
    usart_enable(USART0);

    /* PLAIN: no part name in the image's text, for the check that a stripped
     * image is not recognised by family and needs scaffold's --family. */
#ifdef PLAIN
    printf("USART0: CK_SYS %lu AHB %lu APB1 %lu APB2 %lu\r\n",
#else
    printf("GD32F10x USART0: CK_SYS %lu AHB %lu APB1 %lu APB2 %lu\r\n",
#endif
           (unsigned long)rcu_clock_freq_get(CK_SYS), (unsigned long)rcu_clock_freq_get(CK_AHB),
           (unsigned long)rcu_clock_freq_get(CK_APB1), (unsigned long)rcu_clock_freq_get(CK_APB2));
    printf("RCU_CFG0 %08lx BAUD %04lx\r\n", (unsigned long)RCU_CFG0, (unsigned long)USART_BAUD(USART0));

    /* TIMER1 on APB1 (54 MHz, so the timer runs at 108 MHz): 1 kHz. */
    timer_deinit(TIMER1);
    timer_struct_para_init(&tp);
    tp.prescaler = 10799U;
    tp.period = 9U;
    timer_init(TIMER1, &tp);
    timer_interrupt_flag_clear(TIMER1, TIMER_INT_FLAG_UP);
    timer_interrupt_enable(TIMER1, TIMER_INT_UP);
    nvic_irq_enable(TIMER1_IRQn, 1U, 0U);
    timer_ticks = 0;
    timer_enable(TIMER1);

    for (int i = 0; i < 4; i++) {
        delay_ms(25U);
        gpio_bit_write(GPIOC, GPIO_PIN_13, (i & 1) ? SET : RESET);
    }
    timer_disable(TIMER1);
    printf("100 ms of SysTick: TIMER1 %lu updates\r\n", (unsigned long)timer_ticks);

    printf("echo: ");
    for (;;) {
        if (SET == usart_flag_get(USART0, USART_FLAG_RBNE)) {
            char c = (char)usart_data_receive(USART0);
            if (c == '\r' || c == '\n') break;
            _write(1, &c, 1);
        }
    }
    printf("\r\ntest finished\r\n");
    for (;;) {
    }
}
