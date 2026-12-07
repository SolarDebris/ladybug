/*
 * A FreeRTOS application for the Raspberry Pi Pico (RP2040, PLAN.md M31
 * RE-3): the pico-sdk's runtime (clocks from the 12 MHz crystal through
 * PLL_SYS to 125 MHz, UART0 at 115200 on GP0/GP1 for stdio) and the
 * FreeRTOS kernel's RP2040 port on one core. A software timer (the timer
 * service task) fires every 100 ms and sends its count to a queue; a
 * consumer task prints it with the tick count; a third task prints every
 * 250 ms from vTaskDelay. On the board, UART0 reads:
 *
 *   FreeRTOS V11.1.0 on RP2040, sys clock 125000000 Hz
 *   tick 1 at 100 ms
 *   tick 2 at 200 ms
 *   blink 1 at 250 ms
 *   tick 3 at 300 ms
 *   ...
 */
#include <stdio.h>

#include "FreeRTOS.h"
#include "queue.h"
#include "task.h"
#include "timers.h"

#include "hardware/clocks.h"
#include "pico/stdlib.h"

static QueueHandle_t ticks;

static void on_timer(TimerHandle_t t)
{
    static uint32_t n;

    (void)t;
    n++;
    xQueueSend(ticks, &n, 0);
}

static void consumer(void *arg)
{
    uint32_t n;

    (void)arg;
    for (;;) {
        if (xQueueReceive(ticks, &n, portMAX_DELAY) == pdPASS)
            printf("tick %lu at %lu ms\n", (unsigned long)n,
                   (unsigned long)(xTaskGetTickCount() * portTICK_PERIOD_MS));
    }
}

static void blink(void *arg)
{
    uint32_t n = 0;

    (void)arg;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(250));
        printf("blink %lu at %lu ms\n", (unsigned long)++n,
               (unsigned long)(xTaskGetTickCount() * portTICK_PERIOD_MS));
    }
}

int main(void)
{
    stdio_init_all();
    printf("FreeRTOS %s on RP2040, sys clock %lu Hz\n", tskKERNEL_VERSION_NUMBER,
           (unsigned long)clock_get_hz(clk_sys));
    ticks = xQueueCreate(4, sizeof(uint32_t));
    xTaskCreate(consumer, "consumer", 512, NULL, 2, NULL);
    xTaskCreate(blink, "blink", 512, NULL, 1, NULL);
    xTimerStart(xTimerCreate("tick", pdMS_TO_TICKS(100), pdTRUE, NULL, on_timer), 0);
    vTaskStartScheduler();
    for (;;) {
    }
}
