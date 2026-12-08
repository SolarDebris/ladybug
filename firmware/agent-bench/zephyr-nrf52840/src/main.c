/*
 * A Zephyr application for the nRF52840 DK (PLAN.md M31 RE-3): the kernel's
 * scheduler and its system timer (RTC1) doing the work. A k_timer fires
 * every 100 ms and puts its count on a message queue; a consumer thread
 * prints each tick with the uptime; main sleeps and prints too. On the
 * board, the console (UARTE0, 115200) reads:
 *
 *   *** Booting Zephyr OS build 3.7.1 ***
 *   zephyr demo on nrf52840dk
 *   tick 1 at 100 ms
 *   tick 2 at 200 ms
 *   main: 250 ms
 *   tick 3 at 300 ms
 *   ...
 */
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

K_MSGQ_DEFINE(ticks, sizeof(uint32_t), 4, 4);

static void on_tick(struct k_timer *t)
{
	static uint32_t n;

	ARG_UNUSED(t);
	n++;
	(void)k_msgq_put(&ticks, &n, K_NO_WAIT);
}

K_TIMER_DEFINE(tick_timer, on_tick, NULL);

static void consumer(void *a, void *b, void *c)
{
	uint32_t n;

	ARG_UNUSED(a);
	ARG_UNUSED(b);
	ARG_UNUSED(c);
	for (;;) {
		k_msgq_get(&ticks, &n, K_FOREVER);
		printk("tick %u at %u ms\n", n, (uint32_t)k_uptime_get());
	}
}

K_THREAD_DEFINE(consumer_tid, 1024, consumer, NULL, NULL, NULL, 5, 0, 0);

int main(void)
{
	printk("zephyr demo on %s\n", CONFIG_BOARD);
	k_timer_start(&tick_timer, K_MSEC(100), K_MSEC(100));
	for (;;) {
		k_msleep(250);
		printk("main: %u ms\n", (uint32_t)k_uptime_get());
	}
	return 0;
}
