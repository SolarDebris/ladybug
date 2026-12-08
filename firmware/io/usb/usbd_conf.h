/* ST USB Device library configuration for firmware/io/usb (PLAN.md M28
 * IO-3): one CDC-ACM function on the STM32F407's OTG_FS, full speed. */
#ifndef USBD_CONF_H
#define USBD_CONF_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "stm32f4xx.h"
#include "stm32f4xx_hal.h"

#define USBD_MAX_NUM_INTERFACES        2U
#define USBD_MAX_NUM_CONFIGURATION     1U
#define USBD_MAX_STR_DESC_SIZ          0x100U
#define USBD_SELF_POWERED              1U
#define USBD_DEBUG_LEVEL               0U
#define USBD_SUPPORT_USER_STRING_DESC  0U
#define USBD_CLASS_USER_STRING_DESC    0U
#define USBD_LPM_ENABLED               0U
#define USBD_CLASS_BOS_ENABLED         0U
#define USBD_CDC_INTERVAL              2000U

#define DEVICE_FS 0

void *USBD_static_malloc(uint32_t size);
void USBD_static_free(void *p);

#define USBD_malloc  (void *)USBD_static_malloc
#define USBD_free    USBD_static_free
#define USBD_memset  memset
#define USBD_memcpy  memcpy
#define USBD_Delay   HAL_Delay

#define USBD_UsrLog(...) do {} while (0)
#define USBD_ErrLog(...) do {} while (0)
#define USBD_DbgLog(...) do {} while (0)

#endif
