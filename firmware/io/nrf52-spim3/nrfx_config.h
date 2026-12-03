/* PLAN.md M30 CV-3: nrfx 3.4's configuration for the nRF52840 SPIM3 app --
 * the SPIM3 driver with the extended features (the hardware chip select),
 * the rest nrfx_config_nrf52840.h's defaults (nrfx/templates). */
#ifndef NRFX_CONFIG_H__
#define NRFX_CONFIG_H__
#define NRFX_SPIM_ENABLED 1
#define NRFX_SPIM3_ENABLED 1
#define NRFX_SPIM_EXTENDED_ENABLED 1
#include <nrfx_config_common.h>
#include <nrfx_config_nrf52840.h>
#endif
