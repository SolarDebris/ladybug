/* PLAN.md M29 CV-2: nrfx 3.4's configuration for the nRF52840 bus app --
 * the TWIM0 and SPIM1 drivers, the rest nrfx_config_nrf52840.h's defaults
 * (nrfx/templates). */
#ifndef NRFX_CONFIG_H__
#define NRFX_CONFIG_H__
#define NRFX_TWIM_ENABLED 1
#define NRFX_TWIM0_ENABLED 1
#define NRFX_SPIM_ENABLED 1
#define NRFX_SPIM1_ENABLED 1
#include <nrfx_config_common.h>
#include <nrfx_config_nrf52840.h>
#endif
