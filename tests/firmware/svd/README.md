# SVD fixtures

`nrf51-trimmed.svd`: Nordic Semiconductor's nRF51 CMSIS-SVD description, as
published in the cmsis-svd-data repository (`data/Nordic/nrf51.svd`),
trimmed for ladybug's tests (tests/firmware/agent_check.py, PLAN.md M27):
nine peripherals kept (POWER, CLOCK, UART0, RTC0, RTC1, NVMC, FICR, UICR,
GPIO), their descriptions, enumerated values and comments removed. The
file is Nordic's under the BSD 3-clause license reproduced in its
`<licenseText>`, which is kept intact.
