/* The device's descriptors for firmware/io/usb: ST's VCP IDs (0483:5740),
 * a CDC device class, three strings. */
#include "usbd_core.h"
#include "usbd_ctlreq.h"
#include "usbd_desc.h"

#define USBD_VID      0x0483
#define USBD_PID      0x5740
#define USBD_LANGID   0x0409

static uint8_t *dev_desc(USBD_SpeedTypeDef speed, uint16_t *length);
static uint8_t *langid_desc(USBD_SpeedTypeDef speed, uint16_t *length);
static uint8_t *mfr_desc(USBD_SpeedTypeDef speed, uint16_t *length);
static uint8_t *product_desc(USBD_SpeedTypeDef speed, uint16_t *length);
static uint8_t *serial_desc(USBD_SpeedTypeDef speed, uint16_t *length);
static uint8_t *config_desc(USBD_SpeedTypeDef speed, uint16_t *length);
static uint8_t *iface_desc(USBD_SpeedTypeDef speed, uint16_t *length);

USBD_DescriptorsTypeDef FS_Desc = {
    dev_desc, langid_desc, mfr_desc, product_desc, serial_desc, config_desc, iface_desc,
};

__ALIGN_BEGIN static uint8_t device_descriptor[USB_LEN_DEV_DESC] __ALIGN_END = {
    0x12, USB_DESC_TYPE_DEVICE, 0x00, 0x02, /* bcdUSB 2.00 */
    0x02, 0x02, 0x00,                       /* CDC, ACM, no protocol */
    USB_MAX_EP0_SIZE,
    LOBYTE(USBD_VID), HIBYTE(USBD_VID), LOBYTE(USBD_PID), HIBYTE(USBD_PID),
    0x00, 0x02,                             /* bcdDevice 2.00 */
    USBD_IDX_MFC_STR, USBD_IDX_PRODUCT_STR, USBD_IDX_SERIAL_STR,
    USBD_MAX_NUM_CONFIGURATION,
};

__ALIGN_BEGIN static uint8_t langid[USB_LEN_LANGID_STR_DESC] __ALIGN_END = {
    USB_LEN_LANGID_STR_DESC, USB_DESC_TYPE_STRING, LOBYTE(USBD_LANGID), HIBYTE(USBD_LANGID),
};

__ALIGN_BEGIN static uint8_t str_buf[USBD_MAX_STR_DESC_SIZ] __ALIGN_END;

static uint8_t *dev_desc(USBD_SpeedTypeDef speed, uint16_t *length)
{
    (void)speed;
    *length = sizeof device_descriptor;
    return device_descriptor;
}

static uint8_t *langid_desc(USBD_SpeedTypeDef speed, uint16_t *length)
{
    (void)speed;
    *length = sizeof langid;
    return langid;
}

static uint8_t *string(const char *s, uint16_t *length)
{
    USBD_GetString((uint8_t *)s, str_buf, length);
    return str_buf;
}

static uint8_t *mfr_desc(USBD_SpeedTypeDef speed, uint16_t *length) { (void)speed; return string("ladybug", length); }
static uint8_t *product_desc(USBD_SpeedTypeDef speed, uint16_t *length) { (void)speed; return string("ladybug CDC echo", length); }
static uint8_t *serial_desc(USBD_SpeedTypeDef speed, uint16_t *length) { (void)speed; return string("LB0001", length); }
static uint8_t *config_desc(USBD_SpeedTypeDef speed, uint16_t *length) { (void)speed; return string("CDC config", length); }
static uint8_t *iface_desc(USBD_SpeedTypeDef speed, uint16_t *length) { (void)speed; return string("CDC interface", length); }
