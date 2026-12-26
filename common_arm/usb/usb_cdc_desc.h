#ifndef USB_CDC_DESC_H
#define USB_CDC_DESC_H

#include <stdint.h>

// Please define USB-CDC configurations related to specific platforms here, such as endpoint size.

/**
 * Power mode: Bit4-0 reserved, D7: bus power supply, D6: self power supply, D5: remote wake-up
 */
#define USB_CDC_DESC_CFG_POWER_MODE     (0x01 << 7)

/**
  * usb cdc use endpoint define
  */
#ifdef PM5

#define USB_CDC_DESC_INT_EPT            0x82
#define USB_CDC_DESC_BULK_IN_EPT        0x81
#define USB_CDC_DESC_BULK_OUT_EPT       0x01

#else

#define USB_CDC_DESC_INT_EPT            0x83
#define USB_CDC_DESC_BULK_IN_EPT        0x82
#define USB_CDC_DESC_BULK_OUT_EPT       0x01

#endif

/**
 * endpoint buffer size
 */
#ifdef PM5

#define USB_CDC_DESC_MAX_EP0_SIZE       64
#define USB_CDC_DESC_IN_PACKET_SIZE     0x40
#define USB_CDC_DESC_OUT_PACKET_SIZE    0x40

#else

#define USB_CDC_DESC_MAX_EP0_SIZE       8
#define USB_CDC_DESC_IN_PACKET_SIZE     0x40
#define USB_CDC_DESC_OUT_PACKET_SIZE    0x40

#endif


// Fixed value. To support WCID, the device needs to respond to a special string descriptor request and return a special character descriptor.
// The Windows system will initiate a manufacturer customized request to obtain the WCID of the device based on the parameters in this character descriptor.
// After obtaining the WCID, match and install the driver based on the WCID./
//   NOTE: There are no special specifications, so the relevant definitions cannot be found on the Internet.
// https://www.usbzh.com/article/detail-625.html
#define  USB_CDC_DESC_MS_VENDOR_CODE    0x1C

// WCID request codes. The OS string descriptor lives at string index
// MS_OS_DESCRIPTOR_INDEX and names USB_CDC_DESC_MS_VENDOR_CODE as the bRequest
// Windows then uses for the two feature descriptors below.
#define  MS_OS_DESCRIPTOR_INDEX         0xEE
#define  MS_EXTENDED_COMPAT_ID          0x04
#define  MS_EXTENDED_PROPERTIES         0x05
#define  MS_WCID_GET_DESCRIPTOR         0xC0
#define  MS_WCID_GET_FEATURE_DESCRIPTOR 0xC1

// exported all desc.
extern const char devDescriptor[18];
extern const char cfgDescriptor[67];
extern const char bosDescriptor[12];
extern const char StrLanguageCodes[4];
extern const char StrManufacturer[26];
extern const char StrProduct[20];

// If the device has FLASH, the USB serial number is dynamically generated(NOT const).
#ifndef WITH_FLASH
extern const char StrSerialNumber[14];
#else
extern char StrSerialNumber[50];
#endif

// WCID, for DRIVER auto install on windows platform.
//  DOCS: https://www.usbzh.com/article/detail-625.html
extern const char StrMS_OSDescriptor[18];

// WCID feature descriptors. Only the AT91 driver answers the vendor request
// that carries them; the AT32 stack routes vendor requests into its
// third-party class handler, so it does not build these.
//
// OSprop publishes this device interface GUID to Windows.
#ifndef PM5
extern const char CompatIDFeatureDescriptor[40];
extern const char OSprop[304];
#endif

// Second identity for the firmware: a CCID smart card reader on the same three
// endpoints (bulk OUT, bulk IN, interrupt IN). The bootrom stays CDC only.
#if defined(WITH_SMARTCARD) && !defined(AS_BOOTROM)
#define USB_CCID_IDENTITY

#include <stdbool.h>

#define USB_CCID_MAX_APDU           272     // largest command or answer carried
#define USB_CCID_MSG_MAX            (10 + USB_CCID_MAX_APDU)
#define USB_CCID_STR_MAX            31
#define USB_CCID_CFG_DESC_LEN       93
#define USB_CCID_REQ_ABORT          0x0121  // bRequest << 8 | bmRequestType

void usb_desc_select_ccid(uint16_t vid, uint16_t pid, const char *manuf, const char *product);
void usb_desc_select_cdc(void);
bool usb_desc_is_ccid(void);

const char *usb_desc_ccid_device(void);
const char *usb_desc_ccid_config(void);
// NULL for an index the reader does not have, the MS OS string included
const char *usb_desc_ccid_string(uint8_t idx);
#endif

#endif
