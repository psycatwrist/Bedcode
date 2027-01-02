#include "decode_internal.h"

#include <string.h>

bedcode_link_t bedcode_link_from_name(const char *datalink_name) {
    if (datalink_name == NULL) {
        return BEDCODE_LINK_UNKNOWN;
    }
    if (strcmp(datalink_name, "EN10MB") == 0) {
        return BEDCODE_LINK_ETHERNET;
    }
    if (strcmp(datalink_name, "LINUX_SLL") == 0) {
        return BEDCODE_LINK_LINUX_SLL;
    }
    if (strcmp(datalink_name, "RAW") == 0 || strcmp(datalink_name, "RAWIP") == 0) {
        return BEDCODE_LINK_RAW;
    }
    if (strcmp(datalink_name, "IEEE802_11_RADIO") == 0) {
        return BEDCODE_LINK_RADIOTAP;
    }
    if (strcmp(datalink_name, "DBUS") == 0) {
        return BEDCODE_LINK_DBUS;
    }
    if (strcmp(datalink_name, "BLUETOOTH_HCI_H4_WITH_PHDR") == 0) {
        return BEDCODE_LINK_BT_HCI;
    }
    if (strcmp(datalink_name, "BLUETOOTH_LINUX_MONITOR") == 0) {
        return BEDCODE_LINK_BT_MON;
    }
    return BEDCODE_LINK_UNKNOWN;
}
