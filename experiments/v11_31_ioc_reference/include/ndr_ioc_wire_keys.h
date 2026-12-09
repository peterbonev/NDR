#ifndef NDR_IOC_WIRE_KEYS_H
#define NDR_IOC_WIRE_KEYS_H
#include "ioc_root.h"
/* Strict bounded profiles. DNS: one standard IN question, no RR or compression.
 * TLS: complete cleartext ClientHello in one or more handshake records; ECH HOLD.
 * Output is canonical key, never a hash-only match. */
int nl_dns_key(const uint8_t *,size_t,uint8_t [HR_MAX_KEY],unsigned *);
int nl_tls_key(const uint8_t *,size_t,uint8_t [HR_MAX_KEY],unsigned *);
#endif
