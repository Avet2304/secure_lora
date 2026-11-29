#ifndef SESSION_H
#define SESSION_H

#include <stdint.h>

#define SESSION_OK          0
#define SESSION_ERR_STATE   (-1)
#define SESSION_ERR_BUSY    (-2)
#define SESSION_ERR_FAULT   (-3)

typedef enum session_state_e
{
	SESSION_INIT = 0,
	SESSION_NO_SESSION,
	SESSION_KEY_EXCHANGE,
	SESSION_SECURE,
	SESSION_FAULT,
} session_state_t;

void session_init(uint8_t radio_ok);
void session_reset(void);
void session_fault(void);
session_state_t session_state(void);

int session_start(const uint8_t psk[16]);
void session_poll(void);
void session_on_peer_pubkey(const uint8_t pub[32]);
void session_on_peer_confirm(const uint8_t tag[16]);

int radio_send_pubkey(const uint8_t pub[32]);
int radio_send_confirm(const uint8_t tag[16]);

#endif
