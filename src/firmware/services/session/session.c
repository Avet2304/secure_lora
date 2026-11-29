#include "session.h"
#include "crypto.h"
#include "rng.h"
#include "x25519.h"
#include "kdf.h"
#include "confirm.h"
#include "timing.h"

#define SESSION_TIMEOUT_MS      6000u
#define SESSION_SEND_RETRY_MS   200u
#define SESSION_RETRIES         3u
#define SESSION_SEND_FAIL_MAX   25u
#define SESSION_RESEND_WINDOW_MS 25000u
#define SESSION_RESEND_MIN_MS    1000u

typedef struct session_exchange_s
{
	uint8_t psk[16];
	uint8_t priv[32];
	uint8_t pub_self[32];
	uint8_t pub_peer[32];
	uint8_t key_new[16];
	uint8_t role;
	uint8_t have_psk;
	uint8_t have_peer;
	uint8_t have_key;
	uint8_t tries;
	uint8_t send_fails;
	uint32_t deadline;
} session_exchange_t;

static session_state_t s_state = SESSION_INIT;
static uint8_t s_radio_ok = 0u;
static session_exchange_t s_ex;
static uint8_t s_my_tag[16];
static uint8_t s_have_tag = 0u;
static uint32_t s_secure_since = 0u;
static uint32_t s_last_resend = 0u;
static uint8_t s_resent = 0u;

static void wipe(volatile uint8_t *p, uint16_t n)
{
	while (n--)
		*p++ = 0u;
}

static void exchange_clear(void)
{
	wipe((volatile uint8_t *) &s_ex, (uint16_t) sizeof(s_ex));
}

static void tag_clear(void)
{
	wipe(s_my_tag, (uint16_t) sizeof(s_my_tag));
	s_have_tag = 0u;
	s_secure_since = 0u;
	s_last_resend = 0u;
	s_resent = 0u;
}

static void enter_fault(void)
{
	exchange_clear();
	tag_clear();
	crypto_fault();
	rng_zeroize();
	s_state = SESSION_FAULT;
}

void session_init(uint8_t radio_ok)
{
	s_radio_ok = radio_ok;
	s_state = SESSION_INIT;
	exchange_clear();
	tag_clear();
	crypto_init();

	if (radio_ok == 0u || rng_init() != RNG_OK)
	{
		enter_fault();
		return;
	}
	s_state = SESSION_NO_SESSION;
}

void session_fault(void)
{
	enter_fault();
}

void session_reset(void)
{
	if (s_state != SESSION_FAULT)
		return;
	session_init(s_radio_ok);
}

session_state_t session_state(void)
{
	return s_state;
}

static int key_compare(const uint8_t a[32], const uint8_t b[32])
{
	for (uint8_t i = 0u; i < 32u; i++)
	{
		if (a[i] != b[i])
			return (a[i] < b[i]) ? -1 : 1;
	}
	return 0;
}

static void exchange_pubs(const uint8_t **pub_initiator, const uint8_t **pub_responder)
{
	if (s_ex.role == CRYPTO_ROLE_INITIATOR)
	{
		*pub_initiator = s_ex.pub_self;
		*pub_responder = s_ex.pub_peer;
	}
	else
	{
		*pub_initiator = s_ex.pub_peer;
		*pub_responder = s_ex.pub_self;
	}
}

static void exchange_end(void)
{
	/*
	 * Once we derived a key and sent our confirm, the peer may already have
	 * switched to the new key. Staying on the old key could then leave the two
	 * nodes on different keys while both report SECURE, so drop the session and
	 * make the user run /keyex again. Without a derived key the peer cannot have
	 * switched (it needs our confirm first), so the old key is still safe to keep.
	 */
	uint8_t peer_may_have_switched = s_ex.have_key;

	exchange_clear();
	tag_clear();
	if (peer_may_have_switched != 0u)
		crypto_zeroize();
	if (crypto_is_ready())
		s_state = SESSION_SECURE;
	else
		s_state = SESSION_NO_SESSION;
}

static void resend_confirm(void)
{
	uint32_t now = get_time_ms();

	if (s_have_tag == 0u)
		return;
	if ((now - s_secure_since) > SESSION_RESEND_WINDOW_MS)
		return;
	if (s_resent != 0u && (now - s_last_resend) < SESSION_RESEND_MIN_MS)
		return;
	if (radio_send_confirm(s_my_tag) == 0)
	{
		s_last_resend = now;
		s_resent = 1u;
	}
}

int session_start(const uint8_t psk[16])
{
	if (s_state == SESSION_INIT || s_state == SESSION_FAULT)
		return SESSION_ERR_STATE;
	if (s_state == SESSION_KEY_EXCHANGE)
		return SESSION_ERR_BUSY;
	if (psk == 0)
		return SESSION_ERR_STATE;

	exchange_clear();
	tag_clear();
	for (uint8_t i = 0u; i < 16u; i++)
		s_ex.psk[i] = psk[i];
	s_ex.have_psk = 1u;

	/* personalize the DRBG with the PSK before drawing the private key */
	if (rng_reseed_with(s_ex.psk, 16u) != RNG_OK ||
		rng_bytes(s_ex.priv, 32u) != RNG_OK ||
		x25519_base_point_mult(s_ex.pub_self, s_ex.priv) != 0)
	{
		enter_fault();
		return SESSION_ERR_FAULT;
	}

	s_state = SESSION_KEY_EXCHANGE;
	s_ex.deadline = get_time_ms() + SESSION_TIMEOUT_MS;
	if (radio_send_pubkey(s_ex.pub_self) != 0)
		s_ex.deadline = get_time_ms() + SESSION_SEND_RETRY_MS;
	return SESSION_OK;
}

void session_on_peer_pubkey(const uint8_t pub[32])
{
	uint8_t z[32];
	const uint8_t *pub_initiator;
	const uint8_t *pub_responder;

	if (s_state != SESSION_KEY_EXCHANGE || s_ex.have_peer != 0u)
		return;
	if (key_compare(pub, s_ex.pub_self) == 0)
		return;
	if (x25519_multscalar(z, s_ex.priv, pub) != 0)
	{
		wipe(z, 32u);
		return;
	}

	kdf_session_key(s_ex.psk, z, s_ex.key_new);
	wipe(z, 32u);
	wipe(s_ex.priv, 32u);
	wipe(s_ex.psk, 16u);
	s_ex.have_psk = 0u;
	s_ex.have_key = 1u;

	for (uint8_t i = 0u; i < 32u; i++)
		s_ex.pub_peer[i] = pub[i];
	s_ex.have_peer = 1u;

	if (key_compare(s_ex.pub_self, s_ex.pub_peer) < 0)
		s_ex.role = CRYPTO_ROLE_INITIATOR;
	else
		s_ex.role = CRYPTO_ROLE_RESPONDER;
	exchange_pubs(&pub_initiator, &pub_responder);

	if (confirm_make(s_ex.key_new, s_ex.role, pub_initiator, pub_responder, s_my_tag) != 0)
	{
		enter_fault();
		return;
	}
	s_have_tag = 1u;
	s_ex.tries = 0u;
	s_ex.deadline = get_time_ms() + SESSION_TIMEOUT_MS;
	radio_send_pubkey(s_ex.pub_self);
	if (radio_send_confirm(s_my_tag) != 0)
		s_ex.deadline = get_time_ms() + SESSION_SEND_RETRY_MS;
}

void session_on_peer_confirm(const uint8_t tag[16])
{
	const uint8_t *pub_initiator;
	const uint8_t *pub_responder;
	uint8_t peer_role;

	if (s_state == SESSION_SECURE)
	{
		resend_confirm();
		return;
	}
	if (s_state != SESSION_KEY_EXCHANGE || s_ex.have_key == 0u)
		return;

	exchange_pubs(&pub_initiator, &pub_responder);
	if (s_ex.role == CRYPTO_ROLE_INITIATOR)
		peer_role = CRYPTO_ROLE_RESPONDER;
	else
		peer_role = CRYPTO_ROLE_INITIATOR;

	/* A wrong tag is ignored, not fatal: anyone in radio range can send one. */
	if (confirm_check(s_ex.key_new, peer_role, pub_initiator, pub_responder, tag) != 0)
		return;
	if (crypto_set_key(s_ex.key_new, s_ex.role) != CRYPTO_OK)
	{
		enter_fault();
		return;
	}

	exchange_clear();
	s_secure_since = get_time_ms();
	s_state = SESSION_SECURE;
}

void session_poll(void)
{
	uint32_t now;
	uint8_t failed = 0u;

	if (s_state != SESSION_KEY_EXCHANGE)
		return;

	now = get_time_ms();
	if ((int32_t) (now - s_ex.deadline) < 0)
		return;

	if (s_ex.tries >= SESSION_RETRIES)
	{
		exchange_end();
		return;
	}

	if (radio_send_pubkey(s_ex.pub_self) != 0)
		failed = 1u;
	if (s_have_tag != 0u && radio_send_confirm(s_my_tag) != 0)
		failed = 1u;

	if (failed != 0u)
	{
		if (s_ex.send_fails >= SESSION_SEND_FAIL_MAX)
		{
			exchange_end();
			return;
		}
		s_ex.send_fails++;
		s_ex.deadline = now + SESSION_SEND_RETRY_MS;
	}
	else
	{
		s_ex.tries++;
		s_ex.deadline = now + SESSION_TIMEOUT_MS;
	}
}
