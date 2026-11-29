#include "radio.h"
#include "serial.h"
#include "led.h"
#include "timing.h"
#include "crypto.h"
#include "session.h"

static uint8_t s_fault_handled = 0u;

static void wipe(volatile uint8_t *p, uint8_t n)
{
	while (n--)
		*p++ = 0u;
}

static void app_start_exchange(serial_packet_t *serial_packet)
{
	uint8_t id = serial_packet->command.id;

	if (session_state() == SESSION_FAULT || session_state() == SESSION_INIT)
		serial_send_error(SERIAL_ERR_FAULT);
	else if (session_state() == SESSION_KEY_EXCHANGE)
		serial_send_error(SERIAL_ERR_BUSY);
	else
	{
		serial_send_reply(id, 0u);
		session_start(serial_packet->command.psk);
	}
	wipe(serial_packet->command.psk, 16u);
}

static void app_reset(void)
{
	if (session_state() == SESSION_FAULT)
	{
		radio_init();
		session_init(radio_ok());
		s_fault_handled = 0u;
		led_off();
	}
	serial_send_reply(SERIAL_COMMAND_RESET, (uint8_t) session_state());
}

static void app_send_message(serial_packet_t *serial_packet)
{
	packet_t radio_packet;
	crypto_status_t status;

	if (session_state() == SESSION_FAULT)
	{
		serial_send_error(SERIAL_ERR_FAULT);
		return;
	}
	if (session_state() != SESSION_SECURE)
	{
		serial_send_error(SERIAL_ERR_NO_SESSION);
		return;
	}
	/* check before sealing, so a refused message does not use up a counter */
	if (radio_tx_full())
	{
		serial_send_error(SERIAL_ERR_RADIO_BUSY);
		return;
	}
	radio_packet.type = PACKET_TYPE_MESSAGE;
	status =crypto_seal_message(serial_packet->message.data,
			serial_packet->message.length, &radio_packet.message);
	if (status == CRYPTO_ERR_REKEY)
	{
		serial_send_error(SERIAL_ERR_REKEY);
		return;
	}
	if (status != CRYPTO_OK)
	{
		serial_send_error(SERIAL_ERR_SEND_FAILED);
		return;
	}
	radio_queue_packet(&radio_packet);
	if (crypto_get_tx_counter() == CRYPTO_REKEY_WARN)
		serial_send_event(SERIAL_EVENT_REKEY_SOON);
}

static void app_receive_serial_packet(void)
{
	serial_packet_t *serial_packet;

	serial_process_buffer();
	
	if (serial_rxne())
	{
		serial_packet = serial_rx_queue_peak();

		switch (serial_packet->type)
		{
		case SERIAL_PACKET_TYPE_MESSAGE:
			app_send_message(serial_packet);
			break;
		case SERIAL_PACKET_TYPE_COMMAND:
			switch (serial_packet->command.id)
			{
			case SERIAL_COMMAND_KEYEX:
			case SERIAL_COMMAND_REKEY:
				app_start_exchange(serial_packet);
				break;
			case SERIAL_COMMAND_STATUS:
				serial_send_reply(SERIAL_COMMAND_STATUS, (uint8_t) session_state());
				break;
			case SERIAL_COMMAND_RESET:
				app_reset();
				break;
			default:
				serial_send_error(SERIAL_ERR_BAD_COMMAND);
				break;
			}
			break;
		default:
			break;
		}
		serial_rx_queue_pop();
	}
}

static void app_receive_radio_packet(void)
{
	radio_receive_data();
	radio_process_buffer();
}

static void app_process_radio_packet(void)
{
	packet_t packet;
	uint8_t plaintext[MAX_MESSAGE_SIZE];
	uint8_t plaintext_len;

	if (radio_process_frame(&packet) != PACKET_OK)
		return;

	switch (packet.type)
	{
	case PACKET_TYPE_MESSAGE:
		if (session_state() != SESSION_SECURE)
			break;
		if (crypto_open_message(&packet.message, plaintext, &plaintext_len) == CRYPTO_OK)
			serial_send_message(plaintext, plaintext_len);
		break;
	case PACKET_TYPE_PUBKEY:
		if (session_state() == SESSION_SECURE)
			serial_send_event(SERIAL_EVENT_PEER_REKEY);
		else
			session_on_peer_pubkey(packet.pubkey.key);
		break;
	case PACKET_TYPE_CONFIRM:
		session_on_peer_confirm(packet.confirm.tag);
		break;
	default:
		break;
	}
}

static void app_handle_fault(void)
{
	if (session_state() == SESSION_FAULT && s_fault_handled == 0u)
	{
		radio_off();
		led_on();
		s_fault_handled = 1u;
	}
}

void app_init(void)
{
	radio_init();
	serial_init();
	session_init(radio_ok());
	led_on();
	uint32_t start = get_time_ms();
	while (get_time_ms() - start < 1000);
	led_off();
	app_handle_fault();
}

void app_loop(void)
{
	session_poll();
	app_handle_fault();

	if (session_state() != SESSION_FAULT)
	{
		if (radio_rx_ready())
		{
			led_on();
			app_receive_radio_packet();
			led_off();
		}
		else if (radio_txne())
		{
			radio_transmit_queue();
		}
		if (radio_rxne())
		{
			app_process_radio_packet();
		}
	}
	if (serial_rx_ready() || serial_rxne())
	{
		led_on();
		app_receive_serial_packet();
		if (session_state() != SESSION_FAULT)
			led_off();
		app_handle_fault();
	}
}
