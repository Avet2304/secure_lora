#ifndef COMMS_H
#define COMMS_H

#include <stdbool.h>
#include <stdint.h>

// #define MAX_PAYLOAD_LENGTH 64
// #define MAX_PACKET_SIZE MAX_PAYLOAD_LENGTH + 5

#define MAX_PACKET_SIZE 128
#define MAX_MESSAGE_SIZE 32
#define SERIAL_PSK_SIZE 16

typedef enum serial_command_e
{
	SERIAL_COMMAND_KEYEX = 0x00,
	SERIAL_COMMAND_REKEY = 0x01,
	SERIAL_COMMAND_STATUS = 0x02,
	SERIAL_COMMAND_RESET = 0x03,
} serial_command_t;

#define SERIAL_REPLY_ERROR 0x7Fu
#define SERIAL_REPLY_EVENT 0x7Eu

/* Unsolicited node -> host events (frame type 0x7E, one body byte) */
typedef enum serial_event_e
{
	SERIAL_EVENT_REKEY_SOON = 1,	/* key is close to its message limit */
	SERIAL_EVENT_PEER_REKEY = 2,	/* peer sent a public key while we are SECURE */
} serial_event_t;

typedef enum serial_error_e
{
	SERIAL_ERR_NO_SESSION = 1,
	SERIAL_ERR_FAULT = 2,
	SERIAL_ERR_BAD_COMMAND = 3,
	SERIAL_ERR_BUSY = 4,
	SERIAL_ERR_SEND_FAILED = 5,
	SERIAL_ERR_REKEY = 6,
	SERIAL_ERR_RADIO_BUSY = 7,
} serial_error_t;
/*
typedef struct radio_packet_s
{
	uint8_t length;
	uint8_t data[MAX_PACKET_SIZE];
} radio_packet_t;
*/

typedef enum serial_packet_error_e
{
	SERIAL_PACKET_OK = 0x00u,
	SERIAL_PACKET_ERROR,
//	PACKET_TOO_SMALL,
//	PACKET_NO_SYNC,
//	PACKET_OUT_OF_BOUND,
//	PACKET_INVALID_CRC,
} serial_packet_error_t;


typedef enum serial_packet_type_e
{
	SERIAL_PACKET_TYPE_MESSAGE = 0x00u,
	SERIAL_PACKET_TYPE_GET_PARAMETER,
	SERIAL_PACKET_TYPE_SET_PARAMETER,
	SERIAL_PACKET_TYPE_COMMAND,
} serial_packet_type_t;

typedef struct serial_message_packet_s
{
	uint8_t length;
	uint8_t data[MAX_MESSAGE_SIZE];
} serial_message_packet_t;

typedef struct serial_command_packet_s
{
	uint8_t id;
	uint8_t psk[SERIAL_PSK_SIZE];
} serial_command_packet_t;

#define MAX_PARAMETER_SIZE 10

typedef enum parameter_type_e
{
	PARAMETER_DEVICE_ID	= 0x00,
	// Other parameters here
} parameter_type_t;

typedef struct serial_get_parameter_packet_s
{
	parameter_type_t type;
} serial_get_parameter_packet_t;

typedef struct serial_set_parameter_packet_s
{
	parameter_type_t type;
	uint8_t value[MAX_PARAMETER_SIZE];
} serial_set_parameter_packet_t;

typedef struct serial_packet_s
{
	serial_packet_type_t type;
	union 
	{
		serial_message_packet_t message;
		serial_get_parameter_packet_t get_parameter;
		serial_set_parameter_packet_t set_parameter;
		serial_command_packet_t command;
	};
} serial_packet_t;

void serial_init(void);
void serial_receive_callback(uint8_t *data, uint8_t len);
bool serial_rx_ready(void);
bool serial_rxne(void);

serial_packet_t *serial_rx_queue_peak(void);
void serial_rx_queue_pop(void);

void serial_create_packet(serial_packet_t *packet);

void serial_process_buffer(void);

void serial_transmit(uint8_t *data, uint8_t len);

int serial_send_message(const uint8_t *data, uint8_t len);
int serial_send_reply(uint8_t type, uint8_t value);
int serial_send_error(uint8_t error);
int serial_send_event(uint8_t event);

/*
uint8_t receive_packet(radio_packet_t *packet);
void transmit_packet(radio_packet_t *packet);
uint8_t comms_check_usb_rxne(void);
uint8_t comms_check_radio_rxne(void);
uint8_t comms_check_radio_txne(void);


uint8_t radio_tx_queue_add(radio_packet_t packet);
uint8_t radio_tx_queue_remove(radio_packet_t *packet);

uint8_t process_usb_packet(radio_packet_t *packet);;

uint8_t check_radio_version(void);

radio_packet_t encrypt_packet(radio_packet_t packet);
radio_packet_t decrypt_packet(radio_packet_t packet);
*/

#endif // COMMS_H
