#include "crc.h"
#include "lora.h"
#include "lora_reg.h"
#include "radio.h"
#include "radio_link.h"
#include "serial.h"
#include "spi.h"
#include "timing.h"
#include "usbd_cdc_if.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL at line %d: %s\n", __LINE__, #condition); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

enum { trials = 20, radio_sync = 0x42, usb_sync = 0x24 };
static const uint8_t invalid_lengths[] = {0, 33, 127, 255};
static uint32_t now;
static const uint8_t *fifo;
static uint8_t fifo_length, fifo_index, selected_register;
static bool register_selected;

SPI_HandleTypeDef hspi1;
USBD_HandleTypeDef hUsbDeviceFS;

uint32_t get_time_ms(void)
{
    return now;
}

uint32_t HAL_GetTick(void)
{
    return now;
}

void HAL_Delay(uint32_t delay)
{
    now += delay;
}

void HAL_GPIO_WritePin(GPIO_TypeDef *port, uint16_t pin, GPIO_PinState state)
{
    (void)port;
    (void)pin;
    (void)state;
    register_selected = false;
}

HAL_SPI_StateTypeDef HAL_SPI_GetState(SPI_HandleTypeDef *spi)
{
    (void)spi;
    return HAL_SPI_STATE_READY;
}

HAL_StatusTypeDef HAL_SPI_Transmit(SPI_HandleTypeDef *spi, uint8_t *data,
                                   uint16_t size, uint32_t timeout)
{
    (void)spi;
    (void)timeout;
    if (!register_selected) {
        CHECK(size == 1);
        selected_register = data[0];
        register_selected = true;
    }
    return HAL_OK;
}

HAL_StatusTypeDef HAL_SPI_Receive(SPI_HandleTypeDef *spi, uint8_t *data,
                                  uint16_t size, uint32_t timeout)
{
    (void)spi;
    (void)timeout;
    CHECK(size == 1 && register_selected);
    switch (selected_register) {
    case REG_FIFO:
        CHECK(fifo_index < fifo_length);
        *data = fifo[fifo_index++];
        break;
    case REG_RX_NB_BYTES:
        *data = fifo_length;
        break;
    case REG_FIFO_RX_CURRENT_ADDR:
        *data = 0;
        break;
    case REG_VERSION:
        *data = 0x12;
        break;
    default:
        CHECK(false);
    }
    return HAL_OK;
}

uint8_t CDC_Transmit_FS(uint8_t *data, uint16_t length)
{
    (void)data;
    (void)length;
    return USBD_OK;
}

static void receive_radio(const uint8_t *bytes, uint8_t length)
{
    fifo = bytes;
    fifo_length = length;
    fifo_index = 0;
    radio_receive_data();
    CHECK(fifo_index == fifo_length);
    radio_process_buffer();
}

static void expect_radio_drop(const uint8_t *bytes, uint8_t length)
{
    struct {
        uint8_t before[8];
        packet_t packet;
        uint8_t after[8];
    } guarded;
    memset(&guarded, 0xa5, sizeof guarded);

    receive_radio(bytes, length);
    CHECK(radio_process_frame(&guarded.packet) == PACKET_ERROR && !radio_rxne());
    for (size_t i = 0; i < sizeof guarded.before; ++i)
        CHECK(guarded.before[i] == 0xa5 && guarded.after[i] == 0xa5);
}

static void test_radio_frames(void)
{
    radio_init();
    CHECK(radio_ok());
    for (uint8_t i = 0; i < trials; ++i) {
        /* 33 is a valid public-key frame length, but not for these data frames. */
        for (size_t j = 0; j < sizeof invalid_lengths; ++j) {
            uint8_t length = invalid_lengths[j];
            uint8_t wire[255] = {radio_sync, length};
            if (length == 0 || length == 255) {
                expect_radio_drop(wire, 2);
                if (length == 255)
                    expect_radio_drop(wire, sizeof wire);
            } else {
                frame_t frame = {.length = length, .data = {PACKET_TYPE_MESSAGE, i}};
                frame.data[6] = length;
                uint8_t wire_length = serialize_frame(&frame, wire);
                if (wire_length > MAX_FRAME_LENGTH) {
                    receive_radio(wire, MAX_FRAME_LENGTH);
                    CHECK(!radio_rxne());
                    expect_radio_drop(wire + MAX_FRAME_LENGTH, wire_length - MAX_FRAME_LENGTH);
                } else {
                    expect_radio_drop(wire, wire_length);
                }
            }
        }

        /* The outer CRC is valid, but the inner length disagrees with the frame. */
        frame_t frame = {.length = 24, .data = {PACKET_TYPE_MESSAGE, 1, 0, 0, 0, 1, 2}};
        frame.data[7] = i;
        uint8_t wire[28];
        expect_radio_drop(wire, serialize_frame(&frame, wire));

        frame.data[6] = 1;
        uint8_t wire_length = serialize_frame(&frame, wire);
        expect_radio_drop(wire, wire_length - 1);
        now += 1000;
        receive_radio(wire, wire_length);
        packet_t packet;
        CHECK(radio_process_frame(&packet) == PACKET_OK && !radio_rxne());
        CHECK(packet.type == PACKET_TYPE_MESSAGE && packet.message.ciphertext_length == 1);
        CHECK(packet.message.ciphertext[0] == i);
    }
    puts("PASS FR-11 / T-11 radio (20 trials per invalid case and recovery)");
}

static void receive_usb(uint8_t *bytes, uint8_t length)
{
    serial_receive_callback(bytes, length);
    serial_process_buffer();
}

static void expect_usb_drop(uint8_t *bytes, uint8_t length)
{
    receive_usb(bytes, length);
    CHECK(!serial_rxne() && serial_rx_queue_peak() == NULL);
}

static void expect_usb_message(uint8_t value)
{
    uint8_t wire[] = {usb_sync, 0x81, value, 0, 0};
    uint16_t crc = crc16_ccitt_update(wire[1], crc16_ccitt_init());
    crc = crc16_ccitt_update(value, crc);
    wire[3] = (uint8_t)crc;
    wire[4] = (uint8_t)(crc >> 8);
    receive_usb(wire, sizeof wire);
    const serial_packet_t *packet = serial_rx_queue_peak();
    CHECK(packet != NULL && packet->type == SERIAL_PACKET_TYPE_MESSAGE);
    CHECK(packet->message.length == 1 && packet->message.data[0] == value);
    serial_rx_queue_pop();
    CHECK(!serial_rxne());
}

static void test_usb_frames(void)
{
    serial_init();
    for (uint8_t i = 0; i < trials; ++i) {
        for (size_t j = 0; j < sizeof invalid_lengths; ++j) {
            uint8_t length = invalid_lengths[j];
            /* USB message lengths have seven bits, so 255 is a transfer size. */
            uint8_t wire[255] = {usb_sync, (uint8_t)(0x80 | length)};
            expect_usb_drop(wire, length == 255 ? sizeof wire : 2);
            expect_usb_message(i);
        }

        uint8_t truncated[] = {usb_sync, 0x82, i};
        expect_usb_drop(truncated, sizeof truncated);
        now += 100;
        expect_usb_message(i);

        uint8_t bad_crc[] = {usb_sync, 0x81, i, 0, 0};
        uint16_t crc = crc16_ccitt_update(bad_crc[1], crc16_ccitt_init());
        crc = crc16_ccitt_update(i, crc) ^ 1u;
        bad_crc[3] = (uint8_t)crc;
        bad_crc[4] = (uint8_t)(crc >> 8);
        expect_usb_drop(bad_crc, sizeof bad_crc);
        expect_usb_message(i);
    }
    puts("PASS FR-11 / T-11 USB (20 trials per invalid case and recovery)");
}

int main(void)
{
    test_radio_frames();
    test_usb_frames();
    return EXIT_SUCCESS;
}
