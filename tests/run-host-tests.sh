#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
build_dir=$(mktemp -d)
trap 'rm -rf "$build_dir"' EXIT
cc=${CC:-cc}
firmware=src/firmware
crypto=$firmware/services/crypto
cmsis=$firmware/Drivers/CMSIS
usb=$firmware/Middlewares/ST/STM32_USB_Device_Library

if [ "${SANITIZE:-0}" = 1 ]; then
    set -- -fsanitize=address,undefined -fno-sanitize-recover=all
else
    set --
fi

"$cc" "$@" -std=c11 -O2 -Wall -Wextra -Werror \
    -I "$firmware/Core/Inc" -I "$crypto" -I "$firmware/services/radio" \
    -I "$firmware/services/session" -I "$firmware/Drivers/timing" \
    tests/test_crypto.c "$crypto/aes.c" "$firmware/services/session/session.c" \
    "$crypto/aes_gcm.c" "$crypto/x25519.c" "$crypto/kdf.c" \
    "$crypto/confirm.c" "$crypto/crypto.c" "$crypto/rng.c" -o "$build_dir/test_crypto"

"$cc" "$@" -std=c11 -O2 -Wall -Wextra -Werror -DSTM32F042x6 \
    -I "$firmware/Core/Inc" \
    -isystem "$cmsis/Include" -isystem "$cmsis/Device/ST/STM32F0xx/Include" \
    tests/test_entropy_health.c "$crypto/aes.c" \
    -o "$build_dir/test_entropy_health"

"$cc" "$@" -std=c11 -O2 -Wall -Wextra -Werror -DSTM32F042x6 \
    -I "$firmware/Core/Inc" -I "$crypto" -I "$firmware/services/radio" \
    -I "$firmware/services/serial" -I "$firmware/Drivers/lora_driver" \
    -I "$firmware/Drivers/timing" -I "$firmware/USB_DEVICE/App" \
    -I "$firmware/USB_DEVICE/Target" -I "$usb/Core/Inc" -I "$usb/Class/CDC/Inc" \
    -isystem "$firmware/Drivers/STM32F0xx_HAL_Driver/Inc" \
    -isystem "$cmsis/Include" -isystem "$cmsis/Device/ST/STM32F0xx/Include" \
    tests/test_frames.c "$firmware/services/radio/radio.c" \
    "$firmware/services/radio/radio_link.c" "$firmware/services/serial/serial.c" \
    "$firmware/Drivers/lora_driver/lora.c" "$crypto/crc.c" -o "$build_dir/test_frames"

"$build_dir/test_crypto"
"$build_dir/test_entropy_health"
"$build_dir/test_frames"
