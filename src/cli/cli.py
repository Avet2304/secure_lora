import os
import sys
import threading
import time
import zlib
from prompt_toolkit import PromptSession
from prompt_toolkit.patch_stdout import patch_stdout
import serial
from serial.tools import list_ports

if sys.platform == "win32":
    import pyreadline3
else:
    import readline

SYNC_BYTE = 0x24
MAX_MESSAGE_SIZE = 32
PSK_SIZE = 16
CHUNK_PAUSE = 0.4
PARSER_TIMEOUT = 0.1
DEFAULT_PSK_FILE = "aes_key.bin"

FILE_MARK = 0x01
FILE_START = ord("S")
FILE_DATA = ord("D")
FILE_DATA_SIZE = 28
FILE_NAME_MAX = 22
MAX_FILE_SIZE = 64 * 1024

CMD_KEYEX = 0x00
CMD_REKEY = 0x01
CMD_STATUS = 0x02
CMD_RESET = 0x03
REPLY_ERROR = 0x7F
REPLY_EVENT = 0x7E

EVENT_REKEY_SOON = 1
EVENT_PEER_REKEY = 2

STATE_KEY_EXCHANGE = 2
STATE_SECURE = 3
REKEY_WAIT = 45.0
REKEY_DEBOUNCE = 60.0
RETRY_GUARD = 10.0

STATES = ("INIT", "NO_SESSION", "KEY_EXCHANGE", "SECURE", "FAULT")
ERRORS = {
    1: "no session (run /keyex first)",
    2: "fault (run /reset)",
    3: "bad command",
    4: "busy (a key exchange is already running)",
    5: "send failed",
    6: "re-key required (message limit of this key reached)",
    7: "radio busy, message not sent (send slower)",
}

serial_port = None
write_lock = threading.Lock()
rekey_idle = threading.Event()
rekey_idle.set()
last_psk_path = None
last_message = None
retry_message = None
last_rekey_time = -REKEY_DEBOUNCE
last_retry_time = -RETRY_GUARD
rekey_status = None
status_quiet = False
receive_thread = None
receive_running = False
error_seen = False
incoming = None

session = PromptSession()

def receive_data():
    global serial_port, receive_running

    parser = FrameParser()

    while receive_running and serial_port and serial_port.is_open:
        try:
            if serial_port.in_waiting:
                data = serial_port.read(serial_port.in_waiting)
                for type_byte, body in parser.feed(data):
                    show_frame(type_byte, body)

        except (serial.SerialException, OSError):
            print("\nSerial connection lost")
            receive_running = False
            serial_port = None
            break

        time.sleep(0.01)

def print_available_ports():
    all_ports = list(list_ports.comports())
    ports = [p for p in all_ports if p.vid is not None and p.pid is not None]

    if not ports:
        print("No serial devices found.")
        return

    for i, port in enumerate(ports):
        if port.device.startswith("/dev/ttyACM") or port.device.startswith("/dev/ttyUSB"):
            print(
                f"[{i}] {port.device:8} "
                f"{port.description} "
                f"(VID={port.vid}, PID={port.pid})"
            )

def connect(port):
    global serial_port, receive_thread, receive_running

    if serial_port and serial_port.is_open:
        print("Already connected")
        return

    try:
        serial_port = serial.serial_for_url(port, 115200, timeout=0.1)

        receive_running = True

        receive_thread = threading.Thread(target=receive_data, daemon=True)
        receive_thread.start()

        print("Connected")

    except:
        print("Connection error")

def disconnect():
    global serial_port, receive_running, receive_thread

    if not (serial_port and serial_port.is_open):
        print("Not connected")
        return

    receive_running = False

    if receive_thread:
        receive_thread.join(timeout=1)
        receive_thread = None

    serial_port.close()
    serial_port = None

    print("Disconnected")

def clear():
    os.system("cls" if os.name == "nt" else "clear")

def crc16_ccitt_false(data):
    crc = 0xFFFF

    for byte in data:
        crc ^= byte << 8

        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF

    return crc

def build_frame(type_byte, body=b""):
    crc_data = bytes([type_byte]) + bytes(body)
    crc = crc16_ccitt_false(crc_data)
    return bytes([SYNC_BYTE]) + crc_data + crc.to_bytes(2, byteorder="little")

def reply_body_length(type_byte):
    if type_byte & 0x80:
        length = type_byte & 0x7F
        return length if 1 <= length <= MAX_MESSAGE_SIZE else None
    if type_byte in (CMD_KEYEX, CMD_REKEY, CMD_STATUS, CMD_RESET, REPLY_ERROR, REPLY_EVENT):
        return 1
    return None

class FrameParser:
    def __init__(self):
        self.last_byte_time = 0.0
        self._reset()

    def _reset(self):
        self.state = "sync"
        self.type_byte = 0
        self.need = 0
        self.body = bytearray()
        self.crc = bytearray()

    def feed(self, data, now=None):
        now = time.monotonic() if now is None else now
        frames = []

        if self.state != "sync" and now - self.last_byte_time > PARSER_TIMEOUT:
            self._reset()

        for byte in data:
            self.last_byte_time = now
            if self.state == "sync":
                if byte == SYNC_BYTE:
                    self.state = "type"
            elif self.state == "type":
                need = reply_body_length(byte)
                if need is None:
                    self._reset()
                    if byte == SYNC_BYTE:
                        self.state = "type"
                else:
                    self.type_byte = byte
                    self.need = need
                    self.body = bytearray()
                    self.state = "body"
            elif self.state == "body":
                self.body.append(byte)
                if len(self.body) == self.need:
                    self.crc = bytearray()
                    self.state = "crc"
            else:
                self.crc.append(byte)
                if len(self.crc) == 2:
                    expected = crc16_ccitt_false(bytes([self.type_byte]) + bytes(self.body))
                    if int.from_bytes(self.crc, byteorder="little") == expected:
                        frames.append((self.type_byte, bytes(self.body)))
                    self._reset()

        return frames

def chunk_text(text, limit=MAX_MESSAGE_SIZE):
    chunks = []
    current = b""

    for character in text:
        encoded = character.encode("utf-8")
        if len(current) + len(encoded) > limit:
            chunks.append(current)
            current = b""
        current += encoded

    if current:
        chunks.append(current)
    return chunks

def read_psk(path):
    try:
        with open(path, "rb") as psk_handle:
            psk = psk_handle.read()
    except OSError as error:
        raise ValueError("cannot read PSK file %s: %s" % (path, error.strerror))
    if len(psk) != PSK_SIZE:
        raise ValueError("PSK file %s must be exactly %d bytes, it has %d" % (path, PSK_SIZE, len(psk)))
    return psk

def state_name(value):
    return STATES[value] if value < len(STATES) else "unknown (%d)" % value

def safe_file_name(raw):
    name = raw.decode("utf-8", errors="replace").replace("\\", "/")
    name = os.path.basename(name)
    name = "".join(c for c in name if c.isprintable() and c not in '<>:"|?*')
    return name.strip(". ") or "file"

def free_path(name):
    base, ext = os.path.splitext(name)
    path = "received_" + name
    number = 1
    while os.path.exists(path):
        path = "received_%s_%d%s" % (base, number, ext)
        number += 1
    return path

def finish_file():
    global incoming
    transfer = incoming
    incoming = None
    data = bytes(transfer["data"])
    if zlib.crc32(data) & 0xFFFFFFFF != transfer["crc"]:
        print("file %s is corrupted (CRC mismatch), not saved" % transfer["name"])
        return
    path = free_path(transfer["name"])
    try:
        with open(path, "xb") as file_handle:
            file_handle.write(data)
    except OSError as error:
        print("cannot save %s: %s" % (path, error.strerror))
        return
    print("file saved: %s (%d bytes)" % (path, len(data)))

def handle_file_frame(body):
    global incoming
    kind = body[1] if len(body) > 1 else 0

    if kind == FILE_START and len(body) >= 10:
        size = int.from_bytes(body[2:6], byteorder="big")
        crc = int.from_bytes(body[6:10], byteorder="big")
        if incoming:
            print("previous file transfer abandoned")
        incoming = None
        if size == 0 or size > MAX_FILE_SIZE:
            print("incoming file refused: bad size %d (max %d)" % (size, MAX_FILE_SIZE))
            return
        incoming = {"name": safe_file_name(body[10:]), "size": size, "crc": crc, "next": 0, "data": bytearray()}
        print("receiving file %s (%d bytes)" % (incoming["name"], size))
    elif kind == FILE_DATA and len(body) > 4:
        if incoming is None:
            print("file part without a start ignored")
            return
        sequence = int.from_bytes(body[2:4], byteorder="big")
        chunk = body[4:]
        if sequence != incoming["next"] or len(incoming["data"]) + len(chunk) > incoming["size"]:
            print("file transfer failed: part %d is missing or wrong, send the file again" % incoming["next"])
            incoming = None
            return
        incoming["data"] += chunk
        incoming["next"] += 1
        if len(incoming["data"]) == incoming["size"]:
            finish_file()
    else:
        print("bad file frame ignored")

def start_auto_rekey(reason, force=True):
    global last_rekey_time

    now = time.monotonic()
    if not force and now - last_rekey_time < REKEY_DEBOUNCE:
        return False
    try:
        psk = read_psk(last_psk_path or DEFAULT_PSK_FILE)
    except ValueError as error:
        print("automatic re-key not possible: %s" % error)
        return False
    last_rekey_time = now
    rekey_idle.clear()
    print("re-keying (%s)" % reason)
    if not send_frame(build_frame(CMD_REKEY, psk)):
        rekey_idle.set()
        return False
    threading.Thread(target=rekey_worker, daemon=True).start()
    return True

def rekey_worker():
    global rekey_status, retry_message, status_quiet

    pending = None
    status_quiet = True
    try:
        time.sleep(1.0)
        deadline = time.monotonic() + REKEY_WAIT
        while time.monotonic() < deadline and serial_port is not None:
            rekey_status = None
            send_frame(build_frame(CMD_STATUS))
            for _ in range(20):
                if rekey_status is not None:
                    break
                time.sleep(0.05)
            if rekey_status is not None and rekey_status != STATE_KEY_EXCHANGE:
                break
            time.sleep(1.0)
        pending = retry_message
        retry_message = None
    finally:
        status_quiet = False
        rekey_idle.set()

    if rekey_status == STATE_SECURE:
        print("re-key finished")
        if pending:
            send_frame(build_frame(0x80 | len(pending), pending))
    else:
        print("re-key did not finish, check /status and run /rekey")

def handle_rekey_error():
    global retry_message, last_retry_time

    now = time.monotonic()
    if now - last_retry_time < RETRY_GUARD or not rekey_idle.is_set():
        print("message not sent, run /rekey if this repeats")
        return
    last_retry_time = now
    retry_message = last_message
    if not start_auto_rekey("message limit reached"):
        retry_message = None

def show_frame(type_byte, body):
    global error_seen, rekey_status

    if type_byte & 0x80:
        if body[0] == FILE_MARK:
            handle_file_frame(body)
        else:
            print("< " + body.decode("utf-8", errors="replace"))
    elif type_byte == REPLY_ERROR:
        error_seen = True
        print("error: " + ERRORS.get(body[0], "code %d" % body[0]))
        if body[0] == 6:
            handle_rekey_error()
    elif type_byte == REPLY_EVENT:
        if body[0] == EVENT_REKEY_SOON and rekey_idle.is_set():
            start_auto_rekey("key is near its message limit")
        elif body[0] == EVENT_PEER_REKEY and rekey_idle.is_set():
            start_auto_rekey("peer started a re-key", force=False)
    elif type_byte == CMD_STATUS:
        rekey_status = body[0]
        if not status_quiet:
            print("status: " + state_name(body[0]))
    elif type_byte in (CMD_KEYEX, CMD_REKEY):
        print("key exchange started, it takes a few seconds (check with /status)")
    elif type_byte == CMD_RESET:
        print("reset: " + state_name(body[0]))

def send_frame(frame):
    if serial_port is None:
        print("Not connected")
        return False
    try:
        with write_lock:
            serial_port.write(frame)
            serial_port.flush()
    except (serial.SerialException, OSError):
        print("Serial connection lost")
        return False
    return True

def send_message(message):
    global last_message

    if len(message) > MAX_MESSAGE_SIZE:
        print("Message too long, %d bytes max" % MAX_MESSAGE_SIZE)
        return False
    rekey_idle.wait(REKEY_WAIT)
    last_message = bytes(message)
    return send_frame(build_frame(0x80 | len(message), message))

def send_text(text):
    chunks = chunk_text(text)

    for i, chunk in enumerate(chunks):
        if not send_message(chunk):
            return
        if i + 1 < len(chunks):
            time.sleep(CHUNK_PAUSE)

    if len(chunks) > 1:
        print("sent in %d parts" % len(chunks))

def send_file(path):
    global error_seen

    if serial_port is None:
        print("Not connected")
        return
    try:
        if os.path.getsize(path) > MAX_FILE_SIZE:
            print("File too big, %d bytes max" % MAX_FILE_SIZE)
            return
        with open(path, "rb") as file_handle:
            data = file_handle.read()
    except OSError as error:
        print("cannot read %s: %s" % (path, error.strerror))
        return
    if not data:
        print("File is empty")
        return

    name = os.path.basename(path).encode("utf-8")
    if len(name) > FILE_NAME_MAX:
        print("File name too long, %d bytes max, rename it" % FILE_NAME_MAX)
        return

    crc = zlib.crc32(data) & 0xFFFFFFFF
    frames = [bytes([FILE_MARK, FILE_START]) + len(data).to_bytes(4, byteorder="big") + crc.to_bytes(4, byteorder="big") + name]
    for i in range(0, len(data), FILE_DATA_SIZE):
        frames.append(bytes([FILE_MARK, FILE_DATA]) + (i // FILE_DATA_SIZE).to_bytes(2, byteorder="big") + data[i:i + FILE_DATA_SIZE])

    error_seen = False
    try:
        for i, frame in enumerate(frames):
            if not send_message(frame):
                return
            time.sleep(CHUNK_PAUSE)
            if error_seen:
                print("file transfer stopped")
                return
            if i % 25 == 24:
                print("sent %d of %d parts" % (i + 1, len(frames)))
    except KeyboardInterrupt:
        print("file transfer cancelled")
        return
    print("file sent: %s (%d bytes in %d parts)" % (name.decode("utf-8"), len(data), len(frames)))

def send_key_command(command, path=None):
    if serial_port is None:
        print("Not connected")
        return
    global last_psk_path, last_rekey_time

    try:
        psk = read_psk(path or DEFAULT_PSK_FILE)
    except ValueError as error:
        print(error)
        return
    last_psk_path = path or DEFAULT_PSK_FILE
    last_rekey_time = time.monotonic()
    send_frame(build_frame(command, psk))

def print_help():
    print("--- Help ---")
    print("Connect to serial port, run /keyex on both boards, then type to send")
    print("To send a message, simply type in terminal")
    print("Available commands:")
    print("/devices - lists serial devices")
    print("/connect <port> - connect to specified serial port")
    print("/disconnect - disconnect from serial port")
    print("/keyex [psk file] - start a key exchange (PSK from %s by default)" % DEFAULT_PSK_FILE)
    print("/rekey [psk file] - make a new session key (also done automatically after 2^16 messages)")
    print("/sendfile <path> - send a file (up to %d KB, name up to %d bytes), the other side saves it as received_<name>" % (MAX_FILE_SIZE // 1024, FILE_NAME_MAX))
    print("/status - show the session state of the board")
    print("/reset - leave the FAULT state")
    print("/clear - clear terminal")
    print("/exit - exit cli")

def main():
    print("Secure LoRa CLI")
    print("Type /help for available commands")

    while True:
        try:
            with patch_stdout():
                text_input = session.prompt("> ").strip()

            if not text_input:
                continue
            elif text_input == "/help":
                print_help()
            elif text_input == "/devices":
                print_available_ports()
            elif text_input.startswith("/connect"):
                parts = text_input.split()
                if len(parts) != 2:
                    print("Invalid /connect usage")
                    continue
                connect(parts[1])
            elif text_input == "/disconnect":
                disconnect()
            elif text_input == "/keyex" or text_input.startswith("/keyex "):
                parts = text_input.split()
                send_key_command(CMD_KEYEX, parts[1] if len(parts) > 1 else None)
            elif text_input == "/rekey" or text_input.startswith("/rekey "):
                parts = text_input.split()
                send_key_command(CMD_REKEY, parts[1] if len(parts) > 1 else None)
            elif text_input == "/sendfile" or text_input.startswith("/sendfile "):
                path = text_input[len("/sendfile"):].strip().strip("\"'")
                if path:
                    send_file(path)
                else:
                    print("Usage: /sendfile <path>")
            elif text_input == "/status":
                send_frame(build_frame(CMD_STATUS))
            elif text_input == "/reset":
                send_frame(build_frame(CMD_RESET))
            elif text_input == "/clear":
                clear()
            elif text_input == "/exit":
                break
            elif text_input.startswith("/"):
                print("Unknown command, type /help")
            else:
                send_text(text_input)
        except (KeyboardInterrupt, EOFError):
            break
    if serial_port and serial_port.is_open:
        disconnect()
    print("Exiting...")
    
if __name__ == "__main__":
    main()
