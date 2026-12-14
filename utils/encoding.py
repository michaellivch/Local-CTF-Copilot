import base64
import binascii
import re


def text_to_bytes(value: str) -> bytes:
    return value.encode('utf-8')


def bytes_to_text(value: bytes) -> str:
    return value.decode('utf-8')


def hex_to_bytes(value: str) -> bytes:
    return bytes.fromhex(value.removeprefix('0x'))


def bytes_to_hex(value: bytes) -> str:
    return value.hex()


def base64_to_bytes(value: str) -> bytes:
    return base64.b64decode(value, validate=True)


def bytes_to_base64(value: bytes) -> str:
    return base64.b64encode(value).decode('ascii')


def int_to_bytes(value: int) -> bytes:
    if value < 0:
        raise ValueError('Expected a non-negative integer')
    return value.to_bytes(max(1, (value.bit_length() + 7) // 8), 'big')


def bytes_to_int(value: bytes) -> int:
    return int.from_bytes(value, 'big')


def is_hex(value: str) -> bool:
    value = value.removeprefix('0x')
    return bool(value and len(value) % 2 == 0 and re.fullmatch(r'[0-9a-fA-F]+', value))


def is_base64(value: str) -> bool:
    if not value:
        return False
    try:
        return bytes_to_base64(base64_to_bytes(value)) == value
    except (ValueError, binascii.Error):
        return False


def readable_text(value: bytes) -> str | None:
    try:
        text = value.decode('utf-8')
    except UnicodeDecodeError:
        return None
    return text if text and all(c.isprintable() or c in '\n\r\t' for c in text) else None
