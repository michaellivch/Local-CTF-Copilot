# Fundamentals

Encoding changes representation, not confidentiality. Hex uses two characters per byte; Base64 represents bytes as printable characters. Integers can represent bytes in big-endian order (leading zero bytes are not preserved without a specified length). A valid encoding is only a possible interpretation, not proof of the underlying format.

Python: `bytes.fromhex(s)`, `base64.b64decode(s)`, `int.from_bytes(b, 'big')`, `b.decode('utf-8')`.
