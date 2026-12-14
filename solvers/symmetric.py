"""Local symmetric cipher calculations and block diagnostics."""
from collections import Counter


def xor_bytes(left: bytes, right: bytes) -> bytes:
    if len(left) != len(right):
        raise ValueError('XOR inputs must have equal length')
    return bytes(a ^ b for a, b in zip(left, right))


def repeated_blocks(data: bytes, size: int = 16) -> dict:
    if type(size) is not int or not 1 <= size <= 1024:
        raise ValueError('block_size must be an integer from 1 to 1024')
    counts = Counter(data[i:i+size] for i in range(0, len(data)-size+1, size))
    return {'block_size': size, 'complete_blocks': sum(counts.values()),
            'trailing_bytes': len(data) % size,
            'repeated_blocks': {k.hex(): v for k,v in counts.items() if v > 1},
            'note': 'Repeated aligned blocks can suggest ECB, but do not prove the mode.'}


def solve(data: dict) -> dict:
    if not isinstance(data, dict):
        raise ValueError('Symmetric input must be a JSON object')
    ciphertext = bytes.fromhex(data['ciphertext_hex'])
    result = {'block_analysis': repeated_blocks(ciphertext, data.get('block_size', 16))}
    if 'keystream_hex' in data:
        plain = xor_bytes(ciphertext, bytes.fromhex(data['keystream_hex']))
        result['plaintext_hex'] = plain.hex()
        result['plaintext_text'] = plain.decode('utf-8', errors='replace')
    return result
