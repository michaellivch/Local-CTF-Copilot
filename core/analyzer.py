from utils.encoding import (is_hex, is_base64, hex_to_bytes,
                            base64_to_bytes, int_to_bytes, readable_text)


def describe_bytes(data: bytes, encoding: str) -> dict:
    return {'encoding': encoding, 'byte_length': len(data), 'hex': data.hex(),
            'integer': int.from_bytes(data, 'big'), 'decoded_text': readable_text(data)}


def analyze_parameter(parameter: dict) -> dict:
    value = parameter['value']
    interpretations = []
    if isinstance(value, str):
        if is_hex(value):
            interpretations.append(describe_bytes(hex_to_bytes(value), 'hexadecimal'))
        if is_base64(value):
            interpretations.append(describe_bytes(base64_to_bytes(value), 'base64'))
    elif type(value) is int and value >= 0:
        interpretations.append(describe_bytes(int_to_bytes(value), 'integer'))
    result = {**parameter, 'interpretations': interpretations}
    if type(value) is int:
        result['bit_length'] = value.bit_length()
    return result


def analyze(parameters: list[dict]) -> list[dict]:
    return [analyze_parameter(p) for p in parameters]
