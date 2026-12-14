import unittest
from utils.encoding import *


class TestEncoding(unittest.TestCase):
    def test_hex_decode(self):
        self.assertEqual(hex_to_bytes('48656c6c6f'), b'Hello')
    def test_hex_encode(self):
        self.assertEqual(bytes_to_hex(b'Hello'), '48656c6c6f')
    def test_base64_decode(self):
        self.assertEqual(base64_to_bytes('SGVsbG8='), b'Hello')
    def test_base64_encode(self):
        self.assertEqual(bytes_to_base64(b'Hello'), 'SGVsbG8=')
    def test_integer_decode(self):
        self.assertEqual(int_to_bytes(310939249775), b'Hello')
    def test_integer_encode(self):
        self.assertEqual(bytes_to_int(b'Hello'), 310939249775)
    def test_hex_detection(self):
        self.assertTrue(is_hex('48656c6c6f'))
        self.assertFalse(is_hex('Hello'))
    def test_base64_detection(self):
        self.assertTrue(is_base64('SGVsbG8='))
        self.assertFalse(is_base64('!invalid!'))
    def test_readable_text(self):
        self.assertEqual(readable_text(b'Hello'), 'Hello')
        self.assertIsNone(readable_text(b'\xff\xfe'))
    def test_zero(self):
        self.assertEqual(int_to_bytes(0), b'\x00')
