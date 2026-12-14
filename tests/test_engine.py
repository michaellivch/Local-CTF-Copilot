import unittest
import tempfile
from pathlib import Path
from core.engine import detect, run, ROOT
from solvers.symmetric import xor_bytes, repeated_blocks

class EngineTests(unittest.TestCase):
    def test_detect(self):
        self.assertEqual(detect({'public_key':{'n':187,'e':7}}), ['rsa'])
        self.assertEqual(detect({'scheme':'dsa'}), ['dsa'])
        self.assertEqual(detect({'p':23,'g':5,'y':8,'c1':4}), ['elgamal'])
        self.assertEqual(detect({'message':'hello'}), [])
    def test_xor(self):
        self.assertEqual(xor_bytes(b'\x01',b'\x03'),b'\x02')
        with self.assertRaises(ValueError): xor_bytes(b'a', b'ab')
    def test_blocks(self):
        self.assertEqual(repeated_blocks(b'ababab',2)['repeated_blocks'],{'6162':3})
    def test_symmetric(self):
        result=run([ROOT/'challenges/v02/symmetric.json'])
        self.assertEqual(result['results']['plaintext_text'],'Hello')
    def test_legacy_examples(self):
        for method in ('rsa','elgamal','dsa'):
            with self.subTest(method=method):
                result=run([ROOT/f'challenges/v02/{method}.json'],timeout=30)
                self.assertEqual(result['method'],method)
                self.assertEqual(result['status'],'completed',result)
                self.assertTrue(result['results'])
                if method=='rsa':
                    self.assertIn('88',result['results']['plaintext_candidates'])
                elif method=='elgamal':
                    self.assertTrue(any(x['kind']=='plaintext' for x in result['results']))
                else:
                    self.assertTrue(any(x['kind']=='public_key' and x['value']==143 for x in result['results']['results']))
    def test_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'unknown.json'
            path.write_text('{"message":"hello"}')
            self.assertEqual(run([path])['status'],'needs_method')
