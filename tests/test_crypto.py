import unittest
from analyzers.crypto import inspect_crypto
from core.extractor import extract_values

class CryptoTests(unittest.TestCase):
    def inspect(self, data): return inspect_crypto(data, extract_values(data))
    def test_rsa(self):
        r=self.inspect({'n':3233,'e':17,'c':2790})
        self.assertEqual(r['candidates'],['rsa'])
        self.assertTrue(any('12 bits' in o['message'] for o in r['observations']))
        self.assertEqual(len(r['roles']),3)
    def test_nested_rsa(self):
        self.assertEqual(self.inspect({'public_key':{'n':'187','e':'7'}})['candidates'],['rsa'])
    def test_numbered(self):
        self.assertEqual(self.inspect({'n1':11413,'e1':17,'n2':12827,'e2':17})['candidates'],['rsa'])
    def test_dsa(self):
        self.assertEqual(self.inspect({'scheme':'dsa','p':607,'q':101,'g':64})['candidates'],['dsa'])
    def test_hash(self):
        self.assertEqual(self.inspect({'digest':'ab'*32})['candidates'],['hash'])
    def test_ambiguous(self):
        self.assertEqual(set(self.inspect({'scheme':'dsa','n':3233,'e':17})['candidates']),{'rsa','dsa'})
    def test_unknown(self):
        self.assertEqual(self.inspect({'message':'hello'})['candidates'],[])
    def test_symmetric(self):
        self.assertEqual(self.inspect({'scheme':'symmetric','ciphertext_hex':'00ff'})['candidates'],['symmetric'])
    def test_network_label(self):
        self.assertEqual(self.inspect({'protocol':'tls'})['candidates'],['network'])
