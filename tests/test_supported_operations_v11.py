"""Independent known-answer and negative tests of ordinary local crypto operations."""
import hashlib
import hmac
import unittest
from solvers.advanced import compute, HASHES


class SupportedOperationsTests(unittest.TestCase):
    def test_hash_algorithms(self):
        for name in sorted(HASHES):
            with self.subTest(name=name):
                value=hashlib.new(name,b'abc').hexdigest()
                r=compute('hash',{'algorithm':name,'message':'abc','digest_hex':value},'fixture')[0]
                self.assertEqual(r['value'],value)
                self.assertEqual(r['verification'],'matches supplied value')

    def test_hmac_algorithms(self):
        for name in ('sha1','sha256','sha512'):
            with self.subTest(name=name):
                value=hmac.new(b'key',b'abc',name).hexdigest()
                r=compute('mac',{'algorithm':'hmac_'+name,'key':'key','message':'abc','tag_hex':value},'fixture')[0]
                self.assertEqual(r['verification'],'matches supplied value')
                r=compute('mac',{'algorithm':'hmac_'+name,'key':'key','message':'changed','tag_hex':value},'fixture')[0]
                self.assertEqual(r['verification'],'does not match supplied value')

    def test_cmac_nist_example(self):
        obj={'algorithm':'cmac','key_hex':'2b7e151628aed2a6abf7158809cf4f3c','message_hex':'','tag_hex':'bb1d6929e95937287fa37d129b756746'}
        self.assertEqual(compute('mac',obj,'fixture')[0]['verification'],'matches supplied value')

    def test_pbkdf2_rfc6070(self):
        obj={'algorithm':'pbkdf2','hash_algorithm':'sha1','password':'password','salt':'salt','iterations':1,'dklen':20,'derived_hex':'0c60c80f961f0e71f3a9b524af6012062fe037a6'}
        self.assertEqual(compute('kdf',obj,'fixture')[0]['verification'],'matches supplied value')

    def test_aes_nist_modes(self):
        key='2b7e151628aed2a6abf7158809cf4f3c'
        plain='6bc1bee22e409f96e93d7e117393172a'
        iv='000102030405060708090a0b0c0d0e0f'
        cases={'ecb':('3ad77bb40d7a3660a89ecaf32466ef97',None),'cbc':('7649abac8119b246cee98e9b12e9197d',iv),'cfb':('3b3fd92eb72dad20333449f8e83cfb4a',iv),'ofb':('3b3fd92eb72dad20333449f8e83cfb4a',iv),'ctr':('874d6191b620e3261bef6864990db6ce','f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff')}
        for mode,(cipher,vector) in cases.items():
            with self.subTest(mode=mode):
                obj={'key_hex':key,'ciphertext_hex':cipher,'mode':mode}
                if vector: obj['iv_hex']=vector
                rows=compute('aes',obj,'fixture')
                self.assertEqual(rows[1]['value'],plain)
                self.assertIn('integrity not established',rows[0]['verification'])

    def test_aes_ccm_authenticated_and_wrong_tag(self):
        from cryptography.hazmat.primitives.ciphers.aead import AESCCM
        from cryptography.exceptions import InvalidTag
        k=bytes(16); nonce=bytes(12); aad=b'header'; message=b'local fixture'; ciphertext=AESCCM(k).encrypt(nonce,message,aad)
        obj={'mode':'ccm','key_hex':k.hex(),'nonce_hex':nonce.hex(),'ciphertext_hex':ciphertext[:-16].hex(),'tag_hex':ciphertext[-16:].hex(),'aad_hex':aad.hex()}
        self.assertEqual(compute('aes',obj,'fixture')[1]['value'],message.hex())
        obj['aad_hex']='00'
        with self.assertRaises(InvalidTag): compute('aes',obj,'fixture')

    def test_missing_and_invalid_parameters(self):
        with self.assertRaises(ValueError): compute('hash',{'algorithm':'sha256'},'fixture')
        with self.assertRaises(ValueError): compute('kdf',{'iterations':0},'fixture')
        with self.assertRaises(ValueError): compute('dh',{'p':23,'private_exponent':6,'peer_public':1},'fixture')
