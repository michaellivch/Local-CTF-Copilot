import hashlib
import hmac
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from core.dispatch import run
from solvers.advanced import compute, kind

class AdvancedTests(unittest.TestCase):
    def test_hash(self):
        expected=hashlib.sha256(b'hello').hexdigest()
        rows=compute('hash',{'algorithm':'sha256','message':'hello','digest_hex':expected},'fixture')
        self.assertEqual(rows[0]['value'],expected)
        self.assertEqual(rows[0]['verification'],'matches supplied value')
    def test_hash_mismatch(self):
        self.assertEqual(compute('hash',{'message':'hello','digest_hex':'00'},'x')[0]['verification'],'does not match supplied value')
    def test_mac(self):
        expected=hmac.new(b'key',b'hello','sha256').hexdigest()
        self.assertEqual(compute('mac',{'key':'key','message':'hello','tag_hex':expected},'x')[0]['value'],expected)
    def test_dh(self):
        self.assertEqual(compute('dh',{'p':23,'private_exponent':6,'peer_public':19},'x')[0]['value'],2)
    def test_kdf(self):
        expected=hashlib.pbkdf2_hmac('sha256',b'p',b's',100,16).hex()
        self.assertEqual(compute('kdf',{'password':'p','salt':'s','iterations':100,'dklen':16},'x')[0]['value'],expected)
    def test_aes_gcm(self):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        k=bytes(16); n=bytes(12); data=AESGCM(k).encrypt(n,b'hello',b'aad')
        obj={'key_hex':k.hex(),'nonce_hex':n.hex(),'ciphertext_hex':data[:-16].hex(),'tag_hex':data[-16:].hex(),'aad':'aad','mode':'gcm'}
        self.assertEqual(compute('aes',obj,'x')[0]['verification'],'authentication tag verified')
        obj['tag_hex']='ff'*16
        from cryptography.exceptions import InvalidTag
        with self.assertRaises(InvalidTag): compute('aes',obj,'x')
    def test_auto(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'data.json'; p.write_text(json.dumps({'algorithm':'sha256','message':'hello'}))
            self.assertEqual(run([d])['method'],'hash')
    def test_unknown(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'data.txt'; p.write_text('unknown')
            self.assertEqual(run([d])['status'],'needs_method')
    def test_pcap_magic(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'capture';p.write_bytes(bytes.fromhex('0a0d0d0a'))
            self.assertEqual(kind(p),'pcap')
    @unittest.skipUnless(shutil.which('gpg'),'GnuPG unavailable')
    def test_pgp_key(self):
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as d:
            base=['gpg','--no-options','--homedir',home,'--batch','--pinentry-mode','loopback','--passphrase','']
            subprocess.run(base+['--quick-generate-key','Test Fixture <test@example.invalid>','ed25519','sign','1d'],check=True,capture_output=True,timeout=20)
            p=Path(d)/'root.asc';p.write_bytes(subprocess.check_output(base+['--armor','--export']))
            result=run([d]); self.assertEqual(result['method'],'pgp')
            self.assertTrue(any(r['category']=='OpenPGP key' and len(r['value']['fingerprint'])==40 for r in result['summary']))

    @unittest.skipUnless(shutil.which('gpg'),'GnuPG unavailable')
    def test_pgp_certification(self):
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as d:
            base=['gpg','--no-options','--homedir',home,'--batch','--yes','--pinentry-mode','loopback','--passphrase','']
            for name in ('Root','Peer'):
                subprocess.run(base+['--quick-generate-key',name+' <'+name.lower()+'@example.invalid>','ed25519','cert','1d'],check=True,capture_output=True,timeout=20)
            out=subprocess.check_output(base+['--with-colons','--list-keys']).decode()
            fprs=[l.split(':')[9] for l in out.splitlines() if l.startswith('fpr:')]
            subprocess.run(base+['--local-user',fprs[0],'--quick-sign-key',fprs[1]],check=True,capture_output=True,timeout=20)
            for i,fpr in enumerate(fprs):
                (Path(d)/f'key{i}.asc').write_bytes(subprocess.check_output(base+['--armor','--export',fpr]))
            result=run([d]); edges=[r['value'] for r in result['summary'] if r['category']=='checked certification']
            self.assertTrue(any(e['signer']==fprs[0] and e['target']==fprs[1] for e in edges),result)
    def test_all_detected(self):
        with tempfile.TemporaryDirectory() as d:
            for name,obj in [('hash',{'algorithm':'sha256','message':'hello'}),('mac',{'algorithm':'hmac','key':'key','message':'hello'})]:
                (Path(d)/(name+'.json')).write_text(json.dumps(obj))
            result=run([d],'all'); self.assertEqual(result['candidates'],['hash','mac']); self.assertEqual(result['status'],'completed')
    def test_ssh(self):
        from cryptography.hazmat.primitives.asymmetric import ed25519
        from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'key.pub'; p.write_bytes(ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.OpenSSH,PublicFormat.OpenSSH))
            result=run([d]); self.assertEqual(result['method'],'ssh'); self.assertTrue(result['summary'][0]['value'].startswith('SHA256:'))
    def test_cert(self):
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ed25519
        from cryptography.hazmat.primitives.serialization import Encoding
        from cryptography.x509.oid import NameOID
        from datetime import datetime,timezone,timedelta
        key=ed25519.Ed25519PrivateKey.generate(); name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'Fixture')]); now=datetime.now(timezone.utc)
        cert=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1).not_valid_before(now).not_valid_after(now+timedelta(days=1)).sign(key,None)
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/'cert.pem').write_bytes(cert.public_bytes(Encoding.PEM)); result=run([d]); self.assertEqual(result['method'],'cert'); self.assertEqual(result['summary'][0]['value']['subject'],'CN=Fixture')
