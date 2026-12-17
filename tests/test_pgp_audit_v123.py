import ast
import base64
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from core.pgp_audit import audit, lifecycle, packets, archive_member

ROOT = Path(__file__).resolve().parents[1]

class ExtendedAuditTests(unittest.TestCase):
    def test_partial_segments_and_following_packet(self):
        rows = packets(b'\xd2\xe0A\xe1BC\x01D\xc2\x01\x04')
        self.assertEqual([(r['tag'],r['length']) for r in rows], [(18,4),(2,1)])
        self.assertEqual(rows[0]['segments'],3)
        self.assertEqual(rows[1]['offset'],8)

    def test_missing_partial_terminator(self):
        rows = packets(b'\xd2\xe0A')
        self.assertIsNone(rows[0]['length'])
        self.assertIn('missing final',rows[0]['note'])

    def test_length_formats(self):
        self.assertEqual(packets(b'\xcb\xc0\x00'+b'A'*192)[0]['length'],192)
        self.assertEqual(packets(b'\xcb\xff\x00\x00\x00\x01A')[0]['length'],1)

    def test_lifecycle_not_trust(self):
        self.assertEqual(lifecycle('r','1000',0),'revoked')
        self.assertEqual(lifecycle('e','',0),'expired')
        self.assertEqual(lifecycle('-','1000',1000),'expired')
        self.assertIn('identity not established',lifecycle('u','1000',0))

    def test_archive_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'archive.zip'
            with zipfile.ZipFile(p,'w') as z:
                z.writestr('../outside.txt','fixture')
                z.writestr('folder/safe.txt','fixture')
                i=zipfile.ZipInfo('link'); i.create_system=3; i.external_attr=0o120777<<16
                z.writestr(i,'../outside')
            rows=audit([p])['files'][0]['members']
            self.assertIn('unsafe extraction path',rows[0]['issues'])
            self.assertEqual(rows[1]['issues'],[])
            self.assertIn('symbolic link',rows[2]['issues'])
            self.assertFalse((Path(d)/'link').exists())

    def test_format_not_authentication(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'fixture.asc'
            p.write_text('-----BEGIN PGP MESSAGE-----\n\n'+base64.b64encode(b'\xc3\x01\x04\xd2\x01\x01').decode()+'\n-----END PGP MESSAGE-----\n')
            r=audit([p]); self.assertEqual(r['summary']['pgp_files'],1)
            self.assertIn('passphrase-encrypted session key',r['summary']['features'])
            self.assertNotIn('decrypted',r['summary'])

    @unittest.skipUnless(shutil.which('gpg'),'GnuPG unavailable')
    def test_real_public_subkey(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as home:
            base=['gpg','--no-options','--homedir',home,'--batch','--yes','--pinentry-mode','loopback','--passphrase','']
            subprocess.run(base+['--quick-generate-key','Audit Fixture <fixture@example.invalid>','ed25519','sign','1d'],capture_output=True,check=True,timeout=30)
            listing=subprocess.run(base+['--with-colons','--list-keys'],capture_output=True,check=True,text=True,timeout=30).stdout
            fp=next(line.split(':')[9] for line in listing.splitlines() if line.startswith('fpr:'))
            subprocess.run(base+['--quick-add-key',fp,'cv25519','encr','1d'],capture_output=True,check=True,timeout=30)
            p=Path(d)/'public.asc'; p.write_bytes(subprocess.run(base+['--armor','--export',fp],capture_output=True,check=True,timeout=30).stdout)
            result=audit([p],expected=fp)
            key=result['files'][0]['public_keys'][0]
            self.assertEqual(key['fingerprint'],fp)
            self.assertEqual(len(key['subkeys']),1)
            self.assertIn('e',key['subkeys'][0]['capabilities'].lower())
            self.assertTrue(key['subkeys'][0]['fingerprint'])
            self.assertTrue(result['summary']['expected_fingerprint_present'])

    def test_analyze_includes_audit(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'fixture.asc'
            p.write_text('-----BEGIN PGP MESSAGE-----\nComment: Audit fixture\n\n'+base64.b64encode(b'\xc3\x01\x04').decode()+'\n-----END PGP MESSAGE-----\n')
            cp=subprocess.run([sys.executable,str(ROOT/'main.py'),'analyze',str(p)],cwd=d,capture_output=True,text=True,timeout=30)
            self.assertEqual(cp.returncode,0,cp.stderr)
            self.assertIn('OPENPGP — FORMAT AND IDENTITY AUDIT',cp.stdout)
            reports=list((Path(d)/'reports').glob('*.json'))
            self.assertEqual(len(reports),1)
            self.assertEqual(json.loads(reports[0].read_text())['pgp_audit']['summary']['pgp_files'],1)

    def test_python310_syntax(self):
        for name in ['main.py','core/pgp_audit.py']:
            ast.parse((ROOT/name).read_text(),feature_version=(3,10))
