import contextlib
import io
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from core.dispatch import run
from core.outcome import outcome
from core.solver_report import print_solver_report
from solvers.pgp_signatures import classify_status


@unittest.skipUnless(shutil.which('gpg'), 'GnuPG unavailable')
class SignatureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.home = tempfile.TemporaryDirectory()
        cls.fixtures = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.home.cleanup)
        cls.addClassCleanup(cls.fixtures.cleanup)
        cls.p = Path(cls.fixtures.name)
        base = ['gpg','--no-options','--homedir',cls.home.name,'--batch','--yes','--pinentry-mode','loopback','--passphrase','']
        def g(*args): return subprocess.run(base+list(args),capture_output=True,check=True,timeout=30).stdout
        g('--quick-generate-key','Test Signer <signer@example.invalid>','ed25519','sign','1d')
        (cls.p/'signer.asc').write_bytes(g('--armor','--export'))
        (cls.p/'document.txt').write_bytes(b'Independent signed fixture\n')
        g('--armor','--output',str(cls.p/'document.txt.sig'),'--detach-sign',str(cls.p/'document.txt'))
        g('--output',str(cls.p/'document.txt.binary.sig'),'--detach-sign',str(cls.p/'document.txt'))
        g('--armor','--output',str(cls.p/'clear.asc'),'--clearsign',str(cls.p/'document.txt'))

    def setUp(self):
        d=tempfile.TemporaryDirectory(); self.addCleanup(d.cleanup); self.dir=Path(d.name)

    def copy(self, *names):
        for name in names: shutil.copyfile(self.p/name,self.dir/name)

    def checked(self, method='auto'):
        result=run([str(self.dir)],method)
        self.assertEqual(result['method'],'pgp')
        rows=[r['value'] for r in result['summary'] if r['category']=='document signature']
        return result, rows

    def test_valid(self):
        self.copy('signer.asc','document.txt','document.txt.sig')
        result, rows=self.checked()
        self.assertEqual([x['status'] for x in rows],['VALID'])
        self.assertTrue(rows[0]['signer_fingerprints'])
        self.assertEqual(outcome(result)[0],'VERIFIED_RESULTS')
        output=io.StringIO()
        with contextlib.redirect_stdout(output): print_solver_report(result)
        self.assertIn('[VALID]',output.getvalue())
        self.assertNotIn('No unique root.asc',output.getvalue())

    def test_tampered(self):
        self.copy('signer.asc','document.txt','document.txt.sig')
        (self.dir/'document.txt').write_bytes(b'Changed\n')
        result, rows=self.checked()
        self.assertEqual(rows[0]['status'],'INVALID')
        self.assertEqual(outcome(result)[0],'CHECK_FAILED')

    def test_missing_document(self):
        self.copy('signer.asc','document.txt.sig')
        result,rows=self.checked()
        self.assertEqual(rows[0]['status'],'MISSING_DOCUMENT')
        self.assertEqual(outcome(result)[0],'PARTIAL')

    def test_missing_public_key(self):
        self.copy('document.txt','document.txt.sig')
        result,rows=self.checked()
        self.assertEqual(rows[0]['status'],'MISSING_PUBLIC_KEY')

    def test_binary(self):
        self.copy('signer.asc','document.txt')
        shutil.copyfile(self.p/'document.txt.binary.sig',self.dir/'document.txt.sig')
        _,rows=self.checked()
        self.assertEqual(rows[0]['status'],'VALID')

    def test_clear_signed(self):
        self.copy('signer.asc','clear.asc')
        _,rows=self.checked()
        self.assertEqual(rows[0]['type'],'clear-signed message')
        self.assertEqual(rows[0]['status'],'VALID')

    def test_multiple_documents(self):
        self.copy('signer.asc','document.txt','document.txt.sig')
        sub=self.dir/'nested';sub.mkdir()
        shutil.copyfile(self.p/'document.txt.sig',sub/'document.txt.sig')
        (sub/'document.txt').write_bytes(b'Wrong bytes\n')
        result,rows=self.checked()
        self.assertEqual({x['status'] for x in rows},{'VALID','INVALID'})
        self.assertEqual(outcome(result)[0],'CHECK_FAILED')

    def test_expired_and_mixed_status(self):
        self.assertEqual(classify_status(0,'[GNUPG:] VALIDSIG FPR\n[GNUPG:] EXPKEYSIG KEY\n')[0],'EXPIRED')
        self.assertEqual(classify_status(1,'[GNUPG:] VALIDSIG FPR\n[GNUPG:] BADSIG KEY\n')[0],'INVALID')

    def test_explicit_input_scope(self):
        self.copy('signer.asc','document.txt','document.txt.sig')
        result=run([str(self.dir/'signer.asc'),str(self.dir/'document.txt.sig')],'pgp')
        rows=[r['value'] for r in result['summary'] if r['category']=='document signature']
        self.assertEqual(rows[0]['status'],'MISSING_DOCUMENT')

    def test_cli_all(self):
        self.copy('signer.asc','document.txt','document.txt.sig')
        with tempfile.TemporaryDirectory() as output:
            main=Path(__file__).resolve().parents[1]/'main.py'
            cp=subprocess.run([sys.executable,str(main),'solve',str(self.dir),'--method','all'],cwd=output,capture_output=True,text=True,timeout=60)
            self.assertEqual(cp.returncode,0,cp.stderr)
            self.assertIn('[VALID]',cp.stdout)
            self.assertIn('Outcome: VERIFIED_RESULTS',cp.stdout)
            reports=list((Path(output)/'reports').glob('*.txt'))
            self.assertEqual(len(reports),1)
            self.assertIn('[VALID]',reports[0].read_text())
