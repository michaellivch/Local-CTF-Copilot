"""CLI acceptance tests with real public artifacts and independent expected results."""
import contextlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from core.pgp_evidence import collect_evidence, preview_verified_document, references

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'tests' / 'fixtures' / 'pgp_practice'
FPR = '411A0B326BE97E47518E8D7C98552FCB434054ED'


@unittest.skipUnless(shutil.which('gpg'), 'GnuPG unavailable: acceptance tests not executed')
class PracticeAcceptanceTests(unittest.TestCase):
    def run_practice(self, name):
        with tempfile.TemporaryDirectory() as output:
            path = FIXTURES / name
            self.assertTrue(path.is_dir(), f'Missing acceptance fixture: {path}')
            cp = subprocess.run([sys.executable, str(ROOT/'main.py'), 'solve', str(path)], cwd=output,
                                capture_output=True, text=True, timeout=60)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            reports = list((Path(output)/'reports').glob('*.json'))
            self.assertEqual(len(reports), 1)
            text = reports[0].with_suffix('.txt').read_text(encoding='utf-8')
            result = json.loads(reports[0].read_text(encoding='utf-8'))
            self.assertIn('PGP — PUBLIC FORMAT AND DOCUMENT EVIDENCE', cp.stdout)
            self.assertIn('PGP — PUBLIC FORMAT AND DOCUMENT EVIDENCE', text)
            return cp.stdout, text, result['pgp_public_evidence']

    def assert_shown(self, answer, stdout, text):
        self.assertIn(answer, stdout)
        self.assertIn(answer, text)

    def test_01_metadata(self):
        stdout, text, result = self.run_practice('01_armor_metadata')
        self.assert_shown('Practice archive: BLUE-27',stdout,text)
        self.assert_shown('UNAUTHENTICATED',stdout,text)
        self.assertEqual(result['audit']['summary']['pgp_files'],1)

    def test_02_binary_signature(self):
        stdout, text, result = self.run_practice('02_binary_signature')
        self.assert_shown(FPR,stdout,text)
        doc, = result['documents']
        self.assertEqual(doc['status'],'VALID')
        self.assertEqual(doc['signer_fingerprints'],[FPR])
        self.assert_shown('Practice record: shipment 42 approved.',stdout,text)

    def test_03_mixed_signatures(self):
        stdout, text, result = self.run_practice('03_mixed_signatures')
        docs={Path(d['document']).name:d for d in result['documents']}
        self.assertEqual({name:d['status'] for name,d in docs.items()},
                         {'alpha.txt':'MISSING_DOCUMENT','beta.txt':'INVALID','zeta.txt':'VALID'})
        self.assert_shown('REC-42',stdout,text)
        self.assertNotIn('REC-81',text)
        self.assertNotIn('verified_text_preview',docs['beta.txt'])
        self.assertNotIn('verified_text_preview',docs['alpha.txt'])

    def test_04_identity_comparison(self):
        stdout, text, result = self.run_practice('04_identity_comparison')
        self.assert_shown('[DUPLICATE UID]',stdout,text)
        matches={Path(d['file']).name:d['matches_reference'] for d in result['reference_comparisons']}
        self.assertEqual(matches,{'candidate_a.asc':False,'candidate_b.asc':True})
        self.assert_shown('[REFERENCE MATCH]',stdout,text)
        self.assert_shown('TRUST NOT ESTABLISHED',stdout,text)

    def test_05_clear_signed(self):
        stdout, text, result = self.run_practice('05_clear_signed')
        docs={Path(d['document']).name:d for d in result['documents']}
        self.assertEqual({name:d['status'] for name,d in docs.items()},
                         {'notice_a.asc':'VALID','notice_b.asc':'INVALID'})
        self.assert_shown('NOTICE-12',stdout,text)
        self.assertNotIn('verified_text_preview',docs['notice_b.asc'])

    def test_fresh_signature_fixture_not_from_practice_pack(self):
        # Independent generated data and different filenames; no answer strings
        # are used by the application.
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as source, tempfile.TemporaryDirectory() as output:
            root = Path(source)
            base=['gpg','--no-options','--homedir',home,'--batch','--yes','--pinentry-mode','loopback','--passphrase','']
            def g(*args):
                return subprocess.run(base+list(args),capture_output=True,check=True,timeout=30).stdout
            g('--quick-generate-key','Fresh QA Fixture <qa@example.invalid>','ed25519','sign','1d')
            (root/'key with spaces.asc').write_bytes(g('--armor','--export'))
            text='Independent verification fixture: Q7-19\n'
            p=root/'new file.txt';p.write_text(text)
            g('--output',str(p)+'.sig','--detach-sign',str(p))
            q=root/'different document.txt'; q.write_text('Not the signed text\n')
            shutil.copyfile(str(p)+'.sig',str(q)+'.sig')
            cp=subprocess.run([sys.executable,str(ROOT/'main.py'),'solve',source],cwd=output,capture_output=True,text=True,timeout=60)
            self.assertEqual(cp.returncode,0,cp.stderr)
            r=json.loads(next((Path(output)/'reports').glob('*.json')).read_text())['pgp_public_evidence']
            rows={Path(d['document']).name:d for d in r['documents']}
            self.assertEqual(rows[p.name]['status'],'VALID')
            self.assertEqual(rows[p.name]['verified_text_preview'],text)
            self.assertEqual(rows[q.name]['status'],'INVALID')
            self.assertNotIn('verified_text_preview',rows[q.name])

    def test_verbose_keeps_public_evidence(self):
        with tempfile.TemporaryDirectory() as output:
            cp=subprocess.run([sys.executable,str(ROOT/'main.py'),'solve',str(FIXTURES/'01_armor_metadata'),'--verbose'],cwd=output,capture_output=True,text=True,timeout=60)
            self.assertEqual(cp.returncode,0,cp.stderr)
            self.assertIn('Practice archive: BLUE-27',cp.stdout)
            self.assertIn('tag=6 (public key)',cp.stdout)

    def test_06_streaming_packet(self):
        stdout, text, result = self.run_practice('06_packet_structure')
        item=next(f for f in result['audit']['files'] if f['file'].endswith('stream.pgp'))
        packet, = item['packets']
        self.assertEqual((packet['tag'],packet['length'],packet['partial'],packet['segments']),(11,520,True,2))
        self.assert_shown('tag=11 (literal data); body length=520; partial=yes; segments=2',stdout,text)


class EvidenceBoundaryTests(unittest.TestCase):
    def test_no_secret_preview(self):
        self.assertIsNone(preview_verified_document(b'-----BEGIN PGP PRIVATE KEY BLOCK-----\nsecret','detached signature'))
        self.assertIsNone(preview_verified_document(b'\x1b[31m','detached signature'))
        self.assertIsNone(preview_verified_document(b'x'*4097,'detached signature'))
        self.assertIsNone(preview_verified_document(b'\xff','detached signature'))

    def test_dash_escaped_cleartext(self):
        raw=b'-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n- - heading\nRecord: test\n-----BEGIN PGP SIGNATURE-----\nexample\n-----END PGP SIGNATURE-----\n'
        self.assertEqual(preview_verified_document(raw,'clear-signed message'),'- heading\nRecord: test')
        self.assertIsNone(preview_verified_document(raw+b'unsigned appended text','clear-signed message'))

    def test_changed_document_and_out_of_scope(self):
        import hashlib
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'signed.txt'; p.write_text('different bytes')
            row={'category':'document signature','value':{'document':str(p),'signature':str(p)+'.sig',
                'status':'VALID','type':'detached signature','signer_fingerprints':[],
                'verified_document_sha256':hashlib.sha256(b'original').hexdigest()}}
            result=collect_evidence({'inputs':[str(p)],'summary':[row]},[d])
            self.assertNotIn('verified_text_preview',result['documents'][0])
            self.assertIn('changed after',result['documents'][0]['preview_note'])
            result=collect_evidence({'inputs':[],'summary':[row]},[d])
            self.assertNotIn('verified_text_preview',result['documents'][0])

    def test_conflicting_reference_no_selection(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'reference.txt'
            p.write_text('Expected primary fingerprint: '+'A'*40+'\nExpected fingerprint: '+'B'*40+'\n')
            result=collect_evidence({'summary':[]},[d])
            self.assertTrue(result['reference_conflict'])
            self.assertEqual(result['reference_comparisons'],[])

    def test_unlabeled_and_short_fingerprints_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'note.txt';p.write_text('A'*40+'\nExpected fingerprint: ABCD\n')
            self.assertEqual(references([{'file':str(p),'size':p.stat().st_size,'type':'other'}]),[])

    def test_public_summary_preserves_encrypted_or_certification_review(self):
        from core.pgp_evidence import public_only
        r={'method':'pgp','pgp_public_evidence':{},'pgp_review':{'keys':{},'messages':[]}}
        self.assertTrue(public_only(r))
        for k in ('messages','edges','root_candidates','secret_files'):
            self.assertFalse(public_only({**r,'pgp_review':{**r['pgp_review'],k:['present']}}))
        self.assertFalse(public_only({**r,'pgp_public_evidence':{'error':'unavailable'}}))

    def test_missing_audit_path(self):
        with tempfile.TemporaryDirectory() as d:
            result=collect_evidence({},[Path(d)/'not-there'])
            self.assertIn('error',result)

class ExistingCandidateReportTests(unittest.TestCase):
    """Exercise the user's existing renderer without adding a solver step."""
    def setUp(self):
        from solvers import pgp_signatures
        if not hasattr(pgp_signatures, 'print_flag_assembly'):
            self.skipTest('Optional local candidate renderer is not installed')
        self.result = {'method':'pgp', 'status':'completed', 'summary':[],
            'pgp_review':{'keys':{},'secret_files':[], 'edges':[],
                          'root_candidates':[], 'paths':{}, 'messages':[]},
            'flag_assembly':{'candidate':'ctf{public_record}', 'parts':[],
                             'excluded':[], 'conflicting_parts':[]}}

    def test_existing_candidate_compact_and_verbose(self):
        from core.solver_report import print_solver_report
        for verbose in (False, True):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                print_solver_report(self.result, verbose)
            self.assertEqual(out.getvalue().count('[FLAG CANDIDATE] ctf{public_record}'), 1)

    def test_existing_candidate_overview(self):
        from core.cli_guide import result_overview
        self.assertEqual(result_overview(self.result)['reported_flag_candidates'], ['ctf{public_record}'])
        self.result['flag_assembly']['conflicting_parts'] = [1]
        self.assertEqual(result_overview(self.result)['reported_flag_candidates'], [])

    def test_existing_candidate_conflict_not_rendered(self):
        from core.solver_report import print_solver_report
        self.result['flag_assembly']['candidate'] = None
        self.result['flag_assembly']['conflicting_parts'] = [1]
        for verbose in (False, True):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                print_solver_report(self.result, verbose)
            self.assertNotIn('[FLAG CANDIDATE]', out.getvalue())


if __name__ == '__main__':
    unittest.main()
