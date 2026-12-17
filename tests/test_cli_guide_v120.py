import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from core.cli_guide import METHOD_GUIDES, explain_topic, print_inputs, result_overview, print_overview
from core.dispatch import METHODS

MAIN=Path(__file__).resolve().parents[1]/'main.py'

class GuideTests(unittest.TestCase):
    def cli(self, cwd, *args):
        return subprocess.run([sys.executable,str(MAIN),*args],cwd=cwd,capture_output=True,text=True,timeout=20)

    def test_method_coverage(self):
        self.assertEqual(set(METHOD_GUIDES),set(METHODS)|{'auto'})
        for name in METHOD_GUIDES:
            out=io.StringIO()
            with contextlib.redirect_stdout(out): print_inputs(name)
            self.assertIn('INPUT:',out.getvalue())
            self.assertIn('OPTIONS / LIMITS:',out.getvalue())

    def test_topic_aliases(self):
        self.assertEqual(explain_topic('pgp')['topic'],'email / PGP')
        self.assertEqual(explain_topic('AES')['topic'],'symmetric')
        with self.assertRaises(ValueError): explain_topic('not-a-topic')

    def test_overview_only_existing_labels(self):
        r={'summary':[{'category':'pattern match','value':'cns{example}'},
                      {'category':'pattern match','value':'cns{example}'},
                      {'category':'plaintext candidate','value':'cns{unconfirmed}'},
                      {'category':'numeric result','value':42}],
           'raw':'cns{not_a_result}'}
        data=result_overview(r)
        self.assertEqual(data['reported_flag_candidates'],['cns{example}'])
        self.assertIsNone(data['confirmed_flags'])
        self.assertEqual(data['plaintext_rows'],1)

    def test_mixed_signature_status(self):
        r={'method':'pgp','summary':[{'category':'document signature','value':{'status':s}} for s in ('VALID','INVALID','MISSING_KEY')]}
        d=result_overview(r)
        self.assertEqual(d['signature_checks'],{'VALID':1,'INVALID':1})
        self.assertEqual(d['other_signature_checks'],1)
        out=io.StringIO()
        with contextlib.redirect_stdout(out): print_overview(r)
        self.assertIn('invalid signature can be a valid audit finding',out.getvalue())

    def test_empty_and_missing(self):
        out=io.StringIO()
        with contextlib.redirect_stdout(out): print_overview({'method':'hash','status':'needs_input'})
        self.assertIn('FLAGS FOUND (module-reported candidates): 0',out.getvalue())
        self.assertIn('message or message_hex',out.getvalue())

    def test_all_cli_help(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ('analyze','solve','explain','inspect','inputs','check','topics','list-solvers','pgp-decrypt'):
                p=self.cli(d,name,'--help')
                self.assertEqual(p.returncode,0,p.stderr)
                self.assertIn('usage:',p.stdout)

    def test_explain_no_solver(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d,'notes.txt').write_text('OpenPGP signature verification',encoding='utf-8')
            p=self.cli(d,'explain','notes.txt')
            self.assertEqual(p.returncode,0,p.stderr)
            self.assertIn('email / PGP',p.stdout)
            self.assertIn('COURSE:',p.stdout)
            self.assertNotIn('MODE: SOLVE',p.stdout)
            report=next(Path(d,'reports').glob('*.json'))
            self.assertEqual(json.loads(report.read_text())['mode'],'explain')
            self.assertIn('WHAT TO UNDERSTAND:',report.with_suffix('.txt').read_text())

    def test_missing_topic_and_path(self):
        with tempfile.TemporaryDirectory() as d:
            for args in (('explain',),('explain','--topic','bad'),('explain','missing.txt')):
                p=self.cli(d,*args)
                self.assertNotEqual(p.returncode,0)
                self.assertNotIn('Traceback',p.stderr)

    def test_hash_cli_and_report(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d,'sample.json').write_text(json.dumps({'algorithm':'sha256','message':'hello'}))
            p=self.cli(d,'solve','sample.json','--method','hash')
            self.assertEqual(p.returncode,0,p.stderr)
            self.assertIn('FLAGS FOUND',p.stdout)
            self.assertIn('INPUT / OPTION HELP: python main.py inputs hash',p.stdout)
            report=next(Path(d,'reports').glob('*.txt'))
            self.assertIn('RESULT OVERVIEW',report.read_text())
            p=self.cli(d,'analyze','sample.json')
            self.assertEqual(p.returncode,0,p.stderr)
            self.assertIn('MODE: ANALYZE',p.stdout)
            self.assertNotIn('FLAGS FOUND',p.stdout)

if __name__=='__main__': unittest.main()
