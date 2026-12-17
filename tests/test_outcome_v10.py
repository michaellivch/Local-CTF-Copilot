from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from core.outcome import outcome, annotate


class OutcomeTests(unittest.TestCase):
    def test_analysis_is_not_solution(self):
        self.assertEqual(outcome({'method':'pgp','status':'completed'})[0], 'ANALYSIS_ONLY')

    def test_candidates(self):
        self.assertEqual(outcome({'method':'rsa','status':'completed','summary':[{'category':'plaintext candidate'}]})[0], 'CANDIDATES')

    def test_verified_and_mismatch(self):
        r={'status':'completed','summary':[{'verification':'matches supplied value'}]}
        self.assertEqual(outcome(r)[0],'VERIFIED_RESULTS')
        r['summary'].append({'verification':'does not match supplied value'})
        self.assertEqual(outcome(r)[0],'CHECK_FAILED')

    def test_recursive_outcomes(self):
        r=annotate({'method':'all','status':'completed','reports':[{'method':'pgp','status':'completed'}]})
        self.assertEqual(r['outcome']['code'],'REVIEW_RESULTS')
        self.assertEqual(r['reports'][0]['outcome']['code'],'ANALYSIS_ONLY')

    def test_explicit_arguments_required(self):
        main=Path(__file__).resolve().parents[1]/'main.py'
        with tempfile.TemporaryDirectory() as d:
            p=subprocess.run([sys.executable,str(main),'solve',d,'--method','pgp','--key','key.asc'],capture_output=True,text=True,cwd=d)
            self.assertNotEqual(p.returncode,0)
            self.assertIn('Specify --method pgp',p.stderr)
