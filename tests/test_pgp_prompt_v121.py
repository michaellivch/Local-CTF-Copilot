from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from core.pgp_prompt import offer_decryption


class PromptTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.msg = Path(self.temp.name, 'message.asc')
        self.key = Path(self.temp.name, 'key.asc')
        self.msg.touch(); self.key.touch()
        self.result = {'method':'pgp','status':'completed',
                       'inputs':[str(self.msg), str(self.key)],
                       'pgp_review':{'messages':[{'file':str(self.msg),
                           'matches':[{'file':str(self.key),'key_id':'ABC'}]}]}}

    def run_prompt(self, answer, tty=True):
        with patch('core.pgp_prompt.sys.stdin.isatty',return_value=tty), \
             patch('core.pgp_prompt.sys.stdout.isatty',return_value=tty), \
             patch('builtins.input',return_value=answer) as prompt, \
             patch('solvers.pgp_review.decrypt_local',return_value=b'fixture') as decrypt:
            data = offer_decryption(self.result)
            return data, prompt.call_count, decrypt.call_count

    def test_confirm(self):
        self.assertEqual(self.run_prompt('yes'),(b'fixture',1,1))
        self.assertEqual(self.result['explicit_decryption']['byte_count'],7)
        self.assertNotIn(b'fixture', self.result['explicit_decryption'].values())

    def test_decline(self):
        self.assertEqual(self.run_prompt(''),(None,1,0))
        self.assertNotIn('explicit_decryption',self.result)

    def test_noninteractive(self):
        self.assertEqual(self.run_prompt('yes',False),(None,0,0))

    def test_ambiguous(self):
        self.result['pgp_review']['messages'][0]['matches'] *= 2
        self.assertEqual(self.run_prompt('yes'),(None,0,0))

    def test_out_of_scope(self):
        self.result['inputs'] = [str(self.msg)]
        self.assertEqual(self.run_prompt('yes'),(None,0,0))

    def test_non_pgp(self):
        self.result['method']='all'
        self.assertEqual(self.run_prompt('yes'),(None,0,0))

    def test_failure_retains_evidence(self):
        with patch('core.pgp_prompt.sys.stdin.isatty',return_value=True), \
             patch('core.pgp_prompt.sys.stdout.isatty',return_value=True), \
             patch('builtins.input',return_value='yes'), \
             patch('solvers.pgp_review.decrypt_local',side_effect=ValueError('fixture failure')):
            self.assertIsNone(offer_decryption(self.result))
        self.assertNotIn('explicit_decryption', self.result)
        self.assertIn('fixture failure', self.result['diagnostics'][0])
