import contextlib, io, json, tempfile, unittest
from pathlib import Path
from core.dispatch import run
from solvers.pgp_review import print_review


class HintTests(unittest.TestCase):
    def test_all_separates_mixed_files(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, 's.json').write_text(json.dumps({'scheme': 'symmetric', 'ciphertext_hex': '0303', 'keystream_hex': '4b4a'}))
            Path(d, 'r.json').write_text(json.dumps({'scheme': 'rsa', 'n': 3233, 'e': 17, 'c': 2790}))
            result = run([d], 'all')
        self.assertEqual({r['method']: r['status'] for r in result['reports']},
                         {'rsa': 'completed', 'symmetric': 'completed'})
        self.assertTrue(all(r['summary'] for r in result['reports']))

    def test_decrypt_command_is_quoted(self):
        review = {'keys': {}, 'secret_files': ['my key.asc'], 'edges': [], 'root_candidates': [], 'paths': {},
                  'messages': [{'file': 'msg.asc', 'recipient_ids': ['AA'],
                                'matches': [{'file': 'my key.asc', 'fingerprint': 'F', 'path': []}]}]}
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            print_review({'pgp_review': review, 'method': 'pgp', 'status': 'completed', 'summary': []})
        self.assertIn("pgp-decrypt msg.asc --key 'my key.asc'", out.getvalue())
