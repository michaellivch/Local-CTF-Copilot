from pathlib import Path
import contextlib
import io
import shutil
import subprocess
import tempfile
import unittest

from core.dispatch import run
from core.outcome import outcome
from core.solver_report import print_solver_report


@unittest.skipUnless(shutil.which('gpg'), 'GnuPG unavailable')
class FlagPartTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.home = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.home.cleanup)
        cls.base = ['gpg', '--no-options', '--homedir', cls.home.name, '--batch', '--yes',
                    '--pinentry-mode', 'loopback', '--passphrase', '']
        cls.gpg('--quick-generate-key', 'Test <test@example.invalid>', 'ed25519', 'sign', '1d')

    @classmethod
    def gpg(cls, *args):
        return subprocess.run(cls.base + list(args), capture_output=True, check=True, timeout=30).stdout

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = Path(folder.name)
        (self.dir / 'signer.asc').write_bytes(self.gpg('--armor', '--export'))

    def signed(self, name, content):
        path = self.dir / name
        path.write_bytes(content)
        self.gpg('--armor', '--output', str(path) + '.sig', '--detach-sign', str(path))
        return path

    def report(self, result, verbose=False):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            print_solver_report(result, verbose)
        return buffer.getvalue()

    def test_tampered_part_is_excluded_and_order_is_numeric(self):
        # File names are deliberately in the opposite order of the part numbers.
        self.signed('a.txt', b'FLAG_PART2=world}\r\n')
        self.signed('b.txt', b'FLAG_PART1=ctf{hello_\n')
        bad = self.signed('c.txt', b'FLAG_PART3=original\n')
        bad.write_bytes(b'FLAG_PART3=tampered\n')
        result = run([str(self.dir)], 'pgp')
        data = result['flag_assembly']
        self.assertEqual(data['candidate'], 'ctf{hello_world}')
        self.assertEqual([(x['part'], x['status']) for x in data['excluded']], [(3, 'INVALID')])
        self.assertEqual(outcome(result)[0], 'CANDIDATES')
        for verbose in (False, True):
            self.assertIn('[FLAG CANDIDATE] ctf{hello_world}', self.report(result, verbose))

    def test_conflicting_values_give_no_candidate(self):
        self.signed('a.txt', b'FLAG_PART1=one\n')
        self.signed('b.txt', b'FLAG_PART1=two\n')
        result = run([str(self.dir)], 'pgp')
        self.assertIsNone(result['flag_assembly']['candidate'])
        self.assertEqual(result['flag_assembly']['conflicting_parts'], [1])
        self.assertNotIn('[FLAG CANDIDATE]', self.report(result))

    def test_unsigned_file_is_ignored(self):
        self.signed('a.txt', b'FLAG_PART1=signed\n')
        (self.dir / 'unsigned.txt').write_bytes(b'FLAG_PART2=unsigned\n')
        result = run([str(self.dir)], 'pgp')
        self.assertEqual(result['flag_assembly']['candidate'], 'signed')


if __name__ == '__main__':
    unittest.main()
