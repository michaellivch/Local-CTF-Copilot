import json
import tempfile
import unittest
from pathlib import Path
from core.solver_inputs import load_inputs
from core.engine import run, ROOT
from core.solver_report import summarize


class SolverInputTests(unittest.TestCase):
    def test_folder_and_duplicates(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder/'nested').mkdir()
            path = folder/'nested'/'data.json'
            path.write_text('{"message":"hello"}')
            (folder/'audit.log').write_text('INFO')
            (folder/'skip.bin').write_bytes(b'ignored')
            files, inventory, ignored = load_inputs([folder,path])
            self.assertEqual(files,[path.resolve()])
            self.assertEqual(len(inventory),2)
            self.assertEqual(ignored,[str((folder/'audit.log').resolve())])

    def test_json_error_has_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'broken.json'
            p.write_text('{')
            with self.assertRaisesRegex(ValueError, 'broken.json: invalid JSON at line 1'):
                load_inputs([p])

    def test_empty_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError,'No supported'):
                load_inputs([tmp])

    def test_folder_symmetric(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)
            (folder/'data.json').write_text((ROOT/'challenges/v02/symmetric.json').read_text())
            (folder/'audit.log').write_text('Audit note')
            result=run([folder])
            self.assertEqual(result['status'],'completed')
            self.assertEqual(result['results']['plaintext_text'],'Hello')

    def test_split_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)
            (folder/'key.json').write_text(json.dumps({'parameters':{'p':23,'g':5,'y':8}}))
            (folder/'messages.json').write_text(json.dumps({'messages':[{'c1':4,'c2':9}]}))
            files, inventory, _=load_inputs([folder])
            from analyzers.project import inspect_project
            result=inspect_project(inventory)
            self.assertIn('elgamal',result['candidates'])
            self.assertEqual(len(files),2)
            self.assertEqual(len(result['roles']),5)

    def test_summary_types(self):
        result={'method':'rsa','results':{'flag_candidates':[
            {'kind':'numeric answer','value':'23','methods':['Private exponent']},
            {'kind':'numeric plaintext candidate','value':'88','methods':['RSA decryption']}]}}
        rows=summarize(result)
        self.assertEqual([r['category'] for r in rows],['numeric result','plaintext candidate'])
        self.assertTrue(all(r['verification']=='not independently verified' for r in rows))
