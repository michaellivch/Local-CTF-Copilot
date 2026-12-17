import unittest
from analyzers.project import inspect_project
from core.collector import collect_file
from pathlib import Path
import tempfile

class ProjectTests(unittest.TestCase):
    def test_inventory(self):
        result=inspect_project([
            {'source':'key.json','content':{'parameters':{'p':23,'g':5,'y':8}}},
            {'source':'messages.json','content':{'messages':[{'c1':4,'c2':9},{'c1':4,'c2':10}]}},
            {'source':'app.log','content':'[DEBUG] Payload: SGVsbG8='}])
        self.assertIn('elgamal',result['candidates'])
        self.assertEqual(len(result['repeated_values'][0]['locations']),2)
        self.assertEqual(result['decoded_log_entries'][0]['text'],'Hello')
    def test_numbered(self):
        result=inspect_project([{'source':'key.json','content':{'n2':33,'e2':3}}])
        self.assertEqual(result['candidates'],['rsa'])
    def test_empty_json(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'empty.json';p.write_text('')
            with self.assertRaisesRegex(ValueError,'empty JSON'):collect_file(p)
