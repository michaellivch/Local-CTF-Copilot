import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from contextlib import redirect_stdout
from io import StringIO
from core.inventory import inventory, render_inventory
from analyzers.project import inspect_project
from core.engine import run, ROOT
from core.solver_report import summarize, print_solver_report

class InventoryV07Tests(unittest.TestCase):
    def test_exact_and_raw(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            (p/'data.json').write_text('{"nested":{"nonce":"000102","n":12345}}')
            (p/'app.log').write_text('[DEBUG] Payload: T0s=\n')
            (p/'data.csv').write_text('name,value\na,001\n')
            (p/'bad.json').write_text('{bad')
            (p/'capture.pcap').write_bytes(b'\xd4\xc3\xb2\xa1\x00')
            with zipfile.ZipFile(p/'test.zip','w') as z: z.writestr('../outside','never extract')
            data=inventory([p]); out=render_inventory(data)
            self.assertIn("'000102'",out)
            self.assertIn("'001'",out)
            self.assertIn('OK',out)
            self.assertIn('JSON parse failed',out)
            self.assertIn('PCAP/PCAPNG magic',out)
            self.assertIn('not extracted',out)
            self.assertFalse((p.parent/'outside').exists())
    def test_duplicate_names(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            (p/'a.txt').write_text('nonce: 00\nnonce: 01')
            out=render_inventory(inventory([p]))
            self.assertIn("v_nonce_1 = '00'",out)
            self.assertIn("v_nonce_2 = '01'",out)
    def test_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); (p/'a.txt').write_text('hello'); (p/'b.txt').symlink_to(p/'a.txt')
            self.assertEqual(len(inventory([p])['files']),1)
    def test_public_relations(self):
        data=inspect_project([{'source':'k','content':{'keys':[{'id':'A','n':33,'e':7},{'id':'B','n':39,'e':7}]}},{'source':'m','content':{'messages':[{'id':'M','key_id':'A','c':5}]}}])
        self.assertIn('gcd = 3',data['findings'][0]['text'])
        self.assertEqual(data['associations'][0]['message'],'M')
    def test_ambiguous_link(self):
        data=inspect_project([{'source':'k','content':{'keys':[{'id':'A','n':33,'e':7},{'id':'A','n':39,'e':7}]}},{'source':'m','content':{'messages':[{'id':'M','key_id':'A','c':5}]}}])
        self.assertFalse(data['associations'])
    def test_rsa_regression(self):
        result=run([ROOT/'challenges/v07/rsa_fixture']); result['summary']=summarize(result)
        stream=StringIO()
        with redirect_stdout(stream): print_solver_report(result)
        out=stream.getvalue()
        self.assertEqual(out.count('[PLAINTEXT CANDIDATE]'),2)
        self.assertIn("'FLAG' (integer: 1179402567)",out)
        self.assertIn('MSG-001',out)
        self.assertIn('gcd = 1000003',out)
        self.assertIn('Method:',out)
        self.assertIn('not independently verified',out)
    def test_topics_wifi(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'data.json';p.write_text('{"ssid":"test","anonce":"00","snonce":"01"}')
            self.assertIn('wifi',[t['topic'] for t in inventory([p])['topics']])
