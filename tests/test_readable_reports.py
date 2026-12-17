import unittest
import tempfile
from pathlib import Path
from contextlib import redirect_stdout
from io import StringIO
from core.solver_report import summarize, print_solver_report, source_label
from core.reporter import save_text_report, print_report

class ReadableReportsTests(unittest.TestCase):
    def fixture(self):
        result = {'method':'elgamal','status':'completed','results':[
            {'kind':'plaintext_ratio','value':42,'source':'a'},
            {'kind':'private_exponent','value':123,'source':'a'},
            {'kind':'plaintext','value':17236,'source':'a'},
            {'kind':'private_exponent','value':123,'source':'b'}], 'stdout':'RAW OUTPUT'}
        result['summary']=summarize(result)
        return result
    def render(self, result, **kwargs):
        buf=StringIO()
        with redirect_stdout(buf): print_solver_report(result, **kwargs)
        return buf.getvalue()
    def test_priority_and_grouping(self):
        output=self.render(self.fixture())
        self.assertIn("'CT' (integer: 17236)",output)
        self.assertEqual(output.count('[PRIVATE EXPONENT]'),1)
        self.assertNotIn('[PLAINTEXT RATIO]',output)
        self.assertIn('hidden: 1',output)
        self.assertIn('not independently verified',output)
    def test_verbose_debug(self):
        result=self.fixture()
        self.assertIn('[PLAINTEXT RATIO]',self.render(result,verbose=True))
        self.assertNotIn('RAW OUTPUT',self.render(result,verbose=True))
        self.assertIn('RAW OUTPUT',self.render(result,debug=True))
    def test_no_plaintext_retains_other_results(self):
        result=self.fixture(); result['summary']=[result['summary'][0]]
        self.assertIn('[PLAINTEXT RATIO]',self.render(result))
    def test_id_requires_unique_source(self):
        fields=[{'source':'/a/m.json','name':'messages[0].id','value':'MSG-001'}]
        self.assertIn('MSG-001',source_label('m.json:messages:0',{'fields':fields}))
        fields.append({'source':'/b/m.json','name':'messages[0].id','value':'other'})
        self.assertEqual(source_label('m.json:messages:0',{'fields':fields}),'m.json:messages:0')
    def test_text_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=save_text_report(Path(tmp)/'report.json',print_solver_report,self.fixture())
            self.assertEqual(path.suffix,'.txt')
            self.assertIn('Status: completed',path.read_text())
    def test_analyzer_compact(self):
        report={'files':[{'source':'a','parameters':[]},{'source':'b','parameters':[]}], 'project_analysis':{'candidates':['elgamal'],'basis':'heuristic','roles':[{'name':'parameters.p','role':'Prime modulus','source':'a'}], 'repeated_values':[],'decoded_log_entries':[],'notes':[]}}
        buf=StringIO()
        with redirect_stdout(buf): print_report(report)
        self.assertIn('p: Prime modulus',buf.getvalue())
        self.assertNotIn('[FILE]',buf.getvalue())
