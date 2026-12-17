import contextlib
import io
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from core.dispatch import run
from core.solver_report import print_solver_report
from solvers.advanced import row
from solvers.pgp_review import recipient_ids, review, decrypt_local


class PGPReviewTests(unittest.TestCase):
    def test_recipient_parser(self):
        self.assertEqual(recipient_ids(':pubkey enc packet: version 3, algo 1, keyid abcd1234abcd1234\n'), ['ABCD1234ABCD1234'])

    def test_graph_disconnected_and_ambiguous(self):
        a,b,c,d=[x*40 for x in 'ABCD']
        rows=[row('OpenPGP key',{'fingerprint':fp,'type':'pub','key_id':fp[-16:]},name,'fixture') for fp,name in [(a,'root.asc'),(b,'peer.asc'),(c,'other.asc'),(d,'else.asc')]]
        rows += [row('checked certification',{'signer':x,'target':y},'keyring','fixture') for x,y in [(a,b),(c,d),(d,c)]]
        result=review(rows)
        self.assertEqual(result['paths'],{a:[a],b:[a,b]})
        rows.append(row('OpenPGP key',{'fingerprint':c,'type':'pub','key_id':c[-16:]},'other/root.asc','fixture'))
        self.assertEqual(review(rows)['paths'],{})

    @unittest.skipUnless(shutil.which('gpg'),'GnuPG unavailable')
    def test_actual_message(self):
        with tempfile.TemporaryDirectory() as h, tempfile.TemporaryDirectory() as d:
            base=['gpg','--no-options','--homedir',h,'--batch','--yes','--pinentry-mode','loopback','--passphrase','']
            def g(*args): return subprocess.run(base+list(args),capture_output=True,check=True,timeout=30).stdout
            for name in ('Root','Peer','Other'):
                g('--quick-generate-key',name+' <'+name.lower()+'@example.invalid>','ed25519','cert','1d')
            identities={}; fpr=None
            for line in g('--with-colons','--list-keys').decode().splitlines():
                f=line.split(':')
                if f[0]=='pub': fpr=None
                elif f[0]=='fpr' and fpr is None: fpr=f[9]
                elif f[0]=='uid': identities[f[9].split()[0]]=fpr
            root,peer,other=[identities[x] for x in ('Root','Peer','Other')]
            g('--quick-add-key',peer,'cv25519','encr','1d')
            g('--local-user',root,'--quick-sign-key',peer)
            p=Path(d)
            for name,fp in [('root',root),('peer',peer),('other',other)]:
                (p/(name+'.asc')).write_bytes(g('--armor','--export',fp))
            for name,fp in [('vault-good',peer),('vault-other',other)]:
                (p/(name+'.asc')).write_bytes(g('--armor','--export-secret-keys',fp))
            (p/'plain.txt').write_bytes(b'CTF fixture\n')
            g('--trust-model','always','--armor','--recipient',peer,'--output',str(p/'message.asc'),'--encrypt',str(p/'plain.txt'))
            result=run([d],'pgp'); review_data=result['pgp_review']
            self.assertEqual(len(review_data['keys']),3)
            self.assertEqual(review_data['paths'][peer],[root,peer])
            matches=review_data['messages'][0]['matches']
            self.assertEqual(len(matches),1)
            self.assertEqual(Path(matches[0]['file']).name,'vault-good.asc')
            self.assertEqual(decrypt_local(p/'message.asc',p/'vault-good.asc'),b'CTF fixture\n')
            with self.assertRaisesRegex(ValueError,'No explicit recipient'):
                decrypt_local(p/'message.asc',p/'vault-other.asc')
            out=io.StringIO()
            with contextlib.redirect_stdout(out): print_solver_report(result)
            self.assertIn('[MATCHING SECRET KEY]',out.getvalue())
            self.assertNotIn('[OPENPGP KEY]',out.getvalue())
            with contextlib.redirect_stdout(io.StringIO()) as full: print_solver_report(result,True)
            self.assertIn('[OPENPGP KEY]',full.getvalue())

            main=Path(__file__).resolve().parents[1]/'main.py'
            with tempfile.TemporaryDirectory() as output:
                cp=subprocess.run([sys.executable,str(main),'solve',d,'--method','pgp',
                    '--decrypt-message',str(p/'message.asc'),'--key',str(p/'vault-good.asc')],
                    capture_output=True,text=True,cwd=output,timeout=60)
                self.assertEqual(cp.returncode,0,cp.stderr)
                self.assertIn('Outcome: DECRYPTED',cp.stdout)
                self.assertIn('CTF fixture',cp.stdout)
                for report in (Path(output)/'reports').iterdir():
                    self.assertNotIn('CTF fixture',report.read_text())
