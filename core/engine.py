"""Explicit or conservative automatic dispatch for local JSON/TXT inputs."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import os
import signal
from solvers import symmetric
from core.solver_inputs import load_inputs
from analyzers.project import inspect_project

ROOT = Path(__file__).resolve().parents[1]
LEGACY = {'rsa': ('rsa_autosolver.py', '--save'),
          'elgamal': ('elgamal_autosolver.py', '--json-out'),
          'dsa': ('digital_signatures_autosolver.py', '--save')}
METHODS = (*LEGACY, 'symmetric')


def detect(obj):
    if not isinstance(obj, dict):
        return []
    keys = set(obj)
    scheme = str(obj.get('scheme', obj.get('algorithm', ''))).lower()
    if scheme in METHODS:
        return [scheme]
    if scheme in ('digital_signatures', 'digital-signatures'):
        return ['dsa']
    pub = obj.get('public_key')
    if isinstance(pub, dict):
        keys.update(pub)
    matches = []
    if {'n', 'e'} <= keys or ('e' in keys and 'recipients' in keys):
        matches.append('rsa')
    if ({'p','g','y'} <= keys and {'ciphertexts','ciphertext','c1'} & keys) or {'q','alpha','YA','ciphertext'} <= keys:
        matches.append('elgamal')
    if {'p','q','g'} <= keys and ({'r','s'} <= keys or 'signatures' in keys):
        matches.append('dsa')
    if 'ciphertext_hex' in keys and ('keystream_hex' in keys or 'block_size' in keys) and not matches:
        matches.append('symmetric')
    return matches


def run(paths, method='auto', profile='fast', timeout=30):
    files, inventory, ignored = load_inputs(paths)
    objects = [f['content'] for f in inventory if f['file_type'] == '.json']
    project = inspect_project(inventory)
    candidates = sorted(set(project['candidates']) | {m for obj in objects for m in detect(obj)})
    report = {'inputs':[f['source'] for f in inventory], 'solver_inputs':[str(p) for p in files],
              'profile':profile, 'candidates':candidates, 'analysis_only_inputs':ignored,
              'project_analysis':project}
    if method == 'auto':
        if len(candidates) != 1:
            return {**report,'status':'needs_method','note':'Choose --method explicitly; classification is heuristic.'}
        method = candidates[0]
    report['method'] = method
    if not files:
        return {**report,'status':'invalid_input','error':'No JSON or TXT solver input; logs are analysis only.'}
    if method == 'symmetric':
        if len(files)!=1 or len(objects)!=1:
            return {**report,'status':'invalid_input','error':'Symmetric mode needs one JSON object; select the relevant file explicitly.'}
        try:
            report.update(status='completed', results=symmetric.solve(objects[0]))
        except (KeyError, TypeError, ValueError) as exc:
            report.update(status='invalid_input', error=str(exc))
        return report
    script, output_option = LEGACY[method]
    with tempfile.TemporaryDirectory() as tmp:
        output = Path(tmp)/'result.json'
        cmd = [sys.executable, str(ROOT/'solvers'/'legacy'/script), '--profile',profile,output_option,str(output), *map(str,files)]
        # Separate process group on Unix so timed-out helper processes stop as well.
        proc = subprocess.Popen(cmd, cwd=tmp, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, errors='replace', start_new_session=(os.name=='posix'))
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            if os.name=='posix':
                try: os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError: pass
            else: proc.kill()
            stdout, stderr = proc.communicate()
            return {**report,'status':'timeout','stdout':stdout,'stderr':stderr,'note':'Search budget exhausted; no conclusion about solvability.'}
        report.update(status='completed' if proc.returncode==0 else 'solver_exit', exit_code=proc.returncode,stdout=stdout,stderr=stderr)
        if output.exists():
            report['results']=json.loads(output.read_text(encoding='utf-8'))
        report['note']='Solver candidates require independent verification; completed does not mean solved. Files are passed separately without inferred key or message associations.'
    return report
