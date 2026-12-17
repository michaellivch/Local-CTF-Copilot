"""Local, read-only project inventory; preserve provenance and uncertainty."""
from collections import defaultdict
import re
from analyzers.crypto import inspect_crypto, number, ROLES
from core.extractor import extract_values
from core.analyzer import analyze_parameter
from analyzers.relations import inspect_relations


def inspect_project(files):
    fields = []
    logs = []
    for f in files:
        obj = f['content']
        if isinstance(obj, (dict, list)):
            for p in extract_values(obj):
                fields.append({**p, 'source': f['source'], 'leaf': p['name'].split('.')[-1]})
        elif isinstance(obj, str):
            for i, line in enumerate(obj.splitlines(), 1):
                # Explicit key/value lines only; never infer that a log belongs to a message.
                match = re.search(r'([\w][\w -]{1,60}):\s*([A-Za-z0-9+/=]+)\s*$', line)
                if not match:
                    continue
                label, value = match.groups()
                for item in analyze_parameter({'name':label,'value':value,'type':'str'})['interpretations']:
                    text = item['decoded_text']
                    if text and text.isascii() and text.isprintable():
                        logs.append({'source':f['source'],'line':i,'label':label.strip(),'encoding':item['encoding'],'text':text})
    # Use field names for classification only; do not silently merge values into a key.
    candidates = set()
    for f in files:
        obj=f['content']
        if isinstance(obj,(dict,list)):
            candidates.update(inspect_crypto(obj,extract_values(obj))['candidates'])
    keys={p['leaf'] for p in fields}
    if any(re.fullmatch(r'n\d*',k) for k in keys) and any(re.fullmatch(r'e\d*',k) for k in keys):
        candidates.add('rsa')
    if {'p','g','y','c1','c2'} <= keys:
        candidates.add('elgamal')
    if {'p','q','g','r','s'} <= keys:
        candidates.add('dsa')
    groups=defaultdict(list)
    for p in fields:
        v=number(p['value'])
        if v is not None and p['leaf'] in ('c1','c2','r','s','n','e','iv','nonce'):
            groups[(p['leaf'],v)].append({'source':p['source'],'name':p['name']})
    repeats=[{'field':k,'value':v,'locations':locs} for (k,v),locs in groups.items() if len(locs)>1]
    return {'candidates':sorted(candidates),'basis':'Field-name inventory across files; not proof of shared keys or algorithm.',
            'fields':[{k:p[k] for k in ('source','name','value','leaf')} for p in fields],
            'roles':[{'source':p['source'],'name':p['name'],'role':ROLES.get(scheme,{}).get(p['leaf'])} for scheme in sorted(candidates) for p in fields if ROLES.get(scheme,{}).get(p['leaf'])],
            'repeated_values':repeats,'decoded_log_entries':logs,
            **inspect_relations(fields, candidates),
            'notes':['Repeated values are observations, not proof of a vulnerability.',
                     'Only unique explicit key_id references are shown as links; no inferred key association is used. Check ownership and input guide.']}
