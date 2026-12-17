"""Explain public-data consistency observations, without assuming record ownership."""
from collections import defaultdict
from itertools import combinations
from math import gcd
import re
from analyzers.crypto import number


def inspect_relations(fields, candidates):
    groups=defaultdict(list)
    for f in fields:
        prefix,_,leaf=f['name'].rpartition('.')
        groups[(f['source'],prefix)].append((leaf,f['value']))
    records=[{'source':src,'path':path,'values':dict(values)} for (src,path),values in groups.items()]
    findings=[]; associations=[]
    if 'rsa' in candidates:
        moduli=[]
        for f in fields:
            if re.fullmatch(r'n\d*',f['name'].split('.')[-1]):
                n=number(f['value'])
                if n is not None and 1<n and n.bit_length()<=16384:
                    moduli.append((n,f['source'],f['name']))
        # Bounded pair comparisons; equal moduli are a different case.
        for a,b in combinations(moduli[:100],2):
            if a[0]==b[0]: continue
            g=gcd(a[0],b[0])
            if 1<g<min(a[0],b[0]):
                findings.append({'kind':'shared_factor','text':f'RSA moduli share a nontrivial factor: gcd = {g}', 'sources':[f'{a[1]} :: {a[2]}',f'{b[1]} :: {b[2]}']})
        if len(moduli)>100: findings.append({'kind':'limit','text':'Only first 100 moduli compared.','sources':[]})
    for r in records:
        v=r['values']
        if not isinstance(v.get('key_id'),str): continue
        matches=[k for k in records if k is not r and k['values'].get('id')==v['key_id']]
        if len(matches)==1:
            k=matches[0]; associations.append({'message':v.get('id',r['path']),'key':v['key_id'],'owner':k['values'].get('owner'), 'message_source':r['source'],'message_path':r['path'],'key_source':k['source'],'key_path':k['path']})
        else:
            findings.append({'kind':'association','text':f"Key reference {v['key_id']!r} has {len(matches)} matches; not associated.",'sources':[r['source']]})
    return {'findings':findings,'associations':associations}
