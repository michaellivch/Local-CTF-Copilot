"""Bounded, read-only local file inventory. No executing input or network access."""
import base64
import csv
import hashlib
import io
import json
import re
import zipfile
from pathlib import Path
from collections import Counter
from analyzers.course_topics import suggestions
from core.extractor import extract_values

TEXT_EXT={'.txt','.log','.csv','.tsv','.md','.json','.jsonl','.xml','.yaml','.yml','.ini','.cfg','.conf','.pem','.asc','.eml','.http','.hex','.b64','.py','.sql','.html','.js'}
MAX_FILE=2_000_000
MAX_FILES=200
MAX_TOTAL=20_000_000
MAX_FIELDS=5000
SKIP={'.git','.venv','venv','node_modules','__pycache__','reports'}


def representations(value):
    out={}
    if type(value) is int:
        out['bits']=value.bit_length(); out['hex_integer']=hex(value)
        if 0<=value and value.bit_length()<=32768:
            b=value.to_bytes(max(1,(value.bit_length()+7)//8),'big')
            out['big_endian_hex']=b.hex()
            try:
                t=b.decode('utf-8');
                if t.isprintable() and t.isascii(): out['possible_text']=t
            except UnicodeError: pass
    if isinstance(value,str) and 2<=len(value)<=8192:
        s=value.strip()
        if re.fullmatch(r'(?:0x)?[0-9a-fA-F]+',s) and len(s.removeprefix('0x'))%2==0:
            out['possible_hex_bytes']=s.removeprefix('0x').lower()
            try:
                decoded=bytes.fromhex(out['possible_hex_bytes']).decode('utf-8')
                if decoded.isprintable(): out['possible_hex_text']=decoded
            except UnicodeError: pass
        if re.fullmatch(r'[0-9]+',s) and len(s)<=1000:
            out['possible_decimal_integer']=int(s)
        if len(s)%4==0 and re.fullmatch(r'[A-Za-z0-9+/]+={0,2}',s):
            try:
                b=base64.b64decode(s,validate=True)
                if base64.b64encode(b).decode()==s:
                    out['possible_base64_hex']=b.hex()
                    try:
                        t=b.decode();
                        if t.isprintable(): out['possible_base64_text']=t
                    except UnicodeError: pass
            except ValueError: pass
    return out


def inventory(paths):
    selected={}; skipped=[]; used=0
    for raw in paths:
        p=Path(raw).expanduser()
        if p.is_symlink(): raise ValueError(f'Symlink not followed: {p}')
        p=p.resolve(strict=True)
        for f in (sorted(p.rglob('*')) if p.is_dir() else [p]):
            if any(part in SKIP for part in f.relative_to(p).parts) or f.is_symlink() or not f.is_file(): continue
            selected[f]=None
            if len(selected)>MAX_FILES: raise ValueError(f'Choose a smaller folder (max {MAX_FILES} files).')
    if not selected: raise ValueError('No files found.')
    files=[]; fields=[]; text=[]
    for f in selected:
        size=f.stat().st_size
        rec={'source':str(f),'size':size,'type':f.suffix.lower(),'notes':[]}
        files.append(rec)
        if size>MAX_FILE or used+size>MAX_TOTAL:
            rec['notes'].append('Size budget exceeded; content not read.'); continue
        data=f.read_bytes(); used+=len(data)
        rec['sha256']=hashlib.sha256(data).hexdigest()
        if zipfile.is_zipfile(io.BytesIO(data)):
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                rec['archive_members']=[{'name':i.filename,'bytes':i.file_size} for i in z.infolist()[:200]]
                if len(z.infolist())>200: rec['notes'].append('Archive member list truncated to 200.')
            rec['notes'].append('Archive listed only; not extracted.'); continue
        try: s=data.decode('utf-8-sig')
        except UnicodeError: s=None
        if s is None or '\x00' in s or (f.suffix.lower() not in TEXT_EXT and any(ord(c)<32 and c not in '\r\n\t' for c in s)):
            rec['hex_preview']=data[:64].hex()
            rec['notes'].append('Binary metadata only. Use a format-specific viewer/export.')
            if data[:4] in (b'\xd4\xc3\xb2\xa1',b'\xa1\xb2\xc3\xd4',b'\x0a\x0d\x0d\x0a',b'\x4d\x3c\xb2\xa1',b'\xa1\xb2\x3c\x4d'):
                rec['notes'].append('PCAP/PCAPNG magic detected; no packet parsing performed.')
            continue
        rec['text']=s; text.append(s[:200000]); ext=f.suffix.lower()
        values=[]
        if ext=='.json':
            try: values=extract_values(json.loads(s))
            except (ValueError,RecursionError) as exc: rec['notes'].append(f'JSON parse failed: {exc}; raw text retained.')
        elif ext in ('.csv','.tsv'):
            try:
                reader=csv.reader(io.StringIO(s),delimiter='\t' if ext=='.tsv' else ',')
                header=next(reader,[])
                for i,row in enumerate(reader,2):
                    for j,v in enumerate(row):
                        label=header[j] if j<len(header) else f'column_{j+1}'
                        values.append({'name':f'row[{i}].column[{j}].{label}','value':v,'type':'str'})
                    if len(values)>=MAX_FIELDS: break
            except csv.Error as exc: rec['notes'].append(f'CSV parse failed: {exc}')
        elif ext=='.jsonl':
            for i,line in enumerate(s.splitlines(),1):
                if not line.strip(): continue
                try: values.extend(extract_values(json.loads(line),f'line[{i}]'))
                except (ValueError,RecursionError): rec['notes'].append(f'Invalid JSON on line {i}.')
                if len(values)>=MAX_FIELDS: break
        else:
            for i,line in enumerate(s.splitlines(),1):
                m=re.fullmatch(r'\s*(?:\[[^\]]+\]\s*)?([\w][\w .-]{0,80})\s*[:=]\s*(.*?)\s*',line)
                if m and m[2]: values.append({'name':m[1].strip(),'value':m[2],'type':'str','line':i})
        for value in values[:max(0,MAX_FIELDS-len(fields))]:
            fields.append({'source':str(f),**value,'interpretations':representations(value['value'])})
        if len(fields)>=MAX_FIELDS: rec['notes'].append('Global field display cap reached; raw text retained.')
    return {'files':files,'fields':fields,'topics':suggestions(fields,'\n'.join(text)), 'notes':['Encodings and topic labels are hypotheses, not confirmed meanings.', 'Raw text can contain sensitive data. Reports remain local; do not share unreviewed.']}


def render_inventory(report):
    lines=['LOCAL CTF COPILOT — INPUT INVENTORY', f"Files: {len(report['files'])} | Extracted values: {len(report['fields'])}", '', 'POSSIBLE STUDY TOPICS']
    for t in report['topics']:
        lines.extend([f"- {t['topic']} — {t['reference']}",f"  Evidence: {', '.join(t['basis'])}",f"  Check: {t['check']}"])
    if not report['topics']: lines.append('No topic matched. Read the challenge description.')
    lines+=['','EXTRACTED VALUES (exact original values; source preserved)']
    counts=Counter()
    for field in report['fields']:
        name=re.sub(r'\W','_',field['name']).strip('_') or 'value'
        if name[0].isdigit(): name='v_'+name
        counts[name]+=1; alias=f'v_{name}_{counts[name]}'
        lines.append(f"# {field['source']} :: {field['name']}"+(f" (line {field['line']})" if 'line' in field else ''))
        lines.append(f"{alias} = {field['value']!r}")
        if field['interpretations']: lines.append('  Possible representations: '+repr(field['interpretations']))
    lines+=['','FILE CONTENTS / METADATA']
    for f in report['files']:
        lines.extend(['',f"=== {f['source']} ({f['size']} bytes) ==="])
        for key in ('sha256','hex_preview','archive_members','notes'):
            if f.get(key): lines.append(f'{key}: {f[key]}')
        if 'text' in f: lines.append(f['text'])
    return '\n'.join(lines+['','NOTES',*report['notes']])+'\n'


def save_inventory(report, base):
    p=Path(base).with_suffix('.inventory.txt')
    p.write_text(render_inventory(report),encoding='utf-8')
    return p
