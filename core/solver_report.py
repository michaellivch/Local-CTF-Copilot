"""Display typed outputs without treating numeric calculations as flags."""


def summarize(result):
    raw = result.get('results')
    rows = []
    def add(kind, value, method='', source=None):
        if value is not None:
            rows.append({'category':kind, 'value':value, 'method':method,
                         'source':source, 'verification':'not independently verified'})
    if result.get('method') == 'rsa' and isinstance(raw, dict):
        for item in raw.get('flag_candidates', []):
            kind = item.get('kind','')
            category = 'plaintext candidate' if 'plaintext' in kind else ('pattern match' if kind == 'flag pattern' else 'numeric result')
            add(category,item.get('value'),', '.join(item.get('methods',[])),item.get('sources'))
    elif result.get('method') in ('elgamal','dsa'):
        for item in (raw if isinstance(raw,list) else raw.get('results',[]) if isinstance(raw,dict) else []):
            kind = item.get('kind','result')
            add('plaintext candidate' if kind=='plaintext' else kind.replace('_',' '),item.get('value'),item.get('method',''),item.get('source'))
    elif result.get('method') == 'symmetric' and isinstance(raw,dict):
        add('plaintext candidate',raw.get('plaintext_text'),'XOR with supplied keystream')
        if 'block_analysis' in raw:
            add('block analysis',raw['block_analysis'])
    return rows


def readable_value(item, method):
    value = item['value']
    if item['category'] != 'plaintext candidate' or method not in ('rsa', 'elgamal'):
        return repr(value) if isinstance(value, str) else str(value)
    try:
        n = int(value)
        if n < 0 or n.bit_length() > 32768:
            return str(value)
        text = n.to_bytes(max(1, (n.bit_length()+7)//8), 'big').decode('utf-8')
        if text.isprintable():
            return f'{text!r} (integer: {n})'
    except (ValueError, TypeError, OverflowError):
        pass
    return str(value)


def source_label(source, project):
    """Display a message ID only when the JSON path matches unambiguously."""
    import re
    from pathlib import Path
    if isinstance(source, list):
        return '; '.join(source_label(x,project) for x in source)
    if not isinstance(source, str):
        return str(source)
    match = re.fullmatch(r'(.+):messages:(\d+)', source) or re.fullmatch(r'(.+)\.messages\[(\d+)\]',source)
    if not match:
        return source
    name, index = match.groups()
    fields = project.get('fields', [])
    files = {f['source'] for f in fields if Path(f['source']).name == name}
    if len(files) != 1:
        return source
    ids = [f['value'] for f in fields if f['source'] in files and f['name'] == f'messages[{index}].id']
    if len(ids) == 1 and isinstance(ids[0], str):
        return f'{ids[0]!r} ({source})'
    return source


def print_solver_report(result, verbose=False, debug=False):
    if not verbose and result.get('method') == 'pgp' and 'pgp_review' in result:
        from solvers.pgp_review import print_review
        print_review(result)
        return
    if not verbose and result.get('method') == 'all' and result.get('reports'):
        print('LOCAL CTF COPILOT — ALL RECOGNIZED METHODS')
        for sub in result['reports']:
            print()
            print_solver_report(sub,False,debug)
        print('Overall status:',result.get('status','unknown'))
        from core.outcome import print_outcome
        print_outcome(result)
        return
    print('LOCAL CTF COPILOT — SOLVER')
    print('Solver:', result.get('method','not selected'))
    print('Algorithm candidates:', ', '.join(result.get('candidates',[])) or 'Unknown')
    print('Input files:',len(result.get('inputs',[])))
    project = result.get('project_analysis', {})
    rows = result.get('summary', [])
    groups = {}
    # Only collapse RSA text/decimal duplicates when a legacy discovery explicitly links them.
    text_numbers = {}
    if result.get('method') == 'rsa' and isinstance(result.get('results'),dict):
        for d in result['results'].get('discoveries',[]):
            if isinstance(d.get('text'),str) and d.get('message') is not None:
                k=(repr(d.get('sources')), d['text'])
                text_numbers.setdefault(k,set()).add(str(d['message']))
    for original in rows:
        item = dict(original)
        if item['category']=='plaintext candidate':
            matches=text_numbers.get((repr(item['source']),item['value']),set()) if isinstance(item['value'],str) else set()
            if len(matches)==1:
                item['value']=next(iter(matches))
        kind = item['category']
        # Only consolidate equal key values when displaying their provenance;
        # this is not a claim that different records share the same key.
        key = (kind, repr(item['value']), None if kind == 'private exponent' else repr(item['source']))
        groups.setdefault(key, []).append(item)
    priority = {'plaintext candidate': 0, 'pattern match': 1, 'private exponent': 2}
    ordered = sorted(groups.values(), key=lambda g: priority.get(g[0]['category'], 3))
    hidden = 0
    for group in ordered:
        item = group[0]
        if not verbose and priority.get(item['category'], 3) == 3 and rows and any(r['category'] == 'plaintext candidate' for r in rows):
            hidden += len(group)
            continue
        print(f"[{item['category'].upper()}] {readable_value(item, result.get('method'))}")
        sources = list(dict.fromkeys(source_label(r['source'], project) for r in group if r['source']))
        if sources:
            print('  Source:', '; '.join(sources) if verbose or len(sources) == 1 else f'{len(sources)} reported sources (see --verbose)')
        methods='; '.join(dict.fromkeys(r['method'] for r in group if r['method']))
        if methods: print('  Method:',methods)
        if item.get('verification') not in (None, 'not independently verified'):
            print('  Verification:', item['verification'])
        if len(group) > 1:
            print(f'  {len(group)} equivalent displayed results grouped; see JSON for originals.')
    if hidden:
        print(f'Additional mathematical results hidden: {hidden} (use --verbose).')
    if rows and not any(r.get('verification') != 'not independently verified' for r in rows):
        print('Verification: candidates are not independently verified.')
    elif not rows:
        print('No categorized results. Check the report for diagnostics.')
    from solvers.pgp_signatures import print_flag_assembly
    print_flag_assembly(result)
    project = result.get('project_analysis', {})
    for finding in project.get('findings',[]):
        print('[FINDING]',finding['text'])
    for association in project.get('associations',[]):
        print(f"[LINK] {association['message']} -> {association['key']} (explicit key_id)")
    if project.get('repeated_values'):
        print('Observations (not proof of a weakness):')
        for entry in project['repeated_values']:
            if entry['field']=='e' and entry['value']==65537:
                print('  Common RSA public exponent 65537; repetition alone is normal.')
            else:
                print(f"  Repeated {entry['field']}: {entry['value']} ({len(entry['locations'])} occurrences)")
    for path in result.get('analysis_only_inputs',[]):
        print('Analysis only:',path)
    if result.get('error'): print('Error:',result['error'])
    if result.get('note') and (verbose or not rows): print('Note:',result['note'])
    if result.get('stderr'):
        for line in result['stderr'].splitlines():
            if not verbose and 'No fields recognized in ' in line and line.lower().endswith(('/audit_notes.txt','/application.txt','/application.log')):
                print('[CONTEXT] No solver fields:',line.split('No fields recognized in ',1)[1])
            else: print(line)
    if debug and result.get('stdout'): print(result['stdout'])
    for message in result.get('diagnostics',[]): print('[DIAGNOSTIC]', message)
    for topic in result.get('inventory_topics',[]): print('[TOPIC]',topic['topic'], ':',topic['check'])
    if result.get('method') == 'pgp':
        from solvers import pgp_signatures
        flag_renderer = getattr(pgp_signatures, 'print_flag_assembly', None)
        if callable(flag_renderer):
            flag_renderer(result)
    print('Status:', result.get('status', 'unknown'))
    from core.outcome import print_outcome
    print_outcome(result)
