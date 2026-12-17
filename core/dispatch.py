"""Dispatch recognized offline methods without guessing ownership or trying every solver."""
from core.engine import run as legacy_run, METHODS as LEGACY_METHODS, detect as legacy_detect
from solvers import advanced
from core.inventory import inventory
from core.solver_report import summarize

METHODS=(*LEGACY_METHODS,*advanced.METHODS,'all')

def candidates_for(paths):
    candidates=set(advanced.detect(paths))
    from core.solver_inputs import load_inputs
    from analyzers.project import inspect_project
    try:
        _, records, _=load_inputs(paths)
        candidates.update(inspect_project(records)['candidates'])
        for f in records:
            if f['file_type']=='.json': candidates.update(legacy_detect(f['content']))
    except ValueError:
        pass
    return sorted(candidates & set(METHODS))

def files_without_other_methods(paths,method):
    """Drop JSON files that clearly belong to another method; keep unclassified ones."""
    from core.solver_inputs import load_inputs
    try: _,records,_=load_inputs(paths)
    except ValueError: return paths
    keep=[]
    for f in records:
        found=set()
        if f['file_type']=='.json':
            found=set(legacy_detect(f['content']))
            other=advanced.detect_record(f['content'])
            if other: found.add(other)
        if not found or method in found: keep.append(f['source'])
    return keep or paths

def no_method(paths,candidates):
    return {'inputs':[str(f) for f in advanced.files_for(paths)],'candidates':candidates,'status':'needs_method','summary':[], 'note':'No unique solver. Run inspect; use list-solvers and select --method explicitly. --method all runs recognized methods only.', 'inventory_topics':inventory(paths)['topics']}

def run(paths,method='auto',profile='fast',timeout=30):
    if method in advanced.METHODS:
        return advanced.run(paths,method,timeout)
    if method=='all':
        candidates=candidates_for(paths)
        if not candidates: return no_method(paths,candidates)
        reports=[]; rows=[]; diagnostics=[]
        for m in candidates:
            try:
                selected=paths if m in advanced.METHODS else files_without_other_methods(paths,m)
                sub=run(selected,m,profile,timeout)
                if 'summary' not in sub: sub['summary']=summarize(sub)
                reports.append(sub)
                rows.extend(sub['summary'])
                diagnostics.append(f'{m}: {sub.get("status","unknown")}')
                diagnostics.extend(sub.get('diagnostics',[]))
            except (OSError,ValueError) as e: diagnostics.append(f'{m}: {e}')
        return {'method':'all','inputs':[str(f) for f in advanced.files_for(paths)],'candidates':candidates,'summary':rows,'reports':reports,'diagnostics':diagnostics,'status':'completed' if len(reports)==len(candidates) and all(r['status']=='completed' for r in reports) else 'partial','note':'Recognized methods only. Individual reports retain full provenance and original results.'}
    if method=='auto':
        candidates=candidates_for(paths)
        if len(candidates)!=1: return no_method(paths,candidates)
        method=candidates[0]
        if method in advanced.METHODS: return advanced.run(paths,method,timeout)
    return legacy_run(paths,method,profile,timeout)
