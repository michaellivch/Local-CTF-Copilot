"""Conservative result labels: a completed process is not a solved exercise."""

POSITIVE = {'matches supplied value', 'authentication tag verified'}


def outcome(result):
    status = result.get('status')
    rows = result.get('summary', [])
    if status == 'needs_method':
        return 'NEEDS_METHOD', 'Inspect the inputs and select a supported method.'
    if status == 'needs_input':
        return 'NEEDS_INPUT', 'Check diagnostics for missing inputs or unsupported formats.'
    if result.get('explicit_decryption'):
        return 'DECRYPTED', 'Explicitly selected message decrypted; sender identity and exercise answer not established.'
    if status != 'completed':
        return 'PARTIAL', 'Some work did not finish; inspect diagnostics.'
    if result.get('method') == 'all':
        return 'REVIEW_RESULTS', 'See individual module outcomes; overall completion is not proof of a solution.'
    if result.get('method') == 'pgp':
        if (result.get('flag_assembly') or {}).get('candidate') is not None:
            return 'CANDIDATES', 'Flag candidate built from verified parts only; confirm it against the exercise.'
        checks=[r['value']['status'] for r in rows if r.get('category')=='document signature']
        if checks:
            if all(x=='VALID' for x in checks):
                return 'VERIFIED_RESULTS', 'All document signatures verified against supplied public keys; identity not established.'
            if any(x=='INVALID' for x in checks):
                return 'CHECK_FAILED', 'At least one document signature is invalid; see per-file results.'
            return 'PARTIAL', 'Some document signatures could not be verified; see per-file results.'
    if result.get('method') in ('pgp', 'cert', 'ssh', 'pcap'):
        return 'ANALYSIS_ONLY', 'Metadata and evidence inspected; no final answer established.'
    if not rows:
        return 'NO_RESULT', 'No categorized result; see diagnostics.'
    checks = {r.get('verification') for r in rows}
    if 'does not match supplied value' in checks:
        return 'CHECK_FAILED', 'At least one computed value differs from the supplied expectation.'
    if checks and checks <= POSITIVE:
        return 'VERIFIED_RESULTS', 'All displayed results have a positive supplied-value or authentication-tag check.'
    if any(r.get('category') in ('plaintext candidate', 'pattern match') for r in rows):
        return 'CANDIDATES', 'Candidate results require validation against the original exercise.'
    return 'COMPUTED', 'Results calculated; inspect individual verification labels.'


def annotate(result):
    for sub in result.get('reports', []):
        annotate(sub)
    code, explanation = outcome(result)
    result['outcome'] = {'code': code, 'explanation': explanation}
    return result


def print_outcome(result):
    code, explanation = outcome(result)
    print(f'Outcome: {code} — {explanation}')
