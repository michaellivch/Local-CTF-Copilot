def extract_values(data, prefix: str = '') -> list[dict]:
    results = []
    if isinstance(data, dict):
        for key, value in data.items():
            name = f'{prefix}.{key}' if prefix else str(key)
            results.extend(extract_values(value, name))
    elif isinstance(data, list):
        for index, value in enumerate(data):
            results.extend(extract_values(value, f'{prefix}[{index}]'))
    else:
        results.append({'name': prefix or 'content', 'type': type(data).__name__, 'value': data})
    return results
