"""Replay literal upstream fixtures without executing JavaScript. Python 3.10+."""
import base64
import tempfile
import json
from pathlib import Path
import re
import subprocess
import sys
import urllib.request

REV = 'd9209efb2b053bc12c28466ddc72dd780c01e5f5'
SUITES = 'Base92 MOD MurmurHash3 NetBIOS ChangeIPFormat DefangIP ExtractHashes A1Z26CipherDecode'.split()
ROOT = Path(__file__).resolve().parents[1]
exe = Path(sys.argv[1]).resolve()
cache = ROOT / 'target' / 'cc-source'
cache.mkdir(exist_ok=True)
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
errors = {'From Base92: Invalid character': 'INVALID_INPUT', 'MOD: Zero modulus error': 'INVALID_ARGUMENT'}
failed = []
count = 0
for suite in SUITES:
    path = f'tests/operations/tests/{suite}.mjs'
    local = cache / f'{REV}-{suite}.mjs'
    if not local.exists():
        if '--fetch' not in sys.argv:
            raise SystemExit(f'Missing {local}, pass --fetch to download directly')
        with opener.open(f'https://raw.githubusercontent.com/gchq/CyberChef/{REV}/{path}', timeout=25) as res:
            local.write_bytes(res.read())
    src = local.read_text(encoding='utf8')
    cases = re.split(r'(?m)^    (?:\}, )?\{\s*$', src)[1:]
    assert cases, suite
    for case in cases:
        def literal(key):
            field = re.search(r'(?m)^\s*"?'+key+r'"?:\s*(.+?)\s*,?$', case)
            assert field, (suite, key)
            return json.loads(field.group(1))
        name, data, expected, op, args = map(literal, ['name','input','expectedOutput','op','args'])
        assert len(re.findall(r'(?m)^\s*"?op"?:', case)) == 1, (name,case[:240])
        recipe = [{'op': op, 'args': args}]
        with tempfile.TemporaryDirectory(dir=cache) as temp:
            file = Path(temp) / 'recipe.json'
            file.write_text(json.dumps(recipe), encoding='utf8')
            proc = subprocess.run([exe,'recipe','run',file,'--json'], input=data.encode(), capture_output=True, timeout=10)
        result = json.loads(proc.stdout)
        if name in errors:
            ok = proc.returncode != 0 and result['error']['code'] == errors[name]
        else:
            output = result.get('output', {})
            got = output.get('data')
            if output.get('type') == 'bytes':
                got = base64.b64decode(got).decode()
            ok = proc.returncode == 0 and got == expected
        count += 1
        if not ok:
            failed.append(name)
assert count == 48, f'Unexpected fixture count {count}'
print(f'{count - len(failed)}/{count} upstream vectors passed, including {len(errors)} expected errors')
if failed:
    raise SystemExit(str(failed))

