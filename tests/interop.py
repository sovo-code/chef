"""Independent CLI checks. Run with Python 3 after cargo build."""
import base64
import statistics
import quopri
import csv
import gzip
import hashlib
import hmac
import io
import json
from pathlib import Path
import subprocess
import sys
import urllib.parse
import zlib

chef = Path(__file__).resolve().parents[1] / 'target/debug' / ('chef.exe' if sys.platform == 'win32' else 'chef')
if len(sys.argv) == 2:
    chef = Path(sys.argv[1]).resolve()


def run(op, data):
    return subprocess.run([chef, 'run', op], input=data, stdout=subprocess.PIPE, check=True).stdout


for data in (b'', b'abc', bytes(range(256))*300):
    for name in ('sha256', 'sha384', 'sha512', 'sha3_256'):
        assert run(name, data) == hashlib.new(name, data).hexdigest().encode(), name
    for enc, dec, module in [('gzip', 'gunzip', gzip), ('zlib_deflate', 'zlib_inflate', zlib)]:
        assert module.decompress(run(enc, data)) == data, enc
        assert run(dec, module.compress(data)) == data, dec
    assert run('to_base32', data) == base64.b32encode(data)
    assert run('from_base32', base64.b32encode(data)) == data
    escaped = urllib.parse.quote_from_bytes(data, safe='').encode()
    assert run('url_encode', data) == escaped
    assert run('url_decode', escaped) == data

text = '  Straße 你好 ΟΣ 🌍\n'
for op, result in [('trim', text.strip()), ('uppercase', text.upper()),
                   ('lowercase', text.lower()), ('reverse', text[::-1])]:
    assert run(op, text.encode()) == result.encode()

table = [['x,y', '"a"'], ['你好', 'a\nb']]
buf = io.StringIO(newline='')
csv.writer(buf).writerows(table)
payload = json.dumps(table).encode()
assert run('json_to_csv', payload) == buf.getvalue().encode()
assert json.loads(run('csv_to_json', buf.getvalue().encode())) == table
for op in ('json_minify', 'json_format'):
    assert json.loads(run(op, payload)) == table
for data in (b'', b'hello', bytes(range(256))*300):
    assert zlib.decompress(run('raw_deflate', data), -15) == data
    compressor = zlib.compressobj(wbits=-15)
    assert run('raw_inflate', compressor.compress(data) + compressor.flush()) == data
    for op, fmt in [('binary', '08b'), ('octal', '03o'), ('decimal', 'd')]:
        encoded = ' '.join(format(b, fmt) for b in data).encode()
        assert run('to_' + op, data) == encoded
        assert run('from_' + op, encoded) == data
records = run('json_to_jsonl', payload)
assert [json.loads(line) for line in records.splitlines()] == table
assert json.loads(run('jsonl_to_json', records)) == table
assert json.loads(run('escape_string', text.encode())) == text
assert run('from_unix_timestamp', b'-1') == b'1969-12-31T23:59:59Z'
import math
import uuid
import xml.etree.ElementTree as ET

for size in (0, 1, 2, 3, 7, 8, 14, 32, 255):
    data = bytes(range(size))
    expected = str(int.from_bytes(data, 'little')).zfill(math.ceil(size * math.log10(256))) if size else ''
    assert run('to_base10', data) == expected.encode()
    assert run('from_base10', expected.encode()) == data
    assert abs(float(run('chi_square', data)) - (256-size if size else 0)) < 1e-6
for name in ('yaml_to_json', 'from_messagepack', 'cbor_decode'):
    enc = {'yaml_to_json':'json_to_yaml', 'from_messagepack':'to_messagepack', 'cbor_decode':'cbor_encode'}[name]
    assert json.loads(run(name, run(enc, payload))) == table
assert json.loads(run('analyse_uuid', str(uuid.uuid4()).encode()))['version'] == 4
assert ET.fromstring(run('xml_beautify', b'<a><b>Hi</b></a>')).find('b').text == 'Hi'
assert list(csv.reader(io.StringIO(run('json_to_tsv', payload).decode()), delimiter='\t')) == table
recipe = Path(__file__).resolve().parents[1] / 'skills/chef/examples/rows.json'
result = subprocess.check_output([chef, 'bake', recipe, '--trace', '--json'], input=b'{"id":7}\n{"id":9}')
assert json.loads(result)['output']['data'] == '7,9'
data = bytes(range(256)) + b' \r\nfinal\t'
assert quopri.decodestring(run('to_quoted_printable', data)) == data
# Python's encoder normalizes mixed line endings. Compare decoded wire bytes.
wire = quopri.encodestring(data)
assert run('from_quoted_printable', wire) == quopri.decodestring(wire)
values = [1, -6, 5, 42, 31, 0]
for op, reference in [('mean', statistics.mean), ('median', statistics.median),
                      ('standard_deviation', statistics.pstdev)]:
    assert math.isclose(float(run(op, ','.join(map(str, values)).encode())), reference(values))

def query(*args, data=b''):
    return json.loads(subprocess.check_output([chef, *args, '--json'], input=data))

import bz2
import lzma
import tarfile
import zipfile
import struct

blob = bytes(range(256)) * 24 + b'\0\0\0\0'
assert bz2.decompress(run('bzip2_compress', blob)) == blob
assert run('bzip2_decompress', bz2.compress(blob)) == blob
assert lzma.decompress(run('lzma_compress', blob), format=lzma.FORMAT_ALONE) == blob
assert run('lzma_decompress', lzma.compress(blob, format=lzma.FORMAT_ALONE)) == blob
with zipfile.ZipFile(io.BytesIO(run('zip', blob))) as z:
    assert z.read('file.txt') == blob
with tarfile.open(fileobj=io.BytesIO(run('tar', blob))) as t:
    assert t.extractfile('file.txt').read() == blob
for fmt in ['zip', 'tar']:
    buf = io.BytesIO()
    if fmt == 'zip':
        with zipfile.ZipFile(buf, 'w') as z:
            z.writestr('a', b'first')
            z.writestr('nested/b', blob)
    else:
        with tarfile.open(fileobj=buf, mode='w') as t:
            for name, data in [('a', b'first'), ('nested/b', blob)]:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
    got = query('decompress','--format',fmt,'--args','{"member":"nested/b"}', data=buf.getvalue())
    assert base64.b64decode(got['output']['data']) == blob
assert run('to_base85', blob) == base64.a85encode(blob)
assert run('from_base85', base64.a85encode(blob, adobe=True)) == blob
assert run('from_float', b'1.5 -2.25') == struct.pack('>ff', 1.5, -2.25)
for text in ('bücher', '中文', 'mañana'):
    assert run('to_punycode', text.encode()) == text.encode('punycode')
    assert run('from_punycode', text.encode('punycode')) == text.encode()
for codec in ('GBK','GB18030','UTF-16BE','UTF-16LE','Big5'):
    args = json.dumps({'encoding':codec})
    text = '中文'
    got = query('encode','--format','text','--args',args,data=text.encode())
    assert base64.b64decode(got['output']['data']) == text.encode(codec)
    assert query('decode','--format','text','--args',args,data=text.encode(codec))['output']['data'] == text

recipe = Path(__file__).resolve().parents[1] / 'skills/chef/examples/zip-gbk-csv.json'
buf = io.BytesIO()
with zipfile.ZipFile(buf, 'w', compression=zipfile.ZIP_DEFLATED) as z:
    z.writestr('readme.txt', 'skip this member')
    z.writestr('data.csv', '姓名,城市\r\n小李,成都\r\n'.encode('gbk'))
result = query('recipe','run',recipe,'--trace',data=buf.getvalue())
assert json.loads(result['output']['data']) == [['姓名','城市'], ['小李','成都']]
assert result['meta']['steps'] == 3

for alg in ('md5', 'sha1', 'sha2', 'sha3', 'shake', 'blake2b', 'blake2s', 'sm3'):
    ref = {'sha2': 'sha512', 'sha3': 'sha3_512', 'shake': 'shake_256'}.get(alg, alg)
    if ref in hashlib.algorithms_available:
        digest = hashlib.new(ref, blob)
        expected = digest.hexdigest(64) if alg == 'shake' else digest.hexdigest()
        assert run(alg, blob) == expected.encode(), alg
assert run('adler32_checksum', blob) == f'{zlib.adler32(blob):08x}'.encode()
assert run('crc_checksum', blob) == f'{zlib.crc32(blob):08x}'.encode()
udp = recipe.with_name('udp-payload.json')
result = query('recipe', 'run', udp, '--trace', data=udp.with_name('udp.hex').read_bytes())
assert result['output']['data'] == 'Hello' and len(result['trace']) == 3

# Independent expected data for the image recipe, including the alpha channel.
images = recipe.with_name('pixels.json')
assert query('recipe', 'run', recipe.with_name('lzstring.json'), data=b'SGVsbG8=')['output']['data'] == 'Hello'
assert query('hash', '--algorithm', 'hmac', '--args', json.dumps({'key': 'key', 'hashing_function': 'SHA-256', 'uppercase': True}), data=blob)['output']['data'] == hmac.digest(b'key', blob, 'sha256').hex().upper()
got = query('recipe', 'run', images, '--trace', data=b'ff000000ff00')
assert got['output']['data'] == '0,255,0,255,255,0,0,255'
assert len(got['trace']) == 4
assert run('to_base92', b'Hello!!') == b';K_$aOTo&'
assert run('from_base92', run('to_base92', blob)) == blob
assert run('not', blob) == bytes(b ^ 255 for b in blob)

# Cross-check local KDF parameters and replay the published interoperability fixture.
for size in (16, 32):
    args = dict(salt='test-salt', iterations_n=1024, memory_factor_r=8,
                parallelization_factor_p=1, key_length=size)
    actual = query('crypto', '--action', 'scrypt', '--args', json.dumps(args), data=b'sample')
    assert actual['output']['data'] == hashlib.scrypt(b'sample', salt=b'test-salt', n=1024, r=8, p=1, dklen=size).hex()
    args = dict(salt='test-salt', iterations=1000, passphrase='sample', key_size=size*8, hashing_function='SHA256')
    actual = query('crypto', '--action', 'derive_pbkdf2_key', '--args', json.dumps(args))
    assert actual['output']['data'] == hashlib.pbkdf2_hmac('sha256', b'sample', b'test-salt', 1000, size).hex()
fixture = query('recipe', 'run', recipe.with_name('aes-gcm-test.json'), '--trace', data=b'SGVsbG8=')
assert fixture['output']['data'] == 'Hello'
assert [step['operation'] for step in fixture['trace']] == ['from_base64','aes_encrypt','aes_decrypt','utf8_decode']
jwt_args = json.dumps({'private_secret_key':'0123456789abcdef'*2})
jwt = query('crypto','--action','jwt_sign','--args',jwt_args,data=b'{"a":1}')['output']['data']
message, signature = jwt.rsplit('.', 1)
assert base64.urlsafe_b64encode(hmac.digest(b'0123456789abcdef'*2,message.encode(),'sha256')).decode().rstrip('=') == signature
assert query('ops','example','ecdsa_verify')['output']['data'] == 'Verified OK'
coverage = Path(__file__).resolve().parents[1] / 'cyberchef-coverage.csv'
with coverage.open(encoding='utf-8-sig', newline='') as f:
    mapped = {r['local']: r for r in csv.DictReader(f) if r['status'] == 'DEFAULT_COMPILES'}
assert mapped and all(row['cli'] for row in mapped.values())
names = query('ops', 'list')['operations']
with coverage.with_name('rx-chef-review.csv').open(encoding='utf-8-sig', newline='') as f:
    review = list(csv.DictReader(f))
assert len({r['cyberchef'] for r in review}) == len(review) == 209
for row in review:
    if row['chef_status'] == 'extracted':
        assert mapped[row['chef_operation']]['local_arg_order'] == row['chef_arg_order']
assert mapped.keys() <= set(names)
for name in names:
    desc = query('ops', 'describe', name)
    if name in mapped:
        row = mapped[name]
        assert row['cli'] == desc['cli'], name
        assert row['local_arg_order'] == ' | '.join(desc['arg_order']), name
        defaults = {k: v['default'] for k, v in desc['args'].items() if 'default' in v}
        assert json.loads(row['local_defaults']) == defaults, name
    route = desc['cli'].split()
    assert route[0] == 'chef', name
    sample = desc['example']
    data = bytes.fromhex(sample['input']) if sample['encoding'] == 'hex' else sample['input'].encode()
    response = query(*route[1:], '--args', json.dumps(sample.get('args', {})), '--trace', data=data)
    assert [step['operation'] for step in response['trace']] == [name], (name, route)
    example = query('ops', 'example', name)['output']
    if sample.get('variable_output'):
        assert response['output']['type'] == example['type'] and response['output']['data'], name
    else:
        assert response['output'] == example, name
print(f'Python interoperability and {len(names)} CLI route checks passed.')
