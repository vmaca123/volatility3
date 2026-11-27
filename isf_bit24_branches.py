"""Find which build branch the kernel ISFs with PageFileAllocated at bit 24 come from, using their original PDBs.

Among the x64 ntkrnlmp.pdb ISFs in Volatility's test symbol pack (windows.zip), pick those whose
_MMPTE_SOFTWARE.PageFileAllocated is at bit 24 (15 of them), fetch each original PDB from the Microsoft symbol
server by GUID and age (reusing files already downloaded), and count "<branch>.public.<arch>" in the source paths
inside the PDB. ISFs carry no build number, so the branch name (wmm1, fbl_pdc_4, w8beta_se, ...) is what tells
pre-release builds apart. _EPROCESS and _KPRCB sizes are recorded too (Windows 8 RTM x64 _EPROCESS is 0x660 = 1,632,
per the Vergilius Project).

usage: isf_bit24_branches.py <windows.zip> <PDB download folder> <output json>
"""
import collections
import json
import lzma
import os
import re
import sys
import time
import urllib.error
import urllib.request
import zipfile


def fetch(key, dest):
    path = os.path.join(dest, key, 'ntkrnlmp.pd_')
    if os.path.exists(path) and open(path, 'rb').read(9) == b'Microsoft':
        return path
    os.makedirs(os.path.dirname(path), exist_ok=True)
    url = f'https://msdl.microsoft.com/download/symbols/ntkrnlmp.pdb/{key}/ntkrnlmp.pdb'
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'Microsoft-Symbol-Server/10.0.0.0'})
            data = urllib.request.urlopen(req, timeout=300).read()
            with open(path, 'wb') as handle:
                handle.write(data)
            return path
        except urllib.error.HTTPError as exc:  # the symbol server sometimes returns 503
            if attempt == 3:
                return f'HTTP {exc.code}'
            time.sleep(5)
    return None


def main():
    zpath, dest, out = sys.argv[1], sys.argv[2], sys.argv[3]
    z = zipfile.ZipFile(zpath)
    rows = []
    for info in z.infolist():
        parts = info.filename.split('/')
        if len(parts) < 3 or parts[-2].lower() != 'ntkrnlmp.pdb' or not info.filename.endswith('.json.xz'):
            continue
        isf = json.loads(lzma.decompress(z.read(info)))
        ut = isf.get('user_types', {})
        t = ut.get('_MMPTE_SOFTWARE', {}).get('fields', {}).get('PageFileAllocated', {}).get('type', {})
        if t.get('bit_position') != 24:
            continue
        key = parts[-1].replace('.json.xz', '').replace('-', '')
        got = fetch(key, dest)
        branch = None
        if got and got.endswith('.pd_'):
            b = open(got, 'rb').read()
            c = collections.Counter(m.group(1).decode() for m in re.finditer(rb'[a-z]:.(\w+)\.public\.(?:amd64|x86)', b))
            branch = c.most_common(1)[0][0] if c else None
        rows.append({'isf': parts[-1], 'eprocess_size': ut.get('_EPROCESS', {}).get('size'),
                     'kprcb_size': ut.get('_KPRCB', {}).get('size'), 'pdb': got if not (got or '').endswith('.pd_') else 'downloaded',
                     'branch': branch})
        print(json.dumps(rows[-1]))
    report = {'source': zpath, 'bit24_isfs': len(rows), 'branches': dict(collections.Counter(r['branch'] for r in rows)),
              'rows': rows}
    with open(out, 'w', encoding='utf-8', newline='\n') as handle:
        json.dump(report, handle, indent=1)
    print(json.dumps({k: v for k, v in report.items() if k != 'rows'}))


if __name__ == '__main__':
    main()
