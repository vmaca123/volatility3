"""Read the PDB name, GUID and age from a PE's debug directory (RSDS) and fetch that PDB from the Microsoft
symbol server.

Used for the Windows 8 x64 and 8.1 x86 kernels taken from Update Catalog packages. Convert the PDB to ISF with
volatility's pdbconv. Note: pdbconv's -f reads the drive letter of "C:/..." as a URL scheme and fails; run it in the
PDB's folder with just the file name (volatility3 checkout on PYTHONPATH). The symbol server sometimes returns 503;
run again if it fails.

usage: kernel_pdb_fetch.py <ntoskrnl.exe> <output folder>   (prints one JSON line)
"""
import json
import os
import sys
import urllib.request

import pefile


def main():
    exe, outdir = sys.argv[1], sys.argv[2]
    pe = pefile.PE(exe, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_DEBUG']])
    for d in pe.DIRECTORY_ENTRY_DEBUG:
        e = d.entry
        if getattr(e, 'CvSignature', b'') != b'RSDS':
            continue
        g = e.Signature_String  # pefile 2024.8 already appends the age to the 32-character GUID
        key = g if len(g) > 32 else f'{g}{e.Age:X}'
        name = e.PdbFileName.rstrip(b'\0').decode().split('\\')[-1]
        info = {'exe': exe, 'pdb': name, 'guid_age': key, 'timestamp': hex(pe.FILE_HEADER.TimeDateStamp),
                'size_of_image': hex(pe.OPTIONAL_HEADER.SizeOfImage), 'machine': hex(pe.FILE_HEADER.Machine)}
        url = f'https://msdl.microsoft.com/download/symbols/{name}/{key}/{name}'
        req = urllib.request.Request(url, headers={'User-Agent': 'Microsoft-Symbol-Server/10.0.0.0'})
        data = urllib.request.urlopen(req, timeout=300).read()
        os.makedirs(outdir, exist_ok=True)
        with open(os.path.join(outdir, name), 'wb') as handle:
            handle.write(data)
        info['pdb_bytes'] = len(data)
        info['pdb_is_msf'] = data.startswith(b'Microsoft C/C++ MSF 7.00')
        print(json.dumps(info))
        return


if __name__ == '__main__':
    main()
