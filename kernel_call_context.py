"""Show the instructions around each call site of a function in ntoskrnl.exe (x64).

kernel_disasm.py's `callers` lists only the call sites. This shows what goes into the argument registers
(rcx, edx, r8d, r9d) before each call. Used to see which constants MiMakePageFilePte, MiTransferSoftwarePte and
MiSetStoreVirtualPagefileValue are called with. Symbols come from an ISF (the PDB converted with volatility's
pdbconv); executable sections are disassembled linearly between symbols, which can go out of sync on embedded data,
so re-check hits with a recursive disassembly.

usage: kernel_call_context.py <ntoskrnl.exe> <ISF json> <function name> [instructions before=6] [after=4]
"""
import bisect
import json
import sys

import capstone
import pefile


def main():
    img, isfp, target = sys.argv[1], sys.argv[2], sys.argv[3]
    nb = int(sys.argv[4]) if len(sys.argv) > 4 else 6
    na = int(sys.argv[5]) if len(sys.argv) > 5 else 4
    pe = pefile.PE(img, fast_load=True)
    mm = pe.get_memory_mapped_image()
    isf = json.load(open(isfp))
    symd = {k: v['address'] for k, v in isf['symbols'].items() if 'address' in v}
    sym = sorted((a, k) for k, a in symd.items())
    addrs = [a for a, _ in sym]

    def fn(rva):
        i = bisect.bisect_right(addrs, rva) - 1
        return sym[i][1] + f'+{rva - sym[i][0]:#x}'

    tgt = symd[target]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for s in pe.sections:
        if not (s.Characteristics & 0x20000000):  # MEM_EXECUTE
            continue
        lo, hi = s.VirtualAddress, s.VirtualAddress + s.Misc_VirtualSize
        starts = [a for a in addrs if lo <= a < hi]
        for i, st in enumerate(starts):
            end = starts[i + 1] if i + 1 < len(starts) else hi
            il = list(md.disasm(bytes(mm[st:end]), st))
            for j, ins in enumerate(il):
                if ins.mnemonic in ('call', 'jmp') and ins.op_str == hex(tgt):
                    print(f'--- {ins.address:#x} {fn(ins.address)}')
                    for x in il[max(0, j - nb):j + 1 + na]:
                        print(f'      {x.address:#x}  {x.mnemonic} {x.op_str}')


if __name__ == '__main__':
    main()
