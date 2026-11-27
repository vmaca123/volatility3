"""Count, for each probe .entries.json, the PTEs that match the kernel's MI_IS_RESET_PTE test.

Question from the PR's "Not tested" list: what are PTEs with PageFileHigh = 1 and both PageFileReserved and
PageFileAllocated clear? MI_IS_RESET_PTE (disassembled on 26100, 20348, 17763 and 14393 x64 and 19044 x86) is true
when Valid, Prototype, Transition, PageFileAllocated and PageFileReserved are all clear and PageFileHigh is 1 after
removing InvalidPteMask (not removed when SwizzleBit is set). This script applies that rule to the raw output of
pte_swizzle_probe.py (.entries.json). It does not use Volatility's or MemProcFS's decoding. Only PTEs inside a VAD are counted
(the .entries.json also holds user-space PTEs outside VADs). Layouts without PageFileAllocated (Windows 7 etc.) are
skipped.

Also counted:
- both_bits_clear_nonzero_high: both bits clear and PageFileHigh neither 0 nor all ones
- reset_with_bit7: reset PTEs with bit 7 set; develop (77ff0b19) reads such PTEs from a page file slot
- reset_protection, reset_top_values: counts per protection value and per raw PTE value
- non_reset_by_pagefile_and_high: the other both-bits-clear PTEs by PageFileLow and PageFileHigh (2, 3, 4 or other)
- allocated_ptes_on_slot_1: PTEs with PageFileAllocated set that name slot 1

usage: reset_pte_count.py <output json> <name>=<probe .entries.json> [...]
"""
import bisect
import collections
import json
import sys


def count(path):
    probe = json.load(open(path.replace('.entries.json', '.json'), encoding='utf-8'))
    lay = probe['mmpte_software']
    if 'PageFileAllocated' not in lay:
        return {'entries': path, 'skipped': '_MMPTE_SOFTWARE has no PageFileAllocated'}
    mask = probe.get('invalid_pte_mask') or '0x0'
    mask = int(mask, 16) if isinstance(mask, str) else int(mask)
    swz = lay.get('SwizzleBit')

    def f(v, n):
        s = lay[n]
        return (v >> s['start']) & ((1 << s['length']) - 1)

    dump = json.load(open(path, encoding='utf-8'))
    # entries also holds user-space PTEs outside VADs; count only those inside, as allocated_bit_check.py does
    vads = {int(k): sorted(v) for k, v in dump['vads'].items()}
    starts = {p: [a for a, _ in v] for p, v in vads.items()}

    def in_vad(pid, va):
        i = bisect.bisect_right(starts.get(pid, []), va) - 1
        return i >= 0 and vads[pid][i][0] <= va <= vads[pid][i][1]

    both_clear = reset = bit7 = inside = 0
    prot = collections.Counter()
    values = collections.Counter()
    rest = collections.Counter()               # both-bits-clear PTEs that are not reset PTEs: (PageFileLow, PageFileHigh 2, 3, 4 or other)
    allocated_slot1 = 0                         # PTEs with PageFileAllocated set that name slot 1
    for pid, va, e in dump['entries']:
        if not in_vad(pid, va):
            continue
        inside += 1
        if e & 1 or f(e, 'Prototype') or f(e, 'Transition'):
            continue
        v = e
        if mask and not (swz and f(e, 'SwizzleBit')):
            v &= ~mask
        if f(e, 'PageFileAllocated'):
            allocated_slot1 += (v >> 32) == 1
            continue
        if f(e, 'PageFileReserved') or (v >> 32) in (0, 0xFFFFFFFF):
            continue
        both_clear += 1
        if (v >> 32) == 1:
            reset += 1
            prot[hex(f(e, 'Protection'))] += 1
            values[hex(e)] += 1
            bit7 += (e >> 7) & 1
        else:
            h = v >> 32
            rest[f"{f(e, 'PageFileLow')}:{h if h in (2, 3, 4) else 'other'}"] += 1
    return {'entries': path, 'software_ptes': len(dump['entries']), 'inside_vad': inside,
            'both_bits_clear_nonzero_high': both_clear, 'reset_ptes': reset, 'reset_with_bit7': bit7,
            'reset_protection': dict(sorted(prot.items())), 'reset_top_values': dict(values.most_common(3)),
            'non_reset_by_pagefile_and_high': dict(sorted(rest.items())), 'allocated_ptes_on_slot_1': allocated_slot1}


def main():
    out_path, pairs = sys.argv[1], sys.argv[2:]
    report = {}
    for arg in pairs:
        name, path = arg.split('=', 1)
        report[name] = count(path)
        print(name, json.dumps({k: v for k, v in report[name].items() if k != 'entries'}))
    with open(out_path, 'w', encoding='utf-8', newline='\n') as handle:
        json.dump(report, handle, indent=1)


if __name__ == '__main__':
    main()
