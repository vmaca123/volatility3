"""Small offline disassembler for ntoskrnl.exe images with ISF (volatility pdbconv) symbols.

usage:
  python kernel_disasm.py <build> uf <FuncName> [maxinsn]      recursive-descent disassembly (like kd uf)
  python kernel_disasm.py <build> callers <FuncName>           find call/jmp rel32 sites targeting the function
  python kernel_disasm.py <build> sym <substring>              list symbols containing substring
build: a key of IMAGES below (x64, or x86 PAE where `callers` finds rel32 sites only). Each build needs
IMAGES[build] (the ntoskrnl.exe) and BASE + "pdb-isf/<build>/ntkrnlmp.json" (its PDB converted with pdbconv).
Addresses printed are RVAs.
"""
import bisect
import json
import sys

import capstone
import pefile

# Local paths: edit BASE and IMAGES for your files. ISFs (PDBs converted with volatility pdbconv) go in BASE/pdb-isf/<build>/ntkrnlmp.json
BASE = "C:/work/tool-runs/swap-fix/followup-2026-11-18/kernel-re/"
IMAGES = {
    "s2016": "C:/work/vmlab-copies/2026-11-18/s2016/ntoskrnl.exe",
    "w11": "C:/work/vmlab-copies/2026-11-18/w11/ntoskrnl.exe",
    "w10x86": "C:/work/vmlab-copies/2026-11-18/w10x86/ntoskrnl.exe",
    # 17763 and 20348: ntoskrnl.exe taken from the test VMs
    "s2019": "C:/work/tool-runs/swap-fix/followup-2026-11-18/kernel-re/images/s2019/ntoskrnl.exe",
    "s2022": "C:/work/tool-runs/swap-fix/followup-2026-11-18/kernel-re/images/s2022/ntoskrnl.exe",
    # Two bit 14 kernels from the Microsoft Update Catalog 2018-07 security-only packages
    # (KB4338820 x64, Windows 8 / Server 2012, 6.2.9200.22490; KB4338824 x86, 8.1, 6.3.9600.19067)
    "w8x64": "C:/work/tool-runs/swap-fix/followup-2026-11-27/win8-kernels/w8x64/ntoskrnl.exe",
    "w81x86": "C:/work/tool-runs/swap-fix/followup-2026-11-27/win8-kernels/w81x86/ntoskrnl.exe",
}


class Image:
    def __init__(self, build):
        self.pe = pefile.PE(IMAGES[build], fast_load=True)
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.mm = self.pe.get_memory_mapped_image()
        isf = json.load(open(BASE + f"pdb-isf/{build}/ntkrnlmp.json"))
        self.sym = {k: v["address"] for k, v in isf["symbols"].items() if "address" in v}
        pairs = sorted((a, n) for n, a in self.sym.items())
        self.addrs = [a for a, _ in pairs]
        self.names = [n for _, n in pairs]
        mode = capstone.CS_MODE_32 if self.pe.FILE_HEADER.Machine == 0x14C else capstone.CS_MODE_64
        self.md = capstone.Cs(capstone.CS_ARCH_X86, mode)
        self.md.detail = True
        self.exec_ranges = []
        for s in self.pe.sections:
            if s.Characteristics & 0x20000000:  # MEM_EXECUTE
                self.exec_ranges.append((s.VirtualAddress, s.VirtualAddress + s.Misc_VirtualSize, s.Name.rstrip(b"\0").decode()))

    def name(self, rva):
        i = bisect.bisect_right(self.addrs, rva) - 1
        if i < 0:
            return hex(rva)
        off = rva - self.addrs[i]
        return self.names[i] + (f"+{off:#x}" if off else "")

    def insn_at(self, rva):
        code = self.mm[rva:rva + 16]
        for ins in self.md.disasm(code, rva, 1):
            return ins
        return None

    def uf(self, fname, maxinsn=6000):
        start = self.sym[fname]
        todo = [start]
        seen = {}
        while todo and len(seen) < maxinsn:
            pc = todo.pop()
            while pc not in seen:
                ins = self.insn_at(pc)
                if ins is None:
                    break
                seen[pc] = ins
                m = ins.mnemonic
                tgt = None
                if ins.operands and ins.operands[0].type == capstone.x86.X86_OP_IMM:
                    tgt = ins.operands[0].imm
                if m.startswith("j") and m != "jmp":
                    if tgt is not None:
                        todo.append(tgt)
                    pc += ins.size
                    continue
                if m == "jmp":
                    if tgt is not None:
                        # tail call to another named function: do not follow
                        n = self.name(tgt)
                        if "+" in n or tgt == start:
                            todo.append(tgt)
                    break
                if m in ("ret", "int3", "ud2") or (m == "call" and tgt is not None and self.name(tgt) in ("KeBugCheckEx", "KeBugCheck2")):
                    break
                pc += ins.size
        lines = []
        prev_end = None
        for pc in sorted(seen):
            ins = seen[pc]
            if prev_end is not None and pc != prev_end:
                lines.append("")
            if prev_end is None or pc != prev_end:
                lines.append(self.name(pc) + ":")
            ops = ins.op_str
            if ins.operands and ins.operands[0].type == capstone.x86.X86_OP_IMM and (ins.mnemonic.startswith("j") or ins.mnemonic == "call"):
                ops = f"{self.name(ins.operands[0].imm)} ({ins.operands[0].imm:#x})"
            else:
                # annotate rip-relative memory operands
                for op in ins.operands:
                    if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                        ops += f"    ; {self.name(pc + ins.size + op.mem.disp)}"
            lines.append(f"{pc:08x}  {ins.bytes.hex():<22} {ins.mnemonic:<8} {ops}")
            prev_end = pc + ins.size
        return "\n".join(lines)

    def callers(self, fname):
        tgt = self.sym[fname]
        out = []
        for lo, hi, sec in self.exec_ranges:
            data = self.mm[lo:hi]
            i = 0
            while True:
                i1 = data.find(b"\xe8", i)
                i2 = data.find(b"\xe9", i)
                cands = [x for x in (i1, i2) if x >= 0]
                if not cands:
                    break
                j = min(cands)
                rel = int.from_bytes(data[j + 1:j + 5], "little", signed=True)
                if lo + j + 5 + rel == tgt:
                    out.append((lo + j, "call" if data[j] == 0xE8 else "jmp", self.name(lo + j)))
                i = j + 1
        return out


def main():
    build, cmd, arg = sys.argv[1], sys.argv[2], sys.argv[3]
    img = Image(build)
    if cmd == "uf":
        print(img.uf(arg, int(sys.argv[4]) if len(sys.argv) > 4 else 6000))
    elif cmd == "callers":
        for rva, kind, n in img.callers(arg):
            print(f"{rva:08x} {kind} {n}")
    elif cmd == "sym":
        for n in sorted(img.sym):
            if arg.lower() in n.lower():
                print(f"{img.sym[n]:08x} {n}")


if __name__ == "__main__":
    main()
