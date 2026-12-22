"""Minimal SH-4 (little endian) integer interpreter for testing leaf assembler.

Covers the instruction forms of src/libcicaa/aa_gcm_sh4.s: data moves (all
addressing modes used there), ALU, shifts, swaps, dt/tst/cmp, bt/bf (and
delayed forms), bra and rts with delay slots. Unknown opcodes, unaligned
word/long accesses and accesses outside mapped memory raise. Not a full
SH-4 model: no FPU, no privileged state, no timing.
"""

MASK = 0xFFFFFFFF


class Fault(Exception):
    pass


def sx8(v):
    v &= 0xFF
    return v - 0x100 if v & 0x80 else v


def sx12(v):
    v &= 0xFFF
    return v - 0x1000 if v & 0x800 else v


class SH4:
    def __init__(self, size=1 << 20):
        self.mem = bytearray(size)
        self.r = [0] * 16
        self.t = 0
        self.pr = 0
        self.pc = 0
        self.count = 0

    # ---- memory ----
    def _chk(self, a, n):
        if a < 0 or a + n > len(self.mem):
            raise Fault(f"access {a:#x}+{n} outside memory")
        if a % n:
            raise Fault(f"unaligned {n}-byte access at {a:#x} (pc {self.pc:#x})")

    def rd(self, a, n):
        a &= MASK
        self._chk(a, n)
        return int.from_bytes(self.mem[a:a + n], 'little')

    def wr(self, a, n, v):
        a &= MASK
        self._chk(a, n)
        self.mem[a:a + n] = (v & ((1 << 8 * n) - 1)).to_bytes(n, 'little')

    def load(self, a, data):
        self.mem[a:a + len(data)] = data

    # ---- execution ----
    def call(self, entry, args, sp, ret=0x00DEAD00, limit=10_000_000):
        for i, v in enumerate(args):
            self.r[4 + i] = v & MASK
        self.r[15] = sp
        self.pr = ret
        self.pc = entry
        while self.pc != ret:
            self.step()
            if self.count > limit:
                raise Fault("instruction limit")

    def step(self):
        pc = self.pc
        op = self.rd(pc, 2)
        nxt = self.exec(op, pc)
        self.pc = nxt

    def slot(self, target):
        """Run the delay slot at pc+2, then continue at target."""
        op = self.rd(self.pc + 2, 2)
        if self.exec(op, self.pc + 2, in_slot=True) != self.pc + 4:
            raise Fault("branch in delay slot")
        return target

    def exec(self, op, pc, in_slot=False):
        r = self.r
        self.count += 1
        n = (op >> 8) & 15
        m = (op >> 4) & 15
        hi = op >> 12
        lo = op & 15
        d8 = op & 0xFF
        nx = pc + 2

        if op == 0x0009:                                  # nop
            return nx
        if op == 0x000B:                                  # rts
            return self.slot(self.pr)
        if hi == 0x0:
            if lo == 0xC:                                 # mov.b @(r0,Rm),Rn
                r[n] = sx8(self.rd(r[0] + r[m], 1)) & MASK; return nx
            if lo == 0xD:                                 # mov.w @(r0,Rm),Rn
                v = self.rd(r[0] + r[m], 2)
                r[n] = (v - 0x10000 if v & 0x8000 else v) & MASK; return nx
            if lo == 0xE:                                 # mov.l @(r0,Rm),Rn
                r[n] = self.rd(r[0] + r[m], 4); return nx
        if hi == 0x1:                                     # mov.l Rm,@(disp,Rn)
            self.wr(r[n] + 4 * lo, 4, r[m]); return nx
        if hi == 0x2:
            if lo == 0x0: self.wr(r[n], 1, r[m]); return nx            # mov.b Rm,@Rn
            if lo == 0x1: self.wr(r[n], 2, r[m]); return nx            # mov.w Rm,@Rn
            if lo == 0x2: self.wr(r[n], 4, r[m]); return nx            # mov.l Rm,@Rn
            if lo == 0x4: r[n] = (r[n] - 1) & MASK; self.wr(r[n], 1, r[m]); return nx  # mov.b Rm,@-Rn
            if lo == 0x6:                                              # mov.l Rm,@-Rn
                v = r[m]; r[n] = (r[n] - 4) & MASK; self.wr(r[n], 4, v); return nx
            if lo == 0x8: self.t = int((r[n] & r[m]) == 0); return nx  # tst
            if lo == 0x9: r[n] &= r[m]; return nx                      # and
            if lo == 0xA: r[n] ^= r[m]; return nx                      # xor
            if lo == 0xB: r[n] |= r[m]; return nx                      # or
        if hi == 0x3:
            if lo == 0x0: self.t = int(r[n] == r[m]); return nx        # cmp/eq
            if lo == 0x8: r[n] = (r[n] - r[m]) & MASK; return nx       # sub
            if lo == 0xC: r[n] = (r[n] + r[m]) & MASK; return nx       # add
        if hi == 0x4:
            sub = op & 0xFF
            shifts = {0x00: lambda v: v << 1, 0x01: lambda v: v >> 1,
                      0x08: lambda v: v << 2, 0x09: lambda v: v >> 2,
                      0x18: lambda v: v << 8, 0x19: lambda v: v >> 8,
                      0x28: lambda v: v << 16, 0x29: lambda v: v >> 16}
            if sub in shifts:
                if sub in (0x00, 0x01):
                    self.t = (r[n] >> 31) & 1 if sub == 0 else r[n] & 1
                r[n] = shifts[sub](r[n]) & MASK; return nx
            if sub == 0x10:                                            # dt
                r[n] = (r[n] - 1) & MASK; self.t = int(r[n] == 0); return nx
        if hi == 0x5:                                     # mov.l @(disp,Rm),Rn
            r[n] = self.rd(r[m] + 4 * lo, 4); return nx
        if hi == 0x6:
            if lo == 0x0: r[n] = sx8(self.rd(r[m], 1)) & MASK; return nx   # mov.b @Rm,Rn
            if lo == 0x2: r[n] = self.rd(r[m], 4); return nx               # mov.l @Rm,Rn
            if lo == 0x3: r[n] = r[m]; return nx                           # mov
            if lo == 0x4:                                                  # mov.b @Rm+,Rn
                v = sx8(self.rd(r[m], 1)) & MASK
                if n != m: r[m] = (r[m] + 1) & MASK
                r[n] = v; return nx
            if lo == 0x6:                                                  # mov.l @Rm+,Rn
                v = self.rd(r[m], 4)
                if n != m: r[m] = (r[m] + 4) & MASK
                r[n] = v; return nx
            if lo == 0x8: v = r[m]; r[n] = (v & 0xFFFF0000) | ((v & 0xFF) << 8) | ((v >> 8) & 0xFF); return nx  # swap.b
            if lo == 0x9: v = r[m]; r[n] = ((v << 16) | (v >> 16)) & MASK; return nx                             # swap.w
            if lo == 0xC: r[n] = r[m] & 0xFF; return nx                    # extu.b
            if lo == 0xD: r[n] = r[m] & 0xFFFF; return nx                  # extu.w
        if hi == 0x7:                                     # add #imm,Rn
            r[n] = (r[n] + sx8(d8)) & MASK; return nx
        if hi == 0x8:
            disp = pc + 4 + 2 * sx8(d8)
            if n == 0x8: self.t = int(r[0] == (sx8(d8) & MASK)); return nx  # cmp/eq #imm,r0
            if n == 0x9: return disp if self.t else nx                      # bt
            if n == 0xB: return nx if self.t else disp                      # bf
            if n == 0xD: t = self.t; return self.slot(disp if t else pc + 4)  # bt/s
            if n == 0xF: t = self.t; return self.slot(pc + 4 if t else disp)  # bf/s
        if hi == 0xA:                                     # bra
            return self.slot(pc + 4 + 2 * sx12(op))
        if hi == 0xC:
            if n == 0x8: self.t = int((r[0] & d8) == 0); return nx  # tst #imm,r0
            if n == 0x9: r[0] &= d8; return nx                      # and #imm,r0
        if hi == 0xE:                                     # mov #imm,Rn
            r[n] = sx8(d8) & MASK; return nx
        raise Fault(f"unknown opcode {op:04x} at {pc:#x}")
