"""Run the SH-4 GCM block kernel (aa_gcm_sh4.s) in tools/sh4emu.py against
aa_gcm_blocks_c on mbedTLS key schedules and GHASH tables.

A host program (mbedTLS + aa_gcm_fast.c) writes the cases: AES-128/256,
1..5 blocks, aligned and unaligned input and output, random counter and
GHASH state, and the C kernel's results. The assembler, built with
ntosh-as, must give the same output bytes, counter and GHASH state, and
must not touch memory outside the output and its stack frame.
"""
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import struct
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from sh4emu import SH4  # noqa: E402

m = Path(os.environ.get('MBEDTLS_DIR', root / 'third_party/mbedtls')).resolve()
if not (m / 'library/gcm.c').exists():
    raise SystemExit('Set MBEDTLS_DIR to mbed TLS 3.6.7')
src = root / 'src/libcicaa'

gen = r'''
#include <stdio.h>
#include <stdlib.h>
#include "aa_gcm_fast.c"
static void put(FILE *f, const void *p, size_t n) { fwrite(p, 1, n, f); }
static void put32(FILE *f, uint32_t v) { put(f, &v, 4); }
int main(void) {
    FILE *f = fopen("cases.bin", "wb");
    unsigned bits, nb, io, s = 1;
    static uint8_t in[5 * 16 + 4], out[5 * 16 + 4];
    gen_tables();
    for (bits = 128; bits <= 256; bits += 128)
    for (nb = 1; nb <= 5; nb += 2)
    for (io = 0; io < 4; io++) {
        mbedtls_gcm_context g; aa_gcm_job j; uint8_t key[32]; unsigned i;
        unsigned ioff = io & 1 ? 1 + io : 0, ooff = io & 2 ? 3 : 0;
        for (i = 0; i < 32; i++) key[i] = (uint8_t)(s = s * 1103515245u + 12345u) >> 0, key[i] = (uint8_t)(s >> 16);
        mbedtls_gcm_init(&g);
        if (mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, bits) || job_init(&j, &g)) return 1;
        for (i = 0; i < 4; i++) { s = s * 1103515245u + 12345u; j.y[i] = s ^ (s << 7); s = s * 1103515245u + 12345u; j.x[i] = s ^ (s >> 3); }
        if (nb == 3 && io == 0) j.y[3] = 0xffffffffu;   /* counter wraps inside the run */
        for (i = 0; i < sizeof in; i++) { s = s * 1103515245u + 12345u; in[i] = (uint8_t)(s >> 16); }
        put32(f, (uint32_t)j.nr); put32(f, nb); put32(f, ioff); put32(f, ooff);
        put(f, j.rk, 60 * 4); put(f, j.h, 4096); put(f, j.ft, 4096); put(f, j.fsb, 256); put(f, j.last8, 512);
        put(f, j.y, 16); put(f, j.x, 16); put(f, in + ioff, nb * 16);
        aa_gcm_blocks_c(&j, in + ioff, out, nb);
        put(f, out, nb * 16); put(f, j.y, 16); put(f, j.x, 16);
        mbedtls_gcm_free(&g);
    }
    fclose(f);
    return 0;
}
'''

CODE, JOB, RK, H, FT, FSB, L8, IN, OUT, STACK = (0x1000, 0x8000, 0x9000, 0x10000, 0x12000,
                                                 0x14000, 0x14200, 0x20000, 0x30000, 0x40000)

with TemporaryDirectory() as tmp:
    t = Path(tmp)
    lib = [str(m / 'library' / f) for f in ('aes.c', 'gcm.c', 'cipher.c', 'cipher_wrap.c', 'block_cipher.c',
                                            'platform.c', 'platform_util.c', 'constant_time.c')]
    (t / 'g.c').write_text(gen)
    subprocess.run(['gcc', '-std=c99', '-O1', '-w', '-static', '-I' + str(src), '-I' + str(m / 'include'),
                    '-I' + str(m / 'library'), '-DMBEDTLS_CONFIG_FILE=<cicaa_config.h>', 'g.c', *lib,
                    '-o', 'g.exe'], cwd=t, check=True)
    subprocess.run([str(t / 'g.exe')], cwd=t, check=True)
    subprocess.run(['ntosh-as', '-little', '-o', str(t / 'k.o'), str(src / 'aa_gcm_sh4.s')], check=True)
    subprocess.run(['ntosh-objcopy', '-O', 'binary', '-j', '.text', str(t / 'k.o'), str(t / 'k.bin')], check=True)
    code = (t / 'k.bin').read_bytes()
    data = (t / 'cases.bin').read_bytes()

pos = 0


def take(n):
    global pos
    b = data[pos:pos + n]
    pos += n
    return b


cases = 0
insns = 0
nbytes = 0
while pos < len(data):
    nr, nb, ioff, ooff = struct.unpack('<4I', take(16))
    rk, h, ft, fsb, l8 = take(240), take(4096), take(4096), take(256), take(512)
    y, x, cin = take(16), take(16), take(nb * 16)
    want_out, want_y, want_x = take(nb * 16), take(16), take(16)
    cpu = SH4(0x50000)
    cpu.load(CODE, code)
    cpu.load(RK, rk); cpu.load(H, h); cpu.load(FT, ft); cpu.load(FSB, fsb); cpu.load(L8, l8)
    cpu.load(JOB, struct.pack('<6I', RK, nr, H, FT, FSB, L8) + y + x)
    cpu.load(IN + ioff, cin)
    guard = bytes([0xA5]) * 64
    cpu.load(OUT - 32, guard)                       # bytes around the output must survive
    cpu.load(OUT + ooff + nb * 16, guard[:32])
    before = bytes(cpu.mem)
    regs_in = [0x11111111 * i for i in range(16)]
    cpu.r[:] = regs_in
    c0 = cpu.count
    cpu.call(CODE, [JOB, IN + ioff, OUT + ooff, nb], STACK)
    insns += cpu.count - c0
    nbytes += nb * 16
    got = bytes(cpu.mem[OUT + ooff:OUT + ooff + nb * 16])
    assert got == want_out, f'case {cases}: output differs (nr={nr} nb={nb} in+{ioff} out+{ooff})'
    assert bytes(cpu.mem[JOB + 24:JOB + 40]) == want_y, f'case {cases}: counter differs'
    assert bytes(cpu.mem[JOB + 40:JOB + 56]) == want_x, f'case {cases}: GHASH state differs'
    assert cpu.r[15] == STACK, 'stack pointer not restored'
    for i in range(8, 15):
        assert cpu.r[i] == regs_in[i], f'r{i} not preserved'
    # Nothing outside the output, the counter/GHASH words and the stack frame may change.
    after = bytes(cpu.mem)
    for a in range(len(after)):
        if after[a] != before[a] and not (OUT + ooff <= a < OUT + ooff + nb * 16) \
                and not (JOB + 24 <= a < JOB + 56) and not (STACK - 64 <= a < STACK):
            raise AssertionError(f'case {cases}: stray write at {a:#x}')
    cases += 1

print(f'PASS SH-4 kernel == C kernel: {cases} cases (AES-128/256, 1/3/5 blocks, '
      f'unaligned in/out, counter wrap); {insns / nbytes:.0f} instructions per byte')
