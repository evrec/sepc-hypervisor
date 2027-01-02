"""Read-only client for the SEPC in-band channel.

Run from an elevated shell on Windows booted under SEPC, with the channel enabled:

    python -I tools\\memreader.py info
    python -I tools\\memreader.py phys 0x1000 64
    python -I tools\\memreader.py virt 0 0xfffff78000000000 128
    python -I tools\\memreader.py walk 0 0xfffff78000000000

A CR3 of 0 means the address space of this process.
"""
import argparse
import ctypes
import re
import secrets
import struct
import sys
from ctypes import wintypes

KEY_FILE = r'C:\ProgramData\sepc\channel-key.txt'
LEAF = 0x13371337
MAGIC = b'THINHVMB'
PAGE = 4096
DATA = 0x80
MAX_DATA = PAGE - DATA
PENDING, OK = 1, 2
ERRORS = {3: 'address not readable', 4: 'misaligned', 5: 'unknown command', 6: 'bad arguments'}
CMD_INFO, CMD_PHYS, CMD_VIRT = 1, 2, 3
PA_MASK = 0x000FFFFFFFFFF000


class ChannelError(Exception):
    pass


class Channel:
    # push rbx; mov rdx, rcx; mov eax, LEAF; xor ecx, ecx; cpuid; pop rbx; ret
    STUB = bytes.fromhex('53 4889CA B8') + struct.pack('<I', LEAF) + bytes.fromhex('31C9 0FA2 5B C3')

    def __init__(self, key):
        k = ctypes.WinDLL('kernel32', use_last_error=True)
        k.VirtualAlloc.restype = ctypes.c_void_p
        k.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        k.VirtualLock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        k.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD,
                                     ctypes.POINTER(wintypes.DWORD)]
        self.key = key
        self.seq = secrets.randbits(31)
        self.mailbox = k.VirtualAlloc(None, PAGE, 0x3000, 0x04)
        code = k.VirtualAlloc(None, PAGE, 0x3000, 0x04)
        if not self.mailbox or not code or not k.VirtualLock(self.mailbox, PAGE):
            raise ctypes.WinError(ctypes.get_last_error())
        ctypes.memmove(code, self.STUB, len(self.STUB))
        if not k.VirtualProtect(code, PAGE, 0x20, ctypes.byref(wintypes.DWORD())):
            raise ctypes.WinError(ctypes.get_last_error())
        self.stub = ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_void_p)(code)

    def call(self, cmd, a0=0, a1=0, a2=0):
        self.seq = (self.seq + 1) & 0xFFFFFFFF
        head = struct.pack('<8sIIIIQQQ', MAGIC, 1, cmd, PENDING, self.seq, a0, a1, a2)
        page = head.ljust(0x40, b'\0') + self.key
        for _ in range(2):
            ctypes.memmove(self.mailbox, page.ljust(PAGE, b'\0'), PAGE)
            self.stub(self.mailbox)
            reply = ctypes.string_at(self.mailbox, PAGE)
            state, seq = struct.unpack_from('<II', reply, 0x10)
            if state != PENDING:
                break
        else:
            raise ChannelError('no answer: SEPC not running, channel off or wrong key')
        if seq != self.seq:
            raise ChannelError('answer to a different request')
        if state != OK:
            raise ChannelError(ERRORS.get(state, f'state {state}'))
        n, core = struct.unpack_from('<II', reply, 0x30)
        return reply[DATA:DATA + min(n, MAX_DATA)], core

    def _blocks(self, cmd, addr, n, head=()):
        out = b''
        while len(out) < n:
            part, _ = self.call(cmd, *head, addr + len(out), min(n - len(out), MAX_DATA))
            if not part:
                raise ChannelError('empty answer')
            out += part
        return out

    def phys(self, pa, n):
        return self._blocks(CMD_PHYS, pa, n)

    def virt(self, cr3, va, n):
        return self._blocks(CMD_VIRT, va, n, (cr3,))

    def info(self):
        d, core = self.call(CMD_INFO)
        _, cores = struct.unpack_from('<II', d, 0)
        names = ('tsc_hz', 'tsc', 'ram_top', 'eptp12', 'caller_cr3', 'nt_base', 'sk_base', 'hv_base')
        r = dict(zip(names, struct.unpack_from('<8Q', d, 8)))
        attest, = struct.unpack_from('<Q', d, 0x68)
        r['boot_attestation'] = attest_text(attest)
        r['build'] = d[0x170:0x190].split(b'\0')[0].decode('ascii', 'replace')
        r['served_by_core'] = core
        r['cores'] = []
        for i in range(cores):
            active, l1, l2, reflected = struct.unpack_from('<4Q', d, 0x190 + 240 * i)
            r['cores'].append((i, active, l1, l2, reflected))
        end = 0x190 + 240 * cores
        if len(d) >= end + 8 + 32 * cores and struct.unpack_from('<Q', d, end)[0]:
            r['cpuid_direct'] = [struct.unpack_from('<4Q', d, end + 8 + 32 * i) for i in range(cores)]
        end += 8 + 32 * cores
        if len(d) >= end + 8 + 16 * cores:
            flags, = struct.unpack_from('<Q', d, end)
            r['lean_exits'] = 'on' if flags & 1 else 'not built in'
            r['vmcs_shadowing'] = ('not built in' if not flags & 2 else 'not supported by this CPU' if not flags & 4
                                   else 'in use' if flags & 8 else 'ready, not used yet')
            r['vmcs_access'] = [struct.unpack_from('<2Q', d, end + 8 + 16 * i) for i in range(cores)]
            rows = struct.iter_unpack('<II', d[end + 8 + 16 * cores:end + 8 + 16 * cores + 128])
            r['vmcs_fields'] = [(f, n) for f, n in rows if n]
        return r

    def walk(self, cr3, va):
        table = (cr3 or self.info()['caller_cr3']) & PA_MASK
        for level, shift in (('PML4E', 39), ('PDPTE', 30), ('PDE', 21), ('PTE', 12)):
            entry, = struct.unpack('<Q', self.phys(table + ((va >> shift) & 511) * 8, 8))
            yield level, entry, None
            if not entry & 1:
                return
            if shift == 12 or (shift != 39 and entry & 0x80):
                size = 1 << shift
                yield 'PA', entry, (entry & PA_MASK & ~(size - 1)) | (va & (size - 1))
                return
            table = entry & PA_MASK


def attest_text(word):
    if not word & 0x4:
        return 'not run'
    relocs = word >> 32
    scratch = 'ok' if word & 0x2 else 'ko'
    verdict = 'PASS' if word & 0x1 else 'FAILED'
    return f'{verdict} (relocs={relocs}, scratch={scratch})'


def read_key(path):
    with open(path, encoding='ascii') as f:
        text = f.read().strip()
    if not re.fullmatch('[0-9a-f]{64}', text):
        raise ChannelError(f'malformed key in {path}')
    return bytes.fromhex(text)


def dump(addr, data):
    for i in range(0, len(data), 16):
        row = data[i:i + 16]
        text = ''.join(chr(b) if 32 <= b < 127 else '.' for b in row)
        print(f'{addr + i:016x}  {row.hex(" "):<47}  {text}')


def main():
    num = lambda s: int(s, 0)
    ap = argparse.ArgumentParser(description='Read-only client for the SEPC in-band channel')
    ap.add_argument('--key-file', default=KEY_FILE)
    sub = ap.add_subparsers(dest='cmd', required=True)
    sub.add_parser('info', help='hypervisor state and per-core exit counters')
    for name, args in (('phys', ('pa', 'length')), ('virt', ('cr3', 'va', 'length')), ('walk', ('cr3', 'va'))):
        p = sub.add_parser(name)
        for a in args:
            p.add_argument(a, type=num)
    a = ap.parse_args()
    try:
        c = Channel(read_key(a.key_file))
        if a.cmd == 'info':
            r = c.info()
            for k, v in r.items():
                if k not in ('cores', 'cpuid_direct', 'vmcs_access', 'vmcs_fields'):
                    print(f'{k:15} {v if isinstance(v, str) or k in ("tsc_hz", "served_by_core") else hex(v)}')
            for i, active, l1, l2, reflected in r['cores']:
                print(f'core {i}: active={active} l1_exits={l1} l2_exits={l2} reflected={reflected}')
            for i, (hits, learned, rechecks, banned) in enumerate(r.get('cpuid_direct', ())):
                print(f'core {i}: cpuid_direct={hits} read_from_hyper_v={learned} compared={rechecks} given_back={banned:#x}')
            for i, (reads, writes) in enumerate(r.get('vmcs_access', ())):
                print(f'core {i}: vmread_exits={reads} vmwrite_exits={writes}')
            if r.get('vmcs_fields'):
                print('fields that still exit: ' + ', '.join(f'{f:#x}={n}' for f, n in r['vmcs_fields']))
        elif a.cmd == 'phys':
            dump(a.pa, c.phys(a.pa, a.length))
        elif a.cmd == 'virt':
            dump(a.va, c.virt(a.cr3, a.va, a.length))
        else:
            for level, entry, pa in c.walk(a.cr3, a.va):
                if pa is None:
                    print(f'{level:5} {entry:#018x} P={entry & 1} RW={entry >> 1 & 1} US={entry >> 2 & 1} NX={entry >> 63}')
                else:
                    print(f'PA    {pa:#x}')
    except PermissionError:
        print('error: the key is readable by administrators only, use an elevated shell', file=sys.stderr)
        return 1
    except (ChannelError, OSError) as e:
        print(f'error: {e}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
