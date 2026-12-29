#!/usr/bin/env python3
"""Inspect a Q8B probe report and optionally prepare an offline UniXNU ADT."""
import argparse
import hashlib
import os
import struct
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BOARD = tomllib.loads((ROOT / 'board.toml').read_text())
EMPTY_CHRP = '3c6e675b2f28d917c292a325131c6c868d6ddb82ed8a74fd90c607cdb7fb3525'
BLOCK = 32 << 20
WINDOW = BOARD['payload']['adt']['owned_memory_size']


def decode(blob):
    pos = 0
    def read(fmt):
        nonlocal pos
        result = struct.unpack_from(fmt, blob, pos)
        pos += struct.calcsize(fmt)
        return result

    def node():
        props, children = read('<II')
        values = {}
        for _ in range(props):
            key, length = read('<32sI')
            key = key.rstrip(b'\0').decode()
            if not key or '\0' in key:
                raise ValueError('invalid ADT property name')
            if key in values:
                raise ValueError('duplicate property')
            values[key] = read(f'<{length}s{(-length)%4}x')[0]
        name = values.pop('name').rstrip(b'\0').decode()
        if not name or '\0' in name:
            raise ValueError('invalid ADT node name')
        for _ in range(children):
            child, sub = node()
            if child in values:
                raise ValueError('duplicate node')
            values[child] = sub
        return name, values
    name, tree = node()
    if name != 'device-tree' or pos != len(blob):
        raise ValueError('bad ADT')
    return tree


def root_policy(blob, *, archived=False):
    """Only archived probes may be upgraded in memory. Never relax CSR."""
    chosen = decode(blob)['chosen']
    # The diagnostic packages have no authorized boot manifest or persistent bank.
    # Check the input even for archived controls, before adjusting the CSR field.
    if ('boot-manifest-hash' in chosen or 'owner-boot-manifest-domain' in chosen
            or chosen.get('manifest-properties') != {}):
        raise ValueError('unexpected manifest in Q8B diagnostic')
    proxy = chosen.get('nvram-proxy-data')
    if not isinstance(proxy, bytes) or hashlib.sha256(proxy).hexdigest() != EMPTY_CHRP:
        raise ValueError('expected empty Q8B NVRAM proxy')
    policy = chosen['asmb']
    flag = policy['lp-sip1']
    header = struct.pack('<32sI', b'lp-sip1', 4)
    if (policy['lp-sip0'] != bytes(8) or len(flag) != 4 or blob.count(header) != 1 or
            header+flag not in blob):
        raise ValueError('invalid Q8B root policy')
    if flag == bytes(4):
        return blob
    if not archived or flag != struct.pack('<I', 1):
        raise ValueError('unexpected Q8B lp-sip1')
    strict = blob.replace(header+flag, header+bytes(4))
    if decode(strict)['chosen']['asmb']['lp-sip1'] != bytes(4):
        raise ValueError('ambiguous Q8B root policy')
    return strict


def add_gic_phandle(tree):
    """Keep the FDT handle and publish its IOKit spelling on Q8B's sole GIC."""
    blob = bytearray(tree.read_bytes())
    name = struct.pack('<32sI8s', b'name', 5, b'intc')
    if blob.count(name) != 1:
        raise ValueError('expected one Q8B intc node')
    header = blob.index(name) - 8
    count, = struct.unpack_from('<I', blob, header)
    pos = header + 8
    properties = {}
    for _ in range(count):
        key, size = struct.unpack_from('<32sI', blob, pos)
        pos += 36
        properties[key.rstrip(b'\0')] = blob[pos:pos + size]
        pos += (size + 3) & ~3
    handle = properties.get(b'phandle', b'')
    parent = struct.pack('<32sI', b'interrupt-parent', 4) + handle
    if len(handle) != 4 or not any(handle) or parent not in blob or b'interrupt-controller' not in properties:
        raise ValueError('invalid Q8B interrupt parent')
    if b'AAPL,phandle' in properties:
        if properties[b'AAPL,phandle'] != handle:
            raise ValueError('conflicting Q8B interrupt handles')
        return
    struct.pack_into('<I', blob, header, count + 1)
    blob[pos:pos] = struct.pack('<32sI', b'AAPL,phandle', 4) + handle
    tree.write_bytes(blob)


def parse(text):
    rows = text.splitlines()
    if not rows or rows[0] != 'Q8B-PROBE 1' or not rows[-1].startswith('end '):
        raise ValueError('invalid or incomplete report')
    result = {'cpu': [], 'mem': []}
    for row in rows[1:]:
        key, *fields = row.split()
        if key == 'mem':
            kind, addr, pages, attr = fields
            start = int(addr, 16)
            end = start + int(pages, 16) * 4096
            if start < 0 or start % 4096 or end <= start or end > 1 << 64:
                raise ValueError('invalid memory range')
            result[key].append((start, end, int(kind), int(attr, 16)))
        elif key == 'cpu':
            mpidr, midr, isar1, isar2, mmfr, hz, el = fields
            regs = tuple(int(s, 16) for s in (mpidr, midr, isar1, isar2, mmfr))
            if any(v < 0 or v >= 1 << 64 for v in regs):
                raise ValueError('invalid CPU register')
            result[key].append((*regs, int(hz), int(el)))
        elif key in result or key not in ('gop', 'loader', 'firmware', 'board', 'mp', 'end'):
            raise ValueError(f'unexpected field {key}')
        else:
            result[key] = fields
    if not result['cpu'] or result.get('end') != [str(len(result['mem']))]:
        raise ValueError('incomplete CPU or memory data')
    result['mem'].sort()
    if any(a[1] > b[0] for a, b in zip(result['mem'], result['mem'][1:])):
        raise ValueError('overlapping EFI descriptors')
    return result


def features(isar1, isar2, mmfr0):
    # ISAR1.{APA,API,GPA,GPI}, ISAR2.{APA3,GPA3}, MMFR0.TGran16.
    address = bool(isar1 & 0xff0 or isar2 & 0xf000)
    generic = bool(isar1 & 0xff000000 or isar2 & 0xf00)
    return address, generic, (mmfr0 >> 20) & 15 in (1, 2)


def inspect(report, assume_board=False, smp=False):
    problems = []
    if report.get('loader') != ['1']:
        problems.append('DarwinBoot protocol missing')
    if report.get('board') != ['1'] and not (assume_board and report.get('board') == ['-1']):
        problems.append('Q8B FDT identity missing or mismatched')
    cpus = report['cpu']
    hz = cpus[0][5]
    if not 0 < hz < 1 << 32:
        problems.append('invalid CNTFRQ')
    seen = set()
    for i, (mpidr, midr, a, b, mmfr, freq, el) in enumerate(cpus):
        aff = mpidr & 0xff00ffffff
        pac, gpac, gran = features(a, b, mmfr)
        print(f'MPIDR={aff:#x} MIDR={midr:#x} EL{el} CNTFRQ={freq} PAC={pac} GPAC={gpac} 16K={gran}')
        if not smp and i:
            continue
        if aff in seen or aff not in range(0, 0x800, 256) or (i == 0 and aff != 0):
            problems.append('CPU affinity mismatch')
        seen.add(aff)
        if not all((pac, gpac, gran, el == 1, freq == hz)):
            problems.append(f'check CPU {aff:#x} features, EL and timer')
    if smp and len(seen) != 8:
        problems.append('all eight CPU samples required for SMP')
    if 'gop' in report:
        w, h, stride, fmt, fb, size = report['gop']
        print('GOP', *report['gop'])
        if (fmt != '1' or not 0 < int(w) <= int(stride) or int(h) <= 0 or
                int(fb, 16) <= 0 or int(fb, 16) % 4 or int(size, 16) < int(h)*int(stride)*4):
            problems.append('GOP mode incompatible with DarwinBoot')
    else:
        print('No GOP reported')
    # A conservative lower bound on allocatable space. Never join disjoint RAM banks.
    candidates = []
    for start, end, kind, attr in report['mem']:
        aligned = (start + BLOCK - 1) & -BLOCK
        if (kind == 7 and attr & 8 and not (attr >> 63) and start >= 0x80000000
                and end - aligned >= WINDOW + BLOCK):
            candidates.append((aligned, end))
    if not candidates:
        problems.append('no sufficiently large write-back conventional memory descriptor')
    for a, b in candidates:
        print(f'Candidate only [{a:#x}, {b:#x})')
    return problems, candidates


def generate(report, out, smp, seed, trust=False, assume_board=False):
    problems, candidates = inspect(report, assume_board, smp)
    if problems:
        raise ValueError(', '.join(problems))
    if not 0 < int(seed, 16) < 1 << 64:
        raise ValueError('seed must be a nonzero hex u64')
    base, end = candidates[0]
    size = (end - base) & -0x4000
    hz = report['cpu'][0][5]
    cells = ' '.join(hex(v) for v in (base >> 32, base & 0xffffffff, size >> 32, size & 0xffffffff))
    source = f'''/ {{
    cpus {{ timebase-frequency = <{hz}>; }};
    memory@{base:x} {{ device_type = "memory"; reg = <{cells}>; }};
}};
'''
    if not smp:
        source += ''.join(f'&cpu{i} {{ status = "disabled"; }};\n' for i in range(1, 8))
    upstream = Path(os.getenv('UNIXNU', ROOT.parent/'UniXNU')).resolve()
    profile = upstream/'profiles/os'/BOARD['board']['os_profile']/'profile.toml'
    out.mkdir(parents=True, exist_ok=True)
    (out/'measured.dtsi').write_text(source)
    subprocess.run(['dtc', '-I', 'dts', '-O', 'dtb', '-i', ROOT/'soc/sc8280xp/dts',
                    '-i', out, '-o', out/'hardware.dtb', ROOT/'dts/q8b.dts'], check=True)
    subprocess.run([sys.executable, upstream/'scripts/make-adt.py', '--dtb', out/'hardware.dtb',
                    '--os-profile', profile, '--board', ROOT/'board.toml', '--unique-chip-id', seed,
                    '--output', out/'kernel.macho.adt', *(['--trust-cache'] if trust else [])], check=True)
    add_gic_phandle(out/'kernel.macho.adt')
    root_policy((out/'kernel.macho.adt').read_bytes())
    print('Offline ADT. Use the patched Q8B DarwinBoot to set the actual DRAM window.')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('report', type=Path)
    p.add_argument('--confirmed-q8b', action='store_true', help='operator confirmed board when firmware has no FDT')
    p.add_argument('--smp', action='store_true')
    p.add_argument('--adt', action='store_true', help='generate offline tree in out/board')
    p.add_argument('--trust-cache', action='store_true', help='reserve a slot for an actual trust cache')
    args = p.parse_args()
    try:
        data = parse(args.report.read_text(encoding='ascii'))
        if args.adt:
            generate(data, ROOT/'out/board', args.smp, os.getenv('UNIXNU_UNIQUE_CHIP_ID', '0'),
                     args.trust_cache, args.confirmed_q8b)
        else:
            issues, _ = inspect(data, args.confirmed_q8b, args.smp)
            for issue in issues:
                print('CHECK:', issue)
            print('Report analysis only. No EL1 PAC key access or XNU execution tested.')
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        p.error(str(exc))
