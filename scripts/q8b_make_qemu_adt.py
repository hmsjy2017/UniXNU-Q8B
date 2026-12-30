#!/usr/bin/env python3
"""Add QEMU virtio-mmio platform devices to a Q8B ADT (QEMU experiment only).

The Q8B hardware ADT only maps the SC8280XP GIC window under arm-io. QEMU's
virt machine places 32 virtio-mmio transports at 0x0a000000..0x0a004000 and
the NativeVirtioBlock driver matches IOPlatformDevice nodes with
compatible="virtio,mmio". After qemu_md0_probe.handoff, arm-io ranges maps
child 0 to QEMU's parent base 0x08000000. This tool widens that single ranges
window to 0x02004000 bytes (covering 0x08000000..0x0a004000) and adds 32
virtio-mmio nodes with child reg 0x02000000 + slot*0x200; everything else in
the ADT is preserved byte-for-byte in value.

The ADT parser/serializer mirrors UniXNU-qemu/scripts/make-qemu-adt.py.
"""
import argparse
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BASE = ROOT / 'out/strict/usb/EFI/UniXNU/Payloads/kernel.macho.adt'
VIRTIO_PARENT = 0x0A000000
VIRTIO_WINDOW = 0x4000
SLOT_SIZE = 0x200
RANGES_SIZE = 0x02004000
CHILD_BASE = 0x02000000


def parse(blob, at=0):
    """(name, [(key, value)], [children]), end offset."""
    count, children = struct.unpack_from('<II', blob, at)
    at += 8
    properties = []
    for _ in range(count):
        key = blob[at:at + 32].split(b'\0')[0].decode()
        (length,) = struct.unpack_from('<I', blob, at + 32)
        at += 36
        properties.append((key, blob[at:at + length]))
        at += length + (-length % 4)
    kids = []
    for _ in range(children):
        child_node, at = parse(blob, at)
        kids.append(child_node)
    return [dict(properties)['name'].rstrip(b'\0').decode(), properties, kids], at


def serialize(node):
    _, properties, children = node
    result = struct.pack('<II', len(properties), len(children))
    for key, data in properties:
        result += struct.pack('<32sI', key.encode(), len(data)) + data + bytes(-len(data) % 4)
    return result + b''.join(serialize(child) for child in children)


def child(node, name):
    return next(c for c in node[2] if c[0] == name)


def put(node, key, value):
    for index, (existing, _) in enumerate(node[1]):
        if existing == key:
            node[1][index] = (key, value)
            return
    node[1].append((key, value))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', type=Path, default=DEFAULT_BASE)
    parser.add_argument('--output', type=Path, default=ROOT / 'out/q8b-root/qemu/kernel.macho.adt')
    parser.add_argument('--slots', type=int, default=32)
    args = parser.parse_args()
    blob = args.base.read_bytes()
    tree, end = parse(blob)
    if end != len(blob):
        raise SystemExit('ADT has trailing bytes')
    if serialize(tree) != blob:
        raise SystemExit('base ADT does not round-trip')
    armio = child(tree, 'arm-io')
    ranges = dict(armio[1]).get('ranges')
    if not ranges or len(ranges) % 24:
        raise SystemExit('unexpected arm-io ranges')
    if len(ranges) != 24 or struct.unpack('<QQQ', ranges) != (0, 0x17000000, 0x1000000):
        raise SystemExit('unexpected base arm-io ranges')
    put(armio, 'ranges', struct.pack('<QQQ', 0, 0x17000000, RANGES_SIZE))
    armio[2][:] = [c for c in armio[2] if not c[0].startswith('virtio-mmio-')]
    for index in range(args.slots):
        name = 'virtio-mmio-%d' % index
        armio[2].append([name, [
            ('name', name.encode() + b'\0'),
            ('compatible', b'virtio,mmio\0'),
            ('reg', struct.pack('<QQ', CHILD_BASE + index * SLOT_SIZE, SLOT_SIZE)),
            ('dma-coherent', b''),
        ], []])
    result = serialize(tree)
    parsed, consumed = parse(result)
    if consumed != len(result) or serialize(parsed) != result:
        raise SystemExit('generated ADT does not round-trip')
    armio_out = child(parsed, 'arm-io')
    names = [c[0] for c in armio_out[2]]
    virtio = [c for c in armio_out[2] if c[0].startswith('virtio-mmio-')]
    if len(virtio) != args.slots or any(dict(c[1]).get('compatible') != b'virtio,mmio\0' for c in virtio):
        raise SystemExit('virtio nodes missing')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(result)
    print(f'Q8B QEMU ADT: {len(result)} bytes, arm-io children {len(names)}, '
          f'{len(virtio)} virtio-mmio nodes, ranges size {RANGES_SIZE:#x} -> {args.output}')


if __name__ == '__main__':
    main()
