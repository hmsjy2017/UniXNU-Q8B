"""Synthetic input for host tests only, no measurements from a Q8B."""
def fixture():
    cpus = ''.join(f'cpu {0x80000000 + i*256:X} 0 1000010 0 100000 19200000 1\n' for i in range(8))
    return ('Q8B-PROBE 1\nloader 1\nboard 1\nfirmware 0\n' + cpus +
            'mp 8 8\nmem 0 80000000 10000 0\nmem 7 90000000 60000 8\nend 2\n')
