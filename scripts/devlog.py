"""Read qemu_md0.py event logs without interpreting addresses as test results."""
import re
from pathlib import Path


RETURNS = {
    '_vfs_mountroot': 'mount',
    '_vn_rdwr': 'launchd_read',
    '_namei': 'dyld_lookup',
    '_load_dylinker': 'dyld_load',
    '_load_machfile': 'macho_load',
    '_load_init_program_at_path': 'init_exec',
    '_mac_cred_check_label_update_execve': 'label_check',
    '_mac_error_select': 'mac_error',
}
FIRST_FAILURES = {'_vfs_mountroot', '_vn_rdwr', '_load_code_signature',
                  '_namei', '_load_dylinker', '_load_machfile',
                  '_mac_vnode_check_signature', '_load_init_program_at_path'}
REPEATED = {
    '_query_trust_cache_with_length': 'cache_results',
    '_mac_vnode_check_signature': 'vnode_signatures',
    '_load_code_signature': 'signature_loads',
}
CALLS = {'_shared_region_check_np', '_getpid', '_open', '_write'}
PANICS = {'_panic', 'PID 1 exec panic', 'PID 1 SIGKILL panic'}


def analyze(text):
    """Summarize a single trace. Only the original runner can validate a control."""
    facts = {}
    milestones = []
    passed = False
    error = None
    attempt = False
    linker = False
    first_failure = None
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if passed and line.startswith(('EL0 pc=', '_os_reason_create ', 'syscall ', 'sysctl ', 'Image4 ')):
            raise ValueError('events after end of run')
        if line.startswith('PASS  '):
            if passed:
                raise ValueError('multiple runs in one log')
            passed = True
        if re.match(r'^(?:\w+(?:Error|Exception)|ERROR|FAIL)(?::|\s|$)', line):
            error = line[:400]
        if line.startswith('EL1 startup observed, no EL0 block observed'):
            facts.setdefault('el0', 'not_observed')
        if re.fullmatch(r'EL0 pc=0x[0-9a-fA-F]+', line):
            facts['el0'] = 'observed'
            if 'el0' not in milestones:
                milestones.append('el0')
        call = re.fullmatch(r'syscall (\d+)(?: path=(\S+)| fd=(\d+) bytes=(\d+))? (errno|result)=(\d+)', line)
        if call:
            sysno, path, fd, size, kind, value = call.groups()
            sysno, value = int(sysno), int(value)
            if kind == 'errno':
                facts.setdefault('syscall_errors', []).append([sysno, value])
                if first_failure is None:
                    first_failure = dict(event=f'syscall {sysno}', code=value, line=number)
            if sysno == 20 and kind == 'result':
                facts['pid'] = value
                if value == 1:
                    milestones.append('pid1')
            elif sysno == 5 and path:
                facts.setdefault('opens', []).append(dict(path=path, **{kind: value}))
            elif sysno == 4 and fd == '3' and kind == 'result' and int(size) == value:
                facts['console_bytes'] = facts.get('console_bytes', 0) + value
            continue
        if line == 'sysctl read=security.mac.img4.ignition_blob':
            facts['sysctl_read'] = 'security.mac.img4.ignition_blob'
            milestones.append('ignition_read')
        if line == 'Image4 ignition=gate_wait':
            facts['image4_gate_wait'] = True
        if line == 'Image4 ignition=readiness_poll sleeps=3':
            facts['image4_readiness_poll'] = True
        if line.startswith(('Image4 IODTNVRAM=', 'Image4 krn.zine=', 'Image4 chosen=', 'Image4 csr_config=')):
            for key, value in re.findall(r'([\w.-]+)=(\w+)', line):
                facts['image4_'+key] = int(value) if value.isdecimal() else value
        if digest := re.fullmatch(r'Image4 (entry_(?:args|adt|cache|kernel|md0)_sha256)=([a-f0-9]{64})', line):
            facts['image4_'+digest[1]] = digest[2]
        if identity := re.fullmatch(r'Image4 adt_volume_uuid=([A-F0-9-]{36})', line):
            facts['image4_adt_volume_uuid'] = identity[1]
        if root := re.fullmatch(r'Image4 root_path=([A-Za-z0-9_:,]+)', line):
            facts['image4_root_path'] = root[1].split(',')
        if order := re.fullmatch(r'Image4 handoff_order=([A-Za-z0-9_,]+)', line):
            facts['image4_handoff_order'] = order[1].split(',')
        if site := re.fullmatch(r'Image4 panic_site=(IOKit\.cpp:\d+)', line):
            facts['image4_panic_site'] = site[1]
        if line == 'Image4 magazine panic=7 before process_signature':
            facts['panic'] = 'Image4 magazine 7'
        if line.startswith('provider q8b_aes_state='):
            facts.update({k: int(v) for k, v in re.findall(r'(\w+)=(-?\d+)', line)})
        if line.startswith('Image4 service=IOAESAccelerator timeout=UINT64_MAX wait hook'):
            facts['image4_events'] = line.split()[3:]
            milestones.append('service_wait')
            if 'returned' in facts['image4_events']:
                milestones.append('service_returned')
        if instances := re.fullmatch(r'Image4 IOAESAccelerator instances=(\d+)', line):
            facts['aes_instances'] = int(instances[1])
        if line == 'Image4 service=IOAESAccelerator timeout=UINT64_MAX':
            facts['service_wait'] = 'IOAESAccelerator'
        reason = re.fullmatch(r'_os_reason_create namespace=(\d+) code=(0x[0-9a-fA-F]+)', line)
        if reason:
            value = f'{reason[1]}/{int(reason[2], 16):#x}'
            facts.setdefault('reasons', []).append(value)
            if reason[1] == '9':
                facts['exec_reason'] = value
        event = re.fullmatch(r'(.+?)( returned)? x0=(0x[0-9a-fA-F]+)', line)
        if not event:
            continue
        name, returned, raw = event.groups()
        code = int(raw, 16)
        if passed:
            raise ValueError('events after end of run')
        if not returned:
            if name == '_IOFindBSDRoot':
                facts['root_attempts'] = facts.get('root_attempts', 0) + 1
            elif name == '_mdevstrategy' and 'md0_io' not in milestones:
                milestones.append('md0_io')
            elif name == '/sbin/launchd':
                attempt = True
                milestones.append('launchd_attempt')
            elif name == '_load_dylinker' and attempt:
                linker = True
            elif name in PANICS:
                facts['panic'] = name
            elif name in CALLS and facts.get('el0') == 'observed':
                calls = facts.setdefault('syscalls', [])
                if not calls or calls[-1] != name:
                    calls.append(name)
            continue
        # Earlier init candidates can return ENOENT even in a successful run.
        if not attempt and name != '_vfs_mountroot':
            continue
        if name == '_namei' and not linker:
            continue
        if first_failure is None and code and name in FIRST_FAILURES:
            first_failure = dict(event=name, code=code, line=number)
        if name in REPEATED:
            facts.setdefault(REPEATED[name], []).append(code)
        if name in RETURNS:
            key = RETURNS[name]
            facts[key] = code
            if code == 0 and key not in ('label_check', 'mac_error'):
                milestones.append(key)
        if name == '_load_dylinker':
            linker = False
    if not facts and not milestones and not error:
        raise ValueError('no recognized qemu_md0 events or error')
    facts.setdefault('el0', 'unknown')
    return dict(milestones=milestones, observations=facts, first_nonzero=first_failure,
                pass_marker=passed, error=error)


def read_log(path):
    data = Path(path).read_bytes()
    encoding = 'utf-16' if data.startswith((b'\xff\xfe', b'\xfe\xff')) else 'utf-8-sig'
    return analyze(data.decode(encoding, errors='replace'))


def compare(before, after):
    """Keep control failures separate from changes in what was observed."""
    def fields(trace):
        return {**trace['observations'], 'milestones': trace['milestones'],
                'pass_marker': trace['pass_marker'], 'error': trace['error']}

    left, right = fields(before), fields(after)
    changes = {k: {'before': left.get(k), 'after': right.get(k)}
               for k in dict.fromkeys([*left, *right]) if left.get(k) != right.get(k)}
    old, new = before['milestones'], after['milestones']
    if not all(t['milestones'] and t['pass_marker'] and not t['error'] for t in (before, after)):
        trend = 'inconclusive'
    elif not changes:
        trend = 'unchanged'
    elif len(new) > len(old) and new[:len(old)] == old:
        trend = 'advanced'
    elif len(old) > len(new) and old[:len(new)] == new:
        trend = 'fewer_milestones'
    else:
        trend = 'changed'
    return dict(trend=trend, changes=changes)
