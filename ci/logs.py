"""Collect only known text logs. Never copy the build tree or environment."""
from pathlib import Path
import os, re
root = Path(__file__).resolve().parents[1] / 'out'
work = root/'prelink-host/q8b/macos-27.3-26C5035r/q8b_prelink'
if not work.is_dir():
    work = root/'host/q8b/macos-27.3-26C5035r/q8b_macos'
out = root/'filtered-logs'
out.mkdir(parents=True, exist_ok=True)
sources = [root/'status.txt',work/'.config',*(root/'ci').glob('*.log'),*(work/'logs').glob('*.log')]
token = os.environ.get('GITHUB_TOKEN','')
for log in sources:
    if not log.is_file() or log.is_symlink():
        continue
    data = log.read_text(errors='replace')
    if token:
        data = data.replace(token, '***')
    data = re.sub(r'(?i)(?:gh[pousr]_|github_pat_)[a-z0-9_]+|https?://[^\s]+[?@][^\s]+|authorization:[^\n]*', '***', data)
    name = 'effective-config.txt' if log.name == '.config' else log.name
    (out/name).write_text(data)
(out/'run.txt').write_text('\n'.join(k+'='+os.environ.get(k,'') for k in
    ('GITHUB_SHA','GITHUB_RUN_ID','GITHUB_RUN_ATTEMPT','DEVELOPER_DIR'))+'\n')
