#!/usr/bin/env python3
"""Exercise real process restarts, crash recovery and fail-closed validation."""
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import signal
import subprocess
import sys
import time

binary = Path(sys.argv[1]).resolve()
env = dict(os.environ, SNORT_PROGRESS='progress')


def launch(n, workers=1, goal=3):
    return subprocess.Popen([str(binary),str(n),str(goal),str(workers),'18'], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def finish(p, code):
    output = p.communicate(timeout=75)[0]
    assert p.returncode == code, (code, p.returncode, output)
    return output


def ready(p, check=lambda f: True):
    limit = time.monotonic()+20
    while time.monotonic() < limit:
        assert p.poll() is None, p.stdout.read()
        if Path('progress').exists():
            fields = dict(x.split('=') for x in Path('progress').read_text().split())
            if check(fields):
                return fields
        time.sleep(0.02)
    p.kill()
    raise TimeoutError('no progress report')


def fresh(folder):
    os.chdir(folder)
    Path('progress').unlink(missing_ok=True)


start = Path.cwd()
with TemporaryDirectory() as temp:
    fresh(temp)
    p = launch(7)
    ready(p)
    time.sleep(0.38)
    p.terminate()
    assert 'saved=1' in finish(p,75)
    first = Path('search.state.1').read_bytes()
    print('graceful stop',Path('progress').read_text().strip(),flush=True)
    assert 'incompatible' in finish(launch(7,goal=2),2)
    fresh(temp)
    p = launch(7,2)
    ready(p, lambda f: f['resumes']=='1')
    time.sleep(.15)
    p.terminate()
    out = finish(p,75)
    assert 'restored=1' in out and 'saved=1' in out, out
    assert Path('search.state.1').read_bytes()==first
    Path('search.state.0').write_bytes(b'incomplete')
    out = finish(launch(7,4),0)
    assert 'Discarding damaged' in out and 'restored=1' in out, out
    assert 'complete=1 result=WHITE_CAN_DENY' in out and out.count('root (')==10, out
    print('damaged newest snapshot, previous generation and all 10 roots verified',flush=True)
    assert 'complete=1 result=WHITE_CAN_DENY' in finish(launch(7),0)
    for i in (0,1):
        Path(f'search.state.{i}').write_bytes(b'corrupt')
    assert 'invalid' in finish(launch(7),2)
    os.chdir(start)

with TemporaryDirectory() as temp:
    fresh(temp)
    p=launch(9)
    ready(p)
    assert 'cannot lock' in finish(launch(9),2)
    f=ready(p,lambda f: int(f['cp'])>=1 and int(f['paths'])>0)
    p.kill()
    finish(p,-signal.SIGKILL)
    print('forced kill', f, flush=True)
    fresh(temp)
    p=launch(9,2)
    g=ready(p,lambda x:int(x['resumes'])==1)
    assert int(g['nodes'])>=int(f['nodes']) and g['cp']==f['cp']
    time.sleep(.25)
    p.terminate()
    out=finish(p,75)
    assert 'restored=1' in out and 'saved=1' in out
    print('continued',Path('progress').read_text().strip(),flush=True)
    os.chdir(start)
