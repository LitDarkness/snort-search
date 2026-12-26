"""Read pinned HAL snapshots into disposable runs, never write to the source."""
from pathlib import Path
from tempfile import TemporaryDirectory
from subprocess import Popen,PIPE,STDOUT,run
import os,sys,time
binary=Path(sys.argv[1]).resolve()
def launch(source,folder):
    env=dict(os.environ,SNORT_PROGRESS="progress")
    env.pop("SNORT_IMPORT_FILE",None)
    if source:env["SNORT_IMPORT_FILE"]=str(source)
    return Popen([binary,"9","3","32","18"],cwd=folder,env=env,stdout=PIPE,stderr=STDOUT,text=True)
def exercise(folder,source):
    file=Path(folder)/"progress"
    file.unlink(missing_ok=True)
    p=launch(source,folder)
    try:
        for _ in range(300):
            if file.exists() or p.poll()!=None:break
            time.sleep(.02)
        time.sleep(.55)
        p.terminate()
        log=p.communicate(timeout=20)[0]
        assert p.returncode==75 and "saved=1" in log,log
        assert log.count("WHITE_CAN_DENY")>=8,log
        if source:
            version=source.read_text().splitlines()[1].split()[1]
            assert f"validated {version} import paths=" in log,log
        print(log.splitlines()[-2:], 'reused',log.count('reuse dst='),flush=True)
        if source and version=='SNORT5':assert 'reuse dst=30,' in log,log
        return dict(x.split('=') for x in file.read_text().split())
    finally:
        if p.poll()==None:p.kill();p.wait()
for arg in sys.argv[2:]:
    source=Path(arg).resolve()
    before=source.read_bytes()
    with TemporaryDirectory() as tmp:
        a=exercise(tmp,source)
        p=launch(source,tmp)
        text=p.communicate(timeout=10)[0]
        assert p.returncode==2 and "incompatible" in text,text
        b=exercise(tmp,None)
        assert int(b['nodes'])>int(a['nodes']) and int(b['resumes'])>int(a['resumes'])
        assert int(b['roots'])>=int(a['roots'])>=8
        print('import + restart OK',arg,a['subdone'],b['subdone'],b['paths'],flush=True)
    assert source.read_bytes()==before
