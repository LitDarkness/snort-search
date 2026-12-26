"""Join disjoint parts of a fixed fourth-move proof. Only accept the exact
V8 binary's ordinary fourth move with a regular fifth-move frame."""
from audit44 import choices,canon,hood,replay,xy
from pathlib import Path
from functools import lru_cache
import os,sys
assert __debug__
plans={21:{65:(29,10)},11:{29:(61,16),30:(65,16),31:(69,16)}}
def checksum(data):
    v=14695981039346656037
    for x in data:v=((x^v)*1099511628211)&((1<<64)-1)
    return v
def parse(raw):
    h,body=raw.split(b'\n',1)
    assert int(h)==checksum(body)
    lines=body.decode('ascii').splitlines()
    head=lines.pop(0).split()
    assert head[1:6]==['SNORT8','5030293523991634026','9','3','15']
    rows={}
    for _ in range(15):
        row=lines.pop(0);a=row.split()
        assert len(a)==8 and int(a[0]) not in rows
        n=int(a[-1]);assert 0<=n<=81
        rows[int(a[0])]=(row,lines[:n]);del lines[:n]
    assert lines==['END']
    return head,rows
@lru_cache(None)
def identity(i,x,w,y):
    return canon(replay((i,40,x,w,y)))
def prefix(i,k,job):
    x,w=plans[i][k]
    assert choices((i,40))[k][0]==x
    A,B=replay((i,40,x,w))
    assert len(A)==69 and min(len(hood[y]&B) for y in A)>=2
    assert all(hood[z]&A for z in B)
    # No banked actions. Black needs +3. V8's hot exception is disabled
    # by delta>4. Moves with d>=3 are ordered by decreasing d then id.
    assert 6-len(A)+len(B)>4
    seq=sorted(A,key=lambda y:(-len(hood[y]&B),y))
    path=list(map(int,job.split()))
    if path==[-1]:return set(seq),seq
    assert path[0]==len(path)-1
    if len(path)<3 or path[1]!=w or not 0<=path[2]<162:return set(),seq
    cursor=path[2]%81
    cut=seq.index(cursor)
    # Do not count the open move even if the cursor points at its fallback.
    return {y for y in seq[:cut] if len(hood[y]&B)>=3},seq
def verify_local(log):
    proven=set();seen=set()
    for row in Path(log).read_text().splitlines():
        r=row.split();assert len(r)==8
        i,j,x,w,y,black,nodes=map(int,r[:7])
        assert j==40 and i in plans and (x,w) in plans[i].values()
        assert black==0 and nodes>=0 and float(r[7])>=0,row
        assert (x,y) not in seen
        seen.add((x,y));proven.add(identity(i,x,w,y))
    return proven
def check(raw,log,verbose=True):
    head,rows=parse(raw)
    proven=verify_local(log)
    # Keep actual earlier snapshots if a completed third no longer
    # carries its path. Only use independently discharged fifth moves.
    for src in sorted(Path('prefix23').glob('*.state')):
        h,older=parse(src.read_bytes())
        if int(h[0])>int(head[0]):continue
        assert int(h[0])>=17746
        for i,tree in plans.items():
            hdr,jobs=older[i]
            if not jobs:continue
            assert hdr.split()[1:3]==['-1','0'] and hdr.split()[6:]==['40','74']
            for k,(x,w) in tree.items():
                if jobs[k]=='-1':continue
                done,_=prefix(i,k,jobs[k])
                proven.update(identity(i,x,w,y) for y in done)
    ready=[];skip=set();work={}
    for i,tree in plans.items():
        row,jobs=rows[i];hdr=row.split()
        assert choices((i,))[0][0]==40
        if hdr[1:3]==['0','1']:
            assert not jobs
            for x,w in tree.values():skip.update(x*100+z for z in replay((i,40,x,w))[0])
            continue
        assert hdr[1:3]==['-1','0'] and hdr[6:]==['40','74']
        assert len(jobs)==len(choices((i,40)))==74
        assert {k for k,t in enumerate(jobs) if t!='-1'}<=set(tree)
        for k,(x,w) in tree.items():
            done,options=prefix(i,k,jobs[k])
            work[i,k]=(done,options,jobs[k]=='-1')
            if jobs[k]!='-1':proven.update(identity(i,x,w,y) for y in done)
    for i,tree in plans.items():
        if (i,next(iter(tree))) not in work:continue
        complete=True
        for k,(x,w) in tree.items():
            done,options,finished=work[i,k]
            left=[]
            for y in options:
                if finished or identity(i,x,w,y) in proven:skip.add(x*100+y)
                else:left.append(y)
            if verbose:print(xy(i),'third',xy(x),'fourth',xy(w),'covered',69-len(left),'of 69','prefix',len(done),'remaining',left)
            if left:complete=False
        if complete:
            opts=choices((i,40))
            raw_thirds=replay((i,40))[0]
            assert len(raw_thirds)==75 and {key for x,key in opts}=={canon(replay((i,40,x))) for x in raw_thirds}
            ready.append(i)
    if verbose:print('checkpoint',head[0],'ready to merge',list(map(xy,ready)))
    return ready,skip
if __name__=='__main__':
    pair=Path(sys.argv[1]).read_text().split('END')
    snaps=[(a.strip()+'\nEND\n').encode() for a in pair if a.strip()]
    raw=max(snaps,key=lambda b:int(parse(b)[0][0]))
    if '--skip' in sys.argv:
        archive=Path('prefix23')
        archive.mkdir(exist_ok=True)
        (archive/(parse(raw)[0][0]+'.state')).write_bytes(raw)
    ready,skip=check(raw,'proof23.log')
    if '--skip' in sys.argv:
        Path('skip23.tmp').write_text(''.join(str(x)+'\n' for x in sorted(skip)))
        os.replace('skip23.tmp','skip23.txt')
