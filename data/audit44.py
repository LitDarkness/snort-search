"""Check third-ply equality by independent physical replay, not solver bitboards."""
from pathlib import Path
import sys,re
from functools import lru_cache
assert __debug__
board=frozenset(range(81))
def transform(i,d):
    r,c=divmod(i,9)
    if d&4:r,c=c,r
    return (8-r if d&1 else r)*9+(8-c if d&2 else c)
maps=[[transform(i,d) for i in board] for d in range(8)]
assert all(set(row)==board for row in maps)
def adj(i,j):return abs(i//9-j//9)+abs(i%9-j%9)<=1
hood=[frozenset(x for x in board if adj(x,j)) for j in board]
def replay(m):
    stones=[set(),set()]
    for t,x in enumerate(m):
        assert x not in stones[0]|stones[1] and not stones[1-(t%2)]&hood[x]
        stones[t%2].add(x)
    empty=board-stones[0]-stones[1]
    return tuple(frozenset(x for x in empty if not hood[x]&enemy) for enemy in stones[::-1])
def image(pair,d):
    return tuple(frozenset(maps[d][x] for x in side) for side in pair)
def canon(p):
    return min(tuple(tuple(sorted(s)) for s in image(p,d)) for d in range(8))
@lru_cache(None)
def choices(history):
    a,b=replay(history)
    if len(history)%2:a,b=b,a
    def score(x):
        gain=sum(1 for i in a if i!=x and not hood[i]&(b-hood[x]))
        return 100*len(hood[x]&b)+18*gain-2*(abs(x//9-4)+abs(x%9-4))
    seen=set();active=[]
    for x in sorted(a,key=lambda x:(-score(x),x)):
        y=replay(history+(x,))
        key=canon(y)
        if key not in seen:
            seen.add(key); active.append((x,key))
    return active
def xy(x):return (x//9+1,x%9+1)
def audit(path,log=None):
    raw=Path(path).read_bytes()
    check,body=raw.split(b'\n',1);h=14695981039346656037
    for x in body:h=((h^x)*1099511628211)&((1<<64)-1)
    assert h==int(check)
    lines=iter(body.decode().splitlines())
    header=next(lines).split()
    assert header[1:6]==['SNORT5','15431629345048861819','9','3','15']
    facts={};index={};pending={};proven=set()
    for _ in range(15):
        row=next(lines).split()
        i,out,done=map(int,row[:3]);j,n=map(int,row[-2:])
        assert out in (0,-1)
        if out==0:
            assert n==0 and done>0
            j=choices((i,))[done-1][0]
        else:
            assert choices((i,))[done][0]==j
        opts=choices((i,j))
        if out==-1:assert n==len(opts)
        for k,(x,key) in enumerate(opts):
            ref=i,j,k
            index[ref]=(x,key)
            if out==0 or int(next(lines).split()[0])==-1:
                facts.setdefault(key,ref);proven.add(ref)
            else:pending[ref]=key
    assert next(lines)=='END'
    matched={ref:facts[key] for ref,key in pending.items() if key in facts}
    left={}
    for r,key in pending.items():
        if key not in facts:left.setdefault(key,[]).append(r)
    print('generation',header[0],'pending',len(pending),'transfer',len(matched),'distinct residuals',len(left))
    for i in (30,21,11,31):
        L=[r for r in pending if r[0]==i]
        print(xy(i),'remaining',len(L),'transfer',sum(r in matched for r in L))
        if i==30:
            for r in L:
                source=matched.get(r)
                print(' third',xy(index[r][0]),'from', (xy(source[0]),xy(source[1]),xy(index[source][0])) if source else ('shared',left[pending[r]]))
    if log:
        lines=Path(log).read_text().splitlines();seen=set()
        for line in lines:
            if not line.startswith('reuse '):continue
            m=re.fullmatch(r'reuse dst=([0-9,]+) src=([0-9,]+) cursor=(\d+)',line)
            dst,src=(tuple(map(int,x.split(','))) for x in m.groups()[:2])
            assert dst in matched and src in proven and dst not in seen
            a=replay(dst[:2]+(index[dst][0],))
            b=replay(src[:2]+(index[src][0],))
            assert any(a==image(b,d) for d in range(8))
            seen.add(dst)
        assert set(matched)==seen,(set(matched)-seen,seen-set(matched))
        print('independent replay checked',len(seen),'non-circular transfers')
    return len(matched)
if __name__=='__main__':audit(*sys.argv[1:])
