"""Export a human-readable index with 1-based coordinates, proof source and symmetry."""
import csv
from collections import Counter
from audit23 import *
from audit44 import image
from pathlib import Path
rows=list(csv.DictReader(open("cross23.csv")))
assert len(rows)==276 and len({(r['first'],r['third'],r['fourth'],r['fifth']) for r in rows})==276
def board(i,x,w,y):
    return replay((i,40,x,w,y))
def cell(x):
    return '(%d,%d)'%xy(x)
with open('Coverage23.csv','w',encoding='utf-8-sig',newline='') as f:
    wri=csv.writer(f)
    wri.writerow(['黑一','白二','黑三','白四','黑五','来源','断点代数','原任务黑一','原任务黑三','原任务白四','原任务黑五','原任务到目标的D4序号'])
    stats=Counter()
    for r in rows:
        i,x,w,y=map(int,list(r.values())[:4])
        s=r['source'].split('/')
        if s[0]=='open':
            wri.writerow([cell(z) for z in (i,40,x,w,y)]+['未覆盖'])
            stats[x,'open']+=1
            continue
        a,b=map(int,s[-2:])
        p,k,v=next((p,h,v) for p,plan in plans.items() for h,(t,v) in plan.items() if t==a)
        d=next(d for d in range(8) if image(board(p,a,v,b),d)==board(i,x,w,y))
        if s[0]=='hal':
            head,rr=parse(Path('prefix23/'+s[1]+'.state').read_bytes())
            assert rr[p][1][k]!='-1' and b in prefix(p,k,rr[p][1][k])[0]
        else:
            assert s[0]=='local' and any(line.split()[:6]==list(map(str,[p,40,a,v,b,0])) for line in Path('proof23.log').read_text().splitlines())
        wri.writerow([cell(z) for z in (i,40,x,w,y)]+[s[0],s[1] if s[0]=='hal' else '']+[cell(z) for z in (p,a,v,b)]+[d])
        stats[x,s[0]]+=1
        if d:stats[x,'transformed']+=1
    print(stats)
