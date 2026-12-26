from audit23 import *
from tempfile import TemporaryDirectory
import tempfile
f=Path('prefix23/17746.state')
raw=f.read_bytes()
log=Path("proof23.log").read_text().splitlines()
with TemporaryDirectory() as tmp:
 p=Path(tmp)/'test.log'
 group=[s for s in log if s.startswith('21 ')]
 p.write_text('\n'.join(group))
 assert 21 in check(raw,p,False)[0]
 p.write_text('')
 assert 21 not in check(raw,p,False)[0]
 bad=group[0].split();bad[5]='1'
 for s in (' '.join(bad),group[0]+'\n'+group[0], '21 40 29 10 40 0 10 1.0'):
  p.write_text(s)
  try:verify_local(p)
  except AssertionError:pass
  else:raise ValueError(s)
 try:parse(raw[:-4]+b'BAD\n')
 except AssertionError:pass
 else:raise ValueError('bad checksum accepted')
print("Verified inclusion, missing coverage, contrary result, duplicate, illegal move and damaged checkpoint checks")
latest=sorted(Path('prefix23').glob('*.state'))[-1].read_bytes()
if 11 in check(latest,"proof23.log",False)[0]:
 with TemporaryDirectory() as tmp:
  p=Path(tmp)/'test.log'
  p.write_text('')
  assert 11 not in check(latest,p,False)[0]
  for k in range(len(log)-1,-1,-1):
   if not log[k].startswith('11 '):continue
   p.write_text('\n'.join(log[:k]+log[k+1:]))
   if 11 not in check(latest,p,False)[0]:
    print('Removing one essential fifth move prevents import for (2,3)',log[k])
    break
  else:raise ValueError('no essential proof found')
