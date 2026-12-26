from pathlib import Path
import json
doc=json.loads((Path(__file__).resolve().parents[1]/'theory/certificate.json').read_text())
assert doc['black']==[2,8,12,35,50,77,78] and doc['white']==[3,7,8,13,34,44,50,51,76,78] and doc['threshold']==0
s=''
for key in ('required','forbidden'):
    data=[sum(1<<j for j,y in enumerate(doc['white']) if [x,y] in doc[key]) for x in doc['black']]
    s+='static constexpr unsigned '+key+'[]={'+','.join(map(str,data))+'};\n'
path=Path(__file__).parent/'experimental/template.inc'
if __name__=='__main__':
    assert path.read_text()==s
