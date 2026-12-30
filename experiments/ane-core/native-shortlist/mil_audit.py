"""Limited grammar for flat, single-output text MIL. Unknowns block eligibility."""
import json,re,hashlib,collections
from pathlib import Path
def fail(test,why):
    if not test:raise ValueError(why)
def digest(b):return hashlib.sha256(b).hexdigest()
def ordered_pairs(mil,plan):
    # Reject multi-output, nested and unparsed assignments in a function.
    # This intentionally has no permissive recovery to an operation count alone.
    fail(mil.count('func ')==1 and 'main' in mil,'function grammar')
    pairs=[];body=False
    for line in mil.splitlines():
        s=line.strip()
        if 'func ' in s:body=True;continue
        if not body or not s or s.startswith(('//','}')):continue
        fail(not ('block(' in s or '->' in s or s.endswith('{')),'nested or unknown MIL')
        if '=' not in s:
            fail(s in ('{',';') or s.startswith('return '),'unparsed body line');continue
        fail(';' not in s.rstrip(';'),'multiple or ambiguous statements on one line')
        m=re.fullmatch(r'(.+?)\s+([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*\(.*',s)
        fail(m and '=' not in m[1] and not m[1].endswith(',') and not re.search(r'\)\s*,\s*\w+',m[1]),'unsupported assignment')
        pairs.append((m[3],m[2]))
    norm=[]
    for i,x in enumerate(plan):
        fail(x['ordinal']==i and x['nested_blocks']==0 and len(x['outputs'])==1 and 'query_error' not in x,'unknown plan')
        norm.append((x['op'].removeprefix('ios18.'),x['outputs'][0]))
    fail(pairs and pairs==norm and len(set(pairs))==len(pairs),'ordered pairs differ')
    return pairs
def compare(d):
    d=Path(d);read=lambda n:json.loads((d/n).read_text())
    binding=read('binding.json');plan=read('plan.json')
    b=(d/'model.mlmodelc/model.mil').read_bytes()
    fail(digest(b)==binding['compiled_files']['model.mil'],'MIL binding')
    pairs=ordered_pairs(b.decode('utf-8'),plan)
    num=sum(x[0]!='const' for x in pairs);fail(num==binding['program']['ops'],'program count')
    return dict(schema='mil-comparison/2.1',status='ordered_pairs_match',count=len(pairs),nonconstant=num,
       preferred=dict(collections.Counter(str(x['preferred']) for x in plan if x['op'].removeprefix('ios18.')!='const')),
       plan_sha256=digest((d/'plan.json').read_bytes()),binding_sha256=digest((d/'binding.json').read_bytes()),
       mil_sha256=digest(b),pairs_sha256=digest(json.dumps(pairs,separators=(',',':')).encode()),placement='unknown')
