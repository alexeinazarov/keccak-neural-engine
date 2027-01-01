"""Failure-only, structural explanation of the hosted marker screen.

Never qualifies an event, follows an interned reference, emits raw text, or
changes the strict screen. Every endpoint count is per XML table/projection.
"""
from collections import Counter
import re
import xml.etree.ElementTree as ET
from hosted_fields import PROFILES, CARRIERS
from hosted_echo import classify, ACCEPT

CAP=64*1024**2
ROWS=32768
ELEMENTS=4096
VALUE=4096
PREFIX='v2 cap='
STRICT_TAGS={'data','message','eventMessage','payload','argument'}
MARK=re.compile(r'v2 cap=([a-f0-9]{32}) call=(0|[1-9][0-9]?) mode=(predict|gpu|cpu) phase=([BE])')
# Only whole-field, explicit, horizontal-whitespace variants. Not substring salvage.
LEX=re.compile(r'[ \t]*v2 cap=([a-f0-9]{32})[ \t]+call=(0|[1-9][0-9]?)[ \t]+mode=predict[ \t]+phase=([BE])[ \t]*')
CAPTURE=re.compile(r'v2 cap=([a-f0-9]{32})(?![a-fA-F0-9])')


def endpoint(s,token):
    m=LEX.fullmatch(s)
    if m and m[1]==token and int(m[2])<32:return int(m[2]),m[3]
    return None


# For collision detection only. The bounded, canonical spine can appear with trailing
# display context; it is not admitted as a candidate through this function.
INLINE=re.compile(r'v2 cap=([a-f0-9]{32})[ \t]+call=(0|[1-9][0-9]?)[ \t]+mode=predict[ \t]+phase=([BE])(?=$|[ \t\r\n,;|)\]"\'])')


def hinted_endpoint(s,token):
    if len(s)>VALUE:return None
    m=INLINE.search(s)
    if m and m[1]==token and int(m[2])<32:return int(m[2]),m[3]
    return None


def split_shape(s,token,flags):
    """Report a separation in ONE scalar only. No repair, joining or qualification."""
    if PREFIX not in s:return
    flags.add('PREFIX_TOKEN_SAME_SCALAR')
    if s.count(PREFIX)!=1 or s.count(token)!=1:
        flags.add('SEPARATOR_AMBIGUOUS');return
    left,_,right=s.partition(token)
    if PREFIX not in left:
        flags.add('TOKEN_BEFORE_PREFIX');return
    leading,_,gap=left.partition(PREFIX)
    suffix=right
    if gap in ('"',"'") and right.startswith(gap):
        flags.add('TOKEN_DOUBLE_QUOTED' if gap=='"' else 'TOKEN_SINGLE_QUOTED')
        suffix=right[1:]
    elif re.fullmatch(r'[ \t]{1,8}',gap):
        flags.add('TOKEN_HORIZONTAL_PADDING')
    elif gap and len(gap)<=8 and all(x.isspace() for x in gap):
        flags.add('TOKEN_OTHER_WHITESPACE');return
    elif gap.startswith('%'):
        flags.add('TOKEN_AFTER_FORMAT_SPECIFIER');return
    else:
        flags.add('TOKEN_OTHER_SEPARATOR');return
    # A whole, well-formed remainder is informative but cannot establish a marker.
    if leading:flags.add('LEADING_CONTEXT')
    tail=re.fullmatch(r' call=(0|[1-9][0-9]?) mode=predict phase=([BE])',suffix)
    if tail and int(tail[1])<32:
        flags.add('SEPARATED_EXACT_REMAINDER')
        if not leading:return int(tail[1]),tail[2]
    else:
        flags.add('SEPARATED_OTHER_REMAINDER')
        for key in ('call','mode','phase'):
            if ' '+key+'=' not in suffix:flags.add('SEPARATED_MISSING_'+key.upper())
    return None


def shape(s,token,flags):
    """Fixed, overlapping reason enums. No untrusted literal is returned."""
    if PREFIX in s:flags.add('PREFIX')
    if len(s)>VALUE:
        if token in s:flags.update(('TOKEN','VALUE_LIMIT'))
        if PREFIX in s:flags.add('VALUE_LIMIT')
        return
    if any(m[1]!=token for m in CAPTURE.finditer(s)):flags.add('FOREIGN_CAPTURE')
    if (PREFIX in s or token in s) and any(x in s for x in ('%{','%@','%llu','%d')):
        flags.add('FORMAT_SPECIFIER')
    if token not in s:return
    flags.add('TOKEN')
    if s.count(token)!=1:flags.add('MULTIPLE_TOKEN_VALUE')
    if len(s)==32 and s==token:flags.add('TOKEN_ONLY')
    if PREFIX+token not in s:
        flags.add('PREFIX_NOT_ADJACENT')
        return split_shape(s,token,flags)
    flags.add('ADJACENT_PREFIX_TOKEN')
    at=s.find(PREFIX+token)
    rest=s[at+len(PREFIX+token):]
    if at:flags.add('LEADING_CONTEXT')
    if rest and rest[0] in '0123456789abcdefABCDEF':flags.add('TOKEN_BOUNDARY')
    if MARK.fullmatch(s):flags.add('CANONICAL_TEXT')
    elif endpoint(s,token) is not None:flags.add('HORIZONTAL_WHITESPACE_VARIANT')
    # Keys inspected only after the actual matching capture, not in unrelated values.
    classified={}
    for key in ('call','mode','phase'):
        found=re.findall(r'(?<![A-Za-z0-9_])'+key+r'=([^ \t\r\n,;|]{0,128})',rest)
        base=key.upper()
        if not found:flags.add(base+'_MISSING');continue
        if len(found)>1:flags.add(base+'_MULTIPLE');continue
        val=found[0];classified[key]=val
        if key=='call':
            if not re.fullmatch(r'0|[1-9][0-9]?',val):flags.add('CALL_MALFORMED')
            elif int(val)>=32:flags.add('CALL_OUT_OF_RANGE')
            else:flags.add('CALL_VALID')
        elif key=='mode':flags.add('MODE_PREDICT' if val=='predict' else 'MODE_OTHER')
        else:flags.add('PHASE_VALID' if val in ('B','E') else 'PHASE_INVALID')
    # Recognize the clean key-value spine, even when values are wrong.
    spine=re.match(r'([ \t]+)call=([^ \t\r\n,;|]+)([ \t]+)mode=([^ \t\r\n,;|]+)([ \t]+)phase=([BE])',rest)
    if spine:
        if [spine[i] for i in (1,3,5)]!=[' ',' ',' ']:flags.add('SEPARATOR_VARIANT')
        if spine.end()!=len(rest):flags.add('TRAILING_CONTEXT')
    elif all(k in classified for k in ('call','mode','phase')):
        flags.add('FIELD_ORDER_OR_SEPARATOR')
    else:flags.add('INCOMPLETE_SPINE')


def scalar(e):
    if len(e) or 'ref' in e.attrib or set(e.attrib)-{'id','fmt'}:return None
    vals={v for v in (e.text,e.get('fmt')) if v is not None and v!=''}
    if len(vals)!=1:return None
    s=next(iter(vals))
    return s if len(s)<=VALUE else None


def typed(carrier,token,flags):
    """Only the explicit Probe predict marker's 2-argument typed layout.

    No token/call/phase synthesis across unrelated children, rows, or references.
    A reconstructed string is a diagnostic candidate, never a strict literal.
    """
    children=list(carrier)
    if not children:return None
    flags.add('TYPED_CHILDREN')
    flags.add({1:'TYPED_ARITY_ONE',3:'TYPED_ARITY_THREE',5:'TYPED_ARITY_FIVE',
               7:'TYPED_ARITY_SEVEN',9:'TYPED_ARITY_NINE'}.get(len(children),'TYPED_ARITY_OTHER'))
    names={c.tag for c in children}
    for name,key in [('narrative-text','NARRATIVE'),('string','STRING'),('uint64','UINT64')]:
        if name in names:flags.add('TYPED_HAS_'+key)
    if names-{'narrative-text','string','uint64'}:flags.add('TYPED_OTHER_TAG')
    if any('ref' in c.attrib for c in children):flags.add('TYPED_HAS_REFERENCE')
    if any(len(c) for c in children):flags.add('TYPED_HAS_NESTED_CHILD')
    if [c.tag for c in children]!=['narrative-text','string','narrative-text','uint64','narrative-text']:
        flags.add('TYPED_LAYOUT_OTHER');return None
    values=[scalar(c) for c in children]
    if any(v is None for v in values) or any((c.tail or '').strip() for c in children):
        flags.add('TYPED_OPAQUE_OR_CONFLICT');return None
    a,t,b,n,c=values
    if a!='v2 cap=' or t!=token or b!=' call=' or c not in (' mode=predict phase=B',' mode=predict phase=E'):
        flags.add('TYPED_TEMPLATE_MISMATCH');return None
    combined=''.join(values)
    result=endpoint(combined,token)
    if result is None:flags.add('TYPED_ENDPOINT_INVALID')
    else:flags.add('TYPED_TEMPLATE_EXACT')
    return result


def declaration(e,schema):
    profile, positions, names=PROFILES.get(schema,('OTHER',(),''))
    # Exactly one direct mnemonic per column in the correct order.
    cols=e.findall('col')
    if (e.get('name')!=schema or len(cols)!=len(names.split()) or not positions or
        any(len(c.findall('mnemonic'))!=1 or len(c.find('mnemonic')) or
            c.find('mnemonic').text!=n for c,n in zip(cols,names.split()))):
        return None
    return profile,positions,len(cols)


def row_shape(row,layout,token):
    flags=set()
    fields=list(row)
    if not layout:flags.add('COLUMN_LAYOUT_UNRECOGNIZED')
    elif len(fields)!=layout[2]:flags.add('ROW_WIDTH_MISMATCH')
    carrier=None
    if layout and len(fields)==layout[2] and layout[0] in CARRIERS:
        selected=fields[layout[1][0]-1]
        if selected.tag in CARRIERS[layout[0]]:carrier=selected
        else:flags.add('DECLARED_CARRIER_WRONG_TAG')
    outside=False;candidate_values=set();display_endpoints=set();typed_value=None;source=set()
    for field in [row]+fields:
        # Row attributes/text and tails are not direct marker fields.
        descendants=(row,) if field is row else field.iter()
        for e in descendants:
            for val,channel in ((e.text,'TEXT'),(e.get('fmt'),'FMT'),(e.tail,'TAIL')):
                if not val:continue
                split_hint=shape(val,token,flags)
                if split_hint is not None:display_endpoints.add(split_hint)
                if token not in val:continue
                flags.add(channel+'_TOKEN')
                if field is not carrier or channel=='TAIL':
                    outside=True;flags.add('TOKEN_OUTSIDE_CARRIER')
                else:
                    flags.add('TOKEN_IN_DECLARED_CARRIER')
                    if e is not carrier:flags.add('NESTED_TOKEN_IN_CARRIER')
                    else:
                        flags.add('CARRIER_'+channel+'_TOKEN')
                        if len(e):flags.add('CARRIER_'+channel+'_TOKEN_WITH_CHILDREN')
                if e is not field or field is row:flags.add('NOT_DIRECT_FIELD')
                if e.tag not in STRICT_TAGS:flags.add('STRICT_WRONG_TAG')
                if len(e):flags.add('STRICT_HAS_CHILDREN')
                if 'ref' in e.attrib:flags.add('OPAQUE_REFERENCE')
                if e is carrier and channel in ('TEXT','FMT') and len(val)<=VALUE:
                    display=hinted_endpoint(val,token)
                    if display is not None:display_endpoints.add(display)
                    q=endpoint(val,token)
                    if q is not None:
                        candidate_values.add(q);source.add(channel)
    if 'PREFIX' in flags and 'TOKEN' in flags and 'ADJACENT_PREFIX_TOKEN' not in flags:
        flags.add('PREFIX_TOKEN_NOT_CONTIGUOUS_IN_ROW')
    if 'TOKEN' in flags and 'PREFIX' not in flags:flags.add('TOKEN_WITHOUT_PREFIX_IN_ROW')
    if 'PREFIX' in flags and 'TOKEN' not in flags:flags.add('PREFIX_WITHOUT_TOKEN_IN_ROW')
    if carrier is not None:
        typed_value=typed(carrier,token,flags)
        if typed_value is not None:
            candidate_values.add(typed_value);source.add('TYPED')
        # If both direct representations purport to be messages, require the same
        # complete endpoint. Whitespace-only XML indentation is not a value.
        direct=[v for v in (carrier.text,carrier.get('fmt')) if v and v.strip()]
        if len(set(direct))>1 and (len(direct)!=2 or endpoint(direct[0],token) is None or
                                   endpoint(direct[0],token)!=endpoint(direct[1],token)):
            flags.add('TEXT_FMT_CONFLICT')
            candidate_values.clear()
        if 'TYPED_ARITY_FIVE' in flags and 'TYPED_LAYOUT_OTHER' not in flags and typed_value is None:
            flags.add('TYPED_COHORT_UNRESOLVED')
            candidate_values.clear()
        if 'ref' in carrier.attrib or set(carrier.attrib)-{'id','fmt'}:
            if candidate_values:flags.add('OPAQUE_OR_FOREIGN_CARRIER_ATTRIBUTES')
            candidate_values.clear()
    if len(candidate_values|display_endpoints)>1:
        flags.add('CONFLICTING_ENDPOINTS')
        candidate_values.clear()
    if candidate_values and (outside or 'FOREIGN_CAPTURE' in flags or 'MULTIPLE_TOKEN_VALUE' in flags
                             or 'VALUE_LIMIT' in flags):
        flags.add('AMBIGUOUS_SOURCES')
        candidate_values.clear()
    if len(candidate_values)!=1:return flags,None
    for s in source:flags.add('CANDIDATE_'+s)
    return flags,next(iter(candidate_values))


def candidate_summary(seq):
    counts=Counter(seq)
    expected={(i,k) for i in range(32) for k in 'BE'}
    unique=len(counts)
    order='INCOMPLETE'
    want=[(i,k) for i in range(32) for k in 'BE']
    if seq==want:order='EXPECTED'
    elif any(a>b for a,b in zip(list(dict.fromkeys(seq)),list(dict.fromkeys(seq))[1:])):order='REORDERED'
    elif len(seq)!=unique:order='DUPLICATED'
    return dict(rows=len(seq),unique=unique,missing_candidates=len(expected-set(counts)),
        duplicates=len(seq)-unique,complete_call_pairs=sum((i,'B') in counts and (i,'E') in counts for i in range(32)),
        begins=sum(v for (_,k),v in counts.items() if k=='B'),ends=sum(v for (_,k),v in counts.items() if k=='E'),
        sequence=order,per_call=[[counts[i,'B'],counts[i,'E']] for i in range(32)])


def column_shape(e,schema):
    profile,positions,names=PROFILES.get(schema,('OTHER',(),''))
    cols=e.findall('col')
    declared=[c.findtext('mnemonic','') if len(c.findall('mnemonic'))==1 else '' for c in cols]
    expected=names.split()
    return dict(columns=len(cols),expected_columns=len(expected),
                matching_positions=sum(a==b for a,b in zip(expected,declared)),
                target_mnemonic_positions=[i for i,n in enumerate(declared,1)
                                           if n in {expected[j-1] for j in positions}])


def inspect(path,item,token,toc,sha):
    # The caller already bound the full cohort. Re-check bytes and structure for this pass.
    if path.is_symlink() or not path.is_file() or sha(path)!=item['sha256']:
        raise ValueError('unbound bytes')
    stack=[];layout=None;column_diagnostic=None;nodes=declarations=rows=0;echo=None
    flags=Counter();candidates=[];elements=0
    for ev,e in ET.iterparse(path,events=('start','end')):
        if ev=='start':
            if len(stack)>=256 or '}' in e.tag or any('}' in k for k in e.attrib):
                raise ValueError('xml structure')
            if e.tag=='node':
                nodes+=1
                if stack and [x.tag for x in stack]!=['trace-query-result']:
                    raise ValueError('xml scope')
                echo=classify(e.get('xpath'),item,toc)
                if echo not in ACCEPT:raise ValueError('selector')
                if echo=='POSITIONAL' and [x.tag for x in stack]!=['trace-query-result']:
                    raise ValueError('positional scope')
            if e.tag=='row':
                if not stack or stack[-1].tag!='node':raise ValueError('row scope')
                elements=0;rows+=1
                if rows>ROWS:raise ValueError('row limit')
            elements+=1
            if elements>ELEMENTS:raise ValueError('element limit')
            stack.append(e);continue
        if e.tag=='schema':
            declarations+=1
            if len(stack)<2 or stack[-2].tag!='node' or declarations>1 or rows:
                raise ValueError('schema scope')
            if e.get('name')!=item['schema']:raise ValueError('schema identity')
            layout=declaration(e,item['schema'])
            column_diagnostic=column_shape(e,item['schema'])
        if e.tag=='row':
            r,q=row_shape(e,layout,token);flags.update(r)
            if q is not None:candidates.append(q)
        # Keep whole schema/row until its own end for exact direct-child inspection.
        if not any(x.tag in ('schema','row') for x in stack[:-1]):
            if len(stack)>1:stack[-2].remove(e)
            e.clear()
        stack.pop()
    if (nodes!=1 or (echo=='POSITIONAL' and declarations!=1) or
        rows!=item['rows'] or sha(path)!=item['sha256']):raise ValueError('changed XML')
    return dict(ordinal=item['toc_ordinal'],rows=rows,
                profile=layout[0] if layout else 'UNRECOGNIZED',
                declaration=column_diagnostic,
                row_flags=dict(flags),candidates=candidate_summary(candidates))


def explain(folder,items,token,toc,sha):
    if not re.fullmatch('[a-f0-9]{32}',token):return dict(state='UNBOUND_TOKEN')
    selected=[t for t in items if t['schema'].casefold() in
              {'os-signpost','ossignpostintervals','os-signpost-intervals','os-signpost-arg'}]
    if any(not re.fullmatch(r'table-[0-9]+\.xml',t['file']) or (folder/t['file']).is_symlink()
           for t in selected):raise ValueError('file')
    if sum(t['rows'] for t in selected)>ROWS or sum((folder/t['file']).stat().st_size for t in selected)>CAP:
        return dict(state='SCOPE_LIMIT')
    results=[]
    for t in selected:
        # The bind has already verified the path grammar; independently preserve the same limit.
        if not re.fullmatch(r'table-[0-9]+\.xml',t['file']):raise ValueError('file')
        results.append(inspect(folder/t['file'],t,token,toc,sha))
    return dict(state='STRUCTURAL_ONLY',scope='PER_TABLE_NOT_EVENT_OR_DEVICE',
                rows=sum(r['rows'] for r in results),expected_endpoints=64,tables=results)
