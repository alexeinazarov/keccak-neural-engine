"""Conservative scalar-reference comparison for a bound signpost message table.

This is conditional structural evidence, not an Apple ID/ref specification.
One registry per XML export. Never expands a subtree, follows an alias, uses
a foreign table, or emits any ID or source field. Destination roles are fixed
by the exact declared message column and the observed five-leaf grammar.
"""
from collections import Counter
import re

MAX_IDS=65536
MAX_EVENTS=2_000_000
MAX_ROWS=32768
MAX_EXTRA_REFS=131072
MAX_VALUE=4096
ID=re.compile(r'0|[1-9][0-9]{0,19}')
UINT=re.compile(r'0|[1-9][0-9]{0,19}')
TAGS=('narrative-text','string','narrative-text','uint64','narrative-text')


def identifier(v):
    return bool(v and ID.fullmatch(v) and int(v)<2**64)


def explicit(e):
    """Raw decimal text, not formatted number, for uint64.
    Preserve a fixed flag when the formatter differs; reject two conflicting
    canonical numeric literals. Non-numeric leaves require one exact spelling.
    """
    if len(e) or 'ref' in e.attrib or set(e.attrib)-{'id','fmt'}:
        return None,'OPAQUE_SCALAR'
    t=e.text;f=e.get('fmt')
    if any(v is not None and len(v)>MAX_VALUE for v in (t,f)):
        return None,'SCALAR_LIMIT'
    if e.tag=='uint64':
        if not t or not UINT.fullmatch(t) or int(t)>=2**64:
            return None,'NUMERIC_TEXT_INVALID'
        if f and f!=t:
            if UINT.fullmatch(f):return None,'NUMERIC_LITERAL_CONFLICT'
            if re.fullmatch(r'[+-]?[0-9]+',f):return None,'NUMERIC_LIKE_FMT_UNRESOLVED'
            return t,'NUMERIC_FMT_DIFFERS'
        return t,'EXPLICIT_SCALAR'
    if e.tag not in TAGS:return None,'OPAQUE_SCALAR'
    values={v for v in (t,f) if v is not None and v!=''}
    if len(values)!=1:return None,'OPAQUE_OR_CONFLICTING_SCALAR'
    return next(iter(values)),'EXPLICIT_SCALAR'


def semantic(e,role,token):
    raw,status=explicit(e)
    if raw is None:return None,status
    if role==0:value='PREFIX' if raw=='v2 cap=' else None
    elif role==1:value='CAPTURE' if raw==token else None
    elif role==2:value='CALL_SEPARATOR' if raw==' call=' else None
    elif role==3:value=int(raw) if UINT.fullmatch(raw) and int(raw)<32 else None
    else:value={' mode=predict phase=B':'B',' mode=predict phase=E':'E'}.get(raw)
    return (value,status) if value is not None else (None,'SCALAR_WRONG_VALUE')


def expected(q):
    return ('PREFIX','CAPTURE','CALL_SEPARATOR',q[0],q[1])


class MessageReferences:
    def __init__(self,token):
        self.token=token
        self.defs={}
        self.positions={}
        self.sequence=0
        self.in_row=False
        self.row_index=0
        self.refs_total=0
        self.invalid_ids=0
        self.shadows=0
        self.limit=False
        self.rows=[]
        self.extra_refs=[]
        self.engineering='ABSENT'

    def start(self,e):
        if self.limit:return
        self.sequence+=1
        if self.sequence>MAX_EVENTS:
            self.limit=True;return
        if e.tag=='row':
            self.in_row=True;self.positions={};self.row_index+=1
        if 'id' in e.attrib or 'ref' in e.attrib:
            if self.in_row:self.positions[e]=self.sequence
        if 'ref' in e.attrib:self.refs_total+=1
        if 'id' not in e.attrib:return
        v=e.get('id')
        if not identifier(v):
            self.invalid_ids+=1;return
        if v in self.defs:
            self.defs[v]['shadow']=True
            self.shadows+=1
            return
        if len(self.defs)>=MAX_IDS:
            self.limit=True;return
        tag=e.tag if e.tag in (*TAGS,'os-log-metadata') else 'OTHER'
        self.defs[v]=dict(start=self.sequence,end=None,row=self.row_index if self.in_row else 0,tag=tag,
                          kind='ALIAS_OR_CYCLE' if 'ref' in e.attrib else 'UNAPPROVED_PRIOR_SOURCE',
                          role=None,value=None,shadow=False,scalar=False,own_token=False,own_carrier=False)

    def end(self,e):
        if self.limit:return
        self.sequence+=1
        if self.sequence>MAX_EVENTS:
            self.limit=True;return
        if 'id' in e.attrib:
            d=self.defs.get(e.get('id'))
            # A duplicate never overwrites the original. Preserve only a
            # presence bit for possible own-token indirect uses.
            if d is not None:
                raw,_=explicit(e)
                if e.tag=='string' and raw==self.token:d['own_token']=True
                if not d['shadow'] and d['end'] is None:
                    d['end']=self.sequence
                    d['scalar']=raw is not None

    def schema(self,e,layout):
        if not layout:return
        cols=e.findall('col')
        values=cols[layout[1][0]-1].findall('engineering-type')
        if values:
            self.engineering=('MATCH' if len(values)==1 and not len(values[0]) and
                              values[0].text=='os-log-metadata' else 'CONFLICT')

    def row(self,row,index,layout,slot,isolated):
        if self.limit:
            self.positions={};return
        try:
            carrier=None;children=[];known=set()
            if layout and layout[0] in ('MESSAGE','MESSAGE_12') and len(row)==layout[2]:
                carrier=row[layout[1][0]-1]
                if carrier.tag=='os-log-metadata':
                    children=list(carrier)
                    if [c.tag for c in children]==list(TAGS):
                        for role,c in enumerate(children):
                            # Record the observed source role even for an unapproved row.
                            d=self.defs.get(c.get('id'))
                            if d is not None and d['start']==self.positions.get(c) and not d['shadow']:
                                d['role']=role
                        if slot is not None:known=set(children)
                    if slot is not None:
                        d=self.defs.get(carrier.get('id'))
                        if d is not None:d['own_carrier']=True

            # Never expand references outside the precise destination typed leaf.
            # Remember possible reuse of an own-token or own-carrier definition,
            # including indirect-only message rows, without treating it as an event.
            for e in row.iter():
                if 'ref' in e.attrib and e not in known:
                    if len(self.extra_refs)>=MAX_EXTRA_REFS:
                        self.limit=True;return
                    self.extra_refs.append((index,e.get('ref'),self.positions.get(e),
                                            e.tag if e.tag in (*TAGS,'os-log-metadata') else 'OTHER'))
            if slot is None:return
            if len(self.rows)>=MAX_ROWS:
                self.limit=True;return
            q=expected(slot)
            target=dict(row=index,q=slot,isolated=isolated==slot,parts=[],flags=set())
            self.rows.append(target)
            flags=target['flags']
            if not target['isolated']:flags.add('ROW_NOT_ISOLATED')
            if not known:
                flags.add('OTHER_TYPED_LAYOUT');return
            if (carrier.text or '').strip():
                flags.add('CARRIER_MIXED_TEXT');target['isolated']=False
            if any(len(c) or (c.tail or '').strip() for c in children):
                flags.add('UNSUPPORTED_TYPED_STRUCTURE');target['isolated']=False
            if self.engineering=='CONFLICT':
                flags.add('ENGINEERING_TYPE_CONFLICT');target['isolated']=False
            flags.add('FIVE_TYPED_FIELDS')
            for role,c in enumerate(children):
                if 'ref' in c.attrib:
                    flags.add('NESTED_REFERENCE')
                    mixed=(set(c.attrib)!={'ref'} or bool(len(c)) or bool((c.text or '').strip()))
                    target['parts'].append(dict(ref=c.get('ref'),role=role,tag=c.tag,row=index,
                                                start=self.positions.get(c),mixed=mixed))
                    continue
                flags.add('NESTED_DIRECT')
                value,status=semantic(c,role,self.token)
                flags.add(status)
                target['parts'].append(dict(direct=value,role=role,direct_status=status,raw=bool(c.text)))
                if 'id' not in c.attrib:continue
                d=self.defs.get(c.get('id'))
                if d is None or d['shadow'] or d['start']!=self.positions.get(c):continue
                if status=='SCALAR_WRONG_VALUE' or (value is not None and value!=q[role]):
                    d['kind']='CONTRADICTORY_DEFINITION'
                elif not target['isolated']:
                    d['kind']='UNAPPROVED_PRIOR_SOURCE'
                elif value is None:
                    d['kind']='OPAQUE_DEFINITION'
                else:
                    d['kind']='APPROVED_SCALAR'
                    d['value']=value
                    d['raw']=bool(c.text)
        finally:
            self.in_row=False
            self.positions={}

    def resolve(self,part):
        v=part['ref']
        if part['mixed']:return None,'MIXED_REF'
        if not identifier(v):return None,'NONCANONICAL_REF'
        d=self.defs.get(v)
        if d is None:return None,'UNRESOLVED_LOCAL'
        if d['shadow']:return None,'SHADOWED_ID'
        if d['kind']=='ALIAS_OR_CYCLE':return None,'ALIAS_OR_CYCLE'
        if d['end'] is None or not part['start'] or d['end']>=part['start']:
            return None,'FORWARD_OR_UNCLOSED'
        if d['tag']!=part['tag']:return None,'WRONG_TAG'
        if d['role'] is not None and d['role']!=part['role']:return None,'WRONG_ROLE'
        if d['kind']!='APPROVED_SCALAR':
            if d['kind']=='UNAPPROVED_PRIOR_SOURCE' and d['scalar']:
                return None,'UNAPPROVED_PRIOR_SCALAR'
            return None,d['kind']
        if self.invalid_ids:return None,'AMBIGUOUS_ID_INVENTORY'
        return d['value'],'RESOLVED_PRIOR_SCALAR'

    def source_relation(self,part):
        d=self.defs.get(part['ref'])
        if (d is None or d['shadow'] or d['end'] is None or not part['start'] or
                d['end']>=part['start']):return None
        return ('PRIOR_CLOSED_SAME_ROW' if d['row']==part['row'] else
                'PRIOR_CLOSED_EARLIER_ROW' if d['row'] else 'PRIOR_CLOSED_BEFORE_ROWS')

    def finish(self,display_state,summary):
        if self.limit:return dict(state='SCOPE_LIMIT',scope='SAME_TABLE_SCALAR_REFERENCE_DIAGNOSTIC_ONLY')
        outcome=Counter();relations=Counter();row_flags=Counter();locations=[]
        possible_rows=set();possible_refs=0
        for row,v,start,tag in self.extra_refs:
            d=self.defs.get(v)
            if d is not None and (d['own_token'] or d['own_carrier']):
                possible_rows.add(row);possible_refs+=1
        direct=assisted=contradiction=unresolved=0
        for row in self.rows:
            flags=row['flags']
            if len(row['parts'])!=5:
                unresolved+=1;row_flags.update(flags);continue
            values=[];has_ref=False;raw=True
            for part in row['parts']:
                if 'direct' in part:
                    value=part['direct']
                    raw=raw and part['raw']
                else:
                    has_ref=True;value,reason=self.resolve(part)
                    outcome[reason]+=1;flags.add(reason)
                    if reason=='RESOLVED_PRIOR_SCALAR':
                        raw=raw and self.defs[part['ref']]['raw']
                    relation=self.source_relation(part)
                    if relation:relations[relation]+=1
                values.append(value)
            want=expected(row['q'])
            if (any(p.get('direct_status')=='SCALAR_WRONG_VALUE' for p in row['parts']) or
                    any(a is not None and a!=b for a,b in zip(values,want))):
                flags.add('TYPED_DISPLAY_CONTRADICTION');contradiction+=1
            elif any(v is None for v in values) or not row['isolated']:
                flags.add('TYPED_UNRESOLVED');unresolved+=1
            else:
                flags.add('REFERENCE_ASSISTED_AGREES' if has_ref else 'DIRECT_TYPED_AGREES')
                # Report what the typed reader needed; refs inherit the source
                # leaf's channel. No text, intern ID or token is retained.
                flags.add('ALL_FIVE_TEXT_BACKED' if raw else 'DEPENDS_ON_LEAF_FMT')
                if has_ref:assisted+=1
                else:direct+=1
                locations.append((row['row'],row['q']))
            row_flags.update(flags)
        result=summary(locations)
        padded=(display_state=='EXACT_64_PADDED_DISPLAY_ONLY' and self.engineering=='MATCH'
                and row_flags['ALL_FIVE_TEXT_BACKED']==64 and not row_flags['DEPENDS_ON_LEAF_FMT'])
        exact=((display_state=='EXACT_64_DISPLAY_TEXT_ONLY' or padded) and result['sequence']=='EXPECTED'
               and len(self.rows)==64 and not self.invalid_ids and not self.shadows
               and self.engineering!='CONFLICT' and not possible_rows
               and not contradiction and not unresolved)
        return dict(state='EXACT_64_TYPED_SCALARS_AGREE_ONLY' if exact else 'INCOMPLETE_OR_CONFLICT',
                    scope='SAME_TABLE_SCALAR_REFERENCE_DIAGNOSTIC_ONLY',
                    engineering_type=self.engineering,
                    id_definitions=len(self.defs),noncanonical_id_occurrences=self.invalid_ids,
                    shadowed_id_occurrences=self.shadows,all_reference_occurrences=self.refs_total,
                    display_rows=len(self.rows),direct_agree_rows=direct,reference_assisted_agree_rows=assisted,
                    contradictory_rows=contradiction,unresolved_rows=unresolved,
                    row_flags=dict(row_flags),reference_outcomes=dict(outcome),
                    prior_definition_relations=dict(relations),
                    possible_own_indirect_rows=len(possible_rows),possible_own_indirect_refs=possible_refs,
                    typed_agreement=result)


def unavailable():
    return dict(state='UNAVAILABLE',scope='SAME_TABLE_SCALAR_REFERENCE_DIAGNOSTIC_ONLY',
                reason='OPTIONAL_REFERENCE_READER_ERROR')


class OptionalReferences:
    """Reference telemetry must never erase the independent display observation."""
    def __init__(self,token):
        try:self.reader=MessageReferences(token)
        except Exception:self.reader=None

    def observe(self,method,*args):
        if self.reader is None:return
        try:getattr(self.reader,method)(*args)
        except Exception:self.reader=None

    def finish(self,*args):
        if self.reader is None:return unavailable()
        try:return self.reader.finish(*args)
        except Exception:return unavailable()
