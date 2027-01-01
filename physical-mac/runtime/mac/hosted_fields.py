"""Non-qualifying Instruments column diagnostics. No values or identifiers escape.

Observe the field indicated by the schema, not every <string>. An interned
reference is only described relative to earlier definitions in this file. It
can never create a marker, satisfy a join or turn an empty table into evidence.
"""
from collections import Counter
import re

MAX_IDS = 65536
MAX_COLS = 64
ID = re.compile(r'(?:0|[1-9][0-9]{0,18})')
PROFILES = {
    'os-signpost': ('MESSAGE', (12,),
        'time thread process event-type scope identifier name format-string backtrace '
        'subsystem category message emit-location'),
    'os-signpost-arg': ('VALUE', (10,),
        'time format-string identifier signpost-name name process thread subsystem category value'),
    'coreml-os-signpost': ('COREML', (4,5,10),
        'start duration full-layout-id event-label model-name model-specific-track-model-name '
        'fully-qualified-model parent-model-name model-level event-type color graph-event-label'),
}
CARRIERS = {'MESSAGE': ('os-log-metadata',), 'VALUE': ('string','uint64')}


class Columns:
    def __init__(self, schema, token, marker):
        self.profile, self.selected, layout = PROFILES.get(schema, ('OTHER',(),''))
        self.needed = dict(enumerate(layout.split(),1))
        self.width = len(self.needed)
        self.marker, self.token = marker, token
        self.column = self.row = self.field = 0
        self.seen = set()
        self.ids = {}
        self.counts = Counter()
        self.invalid = self.limit = False

    def start(self, stack, tag):
        if tag=='col' and stack[-1:]==['schema']:
            self.column+=1
            if self.row or self.column>MAX_COLS:self.invalid=True
        if tag=='row':
            self.row+=1
            self.field=0
        if stack[-1:]==['row']:
            self.field+=1

    def end(self, stack, e):
        tag=stack[-1]
        if stack[-3:]==['schema','col','mnemonic'] and self.column in self.needed:
            if (self.column in self.seen or len(e) or
                    e.text!=self.needed[self.column]):self.invalid=True
            self.seen.add(self.column)
        if 'row' not in stack:return
        if tag=='row':
            if self.field!=self.width:self.invalid=True
            return
        selected=(stack[-2]=='row' and self.field in self.selected)
        label=tag if tag in ('string','uint64','os-log-metadata') else 'other'
        values=[v for v in (e.text,e.get('fmt')) if v]
        marker=any(self.token and self.token in v and self.marker.fullmatch(v) for v in values)
        # Bounded map of only type, position and a presence bit; never store the raw value.
        ident=e.get('id')
        if ident is not None:
            if not ID.fullmatch(ident) or len(self.ids)>=MAX_IDS:
                self.limit=True
            elif ident in self.ids or 'ref' in e.attrib:
                self.ids[ident]=None
                self.invalid=True
            else:
                self.ids[ident]=(label,self.field if selected else None,marker)
        if not selected:return
        if self.profile=='COREML':
            if values:self.counts[{4:'event_label',5:'model_name',10:'event_type'}[self.field]]+=1
            return
        if tag not in CARRIERS[self.profile]:
            self.counts['other_tag']+=1
            return
        self.counts['carrier']+=1
        if len(e):
            self.counts['children']+=1
            if (len(e)==16 and [child.tag for child in e]==
                    ['narrative-text','string']*4+['narrative-text','uint64']*4):
                self.counts['typed_payload']+=1
        if e.text:self.counts['text']+=1
        if e.get('fmt'):self.counts['fmt']+=1
        if self.token and any(self.token in v for v in values):self.counts['token']+=1
        if marker:self.counts['literal']+=1
        if len(set(values))>1 and marker:self.counts['conflict']+=1
        if 'ref' in e.attrib:
            prior=self.ids.get(e.get('ref'))
            if values or len(e) or set(e.attrib)!={'ref'}:key='mixed_ref'
            elif not prior or prior[0]!=label or self.limit:key='unknown_ref'
            elif prior[1]!=self.field:key='other_column_ref'
            else:
                key='prior_ref'
                if prior[2]:self.counts['prior_literal']+=1
            self.counts[key]+=1

    def result(self):
        valid=(self.column==self.width and self.seen==self.needed.keys() and
               not self.invalid and self.profile!='OTHER')
        if self.limit:return dict(profile='LIMIT',counts={})
        if not valid:return dict(profile='UNRECOGNIZED' if self.column else 'ABSENT',counts={})
        return dict(profile=self.profile,counts=dict(self.counts))
