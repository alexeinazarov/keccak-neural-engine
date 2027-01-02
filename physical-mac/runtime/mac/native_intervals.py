"""Optional Apple automatic interval modeler for the hosted recorder.

Package syntax: Apple WWDC18 session 410 (slides 104-109), WWDC19 414.
CLI build/record invocation: Chromium crossbench commit
47a512ee1493874cea6db9598fc2e78b95622598, instrument_package.py.
No install, plugin injection, sudo, third party binary, or extra recording.
A package must build locally, and a recording must produce its actual table.
No result here qualifies transport, exclusivity, or execution placement.
"""
import platform
from pathlib import Path
import re
import subprocess as sp
import time
import xml.etree.ElementTree as ET

SCHEMA = 'keccak-study-native-prediction-interval'
TITLE = 'Keccak Native Interval Check'
SOURCE = Path(__file__).with_name('native_prediction.instrpkg')
MAX_XML = 8 * 1024**2
MAX_IDS = 65536
MAX_ROWS = 1024
MAX_UINT = (1 << 64)-1
COLUMNS = ('start','duration','capture-b','capture-e','call-b','call-e')
FIELD_TYPES = {'start':{'start-time','event-time'}, 'duration':{'duration'},
               'capture-b':{'string'}, 'capture-e':{'string'},
               'call-b':{'string','uint64'}, 'call-e':{'string','uint64'},
               'process':{'process'}, 'thread':{'thread'}}


def prepare(work_dir, record_help):
    """Return {state,record_args}; keep builder output local and bounded in time.

    BUILT is a compile result, not proof that the recorder accepts the package.
    Any failure yields no record args. No result file supplies shell arguments.
    """
    def result(state, args=None, *, exit_code=None, location=None):
        out=dict(state=state, record_args=args or [])
        if type(exit_code) is int and -255<=exit_code<=255:
            out['exit_code']=exit_code
        if location is not None:
            out['line'],out['column']=location
        return out
    if platform.system() != 'Darwin':
        return result('NON_MAC')
    if not isinstance(record_help, str) or not all(
            re.search(r'(?<![\w-])'+re.escape(flag)+r'(?![\w-])',record_help)
            for flag in ('--package','--instrument')):
        return result('OPTIONS_UNAVAILABLE')
    deadline = time.monotonic()+35
    def remaining():
        return max(.1, deadline-time.monotonic())
    try:
        # xcrun honors DEVELOPER_DIR; ask the same tool which Xcode it uses.
        p = sp.run(['/usr/bin/xcrun','--find','instrumentbuilder'],
                   capture_output=True,text=True,timeout=min(5,remaining()),check=False)
        if p.returncode != 0:
            return result('TOOL_UNAVAILABLE')
        tool = Path(p.stdout.strip())
        if not tool.is_absolute() or not tool.is_file():
            return result('TOOL_UNAVAILABLE')
        # A tool may live under Developer/usr/bin or Instruments.app itself.
        choices=[a/'Applications/Instruments.app/Contents/Packages'
                 for a in tool.parents if a.name=='Contents' and a.parent.suffix=='.app']
        matches=[a for a in choices if a.is_dir()]
        if len(matches)!=1:
            return result('PACKAGES_UNAVAILABLE')
        packages=matches[0]
        names = [q.stem for q in sorted(packages.glob('*.instrdst'))
                 if not q.is_symlink() and (q.is_dir() or q.is_file())]
        if not 1 <= len(names) <= 256 or any(not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._ +()-]{0,127}',n) for n in names):
            return result('PACKAGES_UNAVAILABLE')
        if not SOURCE.is_file() or SOURCE.is_symlink():
            return result('SOURCE_UNAVAILABLE')
        d = Path(work_dir)/'native-interval-preflight'
        d.mkdir(mode=0o700)
        built=d/'prediction.instrdst'
        command=['/usr/bin/xcrun','instrumentbuilder','-i',str(SOURCE),'-o',str(built),'-L',str(packages)]
        for name in names:
            command.extend(('-l',name))
        # Never pass the builder's stderr to a public report. The output is useful
        # only for this one fresh attempt; stale output cannot be accepted.
        with (d/'builder.log').open('xb') as log:
            completed=sp.run(command,stdout=log,stderr=sp.STDOUT,timeout=remaining(),check=False)
        if completed.returncode != 0:
            # One optional source location only, on our exact checked-in path.
            # Do not expose builder messages, file paths or hashes of raw logs.
            location=None
            logpath=d/'builder.log'
            if logpath.stat().st_size<=1024**2:
                pattern=re.escape(str(SOURCE))+r':([1-9][0-9]{0,3}):([1-9][0-9]{0,3}):'
                m=re.search(pattern,logpath.read_text(errors='replace'))
                if m:
                    line,col=map(int,m.groups())
                    source_lines=SOURCE.read_text().splitlines()
                    if line<=len(source_lines) and col<=len(source_lines[line-1])+1:
                        location=(line,col)
            return result('BUILD_FAILED',exit_code=completed.returncode,location=location)
        if built.is_symlink() or not (built.is_file() or built.is_dir()):
            return result('NO_PACKAGE')
        return result('BUILT',['--package',str(built),'--instrument',TITLE])
    except sp.TimeoutExpired:
        return result('BUILD_TIMEOUT')
    except (OSError,ValueError,TypeError):
        return result('PREFLIGHT_ERROR')


def _number(text):
    if not isinstance(text,str) or not re.fullmatch(r'(?:0|[1-9][0-9]{0,19})',text):
        raise ValueError('bad number')
    n=int(text)
    if n > MAX_UINT:
        raise ValueError('bad number')
    return n


def _resolve(element, ids):
    # ID namespaces are scoped to this file; strictly backward, same-type
    # references only. Never infer a typed value from display fmt.
    ref=element.get('ref')
    if ref is None:
        return element
    if len(element) or element.text or not set(element.attrib)<={'ref','fmt'}:
        raise ValueError('mixed ref')
    obj=ids.get(ref)
    if obj is None or obj.tag!=element.tag or ('fmt' in element.attrib and element.get('fmt')!=obj.get('fmt')):
        raise ValueError('unresolved ref')
    return obj


def _register(element,ids,depth=0):
    # Resolve each reference when encountered. Definitions are usable only
    # once complete: reject forward and ancestor references, duplicate IDs
    # and nested mixed-reference payloads, including process PID internals.
    if depth>64:
        raise ValueError('nested field')
    if 'ref' in element.attrib:
        _resolve(element,ids)
        return
    for child in element:
        _register(child,ids,depth+1)
    if 'id' in element.attrib:
        key=element.get('id')
        _number(key)
        if key in ids or len(ids)>=MAX_IDS:
            raise ValueError('bad id')
        ids[key]=element


def _field(element,ids,tags,*,check_fmt=None):
    value=_resolve(element,ids)
    if value.tag not in tags or len(value) or value.text is None:
        raise ValueError('wrong typed value')
    # A display value never supplies a measurement. It may contradict one;
    # reject exact-token and unlocalized decimal contradictions only.
    display=value.get('fmt','')
    if check_fmt=='capture' and re.fullmatch('[a-fA-F0-9]{32}',display) and display!=value.text:
        raise ValueError('conflicting capture display')
    if check_fmt=='number' and re.fullmatch(r'[+-]?[0-9]{1,20}',display) and int(display)!=_number(value.text):
        raise ValueError('conflicting numeric display')
    return value.text


def _process_pid(element,ids):
    """Only a typed process object's direct raw PID, never its display or intern ID."""
    proc=_resolve(element,ids)
    if proc.tag!='process':
        raise ValueError('unsupported process object')
    pids=proc.findall('pid')
    if len(pids)!=1:
        raise ValueError('unresolved process PID')
    return _number(_field(pids[0],ids,{'pid'},check_fmt='number'))


def _primary_definitions(col,field,declared,primary):
    """Record original nodes only, never promote a reference's destination.

    The general intern registry still validates the entire file. A process
    or pid first seen in an opaque or supplemental process column cannot
    become primary evidence just because a later primary column uses it.
    """
    if col=='thread' or (col in ('start-thread','end-thread') and declared.get(col)=='thread'):
        if field.tag!='thread' or 'ref' in field.attrib:
            return
        procs=field.findall('process')
        if len(procs)!=1:
            return
        primary.add(field)
        field=procs[0]
    elif col!='process':
        return
    if field.tag=='process' and 'ref' not in field.attrib:
        pids=field.findall('pid')
        if len(pids)==1:
            primary.add(field)
            if 'ref' not in pids[0].attrib:
                primary.add(pids[0])


def _primary_pid(element,ids,primary):
    # _process_pid has already verified the numeric PID and single child.
    proc=_resolve(element,ids)
    return proc in primary and _resolve(proc.find('pid'),ids) in primary


def _columns(schema):
    # Every name has exactly one nonempty mnemonic; do not silently prefer
    # a first declaration in a duplicate or mixed-content column.
    cols=[];types={}
    for col in schema:
        if col.tag!='col':
            raise ValueError('non-column schema child')
        m=col.findall('mnemonic')
        e=col.findall('engineering-type')
        if (len(m)!=1 or len(m[0]) or len(e)>1 or (e and len(e[0])) or
                not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}',m[0].text or '')):
            raise ValueError('ambiguous column')
        name=m[0].text
        if name in cols:
            raise ValueError('duplicate mnemonic')
        cols.append(name)
        if e:
            typ=e[0].text
            if (not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}',typ or '') or
                    (name in FIELD_TYPES and typ not in FIELD_TYPES[name])):
                raise ValueError('conflicting engineering type')
            types[name]=typ
    if len(cols)>64 or not all(c in cols for c in COLUMNS):
        raise ValueError('column coverage')
    return cols,types


def read_intervals(folder, tables, capture, pid, *, count=32):
    """Return (public scalars, private call -> (start,end) mapping).

    Fail closed on missing/ambiguous schema, provenance, fields, or counts.
    A matching token and native interval do not guarantee process binding:
    automatic modeler exports may omit PID. Return that as UNBOUND_PROCESS.
    """
    report=dict(state='UNAVAILABLE',rows=0,matched=0,pid_bound=0)
    def finish(state, roster=None):
        report['state']=state
        return report,roster or {}
    try:
        if not isinstance(capture,str) or not re.fullmatch('[a-f0-9]{32}',capture):
            return finish('NO_RECEIPT')
        if type(pid) is not int or pid<=0 or type(count) is not int or not 1<=count<=MAX_ROWS:
            return finish('NO_RECEIPT')
        candidates=[t for t in tables if t.get('schema')==SCHEMA]
        if not candidates:
            return finish('NOT_LISTED')
        if len(candidates)!=1:
            return finish('AMBIGUOUS_TABLE')
        t=candidates[0]
        if t.get('status') not in ('rows','empty'):
            return finish('EXPORT_UNAVAILABLE')
        folder=Path(folder)
        # Recheck the same selector and XML provenance as the raw stream.
        toc_path=folder/'toc.xml'
        if toc_path.is_symlink() or toc_path.stat().st_size>MAX_XML:
            return finish('PROVENANCE_ERROR')
        toc=ET.parse(toc_path).getroot()
        name=t.get('file')
        if not isinstance(name,str) or not re.fullmatch(r'table-[0-9]+\.xml',name):
            return finish('PROVENANCE_ERROR')
        path=folder/name
        if path.is_symlink() or path.stat().st_size>MAX_XML:
            return finish('PROVENANCE_ERROR')
        from witness_v2 import identities,xml_bind
        key=(t['run'],t['schema'],t['instance'])
        if identities(toc).get(key)!={k:t[k] for k in ('toc_ordinal','attributes_sha256')}:
            return finish('PROVENANCE_ERROR')
        xml_bind(folder,dict(tables=[t]),require_selector_echo=True,hosted_toc=toc)
        root=ET.parse(path).getroot()
        if root.tag!='trace-query-result' or len(root)!=1 or root[0].tag!='node':
            return finish('LAYOUT_UNRECOGNIZED')
        node=root[0]
        if not len(node) or node[0].tag!='schema' or node[0].get('name')!=SCHEMA:
            return finish('LAYOUT_UNRECOGNIZED')
        # XML formatting whitespace is fine. Any other text outside a leaf
        # makes field/row boundaries ambiguous, even if XML parsing succeeded.
        if any((len(el) and (el.text or '').strip()) or (el.tail or '').strip()
               for el in root.iter()):
            return finish('LAYOUT_UNRECOGNIZED')
        try:
            cols,declared_types=_columns(node[0])
        except ValueError:
            return finish('LAYOUT_UNRECOGNIZED')
        rows=node[1:]
        report['rows']=len(rows)
        if len(rows)!=t['rows'] or len(rows)>MAX_ROWS or any(r.tag!='row' or len(r)!=len(cols) for r in rows):
            return finish('LAYOUT_UNRECOGNIZED')
        if not rows:
            return finish('EMPTY')
        ids={};roster={};primary=set()
        for row_index,row in enumerate(rows):
            # Traverse in actual order, not a forward reference lookup.
            bycol={}
            for col,elem in zip(cols,row):
                bycol[col]=_resolve(elem,ids)
                _register(elem,ids)
                _primary_definitions(col,elem,declared_types,primary)
            def value(col,check_fmt=None):
                tags=FIELD_TYPES[col]
                if col in declared_types:
                    tags={declared_types[col]}
                return _field(bycol[col],ids,tags,check_fmt=check_fmt)
            if value('capture-b','capture')!=capture or value('capture-e','capture')!=capture:
                return finish('FOREIGN_OR_CONFLICT')
            b=_number(value('call-b','number'))
            e=_number(value('call-e','number'))
            a=_number(value('start'))
            dur=_number(value('duration'))
            if b!=e or b!=row_index or b>=count or b in roster or dur<=0 or a+dur>MAX_UINT:
                return finish('FOREIGN_OR_CONFLICT')
            if 'process' in bycol:
                proc=bycol['process']
                if proc.tag!='process':
                    return finish('FOREIGN_OR_CONFLICT')
                ids_pid=proc.findall('pid')
                if len(ids_pid)!=1 or _process_pid(proc,ids)!=pid:
                    return finish('FOREIGN_OR_CONFLICT')
            # The direct process field remains the sole positive binding basis.
            # When a declared thread column exposes a typed nested process,
            # independently check its PID too; an inconsistency invalidates
            # this roster. Unsupported thread layouts cannot explain away
            # a conflicting PID, and thread-only agreement never promotes it.
            if 'thread' in bycol:
                thread=bycol['thread']
                if thread.tag!='thread':
                    return finish('LAYOUT_UNRECOGNIZED')
                procs=thread.findall('process')
                if len(procs)!=1:
                    return finish('LAYOUT_UNRECOGNIZED')
                if _process_pid(procs[0],ids)!=pid:
                    return finish('FOREIGN_OR_CONFLICT')
            # Preserve explicit foreign-PID failures above. Equal numbers
            # from an unsupported source are unresolved, not a match.
            if 'thread' in bycol and (thread not in primary or not _primary_pid(procs[0],ids,primary)):
                return finish('LAYOUT_UNRECOGNIZED')
            if 'process' in bycol:
                if not _primary_pid(proc,ids,primary):
                    return finish('LAYOUT_UNRECOGNIZED')
                report['pid_bound']+=1
            roster[b]=(a,a+dur)
        report['matched']=len(roster)
        if len(roster)!=count:
            return finish('INCOMPLETE')
        ordered=list(roster.values())
        if any(a[1]>b[0] for a,b in zip(ordered,ordered[1:])):
            return finish('FOREIGN_OR_CONFLICT')
        return finish('DIAGNOSTIC_MATCHED' if report['pid_bound']==count else 'UNBOUND_PROCESS',roster)
    except (OSError,ValueError,KeyError,TypeError,ET.ParseError,OverflowError,RecursionError):
        return finish('PROVENANCE_OR_DECODE_ERROR')
