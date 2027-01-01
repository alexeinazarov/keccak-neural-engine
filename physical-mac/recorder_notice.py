"""Fixed projection of the hosted CPU recorder summary to one CI notice."""
import json
from pathlib import Path
import sys

PHASES=frozenset("""PRECHECK TEMPLATE LIST_TEMPLATES LIST_INSTRUMENTS HELP_RECORD
OBSERVER_START RECORD OBSERVER_TAIL RECORD_CHECK VERIFY_OUTPUTS CLOCK_ANCHORS
RECEIPT OBSERVER_INVENTORY OBSERVER_REPLAY CENSUS TOC_EXPORT TOC_PARSE TOC_ENUM
TOC_HASH TOC_IDENTITIES TABLE_ADMISSION TABLE_EXPORT TABLE_BYTES TABLE_HASH
TABLE_PARSE CENSUS_SUMMARY INDEX_WRITE INDEX_READ TOC_DIGEST TOC_PARSE_RECHECK
TOC_INSTANCES TABLE_COVERAGE PRIMARY_BIND SELECTOR_ECHO ROW_SCREEN LOCATOR_WRITE
XML_BIND COREML_ROWS OBSERVER_RECHECK ROW_SCREEN_ONLY""".split())
REASONS=frozenset("""NO_MARKER_TABLE NO_TOC NO_TABLES TOC_CHANGED MISSING_SELECTOR
UNSUPPORTED_SELECTOR ROW_LITERAL_GAP NO_COREML_ROWS NO_COREML_TABLE TIMEOUT
RECORD_FAILED PRE_PING NO_TRACE NO_RECEIPT STREAM_MISMATCH SCOPE_LIMIT NO_TEMPLATE
AMBIGUOUS_RUN DATA_CHANGED EMPTY_OBSERVER UNBOUND_ROW CONFLICT OBSERVER_FAILURE
INCOMPLETE TIMER COVERAGE OS_DENIED MISSING_FILE NO_SPACE IO XML_PARSE TOOL_EXIT
FIELD INVALID INTERRUPTED INTERNAL""".split())
ENUMS={
    'phase':PHASES,'state':{'INCOMPLETE','STOPPED','DIAGNOSTIC_ONLY'},
    'transport':{'UNRESOLVED'},'reason':REASONS}
COUNTS={'exact_cpu_calls':32,'stream_endpoints':64,'marker_distinct':64}


def unique(items):
    result=dict(items)
    if len(result)!=len(items):raise ValueError("duplicate key")
    return result


def notice(path):
    doc={}
    try:
        if path.is_file() and not path.is_symlink():
            with path.open('rb') as f:raw=f.read(1024**2+1)
            if len(raw)<=1024**2:
                candidate=json.loads(raw,object_pairs_hook=unique)
                if (isinstance(candidate,dict) and candidate.get('schema')=='hosted-recorder/2'
                        and candidate.get('scope')=='HOSTED_W8_CPU'):
                    doc=candidate
    except (OSError,ValueError,RecursionError):
        pass
    fields={}
    for key,allowed in ENUMS.items():
        value=doc.get(key)
        fields[key]=value if type(value) is str and value in allowed else 'UNKNOWN'
    for key,limit in COUNTS.items():
        value=doc.get(key)
        fields[key]=value if type(value) is int and 0<=value<=limit else -1
    return "::notice title=Hosted CPU recorder::"+' '.join(f'{k}={v}' for k,v in fields.items())


if __name__=='__main__':
    if len(sys.argv)!=2:raise SystemExit(2)
    print(notice(Path(sys.argv[1])))
