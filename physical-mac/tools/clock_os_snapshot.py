"""Optional read-only host-global clock metadata, outside CPU-control timing.
Never a clock correction, source of event time, or condition of either gate.
"""
import platform
from pathlib import Path
import re
from subprocess import run, DEVNULL, PIPE, TimeoutExpired
import sys
import tempfile

SOURCE=Path(__file__).with_suffix('.c')
IS_DARWIN=sys.platform=='darwin'
ROUTES=('ntp_adjtime','kern_log_clock_adjustments')
DEFINES=('OBSERVE_NTP','OBSERVE_SYSCTL')
ERRORS=frozenset(('ACCESS_DENIED','NOT_EXPOSED','NOT_SUPPORTED','UNREADABLE','UNRECOGNIZED_VALUE'))
# Use the system-selected Xcode SDK, not ambient include/library/injection flags.
SAFE_ENV={'PATH':'/usr/bin:/bin:/usr/sbin:/sbin','LC_ALL':'C'}


def parse(route, raw):
    # Strictly bounded and allowlisted. No arbitrary text or raw OS details escape.
    if type(raw) is not bytes or len(raw)>256:return {'state':'INVALID_OUTPUT'}
    try:text=raw.decode('ascii')
    except UnicodeError:return {'state':'INVALID_OUTPUT'}
    if not text.endswith('\n') or '\n' in text[:-1]:return {'state':'INVALID_OUTPUT'}
    pieces=text[:-1].split(' ')
    if len(pieces)==2 and pieces[0]=='ERROR' and pieces[1] in ERRORS:return {'state':pieces[1]}
    if route==ROUTES[1] and pieces in (['OK','0'],['OK','1']):
        return {'state':'OBSERVED','enabled':pieces[1]=='1','setting_state':'ENABLED' if pieces[1]=='1' else 'DISABLED',
                'request':'READ_ONLY','mutability':'NOT_ASSESSED'}
    if route==ROUTES[0] and len(pieces)==8 and pieces[0]=='OK' and pieces[5] in ('NANOSECONDS','MICROSECONDS','UNKNOWN') and all(v in ('0','1','U') for v in pieces[6:]):
        fields=pieces[1:5]
        if all(re.fullmatch(r'-?(0|[1-9][0-9]{0,19})',x) for x in fields):
            clock_state,offset,freq,status=map(int,fields)
            if 0<=clock_state<2**31 and -(2**63)<=offset<2**63 and -(2**63)<=freq<2**63 and 0<=status<2**32:
                unit=pieces[5]
                return {'state':'OBSERVED','request_modes':0,'clock_state_raw':clock_state,'offset_raw':offset,
                        'offset_unit':unit,'frequency_raw':freq,'frequency_unit':'SCALED_PPM_2^-16',
                        'status_raw':status,'sta_nano':None if unit=='UNKNOWN' else unit=='NANOSECONDS',
                        'sta_unsync':None if pieces[6]=='U' else pieces[6]=='1',
                        'sta_clockerr':None if pieces[7]=='U' else pieces[7]=='1'}
    return {'state':'INVALID_OUTPUT'}


class ClockOS:
    """One temporary SDK feature-probe build per route, then two queries.
    All methods fail closed to a fixed observation state, never change gate.
    """
    def __init__(self):
        self.temp=None;self.executables={};self.states={r:'NOT_SUPPORTED_PLATFORM' for r in ROUTES}

    def __enter__(self):
        # Never try Linux's differently defined NTP API, even in a mocked
        # Darwin adapter test. The actual Apple SDK must supply declarations.
        if not IS_DARWIN or platform.machine()!='arm64':return self
        try:self.temp=tempfile.TemporaryDirectory(prefix='clock-os-observe-')
        except OSError:
            self.states={r:'TEMP_UNAVAILABLE' for r in ROUTES};return self
        for route,define in zip(ROUTES,DEFINES,strict=True):
            output=Path(self.temp.name)/define
            try:
                result=run(['/usr/bin/xcrun','--sdk','macosx','clang','-std=c11','-D_DARWIN_C_SOURCE',
                            '-Werror=implicit-function-declaration',f'-D{define}=1',str(SOURCE),'-o',str(output)],
                           stdout=DEVNULL,stderr=DEVNULL,timeout=15,check=False,env=SAFE_ENV)
                if result.returncode==0 and output.is_file() and not output.is_symlink():
                    self.executables[route]=output;self.states[route]='BUILD_OK'
                else:self.states[route]='SDK_BUILD_OR_LINK_UNAVAILABLE'
            except TimeoutExpired:self.states[route]='BUILD_TIMEOUT'
            except OSError:self.states[route]='TOOL_UNAVAILABLE'
            except (TypeError,ValueError):self.states[route]='BUILD_UNAVAILABLE'
        return self

    def sample(self):
        result={}
        for route in ROUTES:
            if route not in self.executables:
                result[route]={'state':self.states[route]};continue
            try:
                proc=run([str(self.executables[route])],stdout=PIPE,stderr=DEVNULL,timeout=3,check=False,env=SAFE_ENV)
                result[route]=parse(route,proc.stdout) if proc.returncode==0 else {'state':'QUERY_PROCESS_FAILED'}
            except TimeoutExpired:result[route]={'state':'QUERY_TIMEOUT'}
            except OSError:result[route]={'state':'QUERY_UNAVAILABLE'}
            except (TypeError,ValueError):result[route]={'state':'QUERY_FAILED'}
        return result

    def __exit__(self,*_):
        if self.temp is not None:
            try:self.temp.cleanup()
            except OSError:pass # private compile artifacts only; never raw log data


def combined(before,after):
    return {'schema':'clock-os-snapshot/1','scope':'HOST_GLOBAL_READ_ONLY_OUTSIDE_CPU_CONTROL_PROCESS',
            'causal_attribution':'UNRESOLVED','clock_correction':'NONE','placement':'UNRESOLVED',
            'before':before,'after':after}


def console(value):
    # Values originate solely in this bounded parser; never print free text.
    out=[]
    for phase in ('before','after'):
        data=value[phase];ntp=data[ROUTES[0]];flag=data[ROUTES[1]]
        n=ntp['state']
        if n=='OBSERVED':n+=f"/offset_raw={ntp['offset_raw']}/{ntp['offset_unit']}/freq_raw={ntp['frequency_raw']}/status={ntp['status_raw']}/clock_state={ntp['clock_state_raw']}/sta_unsync={ntp['sta_unsync']}/sta_clockerr={ntp['sta_clockerr']}"
        b=flag['state']
        if b=='OBSERVED':b+=f"/{flag['setting_state']}"
        out.append(f"{phase}:ntp={n},clock_adjustment_debug_flag={b}")
    return 'clock_os_read_only='+(';'.join(out))+' cause=UNRESOLVED correction=NONE'
