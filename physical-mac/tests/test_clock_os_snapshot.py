"""Portable read-only sampler tests: real native code only against fake SDK APIs."""
import json
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock

TOOLS=Path(__file__).resolve().parents[1]/'tools'
sys.path.insert(0,str(TOOLS))
import clock_os_snapshot as c
import hosted_pid_control as h
from test_hosted_pid_control import valid


class ClockOS(unittest.TestCase):
    def test_parser_and_privacy(self):
        n=c.parse(c.ROUTES[0],b'OK 5 -9 65536 8192 NANOSECONDS 0 U\n')
        self.assertEqual((n['clock_state_raw'],n['offset_raw'],n['frequency_raw'],n['sta_nano']),(5,-9,65536,True))
        self.assertFalse(c.parse(c.ROUTES[0],b'OK 0 42 -65536 0 MICROSECONDS 1 0\n')['sta_nano'])
        self.assertIsNone(c.parse(c.ROUTES[0],b'OK 0 42 -65536 0 UNKNOWN U U\n')['sta_nano'])
        for v,name in ((b'0','DISABLED'),(b'1','ENABLED')):
            self.assertEqual(c.parse(c.ROUTES[1],b'OK '+v+b'\n')['setting_state'],name)
        for err in c.ERRORS:
            self.assertEqual(c.parse(c.ROUTES[0],('ERROR '+err+'\n').encode()),{'state':err})
        for raw in (b'/secret/host/path\n',b'ERROR PRIVATE\n',b'OK 5 1 2 3 NANOSECONDS 0 0\nsecret\n',b'OK 5 9223372036854775808 0 0 UNKNOWN U U\n',b'OK 0 1 2 -1 UNKNOWN U U\n',b'OK 0 1 2 3 UNKNOWN 0 0',b'X'*1000,b'\xff\n'):
            self.assertEqual(c.parse(c.ROUTES[0],raw),{'state':'INVALID_OUTPUT'})
        self.assertEqual(c.parse(c.ROUTES[1],b'OK 2\n'),{'state':'INVALID_OUTPUT'})

    def test_platform_and_build_failure_states(self):
        with patch.object(c,'IS_DARWIN',False),patch.object(c,'run') as invoke:
            with c.ClockOS() as q:self.assertEqual(q.sample(),{r:{'state':'NOT_SUPPORTED_PLATFORM'} for r in c.ROUTES})
            invoke.assert_not_called()
        for error,expected in ((OSError(),'TOOL_UNAVAILABLE'),(sp.TimeoutExpired('compiler',15),'BUILD_TIMEOUT')):
            with patch.object(c,'IS_DARWIN',True),patch.object(c.platform,'machine',return_value='arm64'),patch.object(c,'run',side_effect=error):
                with c.ClockOS() as q:self.assertEqual(q.sample(),{r:{'state':expected} for r in c.ROUTES})
        # One route's SDK/link failure must not hide the other route.
        calls=[]
        def fake(args,**kw):
            calls.append(args)
            if args[0]=='/usr/bin/xcrun':
                if '-DOBSERVE_NTP=1' in args:return Mock(returncode=1)
                Path(args[-1]).touch();return Mock(returncode=0)
            return Mock(returncode=0,stdout=b'OK 0\n')
        with patch.object(c,'IS_DARWIN',True),patch.object(c.platform,'machine',return_value='arm64'),patch.object(c,'run',side_effect=fake):
            with c.ClockOS() as q:
                for _ in range(2):
                    got=q.sample();self.assertEqual(got[c.ROUTES[0]],{'state':'SDK_BUILD_OR_LINK_UNAVAILABLE'});self.assertEqual(got[c.ROUTES[1]]['setting_state'],'DISABLED')
        self.assertEqual(len(calls),4)  # two builds once + two queries on one supported route

    def test_query_errors_bounded_no_free_text(self):
        q=c.ClockOS();q.executables=dict.fromkeys(c.ROUTES,Path('/fake/exec'))
        for error,state in ((OSError('PRIVATE'),'QUERY_UNAVAILABLE'),(sp.TimeoutExpired('/fake/private',3),'QUERY_TIMEOUT')):
            with patch.object(c,'run',side_effect=error):
                self.assertEqual(q.sample(),{r:{'state':state} for r in c.ROUTES})
        with patch.object(c,'run',return_value=Mock(returncode=2,stdout=b'PRIVATE')):
            self.assertEqual(q.sample(),{r:{'state':'QUERY_PROCESS_FAILED'} for r in c.ROUTES})

    def test_adapter_order_and_gate_invariance(self):
        n=c.parse(c.ROUTES[0],b'OK 5 123 -65536 8192 NANOSECONDS 0 U\n');flag=c.parse(c.ROUTES[1],b'OK 1\n')
        before={c.ROUTES[0]:n,c.ROUTES[1]:flag};after={r:{'state':'ACCESS_DENIED'} for r in c.ROUTES}
        for raw,rc in ((valid(),0),({},2)):
            with self.subTest(rc=rc),tempfile.TemporaryDirectory() as td:
                ds=Path(td)/'receipt.json';events=[]
                def sample():events.append('query');return before if len(events)==1 else after
                def capture():events.append('baseline');return h.project(raw,rc)
                with patch.object(h,'ClockOS') as probe,patch.object(h,'_baseline',side_effect=capture) as baseline:
                    probe.return_value.__enter__.return_value.sample.side_effect=sample
                    result=h.run(ds)
                self.assertEqual(events,['query','baseline','query']);baseline.assert_called_once()
                r=json.loads(ds.read_text());out=r.pop('clock_os_snapshot');self.assertEqual(r,h.project(raw,rc));self.assertEqual(result,rc)
                self.assertEqual(out['before'],before);self.assertEqual(out['after'],after);self.assertEqual(out['clock_correction'],'NONE')
                self.assertNotIn('PRIVATE',json.dumps(out))

    def test_console_fixed_rates_all_three(self):
        from test_pid_clock_rates import rate_capture,receipt
        for ppm in (0,500,-500):
            value=receipt(rate_capture(ppm))["analysis"]["clock_series"]["rate_holdout"]
            text=h.rate_holdout_console(value)
            for key in ("ZERO_PPM","POS_500_PPM","NEG_500_PPM"):
                self.assertIn(key+":",text)
                self.assertNotIn(key+":NOT_EVALUATED",text)
        unavailable=h.rate_holdout_console(None)
        for key in ("ZERO_PPM","POS_500_PPM","NEG_500_PPM"):
            self.assertIn(key+":NOT_RECORDED/NOT_TESTED",unavailable)

    def test_fresh_adapter_console_with_rates_and_os_queries(self):
        import contextlib,io
        from test_pid_clock_rates import rate_capture,receipt
        snap={c.ROUTES[0]:{'state':'NOT_SUPPORTED'},c.ROUTES[1]:{'state':'NOT_EXPOSED'}}
        for ppm in (0,500,-500):
            raw=receipt(rate_capture(ppm))
            with tempfile.TemporaryDirectory() as td,patch.object(h,'ClockOS') as probe,patch.object(h,'_baseline',return_value=raw) as baseline:
                probe.return_value.__enter__.return_value.sample.side_effect=[snap,snap]
                out=io.StringIO()
                with contextlib.redirect_stdout(out):rc=h.run(Path(td)/'receipt.json')
                baseline.assert_called_once()
                self.assertEqual(rc,0 if raw['state']=='PASSED_DIAGNOSTIC_ONLY' else 2)
                text=out.getvalue()
                for key in ('ZERO_PPM','POS_500_PPM','NEG_500_PPM'):
                    self.assertIn(key+':',text);self.assertNotIn(key+':NOT_EVALUATED',text)
                self.assertIn('before:ntp=NOT_SUPPORTED,clock_adjustment_debug_flag=NOT_EXPOSED',text)
                self.assertIn('cause=UNRESOLVED correction=NONE',text)

    def test_c_routes_against_stubbed_sdk(self):
        cc=shutil.which('cc')
        if cc is None:self.skipTest('no portable C compiler')
        # This is a fake SDK: no system ntp_adjtime or sysctl is ever called.
        # The fake functions reject any mutation parameter and assert exact invocation.
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);(root/'sys').mkdir()
            (root/'sys/timex.h').write_text('struct timex { unsigned modes; long offset,freq; int status; };\n#define STA_NANO 8192\n#define STA_UNSYNC 64\n#define STA_CLOCKERR 4096\nint ntp_adjtime(struct timex *);\n')
            (root/'sys/sysctl.h').write_text('#include <stddef.h>\nint sysctlbyname(const char*,void*,size_t*,void*,size_t);\n')
            stub=root/'stub.c';stub.write_text(r'''
#include <assert.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/timex.h>
#include <sys/sysctl.h>
int ntp_adjtime(struct timex *v) {
    assert(v->modes == 0 && v->offset == 0 && v->freq == 0 && v->status == 0);
    const char *x=getenv("STUB_CASE");
    if (!strcmp(x,"denied")) { errno=EPERM;return -1; }
    if (!strcmp(x,"missing")) { errno=ENOENT;return -1; }
    if (!strcmp(x,"unsupported")) { errno=ENOTSUP;return -1; }
    if (!strcmp(x,"unreadable")) { errno=EIO;return -1; }
    v->offset=-125;v->freq=65536;v->status=!strcmp(x,"ns")?8192:0;
    return 5;
}
int sysctlbyname(const char *n,void *old,size_t *sz,void *newp,size_t newlen) {
    assert(!strcmp(n,"kern.log_clock_adjustments") && newp==NULL && newlen==0 && old && *sz==sizeof(int));
    const char *x=getenv("STUB_CASE");
    if (!strcmp(x,"denied")) { errno=EACCES;return -1; }
    if (!strcmp(x,"missing")) { errno=ENOENT;return -1; }
    if (!strcmp(x,"unsupported")) { errno=ENOTSUP;return -1; }
    if (!strcmp(x,"unreadable")) { errno=EIO;return -1; }
    if (!strcmp(x,"badsize")) { *sz=1;return 0; }
    *(int*)old=!strcmp(x,"enabled")?1:!strcmp(x,"badvalue")?2:0;
    return 0;
}
''')
            for route,define in zip(c.ROUTES,c.DEFINES,strict=True):
                exe=root/define
                sp.run([cc,'-std=c11','-Werror=implicit-function-declaration','-I',str(root),f'-D{define}=1',
                        '-Dntp_adjtime=fixture_ntp_adjtime','-Dsysctlbyname=fixture_sysctlbyname',
                        str(c.SOURCE),str(stub),'-o',str(exe)],check=True,capture_output=True,timeout=10)
                def observe(case):
                    raw=sp.check_output([str(exe)],env=dict(os.environ,STUB_CASE=case),timeout=3)
                    return c.parse(route,raw)
                for case,state in (('denied','ACCESS_DENIED'),('missing','NOT_EXPOSED'),('unsupported','NOT_SUPPORTED'),('unreadable','UNREADABLE')):
                    self.assertEqual(observe(case),{'state':state})
                if route==c.ROUTES[0]:
                    self.assertEqual(observe('ns')['offset_unit'],'NANOSECONDS')
                    self.assertEqual(observe('us')['offset_unit'],'MICROSECONDS')
                else:
                    self.assertEqual(observe('enabled')['setting_state'],'ENABLED');self.assertEqual(observe('disabled')['setting_state'],'DISABLED')
                    self.assertEqual(observe('badsize'),{'state':'UNRECOGNIZED_VALUE'});self.assertEqual(observe('badvalue'),{'state':'UNRECOGNIZED_VALUE'})

if __name__=='__main__':unittest.main()
