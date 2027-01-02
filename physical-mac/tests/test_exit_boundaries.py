"""Cross-layer return and status tests using offline controlled fixtures."""
from pathlib import Path
import tempfile
import os,subprocess,sys,unittest
from unittest.mock import patch
from test_hosted_assessment import cohort
from test_dual_paths import host
from test_hosted_exit_audit import nominal_fixture
import hosted_assessment as ha
import hosted_decision as decision
import marker_calibration as mc

ROOT=Path(host.__file__).resolve().parent
class ExitBoundaries(unittest.TestCase):
    def test_receipt_rewritten_after_nominal_acceptance(self):
        import test_hosted_exit_audit as audit
        write=host.write_once
        def visible(root,j):
            j.data=nominal_fixture()
            j.flush()
        def overwrite(p,data):
            write(p,data)
            if p.name=='hosted-assessment.json':
                (p.parent/'recorder-summary.json').write_text('{}')
        with patch.object(host,'write_once',side_effect=overwrite):
            rc,strict,detail,out,log=audit.Exits().entry(visible)
        self.assertEqual(rc,2)
        self.assertEqual(strict['state'],'STOPPED')
        self.assertEqual(strict['reason'],'CONFLICT')
        self.assertEqual(out['state'],'STOPPED')

    def test_decisions_are_separate(self):
        a,b,inner,panel=cohort()
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)
            host.write_once(path/'recorder-summary.json',a)
            host.write_once(path/'dual-path-diagnostics.json',b)
            m=mc.make_receipt(path,a,b,'RECHECKED')
            host.write_once(path/'marker-calibration.json',m)
            expected=dict(recorder=a,dual=b,marker=m)
            h=ha.capture(path,expected,'RECHECKED')
            s=decision.summary(2,a,m,h)
            self.assertEqual(s['marker_check'],'STRUCTURED_VERIFIED')
            self.assertEqual(s['activity'],'EMPTY')
            self.assertEqual(s['observer'],'BODY_ONLY')
            self.assertEqual(s['exit_code'],2)
            self.assertIn('COREML_ACTIVITY_EMPTY',s['blockers'])
            self.assertNotIn('MARKER_EVIDENCE_INCOMPLETE',s['blockers'])
            self.assertEqual(decision.summary(2,a,dict(m,private_binding='NOT_RECHECKED'),h)['marker_check'],'NOT_VERIFIED')
            bad=dict(h,inconsistencies=['native_pid'])
            self.assertEqual(decision.summary(2,a,m,bad)['marker_check'],'NOT_VERIFIED')
            self.assertEqual(decision.summary(2,dict(a,reason='TIMEOUT'),m,h)['blockers'],['RECORDING_TIMEOUT'])
            with self.assertRaises(ValueError):decision.summary(False,a,m,h)
            host.write_once(path/'hosted-checks.json',s)
            self.assertIn('markers=STRUCTURED_VERIFIED',decision.recheck(path,a,h))
            (path/'hosted-checks.json').write_text('{"marker_check":"SECRET"}')
            with self.assertRaises(ValueError):decision.recheck(path,a,h)

    def test_signed_launcher_returns_actual_child_status(self):
        # Exercise only the tail, using an inert mock binary after the policy
        # checks. Do not execute any Apple command or attempt a release.
        text=(ROOT/'Approved-Control.command').read_text()
        self.assertLess(text.index('/usr/bin/codesign --verify'),text.index('/usr/sbin/spctl --assess'))
        self.assertLess(text.index('/usr/sbin/spctl --assess'),text.index('exec "$bin"'))
        tail=text[text.index('[[ -f "$bin"'):]
        with tempfile.TemporaryDirectory() as td:
            stub=Path(td)/'app with spaces'
            stub.write_text('#!/bin/bash\nexit "$TEST_RESULT"\n')
            stub.chmod(0o700)
            for code in (0,2,78,130):
                r=subprocess.run(['/bin/bash','-c','set -eu; stop(){ exit 2; }; bin=$1; '+tail,'test',str(stub)],
                    env=dict(os.environ,TEST_RESULT=str(code)),timeout=5)
                self.assertEqual(r.returncode,code)

    def test_cancel_and_refusal_do_not_share_success_termination(self):
        s=(ROOT/'MacControl.swift').read_text()
        self.assertIn('if ask.runModal() != .alertSecondButtonReturn {exit(2)}',s)
        self.assertIn('if status != expected {exit(2)}',s)
        self.assertLess(s.rindex('if status != expected'),s.rindex('app.terminate(nil)'))
        self.assertIn('exit(status=="PACKAGE_CPU_EXACT" ? 0:2)',s)

    def test_notice_does_not_repeat_stale_success_after_write_error(self):
        from recorder_notice import notice
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            p=root/'recorder-summary.json'
            host.write_once(p,nominal_fixture())
            self.assertIn('DIAGNOSTIC_ONLY',notice(p))
            f=root/'hosted-exit-diagnostics.json'
            host.write_once(f,dict(schema='hosted-recorder-exit/1',recorder_exit=2,
                                   final_recorder_receipt='WRITE_FAILED'))
            self.assertIn('final_receipt=UNVERIFIED',notice(p))
            self.assertNotIn('DIAGNOSTIC_ONLY',notice(p))
            f.write_text('{"schema":"PRIVATE"')
            self.assertNotIn('PRIVATE',notice(p))
            self.assertIn('state=UNVERIFIED',notice(p))
