"""Portable checks of native contract wiring; no Swift compiler or process launch."""
from pathlib import Path
import json
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import native_contract as contract
import recorder_notice as notice


class NativeContract(unittest.TestCase):
    def test_extract_exact_source(self):
        app,helper=((ROOT/name).read_text() for name in contract.SOURCES[:2])
        fixture=contract.harness(app,helper)
        for a,b in (("func profileKey(","func devices("),
                    ("final class XMLScreen:","// Supplementary measurements run after the workload.")):
            self.assertIn(contract.fragment(app,a,b),fixture)
        self.assertIn(contract.fragment(helper,"struct RunTicket {","// In the paired diagnostic only."),fixture)
        self.assertIn(contract.fragment(app,"final class Tables:","final class Cancellation:"),fixture)
        self.assertIn(contract.fragment(app,"let verboseHints:","final class XMLScreen:"),fixture)
        self.assertIn(contract.fragment(app,"func checkTiming(","func verifyBaseline("),fixture)
        self.assertIn("try timingFixture(root)",fixture)
        self.assertIn(contract.fragment(app,"func readLines(","func ping("),fixture)
        self.assertIn("try observerFixture(root)",fixture)
        self.assertIn('let lines=try readLines(d.appendingPathComponent("observer.ndjson"),true)',app)
        self.assertIn('try save(d.appendingPathComponent("observer-failure.json"),observerFailure(d,doc,missedTail,reason))',fixture)
        self.assertIn('try replayAndExport(d,doc,orderHash,missedTail,&stage,diagnostics,',app)
        self.assertIn('diagnostics.attempt(.observer)',fixture)
        self.assertIn('diagnostics.attempt(.export)',fixture)
        self.assertIn('diagnostics.failed(.receipt,error);return "STOPPED"',app)
        self.assertIn('No retry or upload." + warning',app)
        self.assertIn('if verbose && !diagnostics.attempted.contains(.verbose)',app)
        self.assertIn('let detailPresent=verbose && detailSaved && fm.fileExists',app)
        for option in ("verboseOff","verboseOn","verboseTimeout","verboseStrictTimeout","verboseForeign","verboseLayout","verboseNoOutput","verboseMissingEcho"):
            self.assertIn('"'+option+'"',fixture)
        self.assertIn("ControlOptions.parse(Array(CommandLine.arguments.dropFirst()))",app)
        self.assertIn("ask.accessoryView=verboseBox",app)
        for name in ("clean","extra","split","missingEcho","staleLabel","emptyCore","interrupted",
                     "positionOK","positionShift","positionForeign","positionMissing",
                     "positionDuplicate","positionBlank","positionOpaque"):
            self.assertIn('"'+name+'"',fixture)
        self.assertFalse(any(x in fixture for x in ("import CoreML","import AppKit","Process()","/usr/bin/")))
        with self.assertRaises(ValueError):
            contract.harness(app.replace("func profileKey(","func renamedKey("),helper)

    def test_inventory_after_strict_app_decision_only(self):
        app,helper=((ROOT/name).read_text() for name in contract.SOURCES[:2])
        harness=contract.harness(app,helper)
        self.assertIn('let surveyRequested=recordingBuild && surveyBox.state == .on',app)
        self.assertIn('surveyBox.state = .off',app)
        self.assertEqual(app.count('try surveyOnce('),1)
        self.assertLess(app.index('let status=perform(output,false'),app.index('if surveyRequested {'))
        self.assertLess(app.index('if surveyRequested {'),app.index('try surveyOnce('))
        self.assertIn('try surveyFixture(root)',harness)
        self.assertIn('guard let inputs=diagnostics.surveySetup',app)
        self.assertLess(app.index('try save(dir.appendingPathComponent("return.json")'),app.index('diagnostics.receiptSaved(reason)'))
        self.assertNotIn('object(output.appendingPathComponent("return.json"))',app)
        scan=contract.fragment(app,'func surveyOnce(','// Supplementary measurements run after the workload.')
        self.assertIn(scan,harness)
        for forbidden in ('return.json','removeItem','"record"','diagnostics.','--launch'):
            self.assertNotIn(forbidden,scan)

    def test_native_dispatch_receipts(self):
        for fault in ("none","helper","timeout","wrong-output","constraint"):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as td:
                receipt=Path(td)/'receipt.json'
                calls=[]
                def run(cmd,*,cwd,stdout,**kw):
                    calls.append(cmd)
                    if fault=="helper" and cmd[-1].endswith("Probe.swift"):
                        stdout.write(b"/local/private/Probe.swift:123:9: error: PRIVATE_MESSAGE\n")
                        return SimpleNamespace(returncode=1)
                    if fault=="constraint" and cmd[-1]=="fixture":
                        stdout.write(b"/local/private/main.swift:1107:13: error: the compiler is unable to type-check this expression in reasonable time; PRIVATE_MESSAGE\n")
                        return SimpleNamespace(returncode=1)
                    if fault=="timeout" and cmd[-1]=="known.air":
                        raise subprocess.TimeoutExpired(cmd,kw["timeout"])
                    if cmd[-1]=="known.metallib":
                        (cwd/"known.metallib").write_bytes(b"fixture")
                    if Path(cmd[0]).name=="fixture":
                        stdout.write(contract.SUCCESS if fault!="wrong-output" else b"PRIVATE_MESSAGE")
                    return SimpleNamespace(returncode=0)
                with patch.object(contract.platform,'system',return_value='Darwin'),\
                     patch.object(contract.platform,'machine',return_value='arm64'),\
                     patch.object(contract.os,'umask'),patch.object(contract.subprocess,'run',side_effect=run):
                    rc=contract.native(ROOT,receipt)
                result=json.loads(receipt.read_text())
                self.assertEqual(result['placement'],'UNRESOLVED')
                self.assertEqual(result['hardware_calls'],0)
                self.assertNotIn('PRIVATE_MESSAGE',json.dumps(result))
                self.assertNotIn('/local/private',json.dumps(result))
                if fault=="none":
                    self.assertEqual(rc,0)
                    self.assertEqual(result["status"],"PASS")
                    self.assertEqual([x["stage"] for x in result["stages"]],list(contract.STAGES))
                    self.assertEqual(len(calls),6)
                else:
                    self.assertEqual(rc,2)
                    self.assertEqual(result["status"],"STOPPED")
                    expected={"helper":("HELPER_TYPECHECK","FAILED"),
                              "timeout":("METAL_COMPILE","TIMEOUT"),
                              "wrong-output":("FIXTURE_RUN","FAILED"),
                              "constraint":("FIXTURE_COMPILE","FAILED")}[fault]
                    last=result["stages"][-1]
                    self.assertEqual((last["stage"],last["status"]),expected)
                    if fault=="helper":
                        self.assertEqual(last["source_locations"],[
                            dict(file="Probe.swift",line=123,column=9,kind="error")])
                    if fault=="constraint":
                        self.assertEqual(last["source_locations"],[
                            dict(file="main.swift",line=1107,column=13,kind="error")])
                        self.assertEqual(last["compiler_categories"],["EXPRESSION_TYPECHECK_COMPLEXITY"])
                    else:
                        self.assertNotIn("compiler_categories",last)

    def test_non_native_refusal(self):
        with tempfile.TemporaryDirectory() as td,\
             patch.object(contract.platform,'system',return_value='Linux'),\
             patch.object(contract.subprocess,'run') as invoked:
            p=Path(td)/"receipt.json"
            with self.assertRaisesRegex(ValueError,'Apple Silicon'):
                contract.native(ROOT,p)
            invoked.assert_not_called()
            self.assertFalse(p.exists())


class RecorderNotice(unittest.TestCase):
    def test_pass_failure_and_untrusted_fields(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'receipt.json'
            base=dict(schema='hosted-recorder/2',scope='HOSTED_W8_CPU',
                      phase='ROW_SCREEN_ONLY',state='DIAGNOSTIC_ONLY',
                      transport='UNRESOLVED',exact_cpu_calls=32,stream_endpoints=64,
                      marker_distinct=64)
            for doc,contains in [(base,'phase=UNKNOWN state=UNKNOWN'),
                    (dict(base,phase='TABLE_COVERAGE',state='STOPPED',reason='COVERAGE'),
                     'state=STOPPED transport=UNRESOLVED reason=COVERAGE'),
                    (dict(base,state='UNKNOWN\n::error::PRIVATE_MESSAGE',phase=['PRIVATE_MESSAGE'],
                          reason='PRIVATE_MESSAGE',exact_cpu_calls=True,
                          stream_endpoints=65,marker_distinct=-4), 'state=UNKNOWN')]:
                p.write_text(json.dumps(doc))
                result=notice.notice(p)
                self.assertIn(contains,result)
                self.assertEqual(result.count('::notice'),1)
                self.assertNotIn('\n',result)
                self.assertNotIn('PRIVATE_MESSAGE',result)
                if type(doc['exact_cpu_calls']) is bool:
                    self.assertIn('exact_cpu_calls=-1 stream_endpoints=-1 marker_distinct=-1',result)
            p.write_text('{"scope":"HOSTED_W8_CPU","phase":"PRECHECK","phase":"RECORD"}')
            self.assertIn('phase=UNKNOWN',notice.notice(p))
            p.write_text('malformed')
            self.assertIn('state=UNKNOWN',notice.notice(p))
            self.assertIn('state=UNKNOWN',notice.notice(Path(td)/'missing.json'))
