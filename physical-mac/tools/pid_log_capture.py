"""Private, opt-in exact-child unified-log observation. No release/strict gate."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import selectors
import subprocess as sp
import tempfile
import time

TOOLS = Path(__file__).resolve().parent
MODEL = TOOLS.parents[1] / "results/runs/51936250389-1/graphs/experimental-Control/model.mlpackage"
MODEL_FILES = {
    "Data/com.apple.CoreML/model.mlmodel": "b0b543d1a570c9e03cd35ace2a39e707ec62d85eed84dbd8cd7d19c37ac1885a",
    "Data/com.apple.CoreML/weights/weight.bin": "5865d7111756646af766b19c79fb2be76c511a85ca952f3723b48e7343459056",
    "Manifest.json": "2008a04cde61fd01ec3f830a12893ca658c0beecf9dcdbe3b50788e8af18ac62",
    "executorch_debug_handle_mapping.json": "bb8c9629d292753e3c2d998e16572f131197a17d3552d2d9c369a566de054981",
}
CAP = 4 * 1024 * 1024
HOST_CAP = 128 * 1024
ERR_CAP = 64 * 1024
TIME_LIMIT = 45
HANDSHAKE = 8


class Stop(Exception):
    pass


def verify_model(model: Path = MODEL) -> None:
    if model.is_symlink() or not model.is_dir():
        raise Stop("MODEL_UNAVAILABLE")
    files = {}
    for p in model.rglob("*"):
        if p.is_symlink():
            raise Stop("MODEL_UNVERIFIED")
        if p.is_file():
            if p.stat().st_size > 4*1024*1024:
                raise Stop("MODEL_UNVERIFIED")
            files[p.relative_to(model).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    if files != MODEL_FILES:
        raise Stop("MODEL_UNVERIFIED")


def logger_command(pid: int) -> list[str]:
    if type(pid) is not int or pid <= 0:
        raise Stop("PID_INVALID")
    return ["/usr/bin/log", "stream", "--predicate", f"processIdentifier == {pid}",
            "--level", "debug", "--style", "ndjson"]


def record_json(raw: bytes) -> dict:
    def pairs(items):
        out={}
        for key,value in items:
            if key in out:
                raise ValueError("duplicate key")
            out[key]=value
        return out
    def invalid_constant(_):
        raise ValueError("nonfinite")
    obj = json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid_constant)
    if type(obj) is not dict:
        raise ValueError()
    return obj


class LogLines:
    """Preserve exact accepted PID-only line bytes; reject unknown data."""
    def __init__(self, pid: int, token: str):
        self.pid, self.token = pid, token
        self.buf = bytearray()
        self.kept = bytearray()
        self.seen = 0
        self.malformed = 0
        self.foreign = 0
        self.other = 0
        self.truncated = 0
        self.sentinel = False

    def add(self, data: bytes) -> None:
        self.seen += len(data)
        if self.seen > CAP:
            raise Stop("LOG_SIZE_LIMIT")
        self.buf.extend(data)
        # A giant line cannot exceed CAP; preserve exact bytes including newline.
        while (cut := self.buf.find(b"\n")) != -1:
            raw = bytes(self.buf[:cut+1])
            del self.buf[:cut+1]
            try:
                obj = record_json(raw)
            except (ValueError, UnicodeError, RecursionError):
                # log stream may emit a fixed startup notice. Do not retain it.
                if raw.startswith(b"Filtering the log data using "):
                    self.other += 1
                else:
                    self.malformed += 1
                continue
            if type(obj.get("processID")) is not int:
                self.malformed += 1
                continue
            if obj["processID"] != self.pid:
                self.foreign += 1
                continue
            self.kept.extend(raw)
            if (obj.get("subsystem") == "org.keccak.study.pid-control"
                    and obj.get("category") == "Readiness"
                    and obj.get("eventMessage") == "pid-control-ready " + self.token):
                self.sentinel = True

    def finish(self) -> None:
        self.truncated = len(self.buf)
        self.buf.clear()


class Capture:
    """A child held alive by an stdin protocol until the logger has exited."""
    def __init__(self, child: sp.Popen, policy: str):
        self.child = child
        self.policy = policy
        self.host_eof = False
        self.token = secrets.token_hex(16)
        self.lines = LogLines(child.pid, self.token)
        self.logger = None
        self.sel = selectors.DefaultSelector()
        self.hostbuffer = bytearray()
        self.hostcount = 0
        self.err_seen = 0
        self.ready = None
        self.anchors = []
        self.clock_clusters = []
        self.calls = []
        self.done = False
        self.logger_stopped_live = False
        self.forced_kill = False
        self.reason = "INCOMPLETE"
        self.deadline = time.monotonic() + TIME_LIMIT
        self.sel.register(child.stdout, selectors.EVENT_READ, "host")

    def send(self, command: str) -> None:
        if self.host_eof or (self.logger is None or self.logger_stopped_live) and self.child.poll() is not None:
            raise Stop("CHILD_EXITED")
        try:
            self.child.stdin.write(command.encode("ascii") + b"\n")
            self.child.stdin.flush()
        except (BrokenPipeError, OSError):
            raise Stop("CHILD_EXITED") from None

    def host_data(self, data: bytes) -> None:
        self.hostcount += len(data)
        if self.hostcount > HOST_CAP:
            raise Stop("HOST_SIZE_LIMIT")
        self.hostbuffer.extend(data)
        while (cut := self.hostbuffer.find(b"\n")) != -1:
            try:
                obj = record_json(bytes(self.hostbuffer[:cut]))
            except (ValueError, UnicodeError, RecursionError):
                raise Stop("HOST_PROTOCOL") from None
            del self.hostbuffer[:cut+1]
            typ = obj.get("type")
            if typ == "ready" and self.ready is None and obj.get("pid") == self.child.pid:
                self.ready = obj
            elif typ == "anchor" and self.ready and len(self.anchors) < 8:
                self.anchors.append(obj)
            elif typ == "clock_cluster" and self.ready and len(self.clock_clusters) < 8:
                # Sideband is bounded and analyzed independently. A missing
                # or invalid cluster never repairs the original clock decision.
                self.clock_clusters.append(obj)
            elif typ == "call" and self.ready and obj.get("index") == len(self.calls) < 6:
                self.calls.append(obj)
            elif typ == "done" and len(self.calls) == 6 and len(self.anchors) == 8:
                self.done = True
            elif typ == "failure":
                raise Stop("HOST_FAILURE")
            else:
                raise Stop("HOST_PROTOCOL")

    def pump(self, seconds: float = .05) -> None:
        # Pipes are selected; a fixed read bounds each chunk. No plaintext files.
        for key, _ in self.sel.select(max(0, seconds)):
            data = os.read(key.fileobj.fileno(), 16384)
            if not data:
                if key.data=="host": self.host_eof=True
                self.sel.unregister(key.fileobj)
                continue
            if key.data == "host":
                self.host_data(data)
            elif key.data == "log":
                self.lines.add(data)
            else:
                self.err_seen += len(data)
                if self.err_seen > ERR_CAP:
                    raise Stop("LOGGER_STDERR_LIMIT")
                # Count only: stderr is not PID-bound event data.

    def alive(self) -> None:
        if self.host_eof or (self.logger is None or self.logger_stopped_live) and self.child.poll() is not None:
            raise Stop("CHILD_EXITED")
        if self.logger is not None and self.logger.poll() is not None:
            raise Stop("LOGGER_EXITED")
        if time.monotonic() >= self.deadline:
            raise Stop("CAPTURE_TIME_LIMIT")

    def stop_logger(self) -> None:
        if self.logger is None:
            return
        if self.logger.poll() is not None:
            raise Stop("LOGGER_EXITED_BEFORE_STOP")
        try:
            self.logger.terminate()
            end = min(self.deadline + 1, time.monotonic() + 1)
            while self.logger.poll() is None and time.monotonic() < end:
                self.pump(.02)
        finally:
            if self.logger.poll() is None:
                self.forced_kill = True
                self.logger.kill()
            self.logger.wait(timeout=2)
            self.logger_stopped_live = self.child.poll() is None
        if self.forced_kill:
            raise Stop("LOGGER_FORCED_KILL")
        # Drain only available pipe data, still within the byte cap.
        for _ in range(32):
            if not any(k.data in ("log","err") for k in self.sel.get_map().values()):
                break
            self.pump(.01)
        if any(k.data in ("log","err") for k in self.sel.get_map().values()):
            raise Stop("LOGGER_DRAIN_INCOMPLETE")

    def run(self) -> dict:
        try:
            while not self.ready:
                self.alive()
                self.pump()
            self.logger = sp.Popen(logger_command(self.child.pid), stdin=sp.DEVNULL,
                                  stdout=sp.PIPE, stderr=sp.PIPE, start_new_session=True)
            self.sel.register(self.logger.stdout, selectors.EVENT_READ, "log")
            self.sel.register(self.logger.stderr, selectors.EVENT_READ, "err")
            end = time.monotonic() + HANDSHAKE
            while not self.lines.sentinel:
                self.alive()
                if time.monotonic() >= end:
                    raise Stop("SENTINEL_UNOBSERVED")
                self.send("probe "+self.token)
                gap = min(end, time.monotonic()+.25)
                while time.monotonic()<gap and not self.lines.sentinel:
                    self.alive()
                    self.pump(.04)
            self.send("go")
            while not self.done:
                self.alive()
                self.pump()
            # Collect short delayed events while child remains alive and idle.
            end = min(self.deadline, time.monotonic()+.5)
            while time.monotonic()<end:
                self.alive()
                self.pump(.04)
            self.stop_logger()
            self.send("exit")
            if self.child.wait(timeout=2) != 0:
                raise Stop("HOST_FAILURE")
            if not self.logger_stopped_live or not all(c.get("exact") is True for c in self.calls):
                raise Stop("CONTROL_UNVERIFIED")
            self.reason = "COMPLETED"
        except Stop as e:
            self.reason = str(e)
        except (OSError, sp.TimeoutExpired, ValueError):
            self.reason = "IO_OR_TIMEOUT"
        finally:
            # Even if the logger is unreapable, attempt to stop the child.
            # Do not reap it while the logger could still observe its PID.
            logger_reaped=False
            try:
                if self.logger is not None and self.logger.poll() is None:
                    try:
                        self.stop_logger()
                    except (Stop, OSError, sp.TimeoutExpired):
                        if self.logger.poll() is None:
                            self.forced_kill=True
                            self.logger.kill()
                            self.logger.wait(timeout=2)
                logger_reaped=self.logger is None or self.logger.poll() is not None
            except (OSError,sp.TimeoutExpired):
                self.reason="LOGGER_REAP_FAILED"
            finally:
                try:
                    if logger_reaped:
                        if self.child.poll() is None:
                            self.forced_kill=True
                            self.child.kill()
                            self.child.wait(timeout=2)
                    else:
                        # Keep the unreaped PID reserved; signal the child even
                        # if the logger's bounded wait failed.
                        self.forced_kill=True
                        try:
                            os.kill(self.child.pid,9)
                        except ProcessLookupError:
                            pass
                except (OSError,sp.TimeoutExpired):
                    self.reason="CHILD_REAP_FAILED"
            self.sel.close()
            for proc in (self.child,self.logger):
                if proc is not None:
                    for pipe in (proc.stdin,proc.stdout,proc.stderr):
                        if pipe is not None: pipe.close()
            self.lines.finish()
        complete = (self.reason == "COMPLETED" and not self.forced_kill and not self.lines.malformed
                    and not self.lines.foreign and not self.lines.truncated)
        return {
            "schema":"pid-control-capture/1","pid":self.child.pid,"requested_policy":self.policy,
            "readiness_nonce":self.token,"forced_kill":self.forced_kill,
            "timebase_numer":(self.ready or {}).get("timebase_numer"),
            "timebase_denom":(self.ready or {}).get("timebase_denom"),
            "wall_resolution_ns":(self.ready or {}).get("wall_resolution_ns"),
            "anchors":self.anchors,"calls":self.calls,
            "clock_series_version":(self.ready or {}).get("clock_series_version"),
            "clock_clusters":getattr(self,"clock_clusters",[]),
            "logger_started":self.logger is not None, "sentinel_seen":self.lines.sentinel,
            "logger_stopped_before_child_exit":self.logger_stopped_live,
            "capture_complete":complete,"capture_state":"COMPLETE" if complete else (
                "INCOMPLETE" if self.logger is not None else "UNAVAILABLE"),
            "capture_reason":self.reason,"log_loss":"UNKNOWN",
            "rejected_log_lines":self.lines.foreign+self.lines.malformed,
            "foreign_log_lines":self.lines.foreign,"malformed_log_lines":self.lines.malformed,
            "non_event_log_lines":self.lines.other,"truncated_log_bytes":self.lines.truncated,
            "raw_log_base64":base64.b64encode(self.lines.kept).decode("ascii"),
            "raw_logger_stderr_base64":"",
            "logger_stderr_bytes":self.err_seen,
        }


def encryption_preflight(recipient: str, out: Path) -> str:
    # Fixed local install locations; not PATH or a user-supplied executable.
    # Require explicit standard public age recipient and a new output file.
    if not recipient.startswith("age1") or len(recipient)>128 or not recipient.isascii():
        raise Stop("RECIPIENT_INVALID")
    if os.path.lexists(out) or not out.parent.is_dir():
        raise Stop("ENCRYPTION_OUTPUT_UNAVAILABLE")
    age = None
    for candidate in (Path("/opt/homebrew/bin/age"),Path("/usr/local/bin/age")):
        try:
            resolved=candidate.resolve(strict=True)
            st=resolved.stat()
            import stat
            if (stat.S_ISREG(st.st_mode) and st.st_uid in (0,os.getuid()) and
                st.st_mode & 0o022 == 0 and os.access(resolved,os.X_OK)):
                age=str(resolved);break
        except OSError:
            continue
    if age is None:
        raise Stop("ENCRYPTION_UNAVAILABLE")
    # Validate the recipient and executable before starting any control child.
    sealed=seal(age,recipient,b"pid-control encryption preflight")
    if not sealed:
        raise Stop("ENCRYPTION_FAILED")
    return age


def seal(age: str, recipient: str, payload: bytes) -> bytes:
    encrypted=sp.run([age,"--encrypt","--recipient",recipient],input=payload,
                     stdout=sp.PIPE,stderr=sp.DEVNULL,timeout=15,check=False)
    if encrypted.returncode or not encrypted.stdout.startswith(b"age-encryption.org/v1\n"):
        raise Stop("ENCRYPTION_FAILED")
    return encrypted.stdout


def encrypt(capture: dict, out: Path, recipient: str, age: str) -> None:
    # Authenticated encryption; only ciphertext is persisted.
    ciphertext=seal(age,recipient,json.dumps(capture,separators=(",",":")).encode())
    fd=os.open(out,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as file:
        file.write(ciphertext)
        file.flush()
        os.fsync(file.fileno())


def compiler_diagnostics(path: Path) -> dict:
    # Only fixed source location numbers and known diagnostic categories.
    # The logger and child have not been started at this point.
    with path.open("rb") as f:
        raw=f.read(1024*1024+1)
    truncated=len(raw)>1024*1024
    if truncated:raw=raw[:1024*1024].rsplit(b"\n",1)[0]
    locations=[]
    pattern=re.compile(rb"(?:^|/)PIDControl\.swift:(\d{1,6}):(\d{1,6}):\s*(error|warning):\s*")
    for line in raw.splitlines():
        m=pattern.search(line)
        if not m:continue
        row,col,kind=m.groups()
        category="OTHER"
        msg=line[m.end():]
        for prefix,code in (
            (b"the compiler is unable to type-check this expression","EXPRESSION_TYPECHECK_COMPLEXITY"),
            (b"cannot find ","SYMBOL_NOT_FOUND"),
            (b"no such module ","MODULE_UNAVAILABLE"),
            (b"cannot convert value ","TYPE_CONVERSION"),
            (b"ambiguous use ","AMBIGUOUS_USE"),
        ):
            if msg.startswith(prefix):category=code;break
        item=dict(line=int(row),column=int(col),kind=kind.decode("ascii").upper(),category=category)
        if item not in locations:locations.append(item)
        if len(locations)==16:break
    return dict(truncated=truncated,locations=locations)


def public_summary(capture: dict,preservation: str,result: dict) -> dict:
    return {"capture":capture["capture_state"],"reason":capture["capture_reason"],
                          "preservation":preservation,"requested_policy":capture["requested_policy"],"analysis":result,"placement":"UNRESOLVED",
                          "control":{"call_count":len(capture["calls"]),"wall_resolution_ns":capture.get("wall_resolution_ns"),
                                     "exact_call_count":sum(c.get("exact") is True for c in capture["calls"]),
                                     "anchor_count":len(capture["anchors"]),
                                     "logger_started":capture["logger_started"],"sentinel_seen":capture["sentinel_seen"],
                                     "logger_stopped_before_child_exit":capture["logger_stopped_before_child_exit"],
                                     "forced_kill":capture["forced_kill"],"capture_complete":capture["capture_complete"],
                                     "logger_stderr_bytes":capture["logger_stderr_bytes"]}}


def main(argv=None) -> int:
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--consent-pid-log",action="store_true",help="authorize debug-level logs from this control child only")
    p.add_argument("--allow-ne-policy",action="store_true",help="explicitly request CPU_AND_NE for this same benign control; not proof of ANE use")
    p.add_argument("--encrypt-to",help="age public recipient; never a secret key")
    p.add_argument("--out",type=Path,help="new local ciphertext file; requires --encrypt-to")
    a=p.parse_args(argv)
    if not a.consent_pid_log or bool(a.encrypt_to)!=bool(a.out):
        p.error("explicit consent and paired encryption options required")
    if platform.system()!="Darwin":
        print(json.dumps({"state":"UNAVAILABLE","reason":"MACOS_REQUIRED","placement":"UNRESOLVED"}))
        return 2
    build_diagnostics=None
    try:
        age=encryption_preflight(a.encrypt_to,a.out) if a.out else None
        verify_model()
        policy="CPU_AND_NE" if a.allow_ne_policy else "CPU_ONLY"
        with tempfile.TemporaryDirectory(prefix="pid-control-build-") as tmp:
            import shutil
            private_model=Path(tmp)/"model.mlpackage"
            shutil.copytree(MODEL,private_model,symlinks=True)
            verify_model(private_model)
            exe=Path(tmp)/"PIDControl"
            with (Path(tmp)/"build.stderr").open("xb") as err:
                build=sp.run(["/usr/bin/xcrun","--sdk","macosx","swiftc","-swift-version","5",
                              "-target","arm64-apple-macos15.0",str(TOOLS/"PIDControl.swift"),"-o",str(exe)],
                             stdout=sp.DEVNULL,stderr=err,timeout=120)
            if build.returncode:
                build_diagnostics=compiler_diagnostics(Path(tmp)/"build.stderr")
                raise Stop("BUILD_FAILED")
            child=sp.Popen([str(exe),str(private_model),policy],stdin=sp.PIPE,stdout=sp.PIPE,
                          stderr=sp.DEVNULL,start_new_session=True)
            runner=None
            try:
                runner=Capture(child,policy)
                capture=runner.run()
            finally:
                # Constructor failure occurs before any logger is launched.
                if runner is None:
                    try:
                        if child.poll() is None:
                            child.kill()
                            child.wait(timeout=2)
                    finally:
                        for pipe in (child.stdin,child.stdout,child.stderr):
                            if pipe is not None: pipe.close()
        preservation="MEMORY_ONLY"
        if a.out:
            try:
                encrypt(capture,a.out,a.encrypt_to,age)
                preservation="ENCRYPTED"
            except (Stop,OSError,sp.TimeoutExpired):
                preservation="ENCRYPTION_FAILED_MEMORY_ONLY"
        from pid_log_analysis import analyze
        result=analyze(capture)
        print(json.dumps(public_summary(capture,preservation,result),sort_keys=True))
        return 0 if capture["capture_complete"] and result.get("state")=="DESCRIPTIVE_ONLY" and preservation!="ENCRYPTION_FAILED_MEMORY_ONLY" else 2
    except Stop as e:
        result={"state":"UNAVAILABLE","reason":str(e),"placement":"UNRESOLVED"}
        if build_diagnostics is not None:result["compiler_diagnostics"]=build_diagnostics
        print(json.dumps(result))
        return 2
    except (OSError,sp.TimeoutExpired):
        print(json.dumps({"state":"UNAVAILABLE","reason":"PREFLIGHT_IO_OR_TIMEOUT","placement":"UNRESOLVED"}))
        return 2


if __name__=="__main__":
    raise SystemExit(main())
