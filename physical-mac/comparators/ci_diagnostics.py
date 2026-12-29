#!/usr/bin/env python3
"""Bounded diagnostics for synthetic CI builds only; never use with physical traces."""
import json
from arm_feature import from_logs
import os
import re
import sys
from pathlib import Path

STAGES = (
    "xcode", "clang-version", "swift-version", "sdk", "feature-kernel", "feature", "native",
    "native-arm", "disasm-native-arm", "corebench", "gpu", "marker-control", "disasm-marker-control", "metal-control",
    "disasm-native", "symbols-native", "disasm-corebench", "symbols-corebench",
    "disasm-gpu", "symbols-gpu",
)
MAX_READ = 64 * 1024

def collect(root: Path, prefixes: dict[str, str]) -> dict:
    stages = []
    for key in STAGES:
        log, result = root / f"{key}.log", root / f"{key}.exit"
        if not log.is_file() and not result.is_file():
            continue
        row = {"stage": key, "exit": None, "status": "incomplete"}
        if result.is_file():
            raw = result.read_text().strip()
            if re.fullmatch(r"[0-9]{1,3}", raw) and int(raw) <= 255:
                row["exit"] = int(raw)
                row["status"] = "passed" if row["exit"] == 0 else "failed"
        if row["status"] != "passed" and log.is_file():
            with log.open("rb") as f:
                data = f.read(MAX_READ)
                truncated = bool(f.read(1))
            content = data.decode("utf-8", "replace")
            for path, replacement in sorted(prefixes.items(), key=lambda p: -len(p[0])):
                if path:
                    content = content.replace(path, replacement)
            row["diagnostic"] = content
            row["truncated"] = truncated
        stages.append(row)
    return {
        "schema": "comparator-build-ci-diagnostics/2",
        "scope": "synthetic hosted CI only; placement NOT DEMONSTRATED",
        "build_directory_present": root.is_dir(),
        "native_arm_skipped": (root / "native-arm.status").is_file(),
        "arm_feature": from_logs(root),
        "stages": stages,
    }


def annotations(report: dict) -> list[str]:
    """GitHub workflow-command data is escaped, not interpreted as commands."""
    def escape(message: str) -> str:
        # Replace control characters except the explicitly encoded CR/LF.
        message = "".join(c if c in "\r\n" or c.isprintable() else " " for c in message)
        return message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    result = []
    for row in report["stages"]:
        if row["status"] == "passed":
            continue
        msg = f"{row['stage']}: {row['status']}; exit={row['exit']}"
        if "diagnostic" in row:
            msg += "\n" + row["diagnostic"][:3500]
            if row["truncated"] or len(row["diagnostic"]) > 3500:
                msg += "\n[truncated; see compatibility artifact]"
        severity = "warning" if row["stage"] in ("feature-kernel", "feature", "marker-control", "disasm-marker-control", "metal-control") else "error"
        result.append(f"::{severity} title=Comparator build stage::" + escape(msg))
    return result


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("usage: ci_diagnostics.py BUILD_DIR OUTPUT.json")
    root, output = map(Path, sys.argv[1:])
    prefixes = {
        os.environ[k]: f"<{k}>" for k in ("GITHUB_WORKSPACE", "RUNNER_TEMP", "HOME")
        if os.environ.get(k)
    }
    report = collect(root, prefixes)
    output.write_text(json.dumps(report, indent=2) + "\n")
    if os.environ.get("GITHUB_ACTIONS") == "true":
        for annotation in annotations(report):
            print(annotation)

if __name__ == "__main__":
    main()
