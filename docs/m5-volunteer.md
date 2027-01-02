# M5 Pro: one command for the assisting AI

**Preparation only.** Wait for the project owner to provide a reviewed release on `main`, an exact commit and
the permitted control scope. Without those, stop: “Waiting for the approved release. Nothing to do on your Mac.”

**One launch does not mean unsupervised testing.** The app gathers controls. The researcher reviews them before any other experiment. Do not interpret a green hosted job as approval for a physical run. See the [calibration procedure](recorder-calibration.md).

After approval, use a fresh checkout of that exact commit. Leave the existing results fork untouched.
Verify the commit and clean worktree. Explain the scope and ask the Mac owner before proceeding.
Keep security, backup and accessibility services running. Let the owner save work and close unrelated
apps if they choose. Use external power. Stay idle during the capture.

From the checkout run once:

```bash
bash "physical-mac/Start Research.command"
```

The launcher handles the build and controls. The Mac needs full Xcode and native Python 3.12.
The owner decides whether to approve environment setup (pinned packages from PyPI) and the displayed
control mode. A recording build may collect unrelated process activity for up to 60 seconds;
preparation and export take additional time. No capture is performed in CHECK mode.
If the scope differs from the approval, decline. Do not select devices, build templates, install
missing tools, work around warnings, grant extra privileges, run target models, or retry a failure.

If a compiled control app was supplied instead, verify it against the approved build and launch it once. Do not also run the source launcher. In RECORD mode only, select **Once per setup** if the owner approved the initial table survey. It uses the same trace, may take several extra minutes, and never authorizes another recording. If it is unavailable or incomplete, report that rather than retrying.

**Return:** Show the owner the status and the location of `return.json`. Let the owner inspect
and privately send only that file to the project owner if they agree. If no file exists, report just the
short blocker. Never commit, upload or send traces, XML, logs, paths or private directories.
Keep the raw evidence local for separately authorized analysis. Do not judge ANE placement.
The [optional blank form](./m5-record.pdf?raw=true) is not required.
