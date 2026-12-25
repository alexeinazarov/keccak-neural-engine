# Reproducible research results

- [Baseline reproduction, 25 December 2026](baseline-2026-12-25/README.md)
- [Latest run summary](latest.md) and [machine-readable snapshot](latest.json), refreshed on each execution.
- Subsequent manual CI runs are committed beneath `runs/<run-id>-<attempt>/`.

Each generated run has its own files and source-commit reference rather
than overwriting previous measurements. The build jobs have read-only
repository permissions. The separate, owner-triggered publisher checks
the artifact manifest, records the job outcome and commits only the
validated result directory.
