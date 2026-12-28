# Reproducible research results

- [Baseline reproduction, 25 December 2026](baseline-2026-12-25/README.md)
- [Astra independent Linux reproduction, 25 December 2026 UTC (frozen `0e5ea248`)](independent/astra-2026-12-25-0e5ea248/README.md)
- [Astra independent Linux reproduction, 26 December 2026 UTC (frozen `61100c6`)](independent/astra-2026-12-26-61100c6/README.md)
- [Astra experimental W/V core results, 26 December 2026](independent/astra-2026-12-26-61100c6-core/README.md)
- [Physical Apple M5 Pro, 28 December 2026](physical/b72f882dfd875270ce420f200226b3d70ffa4e7d/mac-67bb0422ff6b/README.md): three runs, Neural Engine placement not demonstrated
- [Latest run summary](latest.md) and [machine-readable snapshot](latest.json), refreshed on each execution.
- Subsequent manual CI runs are committed beneath `runs/<run-id>-<attempt>/`.

Each generated run has its own files and source-commit reference rather
than overwriting previous measurements. The build jobs have read-only
repository permissions. The separate, owner-triggered publisher checks
the artifact manifest, records the job outcome and commits only the
validated result directory.

The [research method](../docs/RESEARCH_METHOD.md) defines the evidence and limitations for the additional variant and native characterization gates. Native run evidence includes immutable serialized input identities, hardware inventory, per-policy exactness, operation plans where available, timing samples, bounded trace capture status and a SQLite index. The latest result is a run result, not a claim that physical ANE performance was measured.
