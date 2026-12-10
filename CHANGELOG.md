# Changelog

## v2.1.0 — 2026-12-11

### Fixed
- `apply`: every run gets its own transaction directory (`YYYYMMDD-HHMMSS-mmm[-n]`). Back-to-back applies no longer share a directory, and an existing manifest is never overwritten. An explicit transaction id that already exists is refused.
- `apply`: a rename precheck runs before anything moves. The whole batch is refused if a target vanished after `plan`, is held as a process's working directory, or sits on another volume than the quarantine.
- `apply`: if a move fails partway, the targets already moved are rolled back. Any that cannot go back stay in the transaction with a `partial: true` manifest, so `restore` still works.

### Tests
- Seven new `safetrash` tests cover the cases above (37 total).

## v2.0.0 — 2026-11-01

- First public release: `plan` / `apply` / `list` / `restore` / `purge` quarantine CLI, protected-path refusal, `host-lock`, Claude Code plugin packaging, installers, and CI.
