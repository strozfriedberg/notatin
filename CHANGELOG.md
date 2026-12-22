# Changelog

## notatin 1.0.2 / pynotatin 1.1.0

### notatin (Rust crate)

#### Dependencies

- All `>=` version bounds replaced with caret requirements so `cargo update` cannot pull in a breaking major
- Migrated to nom 8 (`Parser::parse` on combinators), md5 0.8 (`compute` -> `finalize`), and non-deprecated chrono constructors (`from_naive_utc_and_offset`, `timestamp_nanos_opt`).
- Minimum supported Rust version is now 1.87

#### Packaging

- `test_data/` excluded from the crates.io package.

#### Code quality

- Clippy clean across `--all-features --all-targets`; `cargo fmt` applied.
- Removed unused functions.
- `CellState` uses `#[derive(Default)]`; `LogEntry::calc_hash2` uses a stack array instead of a `Vec`.
- `escape_string`, `sanitize_for_xml_1_0`, `sanitize_cell` return `Cow<'_, str>` (explicit lifetime, no API change).

#### Binaries (`reg_dump`, `reg_compare`)

- `--version` reports the crate version from `Cargo.toml` instead of a hardcoded string.
- `scripts/build-release.sh` builds both binaries for Linux and Windows (cross-compiled with cargo-xwin) using the new `optimized` profile.
- `libxlsxwriter-sys` is vendored with a one-line `build.rs` fix so it cross-compiles to Windows; upstream gates its Windows sources on the build host instead of the target.

### pynotatin (Python bindings)

#### Breaking

- Minimum Python raised from 3.6 to 3.11. This drops the vulnerable `zipp` transitive dependency and matches the supported interpreter.

#### Dependencies

- `pyo3` 0.18 -> 0.29.2, `pyo3-file` 0.7 -> 0.17.0. Internals moved to `Python::attach`, `Py<PyAny>`, `IntoPyObjectExt`; getters that build Python objects now return `PyResult`, so conversion failures raise instead of panicking. No change to the Python-facing API.
- `winstructs` -> 0.3.2 (drops unmaintained `atty`); `rustix` -> 0.37.28 (directory-iterator memory-growth fix); `pytest` 6 -> 9 (tmpdir handling fix). All `>=` bounds replaced with caret requirements.
- `poetry.lock` added and checked in CI.

#### Tests

- New coverage in `tests/test_reg.py`: parser from path, builder with transaction logs and deleted-key recovery, `root()`, `get_parent()` (including `RuntimeError` on root), sub-key and value counts, direct key iteration, `None` on missing key and value lookups, `NotImplementedError` from `next()` on parser and key, single-use `reg_keys()` guard, invalid input (`RuntimeError` on bad bytes, `FileNotFoundError` on missing path).
