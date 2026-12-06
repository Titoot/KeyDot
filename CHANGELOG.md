# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2025-09-04

### Added
- Initial release of KeyDot.
- Support for key extraction from Windows 64-bit PE files.
- Support for key extraction from WebAssembly (.wasm) files.
- Command-line options for debug logging (`--debug`) and timers (`--timers`).

## [1.0.1] - 2025-09-27

### Fixed
- RIP-relative load functions
- updated scanning for MOV/LEA instructions

## [1.0.2] - 2026-01-12

### Added
- Support for Godot version 3

### Fixed
- Forward searching for patterns
- add patterns to Godot version search

## [1.0.3] - 2026-01-15

### Fixed
- Recognize every REX.W prefix (0x48-0x4F) in instruction patterns, so loads that use the
  extended registers are found.

## [1.1.0] - 2026-12-06

### Added
- Linux x86-64 ELF game binaries: the same key search and Godot-Secure analysis as for
  Windows. Handles non-PIE executables such as Godot's official templates (absolute string
  addresses) and PIE builds (relocated pointers), uses `.eh_frame_hdr` for function bounds,
  and falls back to the `script_encryption_key` symbol in unstripped binaries.
- Godot-Secure support: detects Godot-Secure builds, reports the custom pack and
  encrypted-file magics and the security token, and computes the effective key by evaluating
  the build's key-derivation code. Identifies the AES-256 and Camellia-256 variants. Exits
  with code 5 if a Godot-Secure build is detected but the effective key can't be recovered.
- KeyDot runs on Linux and macOS (POSIX memory mapping, portable string search); CI builds
  and release binaries for Windows, Linux and macOS.
- Support for MinGW (GCC) built games, which copy the key through a pointer.
- Unit tests (CTest) run in CI.

### Fixed
- Godot 4.7 keys: the key is now found when copied with SSE loads (in either order) instead
  of being mistaken for an error-message string.
- Blobs that look like text are no longer reported as keys.
- Release notes are now taken from the changelog (wrong step reference in the workflow).

### Changed
- The key search is limited to the function that references the anchor string (from the
  `.pdata` exception table or `.eh_frame_hdr`), and every candidate is tried before falling
  back.
- Faster string and instruction scanning (1.5x-2.8x on the sample set).
