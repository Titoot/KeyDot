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

## [Unreleased]

### Added
- Linux x86-64 ELF game binaries: the same key search and Godot-Secure analysis as for Windows,
  with non-PIE and PIE executables (absolute string addresses, PIE relocations), `.eh_frame_hdr`
  function bounds and a `script_encryption_key` symbol
  fallback for unstripped binaries. Unit tests (CTest) run in CI.
- Godot-Secure support: detects Godot-Secure builds, reports the custom pack and encrypted-file
  magics and the security token, and computes the effective key by evaluating the build's
  key-derivation code; also identifies the Camellia-256 variant. Exits with code 5 if a Godot-Secure build is detected but the effective
  key can't be recovered.
- Linux and macOS support (POSIX memory mapping, portable string search); CI builds and
  release binaries for Windows, Linux and macOS.
- Support for MinGW (GCC) built games, which copy the key through a pointer.

### Fixed
- Godot 4.7 keys: the key is now found when copied with SSE loads instead of being mistaken
  for an error-message string.
- Blobs that look like text are no longer reported as keys.
- Release notes are now taken from the changelog (wrong step reference in the workflow).

### Changed
- The key search is limited to the function that references the anchor string (from the
  `.pdata` exception table), and every candidate is tried before falling back.
- Faster string and instruction scanning (1.5x-2.8x on the sample set).

