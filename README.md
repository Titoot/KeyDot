# KeyDot

**Blazingly Fast, Static Godot Engine Encryption Key Extractor**

[![Build Status](https://img.shields.io/github/actions/workflow/status/Titoot/KeyDot/build-and-release.yml?branch=main)](https://github.com/Titoot/KeyDot/actions/workflows/build-and-release.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Latest Release](https://img.shields.io/github/v/release/Titoot/KeyDot)](https://github.com/Titoot/KeyDot/releases)

KeyDot is a high-performance, command-line utility designed to extract encryption keys and detect the engine version from compiled Godot Engine games. It operates directly on game executables (Windows x64) and WebAssembly (`.wasm`) files without ever needing to run the game.

## Key Features

-   **⚡ Blazing Fast Extraction:** Optimized C++ code and memory-mapped I/O provide results in milliseconds.
-   **🔬 Static Analysis:** Reads the game files directly. No runtime process attachment, memory dumping, or debugging required, making it safe and efficient.
-   **🧠 Memory-Efficient:** Uses memory-mapped files to let the operating system handle efficient file paging, keeping memory usage low even for huge executables.
-   **🌐 WASM Support:** The only static analysis tool currently available that can extract keys from Godot games compiled for the web.

## Performance Comparison

KeyDot was built from the ground up for speed and ease of use. Here's how it compares to other available tools:

| Tool                         | Standalone?¹ | Analysis Type | Speed (Windows)²              | Speed (WASM)³                 | Notes                                                    |
| ---------------------------- | :----------: | :-----------: | ----------------------------- | ----------------------------- | -------------------------------------------------------- |
| **KeyDot (This Project)**    |     ✅      |    Static     | **~50 ms**                    | **~6 ms**                     | Fully automated, no manual steps required.               |
| [gdke](https://github.com/char-ptr/gdke) |     ❌      |    Static     | Slow (large files)            | ❌ Not Supported             | Requires manual function signature search in IDA/Ghidra. |
| [GodotPCKExplorer](https://github.com/DmitriySalnikov/GodotPCKExplorer/tree/master/Bruteforcer) |     ✅      |    Static     | ~4000 ms                      | ❌ Not Supported             | Slower pattern scanning.                                 |
| [godot-key-extract](https://github.com/char-ptr/godot-key-extract) |      ❌      |    Dynamic    | Varies (fast)                 | ❌ Not Supported             | Requires DLL injection and running the game process.     |

¹ **Standalone** means the tool does not require running the game or using other complex software like debuggers or disassemblers.
² **Windows speed** tested on a 78MB executable for KeyDot and a 56MB executable for GodotPCKExplorer.
³ **WASM speed** tested on a 38MB `.wasm` file.

## Supported Platforms

**Game files KeyDot can analyze:**
-   ✅ **Windows** (64-bit PE executables)
-   ✅ **Linux** (64-bit x86-64 ELF executables)
-   ✅ **WebAssembly** (`.wasm` files)
-   *macOS (Mach-O) and Android (ARM64) game binaries are planned.*

**Systems KeyDot runs on:** Windows, Linux and macOS (x86-64 or ARM64). The analysis is purely static, so you can extract a key from a Windows game on any of them.

## Installation

### 1. Pre-compiled Releases (Recommended)

The easiest way to use KeyDot is to download the latest pre-compiled executable for your platform from the [**Releases Page**](https://github.com/Titoot/KeyDot/releases).

-   **Windows:** `keydot.exe`
-   **Linux (x86-64):** `keydot-linux-x64.tar.gz`
-   **macOS (Apple Silicon):** `keydot-macos-arm64.tar.gz`

### 2. Building from Source

If you prefer to build the project yourself, you will need a C++20 compatible compiler and CMake.

**Prerequisites:**
-   CMake 3.14+
-   A C++20 Compiler (Visual Studio 2022, GCC 11+, Clang 12+, or Apple Clang)

**Steps:**
1.  Clone the repository:
    ```sh
    git clone https://github.com/Titoot/KeyDot.git
    cd KeyDot
    ```
2.  Create a build directory:
    ```sh
    mkdir build
    cd build
    ```
3.  Configure and generate build files:
    ```sh
    cmake ..
    ```
4.  Compile the project:
    ```sh
    cmake --build . --config Release
    ```
The final executable is `build/Release/keydot.exe` with Visual Studio, or `build/keydot` with Makefiles/Ninja on Linux and macOS (which default to a Release build).

## Usage

KeyDot is a simple command-line tool.

```
KeyDot - Blazingly Fast, Static Godot Engine Encryption Key Extractor
Supports 64-bit (x86-64) Windows PE and Linux ELF executables, and WebAssembly.

Usage:
  KeyDot [options] <path-to-exe-elf-or-wasm>

Options:
  -d, --debug       Enable detailed debug logging
  -t, --timers      Show execution time for each stage
  -h, --help        Show this help message and exit
```

### Examples

**1. Analyze a Windows Executable:**
```sh
keydot.exe game.exe
```
*Expected Output:*
```
Godot Engine version: 4.1.1.stable
Anchor          : Can't open encrypted pack directory.
String VA       : 0x140D2A5B0
LEA at          : 0x1406A1E1F
off_* qword VA  : 0x140D838B0
Blob VA         : 0x1411232B0
32-byte (hex)   : 1A2B3C4D5E6F78901A2B3C4D5E6F78901A2B3C4D5E6F78901A2B3C4D
```

**2. Analyze a Linux Executable:**
```sh
keydot game.x86_64
```
The output has the same fields as for Windows. For an unstripped binary where no anchor leads to the key, it reads the key from the symbol table instead and prints `Source : symbol table (script_encryption_key)`.

**3. Analyze a WebAssembly File with Debug Output:**
```sh
keydot.exe --debug --timers game.wasm
```
*Expected Output:*
```
[CFG] Debug logging enabled
[CFG] Timer logging enabled
[IO] Detected WASM file
[TIMER] find_godot_version_in_wasm: 3.45 ms
Godot Engine version: 3.5.2.stable
[TIMER] extract_wasm_key: 2.11 ms
WASM key: 0987654321fedcba0987654321fedcba0987654321fedcba0987654321fedcba
[TIMER] Total execution: 6.02 ms
```

## Reporting Issues

If you encounter a game where KeyDot fails to extract the key, or if you want to request support for a new platform (like macOS or Android), please **open an issue**.

Make sure to include:
1.  The sample game file (or a link to it).
2.  The **full text output** of running KeyDot with the `--debug` flag.

## For Game Developers

As KeyDot shows, the stock Godot encryption key, and even Godot-Secure's derived key, can be pulled out of a shipped game in seconds. If you want a hardened engine build that is much harder to break, one that even [GDRE Tools](https://github.com/GDRETools/gdsdecomp) can't load, message me on Telegram: [@titoot69](https://t.me/titoot69).

## Extraction Approach

### Windows (PE Files)

1.  **Find Anchor String:** The process begins by searching for known error strings related to encrypted PCK loading (e.g., `"Can't open encrypted pack directory."`) within the (`.rdata`).
2.  **Locate Code Reference:** Once a string is located, the tool scans the (`.text`) to find where this string is referenced by an instruction, typically `LEA`.
3.  **Identify Key Pointer:** Within a small window of instructions following the `LEA`, the scanner looks for a crucial pattern: a `MOV` instruction that loads a 64-bit pointer from a global address (`MOV RAX, [RIP + offset]`).
4.  **Dereference Pointer:** This global address contains a *pointer to* the actual 32-byte encryption key blob, which typically resides in the `.data` section.
5.  **Extract Key:** The tool reads the 32-byte blob from this final address, revealing the key.

### Linux (ELF Files)

Linux game binaries go through the same x86-64 analysis as Windows ones. The differences are handled by the ELF reader: string literals are in `.rodata`; non-PIE executables (such as Godot's official Linux templates) load string addresses as absolute 32-bit immediates rather than with a RIP-relative `lea`, so those count as references too; pointers in position-independent builds are stored as zero and filled in by the loader, so KeyDot applies the `R_X86_64_RELATIVE` relocations; function boundaries come from `.eh_frame_hdr` instead of `.pdata`; and the key size is passed in `esi` instead of `edx`. If no anchor leads to the key and the binary isn't stripped, KeyDot reads the `script_encryption_key` symbol instead (reported as `Source: symbol table`). Godot-Secure builds are analyzed the same way as on Windows.

### Godot-Secure builds

[Godot-Secure](https://github.com/KnifeXRage/Godot-Secure) builds don't encrypt with the project key directly: each byte is mixed with a 32-byte security token compiled into the engine, using a formula generated per build, and the `GDPC`/`GDEC` magics are replaced with random tags. When KeyDot detects such a build it also prints the pack and encrypted-file magics, the token, the derivation formula, the cipher (AES-256 or Godot-Secure's Camellia-256 variant) and the **effective key** the cipher actually uses. It finds the derivation loop in `FileAccessEncrypted::open_and_parse` and evaluates the compiled instructions for each byte, so it works whatever formula the build was generated with.

### WebAssembly (.wasm)

1.  **Heuristic Search:** Godot's export template for WASM often embeds the encryption key as a raw byte array near the end of the file.
2.  **Marker Identification:** KeyDot reads the last few kilobytes of the file and searches for a specific 7-byte "start marker" followed by a 4-byte "end marker".
3.  **Key Extraction:** The 32-byte encryption key is consistently located immediately preceding this end marker.

## Special Thanks

This project was made possible by studying the excellent work of the following projects and individuals:

-   [GDRETools/gdsdecomp](https://github.com/GDRETools/gdsdecomp)
-   [char-ptr/godot-key-extract](https://github.com/char-ptr/godot-key-extract) (Dynamic Analysis)
-   [char-ptr/gdke](https://github.com/char-ptr/gdke) (Static Analysis)
-   [DmitriySalnikov/GodotPCKExplorer/Bruteforcer](https://github.com/DmitriySalnikov/GodotPCKExplorer/tree/master/Bruteforcer)
-   The [Godot Engine](https://github.com/godotengine/godot) source code itself.
-   And finally, a huge thank you to my girlfriend for her endless support and encouragement throughout this project.

## License

This project is licensed under the **MIT License**. See the [LICENSE](LICENSE) file for details.

### Disclaimer

This tool is intended for educational purposes, security research, and to assist in data recovery for your own projects. Please use it responsibly and respect the intellectual property rights of game developers. The author is not responsible for any misuse of this software.
