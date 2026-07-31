# NtMemoryAPI

> A lightweight, header-only C++ 20 library for Windows process memory manipulation using direct syscalls.

NtMemoryAPI is an attempt to bring the Python [NtMemoryAPI](https://pypi.org/project/ntmemoryapi/) library to modern C++. It provides a clean, header-only interface for interacting with external process memory while relying on direct system calls instead of the Win32 API wherever possible.

## Features

- Header-only
- C++ 20
- Direct syscalls
- Read and write process memory
- Query virtual memory
- Change memory protection
- Retrieve the PEB
- Get module base addresses
- Fast SIMD-powered AOB (pattern) scanning
- Optional debug logging
- Optional exception support

## Dependencies

NtMemoryAPI uses the following external projects:

- **syscalls-cpp** — https://github.com/sapdragon/syscalls-cpp
- **simdkmp.lib** — bundled with this repository

## Requirements

- Windows x64
- C++ 20 compatible compiler

## Installation

1. Include **[syscalls-cpp](https://github.com/sapdragon/syscalls-cpp)** in your project.

2. Include NtMemoryAPI:

```cpp
#include "NtMemoryAPI.hpp"
```

3. Link against the bundled library:

```
simdkmp.lib
```

No source files need to be compiled.

## Example

```cpp
ntmemoryapi::Process process("notepad.exe");

auto base = process.get_module_base("kernel32.dll");

int value = process.read<int>(base);

process.write<int>(base, value);

auto matches = process.pattern_scan("48 8B ?? ?? ?? 89");
```

## Configuration

Enable debug logging:

```cpp
#define NTMEMORYAPI_DEBUG
```

Enable exceptions:

```cpp
#define NTMEMORYAPI_USE_EXCEPTIONS
```

Both macros must be defined before including `NtMemoryAPI.hpp`.

## License

Copyright © 2026 klirii. All rights reserved.
