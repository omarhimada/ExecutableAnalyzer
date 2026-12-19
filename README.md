# Executable Security Analyzer

A lightweight C++ static analysis tool for Windows Portable Executable (PE) files (`PE32` and `PE32+`). Designed for **defensive security analysis, reverse-engineering triage, and educational use**, it inspects binaries without executing them and outputs both a console summary and a structured JSON report.

## Features

- **File Hashing**: Computes the SHA-256 digest using Windows CNG (`BCrypt`).
- **PE Parsing**: Validates DOS/NT/COFF headers, Optional Headers (32-bit and 64-bit), data directories, and section tables.
- **Metadata Inspection**: Flags missing (zero) or future COFF timestamps and zero checksums.
- **Exploit Mitigation Checks**: Verifies ASLR (`/DYNAMICBASE`), DEP/NX (`/NXCOMPAT`), Control Flow Guard (`/guard:cf`), and High Entropy ASLR (64-bit).
- **Section & Entropy Analysis**: Identifies writable-executable (`RWX`) sections, unusual raw-to-virtual size ratios, UPX-related section names, and high Shannon entropy sections (≥ 7.2) that may indicate packing or encryption.
- **Import Inspection**: Parses standard and delay-loaded imports (including legacy VA-based descriptors) and flags APIs commonly warranting manual security review.
- **Debug & CLR Detection**: Inspects CodeView debug signatures (`RSDS`, `NB10`) and detects managed .NET assemblies.
- **TLS Callbacks & Overlay Detection**: Enumerates registered TLS callbacks and checks for trailing overlay data past the end of recognized PE structures.
- **Authenticode Verification**: Validates digital signatures via `WinVerifyTrust` and extracts embedded PKCS#7 signing certificate details (subject, issuer, validity period, and SHA-1 thumbprint).
- **JSON Reporting**: Exports findings, metadata, and file hashes to `<executable>.analysis.json`.

## Requirements

- **OS**: Windows
- **Compiler**: MSVC (C++20 recommended, uses `std::string::starts_with` and `std::set::contains`)
- **Libraries**: Link against `bcrypt.lib`, `crypt32.lib`, and `wintrust.lib`

## Building

Using the MSVC Developer Command Prompt:

```cmd
cl /std:c++20 /EHsc main.cpp /link bcrypt.lib crypt32.lib wintrust.lib