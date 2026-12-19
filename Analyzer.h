#pragma once
#include <softpub.h>
#include <Windows.h>
#include <wintrust.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <limits>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string.h>
#include <vector>

#include "Finding.h"
#include "Helpers.h"

using namespace std;
namespace fs = std::filesystem;

/// <summary>
/// Performs static security analysis on Windows Portable Executable (PE) files,
/// inspecting headers, mitigations, sections, entropy, imports, debug info,
/// TLS callbacks, overlays, and Authenticode signatures.
/// </summary>
class Analyzer {
private:
	string path;

	vector<uint8_t> file;

	vector<Finding> findings;
	vector<SectionInfo> sections;
	vector<Import> imports;

	bool is64Bit = false;

	WORD machine = 0;
	WORD characteristics = 0;
	WORD dllCharacteristics = 0;

	DWORD timestamp = 0;
	DWORD entryPoint = 0;
	DWORD imageSize = 0;
	DWORD headerSize = 0;
	DWORD checksum = 0;

	uint64_t imageBase = 0;

	WORD numberOfSections = 0;

	IMAGE_DATA_DIRECTORY directories[IMAGE_NUMBEROF_DIRECTORY_ENTRIES]{};

	bool peValid = false;

	static constexpr WORD FLAG_DYNAMIC_BASE = 0x0040;
	static constexpr WORD FLAG_NX_COMPAT = 0x0100;
	static constexpr WORD FLAG_HIGH_ENTROPY = 0x0020;
	static constexpr WORD FLAG_GUARD_CF = 0x4000;

	static constexpr DWORD SECTION_EXECUTE = IMAGE_SCN_MEM_EXECUTE;
	static constexpr DWORD SECTION_WRITE = IMAGE_SCN_MEM_WRITE;
	static constexpr DWORD SECTION_READ = IMAGE_SCN_MEM_READ;

	/// <summary>
	/// Returns a static set of lowercase Windows API names that warrant review
	/// during static analysis (e.g., memory manipulation, process injection, or legacy C string APIs).
	/// </summary>
	static const set<string>& SuspiciousImports() {
		static const set<string> values =
		{
			"virtualalloc",
			"virtualprotect",
			"virtualallocex",
			"virtualprotectex",
			"writeprocessmemory",
			"readprocessmemory",
			"createremotethread",
			"createremotethreadex",
			"ntwritevirtualmemory",
			"ntallocatememory",
			"ntallocatememory",
			"winexec",
			"shellexecutea",
			"shellexecutew",
			"createprocessa",
			"createprocessw",
			"loadlibrarya",
			"loadlibraryw",
			"getprocaddress",
			"strcpy",
			"strcat",
			"sprintf",
			"vsprintf",
			"gets",
			"lstrcpya",
			"lstrcpyw",
			"lstrcata",
			"lstrcatw"
		};

		return values;
	}

	/// <summary>
	/// Appends a new analysis finding to the internal findings list.
	/// </summary>
	void Add(
		Severity severity,
		const string& category,
		const string& description,
		const string& recommendation) {
		findings.push_back({
			severity,
			category,
			description,
			recommendation
			});
	}

	/// <summary>
	/// Checks whether the byte range [offset, offset + size) lies completely within the loaded file buffer.
	/// </summary>
	bool ValidRange(uint64_t offset, uint64_t size) const {
		return offset <= file.size() && size <= file.size() - offset;
	}

	/// <summary>
	/// Safely reads a value of type <typeparamref name="T"/> from the file buffer at the specified byte offset.
	/// Returns <c>nullopt</c> if the range is out of bounds.
	/// </summary>
	template<typename T> optional<T> Read(uint64_t offset) const {
		if (!ValidRange(offset, sizeof(T))) {
			return nullopt;
		}

		T value{};

		memcpy(
			&value,
			file.data() + offset,
			sizeof(T));

		return value;
	}

	/// <summary>
	/// Reads a null-terminated ASCII string from the file buffer starting at the given offset,
	/// bounded by <paramref name="maxLength"/>. Returns <c>nullopt</c> if invalid or unterminated.
	/// </summary>
	optional<string> ReadString(uint64_t offset, size_t maxLength = 4096) const {
		if (!ValidRange(offset, 1)) {
			return nullopt;
		}

		size_t end = static_cast<size_t>(offset);

		size_t limit = min(
			file.size(),
			end + maxLength);

		while (end < limit && file[end] != 0) {
			++end;
		}

		if (end == limit) {
			return nullopt;
		}

		return string(
			reinterpret_cast<const char*>(file.data() + offset),
			end - static_cast<size_t>(offset));
	}

	/// <summary>
	/// Translates a Relative Virtual Address (RVA) to a raw file offset using the PE headers and section table.
	/// Returns <c>nullopt</c> if the RVA cannot be mapped to valid file data.
	/// </summary>
	optional<uint64_t> RvaToOffset(DWORD rva) const {
		if (rva < headerSize && rva < file.size()) {
			return static_cast<uint64_t>(rva);
		}

		for (const auto& section : sections) {
			uint64_t start = section.virtualAddress;

			uint64_t span = max(
				section.virtualSize,
				section.rawSize);

			uint64_t end = start + span;

			if (rva >= start && rva < end) {
				uint64_t relative = rva - start;

				if (relative >= section.rawSize) {
					return nullopt;
				}

				uint64_t offset = section.rawOffset + relative;

				if (!ValidRange(offset, 1)) {
					return nullopt;
				}

				return offset;
			}
		}

		return nullopt;
	}

	/// <summary>
	/// Reads a null-terminated string located at the given Relative Virtual Address (RVA).
	/// </summary>
	optional<string> ReadStringRva(DWORD rva) const {
		auto offset = RvaToOffset(rva);

		if (!offset) {
			return nullopt;
		}

		return ReadString(*offset);
	}

	/// <summary>
	/// Computes the SHA-256 digest of the loaded file buffer using Windows CNG (BCrypt)
	/// and returns it as an uppercase hexadecimal string.
	/// </summary>
	string CalculateSHA256() const {
		BCRYPT_ALG_HANDLE algorithm = nullptr;
		BCRYPT_HASH_HANDLE hash = nullptr;

		DWORD objectSize = 0;
		DWORD resultSize = 0;

		vector<uint8_t> hashObject;
		array<uint8_t, 32> digest{};

		NTSTATUS status = BCryptOpenAlgorithmProvider(
			&algorithm,
			BCRYPT_SHA256_ALGORITHM,
			nullptr,
			0);

		if (status < 0) {
			throw runtime_error("BCryptOpenAlgorithmProvider failed.");
		}

		auto closeAlgorithm = [&]() {
			if (hash) {
				BCryptDestroyHash(hash);
			}

			if (algorithm) {
				BCryptCloseAlgorithmProvider(algorithm, 0);
			}
		};

		status = BCryptGetProperty(
			algorithm,
			BCRYPT_OBJECT_LENGTH,
			reinterpret_cast<PUCHAR>(&objectSize),
			sizeof(objectSize),
			&resultSize,
			0);

		if (status < 0) {
			closeAlgorithm();
			throw runtime_error("BCryptGetProperty failed.");
		}

		hashObject.resize(objectSize);

		status = BCryptCreateHash(
			algorithm,
			&hash,
			hashObject.data(),
			objectSize,
			nullptr,
			0,
			0);

		if (status < 0) {
			closeAlgorithm();
			throw runtime_error("BCryptCreateHash failed.");
		}

		size_t offset = 0;

		while (offset < file.size()) {
			ULONG chunk = static_cast<ULONG>(
				min<size_t>(
					file.size() - offset,
					numeric_limits<ULONG>::max()));

			status = BCryptHashData(
				hash,
				const_cast<PUCHAR>(file.data()),
				static_cast<ULONG>(file.size()),
				0
			);

			if (status < 0) {
				closeAlgorithm();
				throw runtime_error("BCryptHashData failed.");
			}

			offset += chunk;
		}

		status = BCryptFinishHash(
			hash,
			digest.data(),
			static_cast<ULONG>(digest.size()),
			0);

		if (status < 0) {
			closeAlgorithm();
			throw runtime_error("BCryptFinishHash failed.");
		}

		closeAlgorithm();

		stringstream ss;

		for (uint8_t byte : digest) {
			ss << uppercase
				<< hex
				<< setw(2)
				<< setfill('0')
				<< static_cast<unsigned>(byte);
		}

		return ss.str();
	}

	/// <summary>
	/// Parses the DOS header, NT signature, COFF header, Optional Header (PE32 or PE32+),
	/// data directories, and section table, populating the analyzer's internal state.
	/// Throws <c>runtime_error</c> if the PE structure is invalid or unsupported.
	/// </summary>
	void ParsePE() {
		auto dos = Read<IMAGE_DOS_HEADER>(0);

		if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE) {
			throw runtime_error("Invalid DOS executable header.");
		}

		if (dos->e_lfanew < 0) {
			throw runtime_error("Invalid PE header offset.");
		}

		uint64_t peOffset = static_cast<uint64_t>(dos->e_lfanew);

		auto signature = Read<DWORD>(peOffset);

		if (!signature || *signature != IMAGE_NT_SIGNATURE) {
			throw runtime_error("Invalid PE signature.");
		}

		auto coff = Read<IMAGE_FILE_HEADER>(
			peOffset + sizeof(DWORD));

		if (!coff) {
			throw runtime_error("Invalid COFF header.");
		}

		machine = coff->Machine;
		characteristics = coff->Characteristics;
		numberOfSections = coff->NumberOfSections;
		timestamp = coff->TimeDateStamp;

		if (numberOfSections == 0 || numberOfSections > 96) {
			throw runtime_error("Invalid PE section count.");
		}

		uint64_t optionalOffset =
			peOffset +
			sizeof(DWORD) +
			sizeof(IMAGE_FILE_HEADER);

		auto magic = Read<WORD>(optionalOffset);

		if (!magic) {
			throw runtime_error("Missing optional header.");
		}

		DWORD numberOfDirectories = 0;
		uint64_t directoryOffset = 0;

		if (*magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
			auto header = Read<IMAGE_OPTIONAL_HEADER64>(
				optionalOffset);

			if (!header) {
				throw runtime_error("Invalid PE32+ optional header.");
			}

			is64Bit = true;

			entryPoint = header->AddressOfEntryPoint;
			imageBase = header->ImageBase;
			imageSize = header->SizeOfImage;
			headerSize = header->SizeOfHeaders;
			checksum = header->CheckSum;
			dllCharacteristics = header->DllCharacteristics;

			numberOfDirectories = header->NumberOfRvaAndSizes;

			directoryOffset =
				optionalOffset +
				offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory);
		} else if (*magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
			auto header = Read<IMAGE_OPTIONAL_HEADER32>(
				optionalOffset);

			if (!header) {
				throw runtime_error("Invalid PE32 optional header.");
			}

			is64Bit = false;

			entryPoint = header->AddressOfEntryPoint;
			imageBase = header->ImageBase;
			imageSize = header->SizeOfImage;
			headerSize = header->SizeOfHeaders;
			checksum = header->CheckSum;
			dllCharacteristics = header->DllCharacteristics;

			numberOfDirectories = header->NumberOfRvaAndSizes;

			directoryOffset =
				optionalOffset +
				offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory);
		} else {
			throw runtime_error("Unsupported PE optional header.");
		}

		numberOfDirectories = min<DWORD>(
			numberOfDirectories,
			IMAGE_NUMBEROF_DIRECTORY_ENTRIES);

		if (!ValidRange(
			directoryOffset,
			static_cast<uint64_t>(numberOfDirectories) *
			sizeof(IMAGE_DATA_DIRECTORY))) {
			throw runtime_error("Invalid data directory bounds.");
		}

		for (DWORD i = 0; i < numberOfDirectories; ++i) {
			auto directory = Read<IMAGE_DATA_DIRECTORY>(
				directoryOffset +
				i * sizeof(IMAGE_DATA_DIRECTORY));

			if (!directory) {
				throw runtime_error("Invalid data directory.");
			}

			directories[i] = *directory;
		}

		uint64_t sectionOffset =
			optionalOffset + coff->SizeOfOptionalHeader;

		if (!ValidRange(
			sectionOffset,
			static_cast<uint64_t>(numberOfSections) *
			sizeof(IMAGE_SECTION_HEADER))) {
			throw runtime_error("Invalid section table bounds.");
		}

		for (WORD i = 0; i < numberOfSections; ++i) {
			auto header = Read<IMAGE_SECTION_HEADER>(
				sectionOffset +
				i * sizeof(IMAGE_SECTION_HEADER));

			if (!header) {
				throw runtime_error("Invalid section header.");
			}

			SectionInfo section;

			char name[IMAGE_SIZEOF_SHORT_NAME + 1]{};

			memcpy(
				name,
				header->Name,
				IMAGE_SIZEOF_SHORT_NAME);

			section.name = name;
			section.virtualAddress = header->VirtualAddress;
			section.virtualSize = header->Misc.VirtualSize;
			section.rawOffset = header->PointerToRawData;
			section.rawSize = header->SizeOfRawData;
			section.characteristics = header->Characteristics;

			sections.push_back(section);
		}

		peValid = true;
	}

	/// <summary>
	/// Converts the COFF machine identifier into a human-readable architecture name,
	/// or a hex string if unrecognized.
	/// </summary>
	string MachineName() const {
		switch (machine) {
			case IMAGE_FILE_MACHINE_I386:  return "x86";
			case IMAGE_FILE_MACHINE_AMD64: return "x64";
			case IMAGE_FILE_MACHINE_ARM64: return "ARM64";
			case IMAGE_FILE_MACHINE_ARM:   return "ARM";
			default: return ToHex(machine);
		}
	}

	/// <summary>
	/// Prints basic architecture and layout details (machine, format, sections, image base, entry point, and size).
	/// </summary>
	void AnalyzeArchitecture() {
		cout << "\n[Architecture]\n";

		cout << "  Machine: " << MachineName() << "\n";
		cout << "  Format: " << (is64Bit ? "PE32+" : "PE32") << "\n";
		cout << "  Sections: " << numberOfSections << "\n";
		cout << "  Image base: " << ToHex(imageBase) << "\n";
		cout << "  Entry point RVA: " << ToHex(entryPoint, 8) << "\n";
		cout << "  Image size: " << imageSize << "\n";
	}

	/// <summary>
	/// Inspects and prints PE metadata such as timestamp, header size, checksum, and DLL characteristics,
	/// recording findings for zero/future timestamps and zero checksums.
	/// </summary>
	void AnalyzeMetadata() {
		cout << "\n[PE Metadata]\n";

		cout << "  Timestamp: " << timestamp << "\n";
		cout << "  Header size: " << headerSize << "\n";
		cout << "  Checksum: " << ToHex(checksum, 8) << "\n";
		cout << "  DLL characteristics: "
			<< ToHex(dllCharacteristics, 4) << "\n";

		if (timestamp == 0) {
			Add(
				Severity::Low,
				"Missing PE timestamp",
				"The PE timestamp is zero.",
				"Verify the executable's origin and build process.");
		}

		if (timestamp != 0) {
			// COFF timestamps are commonly Unix timestamps.
			// Some modern reproducible builds deliberately use zero.
			time_t value = static_cast<time_t>(timestamp);

			if (value > time(nullptr) + 86400) {
				Add(
					Severity::Medium,
					"Future PE timestamp",
					"The PE timestamp is more than one day in the future.",
					"Investigate possible timestamp manipulation.");
			}
		}

		if (checksum == 0) {
			Add(
				Severity::Info,
				"Zero PE checksum",
				"The PE checksum is zero.",
				"This is common for user-mode executables. "
				"Some drivers and system files require checksums.");
		}
	}

	/// <summary>
	/// Prints the status of a single exploit mitigation flag and records a finding if it is disabled.
	/// </summary>
	void CheckMitigation(
		const string& name,
		bool enabled,
		const string& recommendation) {
		cout << "  " << name << ": "
			<< (enabled ? "Enabled" : "NOT ENABLED")
			<< "\n";

		if (!enabled) {
			Add(
				Severity::Medium,
				"Missing mitigation",
				name + " is not enabled.",
				recommendation);
		}
	}

	/// <summary>
	/// Evaluates standard Windows binary security mitigations (ASLR, DEP/NX, CFG, and High Entropy ASLR for 64-bit).
	/// </summary>
	void AnalyzeMitigations() {
		cout << "\n[Security Mitigations]\n";

		CheckMitigation(
			"ASLR",
			(dllCharacteristics & FLAG_DYNAMIC_BASE) != 0,
			"Enable /DYNAMICBASE.");

		CheckMitigation(
			"DEP / NX",
			(dllCharacteristics & FLAG_NX_COMPAT) != 0,
			"Enable /NXCOMPAT.");

		CheckMitigation(
			"Control Flow Guard",
			(dllCharacteristics & FLAG_GUARD_CF) != 0,
			"Enable /guard:cf and ensure valid CFG metadata.");

		if (is64Bit) {
			CheckMitigation(
				"High Entropy ASLR",
				(dllCharacteristics & FLAG_HIGH_ENTROPY) != 0,
				"Enable high entropy virtual address support.");
		}

		CheckMitigation(
			"Dynamic base relocation",
			(dllCharacteristics & FLAG_DYNAMIC_BASE) != 0,
			"Enable /DYNAMICBASE.");
	}

	/// <summary>
	/// Iterates through parsed PE sections to print permissions and sizes, and flags
	/// writable-executable (RWX) sections, unusual sizing ratios, and UPX-related names.
	/// </summary>
	void AnalyzeSections() {
		cout << "\n[PE Sections]\n";

		for (auto& section : sections) {
			bool executable =
				(section.characteristics & SECTION_EXECUTE) != 0;

			bool writable =
				(section.characteristics & SECTION_WRITE) != 0;

			bool readable =
				(section.characteristics & SECTION_READ) != 0;

			cout << "  " << left << setw(10) << section.name
				<< " RVA=" << ToHex(section.virtualAddress, 8)
				<< " RawSize=" << setw(10) << section.rawSize
				<< " Read=" << readable
				<< " Write=" << writable
				<< " Execute=" << executable
				<< "\n";

			if (executable && writable) {
				Add(
					Severity::High,
					"Writable executable section",
					"Section '" + section.name +
					"' is both writable and executable.",
					"Investigate the section's permissions and separate "
					"executable code from writable data.");
			}

			if (section.virtualSize > 0 &&
				section.rawSize > section.virtualSize * 4ULL) {
				Add(
					Severity::Low,
					"Unusual section sizing",
					"Section '" + section.name +
					"' has substantially more raw data than virtual size.",
					"Inspect the section for unusual padding or embedded data.");
			}

			string lower = ToLower(section.name);

			if (lower.starts_with(".upx") ||
				lower.starts_with("upx")) {
				Add(
					Severity::Medium,
					"Potentially packed executable",
					"Section '" + section.name +
					"' has a name associated with UPX.",
					"Investigate whether the executable is packed.");
			}
		}
	}

	/// <summary>
	/// Calculates the Shannon entropy (in bits per byte, range 0.0–8.0) of a slice of the file buffer.
	/// </summary>
	double CalculateEntropy(
		uint64_t offset,
		uint64_t length) const {
		if (length == 0) {
			return 0;
		}

		array<uint64_t, 256> frequencies{};

		for (uint64_t i = 0; i < length; ++i)
			frequencies[file[offset + i]]++;

		double entropy = 0;

		for (uint64_t count : frequencies) {
			if (count == 0) {
				continue;
			}

			double probability =
				static_cast<double>(count) / length;

			entropy -= probability * log2(probability);
		}

		return entropy;
	}

	/// <summary>
	/// Computes and displays Shannon entropy for each non-empty section,
	/// flagging invalid bounds and high-entropy sections that may indicate packing or encryption.
	/// </summary>
	void AnalyzeEntropy() {
		cout << "\n[Section Entropy]\n";

		for (auto& section : sections) {
			if (section.rawSize == 0) {
				continue;
			}

			if (!ValidRange(
				section.rawOffset,
				section.rawSize)) {
				Add(
					Severity::High,
					"Invalid section bounds",
					"Section '" + section.name +
					"' references data outside the file.",
					"Investigate the malformed PE structure.");

				continue;
			}

			section.entropy = CalculateEntropy(
				section.rawOffset,
				section.rawSize);

			cout << "  " << left << setw(10)
				<< section.name
				<< fixed << setprecision(3)
				<< section.entropy
				<< " / 8.000\n";

			if (section.entropy >= 7.2 &&
				section.rawSize >= 4096) {
				Add(
					Severity::Medium,
					"High entropy section",
					"Section '" + section.name +
					"' has entropy " +
					to_string(section.entropy) + ".",
					"Investigate compression, encryption or executable packing.");
			}
		}
	}

	/// <summary>
	/// Parses an import thunk array (ILT/INT or IAT) for a given DLL and appends resolved function
	/// names or ordinals to the internal imports list.
	/// </summary>
	void ParseThunks(
		DWORD thunkRva,
		const string& dll,
		bool delayed) {
		if (thunkRva == 0) {
			return;
		}

		const uint64_t ordinalFlag = is64Bit
			? 0x8000000000000000ULL
			: 0x80000000ULL;

		const size_t width = is64Bit ? 8 : 4;

		for (uint64_t i = 0; i < 100000; ++i) {
			uint64_t currentRva =
				static_cast<uint64_t>(thunkRva) + i * width;

			if (currentRva > numeric_limits<DWORD>::max()) {
				break;
			}

			auto offset = RvaToOffset(
				static_cast<DWORD>(currentRva));

			if (!offset) {
				break;
			}

			uint64_t value = 0;

			if (is64Bit) {
				auto entry = Read<uint64_t>(*offset);

				if (!entry) {
					break;
				}

				value = *entry;
			} else {
				auto entry = Read<uint32_t>(*offset);

				if (!entry) {
					break;
				}

				value = *entry;
			}

			if (value == 0) {
				break;
			}

			if ((value & ordinalFlag) != 0) {
				imports.push_back(
					{
						dll,
						"#" + to_string(value & 0xFFFF),
						delayed
					});

				continue;
			}

			if (value > numeric_limits<DWORD>::max()) {
				continue;
			}

			auto nameOffset = RvaToOffset(
				static_cast<DWORD>(value));

			if (!nameOffset) {
				continue;
			}

			auto function = ReadString(*nameOffset + 2);

			if (!function) {
				continue;
			}

			imports.push_back(
				{
					dll,
					*function,
					delayed
				});
		}
	}

	/// <summary>
	/// Parses the standard PE import directory table and delegates thunk resolution to <see cref="ParseThunks"/>.
	/// </summary>
	void ParseNormalImports() {
		const auto& directory =
			directories[IMAGE_DIRECTORY_ENTRY_IMPORT];

		if (directory.VirtualAddress == 0 ||
			directory.Size == 0) {
			return;
		}

		auto offset = RvaToOffset(directory.VirtualAddress);

		if (!offset) {
			Add(
				Severity::High,
				"Invalid import directory",
				"The import directory RVA cannot be mapped.",
				"Inspect the PE import table.");

			return;
		}

		uint64_t maxEntries = directory.Size / 20;

		for (uint64_t i = 0; i < maxEntries; ++i) {
			uint64_t current = *offset + i * 20;

			auto descriptor = Read<IMAGE_IMPORT_DESCRIPTOR>(current);

			if (!descriptor) {
				break;
			}

			if (descriptor->OriginalFirstThunk == 0 &&
				descriptor->Name == 0 &&
				descriptor->FirstThunk == 0) {
				break;
			}

			auto dll = ReadStringRva(descriptor->Name);

			if (!dll) {
				continue;
			}

			DWORD thunk = descriptor->OriginalFirstThunk != 0
				? descriptor->OriginalFirstThunk
				: descriptor->FirstThunk;

			ParseThunks(thunk, *dll, false);
		}
	}

	/// <summary>
	/// Represents a PE delay-load import descriptor entry.
	/// </summary>
	struct DelayDescriptor {
		DWORD attributes;
		DWORD name;
		DWORD moduleHandle;
		DWORD importAddressTable;
		DWORD importNameTable;
		DWORD boundImportAddressTable;
		DWORD unloadInformationTable;
		DWORD timestamp;
	};

	/// <summary>
	/// Parses the delay-load import directory table, handling both RVA-based and legacy VA-based descriptors.
	/// </summary>
	void ParseDelayImports() {
		const auto& directory =
			directories[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];

		if (directory.VirtualAddress == 0 ||
			directory.Size == 0) {
			return;
		}

		auto offset = RvaToOffset(directory.VirtualAddress);

		if (!offset) {
			Add(
				Severity::Low,
				"Invalid delay-import directory",
				"The delay-import directory cannot be mapped.",
				"Inspect the PE delay-import table.");

			return;
		}

		uint64_t maxEntries = directory.Size / sizeof(DelayDescriptor);

		for (uint64_t i = 0; i < maxEntries; ++i) {
			auto descriptor = Read<DelayDescriptor>(
				*offset + i * sizeof(DelayDescriptor));

			if (!descriptor) {
				break;
			}

			if (descriptor->name == 0) {
				break;
			}

			bool rvaBased = (descriptor->attributes & 1) != 0;

			DWORD nameRva = descriptor->name;
			DWORD thunkRva = descriptor->importNameTable != 0
				? descriptor->importNameTable
				: descriptor->importAddressTable;

			if (!rvaBased) {
				// Legacy delay-import descriptors use VAs.
				if (descriptor->name < imageBase ||
					thunkRva < imageBase) {
					continue;
				}

				nameRva = static_cast<DWORD>(
					descriptor->name - imageBase);

				thunkRva = static_cast<DWORD>(
					thunkRva - imageBase);
			}

			auto dll = ReadStringRva(nameRva);

			if (!dll) {
				continue;
			}

			ParseThunks(thunkRva, *dll, true);
		}
	}

	/// <summary>
	/// Parses both normal and delay-loaded imports, sorts them alphabetically,
	/// prints each imported API, and flags any that match <see cref="SuspiciousImports"/>.
	/// </summary>
	void AnalyzeImports() {
		cout << "\n[Imported APIs]\n";

		ParseNormalImports();
		ParseDelayImports();

		if (imports.empty()) {
			cout << "  No named imports found.\n";
			return;
		}

		sort(
			imports.begin(),
			imports.end(),
			[](const Import& a, const Import& b) {
			if (a.dll != b.dll) {
				return a.dll < b.dll;
			}

			return a.name < b.name;
		});

		for (const auto& import : imports) {
			string name = ToLower(import.name);

			bool suspicious =
				SuspiciousImports().contains(name);

			cout << "  "
				<< (suspicious ? "[REVIEW] " : "[OK] ")
				<< import.dll << "!" << import.name;

			if (import.delayed) {
				cout << " [DELAY-LOAD]";
			}

			cout << "\n";

			if (suspicious) {
				Add(
					Severity::Medium,
					"Suspicious API import",
					"Imports " + import.name +
					" from " + import.dll +
					(import.delayed ? " using delay loading." : "."),
					"Review how this API is used. Its presence alone "
					"does not establish a vulnerability.");
			}
		}
	}

	/// <summary>
	/// Inspects the PE debug directory for entries and CodeView signatures (RSDS/NB10),
	/// and checks for the presence of a .NET CLR header.
	/// </summary>
	void AnalyzeDebugDirectory() {
		cout << "\n[Debug Information]\n";

		const auto& directory =
			directories[IMAGE_DIRECTORY_ENTRY_DEBUG];

		if (directory.VirtualAddress == 0 ||
			directory.Size == 0) {
			cout << "  No debug directory found.\n";
			return;
		}

		auto offset = RvaToOffset(directory.VirtualAddress);

		if (!offset) {
			Add(
				Severity::Low,
				"Invalid debug directory",
				"The debug directory cannot be mapped.",
				"Inspect the PE debug directory.");

			return;
		}

		uint64_t count = directory.Size / sizeof(IMAGE_DEBUG_DIRECTORY);

		for (uint64_t i = 0; i < count; ++i) {
			auto entry = Read<IMAGE_DEBUG_DIRECTORY>(
				*offset + i * sizeof(IMAGE_DEBUG_DIRECTORY));

			if (!entry) {
				break;
			}

			cout << "  Type: " << entry->Type
				<< " Size: " << entry->SizeOfData
				<< " Timestamp: " << entry->TimeDateStamp
				<< "\n";

			if (entry->Type == IMAGE_DEBUG_TYPE_CODEVIEW &&
				entry->PointerToRawData != 0 &&
				ValidRange(entry->PointerToRawData, 4)) {
				auto signature = Read<DWORD>(
					entry->PointerToRawData);

				if (signature && *signature == 0x53445352) {
					cout << "  CodeView format: RSDS (PDB information)\n";
				} else if (signature && *signature == 0x3031424E) {
					cout << "  CodeView format: NB10\n";
				}
			}
		}

		// Check for a CLR header.
		const auto& clr =
			directories[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR];

		if (clr.VirtualAddress != 0) {
			cout << "  Managed .NET assembly detected.\n";

			Add(
				Severity::Info,
				".NET assembly",
				"The PE file contains a CLR header.",
				"Analyze managed code with a .NET-specific static analysis engine.");
		}
	}

	/// <summary>
	/// Inspects the Thread Local Storage (TLS) directory and enumerates registered
	/// TLS callback addresses, recording a finding if any callbacks are present.
	/// </summary>
	void AnalyzeTls() {
		cout << "\n[TLS Callbacks]\n";

		const auto& directory =
			directories[IMAGE_DIRECTORY_ENTRY_TLS];

		if (directory.VirtualAddress == 0) {
			cout << "  No TLS directory found.\n";
			return;
		}

		auto offset = RvaToOffset(directory.VirtualAddress);

		if (!offset) {
			Add(
				Severity::Low,
				"Invalid TLS directory",
				"The TLS directory cannot be mapped.",
				"Inspect the TLS directory structure.");

			return;
		}

		uint64_t callbacksVA = 0;

		if (is64Bit) {
			auto tls = Read<IMAGE_TLS_DIRECTORY64>(*offset);

			if (!tls) {
				return;
			}

			callbacksVA = tls->AddressOfCallBacks;
		} else {
			auto tls = Read<IMAGE_TLS_DIRECTORY32>(*offset);

			if (!tls) {
				return;
			}

			callbacksVA = tls->AddressOfCallBacks;
		}

		if (callbacksVA == 0) {
			cout << "  No callbacks registered.\n";
			return;
		}

		if (callbacksVA < imageBase ||
			callbacksVA - imageBase > numeric_limits<DWORD>::max()) {
			cout << "  Callback array address is outside the image.\n";
			return;
		}

		DWORD callbackRva = static_cast<DWORD>(
			callbacksVA - imageBase);

		auto callbackOffset = RvaToOffset(callbackRva);

		if (!callbackOffset) {
			cout << "  Callback array cannot be mapped.\n";
			return;
		}

		size_t width = is64Bit ? 8 : 4;
		size_t count = 0;

		for (; count < 128; ++count) {
			uint64_t address = 0;

			if (is64Bit) {
				auto value = Read<uint64_t>(
					*callbackOffset + count * width);

				if (!value) {
					break;
				}

				address = *value;
			} else {
				auto value = Read<uint32_t>(
					*callbackOffset + count * width);

				if (!value) {
					break;
				}

				address = *value;
			}

			if (address == 0) {
				break;
			}

			cout << "  Callback VA: " << ToHex(address) << "\n";
		}

		if (count > 0) {
			Add(
				Severity::Low,
				"TLS callbacks present",
				"The executable registers " +
				to_string(count) +
				" TLS callbacks, which execute during loader processing.",
				"Review callback code and initialization behavior.");
		}
	}

	/// <summary>
	/// Detects trailing overlay data appended after the last PE section and security directory table.
	/// </summary>
	void AnalyzeOverlay() {
		cout << "\n[Overlay Data]\n";

		uint64_t endOfSections = 0;

		for (const auto& section : sections) {
			endOfSections = max(
				endOfSections,
				static_cast<uint64_t>(section.rawOffset) +
				section.rawSize);
		}

		uint64_t knownEnd = endOfSections;

		const auto& certificate =
			directories[IMAGE_DIRECTORY_ENTRY_SECURITY];

		// Certificate table address is a file offset, not an RVA.
		if (certificate.VirtualAddress != 0 &&
			certificate.Size != 0) {
			uint64_t certificateEnd =
				static_cast<uint64_t>(certificate.VirtualAddress) +
				certificate.Size;

			knownEnd = max(knownEnd, certificateEnd);
		}

		if (file.size() > knownEnd) {
			uint64_t overlaySize = file.size() - knownEnd;

			cout << "  Found " << overlaySize
				<< " trailing bytes.\n";

			Add(
				Severity::Low,
				"Overlay data",
				"The executable contains " +
				to_string(overlaySize) +
				" bytes after recognized PE data.",
				"Inspect trailing data for embedded content.");
		} else {
			cout << "  No trailing overlay detected.\n";
		}
	}

	/// <summary>
	/// Verifies the executable's Authenticode digital signature using <c>WinVerifyTrust</c>
	/// and invokes <see cref="AnalyzeCertificate"/> to inspect embedded certificate details.
	/// </summary>
	void AnalyzeAuthenticode() {
		cout << "\n[Authenticode Verification]\n";

		WINTRUST_FILE_INFO fileInfo{};
		fileInfo.cbStruct = sizeof(fileInfo);

		wstring widePath = fs::path(path).wstring();

		fileInfo.pcwszFilePath = widePath.c_str();

		WINTRUST_DATA trustData{};

		trustData.cbStruct = sizeof(trustData);
		trustData.dwUIChoice = WTD_UI_NONE;
		trustData.fdwRevocationChecks = WTD_REVOKE_NONE;
		trustData.dwUnionChoice = WTD_CHOICE_FILE;
		trustData.pFile = &fileInfo;
		trustData.dwStateAction = WTD_STATEACTION_VERIFY;
		trustData.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

		GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;

		LONG status = WinVerifyTrust(
			nullptr,
			&policy,
			&trustData);

		if (status == ERROR_SUCCESS) {
			cout << "  Signature: VALID\n";

			Add(
				Severity::Info,
				"Authenticode signature",
				"Windows successfully verified the Authenticode signature.",
				"Confirm that the signer is the expected publisher.");
		} else {
			cout << "  Signature: INVALID OR UNTRUSTED\n";
			cout << "  Status: " << ToHex(
				static_cast<uint32_t>(status), 8) << "\n";

			Add(
				Severity::High,
				"Authenticode verification failed",
				"WinVerifyTrust returned " +
				ToHex(static_cast<uint32_t>(status), 8) + ".",
				"Investigate the certificate chain, file integrity and trust policy.");
		}

		trustData.dwStateAction = WTD_STATEACTION_CLOSE;

		WinVerifyTrust(
			nullptr,
			&policy,
			&trustData);

		AnalyzeCertificate();
	}

	/// <summary>
	/// Extracts and prints metadata (subject, issuer, validity period, and SHA-1 thumbprint)
	/// from an embedded PKCS#7 Authenticode signing certificate, flagging expired or not-yet-valid certificates.
	/// </summary>
	void AnalyzeCertificate() {
		cout << "\n[Signing Certificate]\n";

		HCERTSTORE certificateStore = nullptr;
		HCRYPTMSG message = nullptr;

		DWORD encoding = 0;
		DWORD contentType = 0;
		DWORD formatType = 0;

		wstring widePath = fs::path(path).wstring();

		BOOL success = CryptQueryObject(
			CERT_QUERY_OBJECT_FILE,
			widePath.c_str(),
			CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
			CERT_QUERY_FORMAT_FLAG_BINARY,
			0,
			&encoding,
			&contentType,
			&formatType,
			&certificateStore,
			&message,
			nullptr);

		if (!success) {
			cout << "  No embedded PKCS#7 signer certificate found.\n";
			return;
		}

		DWORD signerSize = 0;

		if (!CryptMsgGetParam(
			message,
			CMSG_SIGNER_INFO_PARAM,
			0,
			nullptr,
			&signerSize)) {
			if (message) {
				CryptMsgClose(message);
			}

			if (certificateStore) {
				CertCloseStore(certificateStore, 0);
			}

			cout << "  Could not read signer information.\n";
			return;
		}

		vector<uint8_t> signerBuffer(signerSize);

		auto signer = reinterpret_cast<PCMSG_SIGNER_INFO>(
			signerBuffer.data());

		if (!CryptMsgGetParam(
			message,
			CMSG_SIGNER_INFO_PARAM,
			0,
			signer,
			&signerSize)) {
			if (message) {
				CryptMsgClose(message);
			}

			if (certificateStore) {
				CertCloseStore(certificateStore, 0);
			}

			cout << "  Could not extract signer information.\n";
			return;
		}

		CERT_INFO searchInfo{};

		searchInfo.Issuer = signer->Issuer;
		searchInfo.SerialNumber = signer->SerialNumber;

		PCCERT_CONTEXT certificate =
			CertFindCertificateInStore(
				certificateStore,
				encoding,
				0,
				CERT_FIND_SUBJECT_CERT,
				&searchInfo,
				nullptr);

		if (!certificate) {
			cout << "  Signer certificate not found in embedded store.\n";
		} else {
			DWORD subjectSize = CertGetNameStringW(
				certificate,
				CERT_NAME_SIMPLE_DISPLAY_TYPE,
				0,
				nullptr,
				nullptr,
				0);

			DWORD issuerSize = CertGetNameStringW(
				certificate,
				CERT_NAME_SIMPLE_DISPLAY_TYPE,
				CERT_NAME_ISSUER_FLAG,
				nullptr,
				nullptr,
				0);

			wstring subject(subjectSize, L'\0');
			wstring issuer(issuerSize, L'\0');

			if (subjectSize > 1) {
				CertGetNameStringW(
					certificate,
					CERT_NAME_SIMPLE_DISPLAY_TYPE,
					0,
					nullptr,
					subject.data(),
					subjectSize);

				subject.resize(subjectSize - 1);
			}

			if (issuerSize > 1) {
				CertGetNameStringW(
					certificate,
					CERT_NAME_SIMPLE_DISPLAY_TYPE,
					CERT_NAME_ISSUER_FLAG,
					nullptr,
					issuer.data(),
					issuerSize);

				issuer.resize(issuerSize - 1);
			}

			cout << "  Subject: " << WideToUtf8(subject) << "\n";
			cout << "  Issuer: " << WideToUtf8(issuer) << "\n";

			FILETIME now{};
			GetSystemTimeAsFileTime(&now);

			if (CompareFileTime(
				&now,
				&certificate->pCertInfo->NotBefore) < 0 ||
				CompareFileTime(
					&now,
					&certificate->pCertInfo->NotAfter) > 0) {
				Add(
					Severity::Medium,
					"Certificate validity dates",
					"The extracted signer certificate is outside its validity period.",
					"Inspect timestamping and certificate-chain validation.");
			}

			cout << "  Valid from: "
				<< FileTimeToString(
					certificate->pCertInfo->NotBefore)
				<< "\n";

			cout << "  Valid until: "
				<< FileTimeToString(
					certificate->pCertInfo->NotAfter)
				<< "\n";

			DWORD thumbSize = 0;

			CertGetCertificateContextProperty(
				certificate,
				CERT_SHA1_HASH_PROP_ID,
				nullptr,
				&thumbSize);

			vector<uint8_t> thumb(thumbSize);

			if (thumbSize > 0 &&
				CertGetCertificateContextProperty(
					certificate,
					CERT_SHA1_HASH_PROP_ID,
					thumb.data(),
					&thumbSize)) {
				cout << "  SHA1 thumbprint: ";

				for (uint8_t b : thumb) {
					cout << uppercase
						<< hex
						<< setw(2)
						<< setfill('0')
						<< static_cast<unsigned>(b);
				}

				cout << dec << "\n";
			}

			CertFreeCertificateContext(certificate);
		}

		if (message) {
			CryptMsgClose(message);
		}

		if (certificateStore) {
			CertCloseStore(certificateStore, 0);
		}
	}

	/// <summary>
	/// Prints a severity breakdown followed by the full list of recorded analysis findings and recommendations.
	/// </summary>
	void PrintResults() {
		cout << "\n================================================\n";
		cout << "                 ANALYSIS RESULTS\n";
		cout << "================================================\n";

		for (int s = static_cast<int>(Severity::Critical);
			s >= static_cast<int>(Severity::Info);
			--s) {
			auto severity = static_cast<Severity>(s);

			size_t count = count_if(
				findings.begin(),
				findings.end(),
				[severity](const Finding& f) {
				return f.severity == severity;
			});

			if (count > 0) {
				cout << left
					<< setw(10)
					<< SeverityName(severity)
					<< ": "
					<< count << "\n";
			}
		}

		cout << "\nTotal findings: " << findings.size() << "\n";

		for (const auto& finding : findings) {
			cout << "\n[" << SeverityName(finding.severity)
				<< "] " << finding.category << "\n";

			cout << "  " << finding.description << "\n";

			cout << "  Recommendation: "
				<< finding.recommendation << "\n";
		}
	}

	/// <summary>
	/// Writes file metadata, hash, architecture details, and all findings to a JSON report file
	/// at <c>&lt;path&gt;.analysis.json</c>.
	/// </summary>
	void ExportJson() {
		fs::path outputPath = path + ".analysis.json";

		ofstream output(outputPath, ios::binary);

		if (!output) {
			cerr << "Could not create JSON report.\n";
			return;
		}

		output << "{\n";

		output << "  \"file\": \""
			<< JsonEscape(path) << "\",\n";

		output << "  \"file_size\": "
			<< file.size() << ",\n";

		output << "  \"sha256\": \""
			<< CalculateSHA256() << "\",\n";

		output << "  \"architecture\": \""
			<< (is64Bit ? "x64" : "x86") << "\",\n";

		output << "  \"machine\": \""
			<< MachineName() << "\",\n";

		output << "  \"image_base\": \""
			<< ToHex(imageBase) << "\",\n";

		output << "  \"entry_point\": \""
			<< ToHex(entryPoint) << "\",\n";

		output << "  \"findings\": [\n";

		for (size_t i = 0; i < findings.size(); ++i) {
			const auto& finding = findings[i];

			output << "    {\n";

			output << "      \"severity\": \""
				<< SeverityName(finding.severity) << "\",\n";

			output << "      \"category\": \""
				<< JsonEscape(finding.category) << "\",\n";

			output << "      \"description\": \""
				<< JsonEscape(finding.description) << "\",\n";

			output << "      \"recommendation\": \""
				<< JsonEscape(finding.recommendation) << "\"\n";

			output << "    }";

			if (i + 1 < findings.size()) {
				output << ",";
			}

			output << "\n";
		}

		output << "  ]\n";
		output << "}\n";

		cout << "\nJSON report saved to: "
			<< outputPath.string() << "\n";
	}

public:
	/// <summary>
	/// Initializes a new <see cref="Analyzer"/> for the specified executable path,
	/// resolving it to an absolute path.
	/// </summary>
	explicit Analyzer(const string& executable) : path(fs::absolute(executable).string()) {}

	/// <summary>
	/// Validates and loads the target executable (up to 1 GiB), runs all PE parsing
	/// and security analysis stages, prints results to stdout, and exports a JSON report.
	/// </summary>
	void Run() {
		if (!fs::exists(path)) {
			throw runtime_error("File does not exist.");
		}

		if (!fs::is_regular_file(path)) {
			throw runtime_error("Path is not a regular file.");
		}

		uintmax_t size = fs::file_size(path);

		if (size == 0 || size > numeric_limits<size_t>::max()) {
			throw runtime_error("Invalid or unsupported file size.");
		}

		if (size > 1024ULL * 1024 * 1024) {
			throw runtime_error("File exceeds the 1 GiB analysis limit.");
		}

		ifstream input(path, ios::binary);

		if (!input) {
			throw runtime_error("Could not open executable.");
		}

		file.assign(
			istreambuf_iterator<char>(input),
			istreambuf_iterator<char>());

		cout << "================================================\n";
		cout << "          EXECUTABLE SECURITY ANALYZER\n";
		cout << "================================================\n";

		cout << "File: " << path << "\n";
		cout << "Size: " << file.size() << " bytes\n";
		cout << "SHA256: " << CalculateSHA256() << "\n";

		ParsePE();

		AnalyzeArchitecture();
		AnalyzeMetadata();
		AnalyzeMitigations();
		AnalyzeSections();
		AnalyzeEntropy();
		AnalyzeImports();
		AnalyzeDebugDirectory();
		AnalyzeTls();
		AnalyzeOverlay();
		AnalyzeAuthenticode();

		PrintResults();
		ExportJson();
	}
};