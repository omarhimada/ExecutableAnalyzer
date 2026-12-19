#pragma once
#include <Windows.h>
#include <string>

using namespace std;
namespace fs = std::filesystem;

/// <summary>
/// Represents the severity level of a finding.
/// </summary>
enum class Severity {
	Info,
	Low,
	Medium,
	High,
	Critical
};

/// <summary>
/// Represents a single finding from the security analysis, 
/// including its severity, category, description, and recommendation.
/// </summary>
struct Finding {
	Severity severity;
	string category;
	string description;
	string recommendation;
};

/// <summary>
/// Represents a single imported function from a DLL, 
/// including the DLL name, function name, and whether it is delayed.
/// </summary>
struct Import {
	string dll;
	string name;
	bool delayed = false;
};

/// <summary>
/// Represents a single section in the PE file, including its name, virtual address, 
/// virtual size, raw offset, raw size, characteristics, and entropy.
/// </summary>
struct SectionInfo {
	string name;

	DWORD virtualAddress = 0;
	DWORD virtualSize = 0;
	DWORD rawOffset = 0;
	DWORD rawSize = 0;
	DWORD characteristics = 0;

	double entropy = 0;
};

/// <summary>
/// Represents the details of an Authenticode certificate, including subject,
/// issuer, thumbprint, serial number, and validity period.
/// </summary>
struct CertificateInfo {
	string subject;
	string issuer;
	string thumbprint;
	string serial;
	string validFrom;
	string validUntil;
};