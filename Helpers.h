#pragma once
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <iomanip>
#include <ios>
#include <sstream>
#include <string>
#include <Windows.h>

#include "Finding.h"

using namespace std;
namespace fs = std::filesystem;

/// <summary>
/// Formats a 64-bit unsigned integer as an uppercase hexadecimal string prefixed with <c>0x</c>,
/// optionally zero-padded to the specified minimum width.
/// </summary>
static string ToHex(uint64_t value, int width = 0) {
	stringstream ss;

	ss << "0x"
		<< uppercase
		<< hex
		<< setw(width)
		<< setfill('0')
		<< value;

	return ss.str();
}

/// <summary>
/// Returns a copy of the input string with all ASCII characters converted to lowercase.
/// </summary>
static string ToLower(string value) {
	transform(
		value.begin(),
		value.end(),
		value.begin(),
		[](unsigned char c) {
		return static_cast<char>(tolower(c));
	});

	return value;
}

/// <summary>
/// Converts a UTF-16 wide string (<c>wstring</c>) to a UTF-8 encoded <c>string</c>.
/// Returns an empty string if the input is empty or conversion fails.
/// </summary>
static string WideToUtf8(const wstring& value) {
	if (value.empty()) {
		return {};
	}

	int size = WideCharToMultiByte(
		CP_UTF8,
		0,
		value.c_str(),
		-1,
		nullptr,
		0,
		nullptr,
		nullptr);

	if (size <= 1) {
		return {};
	}

	string result(size - 1, '\0');

	WideCharToMultiByte(
		CP_UTF8,
		0,
		value.c_str(),
		-1,
		result.data(),
		size,
		nullptr,
		nullptr);

	return result;
}

/// <summary>
/// Converts a Windows <c>FILETIME</c> value to a human-readable UTC timestamp string
/// formatted as <c>YYYY-MM-DD HH:MM:SS UTC</c>, or <c>"Unknown"</c> if conversion fails.
/// </summary>
static string FileTimeToString(const FILETIME& ft) {
	SYSTEMTIME st{};

	if (!FileTimeToSystemTime(&ft, &st)) {
		return "Unknown";
	}

	char buffer[64]{};

	snprintf(
		buffer,
		sizeof(buffer),
		"%04u-%02u-%02u %02u:%02u:%02u UTC",
		st.wYear,
		st.wMonth,
		st.wDay,
		st.wHour,
		st.wMinute,
		st.wSecond);

	return buffer;
}

/// <summary>
/// Converts a <see cref="Severity"/> enum value to its uppercase string label,
/// or <c>"UNKNOWN"</c> if unrecognized.
/// </summary>
static string SeverityName(Severity severity) {
	switch (severity) {
		case Severity::Info:     return "INFO";
		case Severity::Low:      return "LOW";
		case Severity::Medium:   return "MEDIUM";
		case Severity::High:     return "HIGH";
		case Severity::Critical: return "CRITICAL";
	}

	return "UNKNOWN";
}

/// <summary>
/// Escapes special and control characters in a string so it can be safely embedded
/// within a JSON string value.
/// </summary>
static string JsonEscape(const string& value) {
	string result;

	for (unsigned char c : value) {
		switch (c) {
			case '"':  result += "\\\""; break;
			case '\\': result += "\\\\"; break;
			case '\b': result += "\\b"; break;
			case '\f': result += "\\f"; break;
			case '\n': result += "\\n"; break;
			case '\r': result += "\\r"; break;
			case '\t': result += "\\t"; break;

			default:
				if (c < 0x20) {
					char buffer[8]{};
					snprintf(buffer, sizeof(buffer), "\\u%04x", c);
					result += buffer;
				} else {
					result += static_cast<char>(c);
				}
		}
	}

	return result;
}