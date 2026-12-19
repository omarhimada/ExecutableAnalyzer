#define NOMINMAX
#define WIN32_LEAN_AND_MEAN

#include <exception>
#include <iostream>
#include <Windows.h>

#include "Analyzer.h"

#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "bcrypt.lib")

using namespace std;
namespace fs = std::filesystem;

/// <summary>
/// Entry point for the ExecutableAnalyzer application.
/// </summary>
/// <param name="argc">The number of command-line arguments.</param>
/// <param name="argv">The array of command-line arguments.</param>
int main(int argc, char* argv[]) {
	SetConsoleOutputCP(CP_UTF8);

	if (argc != 2) {
		cout << "ExecutableAnalyzer <path-to-executable>\n\n";
		cout << "Example:\n";
		cout << "ExecutableAnalyzer.exe " << "\"C:\\Windows\\System32\\notepad.exe\"\n";

		return 1;
	}

	try {
		Analyzer analyzer(argv[1]);
		analyzer.Run();

		return 0;
	} catch (const exception& ex) {
		cerr << "\nAnalysis failed: " << ex.what() << "\n";

		return 2;
	}
}
