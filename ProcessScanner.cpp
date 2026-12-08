#include "ProcessScanner.hpp"

#include <windows.h>
#include <tlhelp32.h>
#include <bcrypt.h>

#include <algorithm>
#include <cctype>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace fs = std::filesystem;

namespace {
	
	// ---------- helpers (self-contained) ----------
	
	std::string to_utf8(const std::wstring& w) {
		if (w.empty()) return "";
		int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
									nullptr, 0, nullptr, nullptr);
		std::string s(n, '\0');
		WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
							&s[0], n, nullptr, nullptr);
		return s;
	}
	
	std::wstring lower_w(std::wstring s) {
		std::transform(s.begin(), s.end(), s.begin(),
					   [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
		return s;
	}
	
	std::string to_lower_s(std::string s) {
		std::transform(s.begin(), s.end(), s.begin(),
					   [](unsigned char c) { return std::tolower(c); });
		return s;
	}
	
	std::string sha256_file(const fs::path& filepath) {
		std::ifstream file(filepath, std::ios::binary);
		if (!file) return "";
		
		BCRYPT_ALG_HANDLE hAlg = nullptr;
		BCRYPT_HASH_HANDLE hHash = nullptr;
		if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return "";
		
		DWORD hash_len = 0, cb_data = 0;
		if (BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hash_len),
							  sizeof(DWORD), &cb_data, 0) != 0) {
			BCryptCloseAlgorithmProvider(hAlg, 0);
			return "";
		}
		if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) != 0) {
			BCryptCloseAlgorithmProvider(hAlg, 0);
			return "";
		}
		
		std::vector<char> buffer(65536);
		while (file.read(buffer.data(), buffer.size()) || file.gcount() > 0) {
			if (BCryptHashData(hHash, reinterpret_cast<PUCHAR>(buffer.data()),
							   static_cast<ULONG>(file.gcount()), 0) != 0) {
				BCryptDestroyHash(hHash);
				BCryptCloseAlgorithmProvider(hAlg, 0);
				return "";
			}
		}
		
		std::vector<BYTE> hash_bytes(hash_len);
		std::string hex;
		if (BCryptFinishHash(hHash, hash_bytes.data(), hash_len, 0) == 0) {
			std::ostringstream oss;
			for (BYTE b : hash_bytes) {
				oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(b);
			}
			hex = oss.str();
		}
		BCryptDestroyHash(hHash);
		BCryptCloseAlgorithmProvider(hAlg, 0);
		return hex;
	}
	
	bool load_hash_db(const std::string& db_file, std::unordered_set<std::string>& out_db) {
		std::ifstream in(db_file);
		if (!in) return false;
		
		out_db.clear();
		std::string line;
		while (std::getline(in, line)) {
			if (line.empty() || line[0] == '#') continue;
			size_t i = 0;
			while (i < line.size()) {
				if (std::isxdigit(static_cast<unsigned char>(line[i]))) {
					size_t start = i;
					while (i < line.size() && std::isxdigit(static_cast<unsigned char>(line[i]))) ++i;
					if (i - start == 64) {
						out_db.insert(to_lower_s(line.substr(start, 64)));
						break;
					}
				} else {
					++i;
				}
			}
		}
		return !out_db.empty();
	}
	
	// Full path of the exe behind a process, or "" if it can't be opened (err gets the reason).
	std::wstring process_image_path(DWORD pid, DWORD& err) {
		err = 0;
		HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
		if (!h) { err = GetLastError(); return L""; }
		
		std::vector<wchar_t> buf(32768);
		DWORD size = static_cast<DWORD>(buf.size());
		std::wstring result;
		if (QueryFullProcessImageNameW(h, 0, buf.data(), &size)) {
			result.assign(buf.data(), size);
		} else {
			err = GetLastError();
		}
		CloseHandle(h);
		return result;
	}
	
	bool is_elevated() {
		bool elevated = false;
		HANDLE token = nullptr;
		if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
			TOKEN_ELEVATION e{};
			DWORD size = sizeof(e);
			if (GetTokenInformation(token, TokenElevation, &e, sizeof(e), &size)) {
				elevated = e.TokenIsElevated != 0;
			}
			CloseHandle(token);
		}
		return elevated;
	}
	
	// Lets an elevated process open system processes that are otherwise off limits.
	void enable_debug_privilege() {
		HANDLE token = nullptr;
		if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) return;
		TOKEN_PRIVILEGES tp{};
		tp.PrivilegeCount = 1;
		if (LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &tp.Privileges[0].Luid)) {
			tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
			AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr);
		}
		CloseHandle(token);
	}
	
	bool in_suspicious_location(const fs::path& p) {
		const std::wstring low = lower_w(p.wstring());
		static const wchar_t* markers[] = {
			L"\\temp\\", L"\\downloads\\", L"\\users\\public\\", L"\\$recycle.bin\\"
		};
		for (const wchar_t* m : markers) {
			if (low.find(m) != std::wstring::npos) return true;
		}
		return false;
	}
	
} // namespace

// ---------- public entry point ----------

void ProcessScanner::run() {
	const std::string db_file = "hashes.txt";
	std::cout << "\033[96m[*] Starting Running Process Scan...\033[0m\n";
	
	std::unordered_set<std::string> db;
	std::cout << "[*] Loading SHA-256 database from " << db_file << "...\n";
	if (!load_hash_db(db_file, db)) {
		std::cout << "\033[91m[!] No valid hashes found in '" << db_file
		<< "'. Select option [4] in the Malware Scanner first to download.\033[0m\n\n";
		return;
	}
	std::cout << "[*] Loaded " << db.size() << " SHA-256 hashes.\n";
	
	const bool elevated = is_elevated();
	if (elevated) {
		enable_debug_privilege();
		std::cout << "\033[92m[*] Running with Administrator privileges.\033[0m\n";
	} else {
		std::cout << "\033[93m[!] Not running as Administrator. Protected processes will be skipped.\033[0m\n";
	}
	
	HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
	if (snap == INVALID_HANDLE_VALUE) {
		std::cout << "\033[91m[!] Could not list running processes.\033[0m\n\n";
		return;
	}
	
	std::ofstream report("closerlook_process_report.txt", std::ios::trunc);
	std::unordered_map<std::wstring, std::string> hash_cache;
	size_t total = 0, flagged = 0, suspicious = 0;
	std::vector<std::string> denied;
	
	PROCESSENTRY32W pe{};
	pe.dwSize = sizeof(pe);
	
	if (Process32FirstW(snap, &pe)) {
		do {
			const DWORD pid = pe.th32ProcessID;
			if (pid == 0 || pid == 4) continue;  // Idle and System have no file
			++total;
			
			const std::string name = to_utf8(pe.szExeFile);
			DWORD err = 0;
			const std::wstring wpath = process_image_path(pid, err);
			
			if (wpath.empty()) {
				denied.push_back(name + " (PID " + std::to_string(pid) + ", error " + std::to_string(err) + ")");
				if (report) report << "[NO_ACCESS] PID " << pid << " | " << name << " | error " << err << "\n";
				continue;
			}
			
			const fs::path path(wpath);
			const std::wstring key = lower_w(wpath);
			auto it = hash_cache.find(key);
			if (it == hash_cache.end()) {
				it = hash_cache.emplace(key, sha256_file(path)).first;
			}
			const std::string& sha = it->second;
			
			const bool is_flagged = !sha.empty() && db.count(sha) > 0;
			const bool odd_location = in_suspicious_location(path);
			const std::string path_str = to_utf8(wpath);
			
			if (is_flagged) {
				++flagged;
				std::cout << "\n\033[91m[FLAGGED] " << name << " (PID " << pid << ")\033[0m\n"
				<< "          " << path_str << "\n"
				<< "          SHA256: " << sha << "\n";
			} else if (odd_location) {
				std::cout << "\033[93m[SUSPICIOUS LOCATION] " << name << " (PID " << pid << ")\033[0m\n"
				<< "          " << path_str << "\n";
			}
			if (odd_location) ++suspicious;
			
			if (report) {
				report << "[" << (is_flagged ? "FLAGGED" : (sha.empty() ? "UNREADABLE" : "OK"))
				<< (odd_location ? "+SUSPICIOUS_LOCATION" : "") << "] PID " << pid
				<< " | " << name << " | " << path_str
				<< (sha.empty() ? "" : " | " + sha) << "\n";
			}
		} while (Process32NextW(snap, &pe));
	}
	CloseHandle(snap);
	
	std::cout << "\n\033[92m[*] Process scan complete. Processes: " << total
	<< " | Unique files hashed: " << hash_cache.size()
	<< " | Flagged: " << flagged
	<< " | Suspicious location: " << suspicious << "\033[0m\n";
	if (!denied.empty()) {
		std::cout << "\033[93m[!] " << denied.size() << " processes could not be opened"
		<< (elevated ? " even as Administrator (often file-less or protected, e.g. Registry, Memory Compression, antivirus):"
			: ". Run as Administrator for full coverage:") << "\033[0m\n";
		for (const auto& d : denied) std::cout << "      " << d << "\n";
	}
	std::cout << "[*] Full list saved to closerlook_process_report.txt\n"
	<< "[*] Note: \"no match\" means not in the database, not that a file is guaranteed safe.\n\n";
}
