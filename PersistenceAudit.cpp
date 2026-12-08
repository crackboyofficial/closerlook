#include "PersistenceAudit.hpp"

#include <windows.h>
#include <bcrypt.h>
#include <objbase.h>
#include <shobjidl.h>
#include <shlobj.h>

#include <algorithm>
#include <cctype>
#include <cwchar>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <map>
#include <sstream>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace fs = std::filesystem;

namespace {
	
	// One thing that launches automatically.
	struct Entry {
		std::string  category;  // e.g. "Registry: HKCU Run"
		std::wstring name;      // value name / service name / task name / file name
		std::wstring command;   // raw command line or path as found
	};
	
	// ---------- small string helpers ----------
	
	std::string to_utf8(const std::wstring& w) {
		if (w.empty()) return "";
		int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
									nullptr, 0, nullptr, nullptr);
		std::string s(n, '\0');
		WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
							&s[0], n, nullptr, nullptr);
		return s;
	}
	
	std::wstring from_utf8(const std::string& s) {
		if (s.empty()) return L"";
		int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
		std::wstring w(n, L'\0');
		MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &w[0], n);
		return w;
	}
	
	std::wstring lower_w(std::wstring s) {
		std::transform(s.begin(), s.end(), s.begin(),
					   [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
		return s;
	}
	
	std::wstring trim_w(const std::wstring& s) {
		size_t b = 0, e = s.size();
		while (b < e && std::iswspace(s[b])) ++b;
		while (e > b && std::iswspace(s[e - 1])) --e;
		return s.substr(b, e - b);
	}
	
	bool starts_with_ci(const std::wstring& s, const std::wstring& prefix) {
		if (s.size() < prefix.size()) return false;
		return lower_w(s.substr(0, prefix.size())) == lower_w(prefix);
	}
	
	std::wstring expand_env(const std::wstring& s) {
		DWORD n = ExpandEnvironmentStringsW(s.c_str(), nullptr, 0);
		if (n == 0) return s;
		std::wstring out(n, L'\0');
		n = ExpandEnvironmentStringsW(s.c_str(), &out[0], n);
		if (n == 0) return s;
		out.resize(n - 1);
		return out;
	}
	
	std::wstring getenv_w(const wchar_t* name) {
		DWORD n = GetEnvironmentVariableW(name, nullptr, 0);
		if (n == 0) return L"";
		std::wstring v(n, L'\0');
		n = GetEnvironmentVariableW(name, &v[0], n);
		v.resize(n);
		return v;
	}
	
	std::wstring xml_decode(std::wstring s) {
		static const std::pair<const wchar_t*, const wchar_t*> table[] = {
			{L"&quot;", L"\""}, {L"&apos;", L"'"}, {L"&lt;", L"<"},
			{L"&gt;", L">"},    {L"&amp;", L"&"}
		};
		for (const auto& kv : table) {
			size_t pos = 0;
			const std::wstring from = kv.first, to = kv.second;
			while ((pos = s.find(from, pos)) != std::wstring::npos) {
				s.replace(pos, from.size(), to);
				pos += to.size();
			}
		}
		return s;
	}
	
	// ---------- hashing / database (self-contained) ----------
	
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
	
	// ---------- registry helpers ----------
	
	bool read_reg_string(HKEY key, const wchar_t* name, std::wstring& out) {
		DWORD type = 0, size = 0;
		if (RegQueryValueExW(key, name, nullptr, &type, nullptr, &size) != ERROR_SUCCESS) return false;
		if (type != REG_SZ && type != REG_EXPAND_SZ) return false;
		std::vector<wchar_t> buf(size / sizeof(wchar_t) + 1, L'\0');
		DWORD size2 = size;
		if (RegQueryValueExW(key, name, nullptr, &type,
							 reinterpret_cast<LPBYTE>(buf.data()), &size2) != ERROR_SUCCESS) return false;
		out.assign(buf.data());
		return true;
	}
	
	bool read_reg_dword(HKEY key, const wchar_t* name, DWORD& out) {
		DWORD type = 0, size = sizeof(DWORD);
		return RegQueryValueExW(key, name, nullptr, &type,
								reinterpret_cast<LPBYTE>(&out), &size) == ERROR_SUCCESS && type == REG_DWORD;
	}
	
	// ---------- collectors ----------
	
	void collect_run_keys(std::vector<Entry>& out) {
		struct RunKey { HKEY root; const wchar_t* path; const char* label; };
		static const RunKey keys[] = {
			{ HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",                  "Registry: HKLM Run" },
			{ HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",              "Registry: HKLM RunOnce" },
			{ HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",     "Registry: HKLM Run (32-bit)" },
			{ HKEY_CURRENT_USER,  L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",                  "Registry: HKCU Run" },
			{ HKEY_CURRENT_USER,  L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",              "Registry: HKCU RunOnce" },
		};
		
		for (const auto& k : keys) {
			HKEY h = nullptr;
			if (RegOpenKeyExW(k.root, k.path, 0, KEY_READ, &h) != ERROR_SUCCESS) continue;
			
			for (DWORD i = 0;; ++i) {
				wchar_t name[16384];
				DWORD name_len = 16384, type = 0;
				LONG rc = RegEnumValueW(h, i, name, &name_len, nullptr, &type, nullptr, nullptr);
				if (rc == ERROR_NO_MORE_ITEMS) break;
				if (rc != ERROR_SUCCESS) continue;
				
				std::wstring value;
				if (read_reg_string(h, name, value)) {
					out.push_back({ k.label, name, value });
				}
			}
			RegCloseKey(h);
		}
	}
	
	std::wstring resolve_lnk(const fs::path& lnk) {
		std::wstring result;
		IShellLinkW* psl = nullptr;
		if (SUCCEEDED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER,
									   IID_IShellLinkW, reinterpret_cast<void**>(&psl)))) {
			IPersistFile* ppf = nullptr;
			if (SUCCEEDED(psl->QueryInterface(IID_IPersistFile, reinterpret_cast<void**>(&ppf)))) {
				if (SUCCEEDED(ppf->Load(lnk.wstring().c_str(), STGM_READ))) {
					wchar_t buf[MAX_PATH * 2] = {};
					if (SUCCEEDED(psl->GetPath(buf, MAX_PATH * 2, nullptr, SLGP_RAWPATH)) && buf[0]) {
						result = buf;
					}
				}
				ppf->Release();
			}
			psl->Release();
		}
		return result;
	}
	
	void collect_startup_folders(std::vector<Entry>& out) {
		const std::vector<std::pair<std::wstring, std::string>> dirs = {
			{ getenv_w(L"APPDATA") + L"\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
				"Startup Folder (current user)" },
			{ getenv_w(L"ProgramData") + L"\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp",
				"Startup Folder (all users)" },
		};
		
		for (const auto& d : dirs) {
			std::error_code ec;
			fs::directory_iterator it(d.first, ec), end;
			for (; !ec && it != end; it.increment(ec)) {
				std::error_code e2;
				if (!it->is_regular_file(e2) || e2) continue;
				
				const fs::path p = it->path();
				const std::wstring fname = p.filename().wstring();
				if (lower_w(fname) == L"desktop.ini") continue;
				
				std::wstring target = p.wstring();
				if (lower_w(p.extension().wstring()) == L".lnk") {
					std::wstring resolved = resolve_lnk(p);
					if (!resolved.empty()) target = resolved;
				}
				out.push_back({ d.second, fname, target });
			}
		}
	}
	
	void collect_services(std::vector<Entry>& out) {
		HKEY services = nullptr;
		if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services",
						  0, KEY_READ, &services) != ERROR_SUCCESS) return;
		
		for (DWORD i = 0;; ++i) {
			wchar_t sub[256];
			DWORD len = 256;
			LONG rc = RegEnumKeyExW(services, i, sub, &len, nullptr, nullptr, nullptr, nullptr);
			if (rc == ERROR_NO_MORE_ITEMS) break;
			if (rc != ERROR_SUCCESS) continue;
			
			HKEY svc = nullptr;
			if (RegOpenKeyExW(services, sub, 0, KEY_READ, &svc) != ERROR_SUCCESS) continue;
			
			// Start: 0 = boot, 1 = system, 2 = automatic. (3 = manual, 4 = disabled)
			DWORD start = 4;
			std::wstring image;
			if (read_reg_dword(svc, L"Start", start) && start <= 2 &&
				read_reg_string(svc, L"ImagePath", image)) {
				out.push_back({ "Service", sub, image });
				
				// Services hosted by svchost keep their real code in Parameters\ServiceDll
				HKEY params = nullptr;
				if (RegOpenKeyExW(svc, L"Parameters", 0, KEY_READ, &params) == ERROR_SUCCESS) {
					std::wstring dll;
					if (read_reg_string(params, L"ServiceDll", dll)) {
						out.push_back({ "Service DLL", sub, dll });
					}
					RegCloseKey(params);
				}
			}
			RegCloseKey(svc);
		}
		RegCloseKey(services);
	}
	
	// Task files are usually UTF-16 LE with a BOM, but handle UTF-8 too.
	std::wstring read_text_as_wide(const fs::path& p) {
		std::ifstream in(p, std::ios::binary);
		if (!in) return L"";
		std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
		
		if (raw.size() >= 2 &&
			static_cast<unsigned char>(raw[0]) == 0xFF && static_cast<unsigned char>(raw[1]) == 0xFE) {
			std::wstring w;
			w.reserve((raw.size() - 2) / 2);
			for (size_t i = 2; i + 1 < raw.size(); i += 2) {
				w.push_back(static_cast<wchar_t>(
												 static_cast<unsigned char>(raw[i]) | (static_cast<unsigned char>(raw[i + 1]) << 8)));
			}
			return w;
		}
		if (raw.size() >= 3 &&
			static_cast<unsigned char>(raw[0]) == 0xEF && static_cast<unsigned char>(raw[1]) == 0xBB &&
			static_cast<unsigned char>(raw[2]) == 0xBF) {
			raw.erase(0, 3);
		}
		return from_utf8(raw);
	}
	
	// Returns false if the Tasks folder could not be read at all (usually: not admin).
	bool collect_tasks(std::vector<Entry>& out) {
		const fs::path root = fs::path(getenv_w(L"SystemRoot")) / L"System32" / L"Tasks";
		std::error_code ec;
		fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec), end;
		if (ec) return false;
		
		for (; it != end; it.increment(ec)) {
			if (ec) break;
			std::error_code e2;
			if (!it->is_regular_file(e2) || e2) continue;
			
			const std::wstring xml = read_text_as_wide(it->path());
			if (xml.empty()) continue;
			
			std::error_code e3;
			std::wstring task_name = fs::relative(it->path(), root, e3).wstring();
			if (e3) task_name = it->path().filename().wstring();
			
			size_t pos = 0;
			while ((pos = xml.find(L"<Command>", pos)) != std::wstring::npos) {
				size_t start = pos + 9;
				size_t stop = xml.find(L"</Command>", start);
				if (stop == std::wstring::npos) break;
				out.push_back({ "Scheduled Task", task_name,
					xml_decode(trim_w(xml.substr(start, stop - start))) });
				pos = stop + 10;
			}
		}
		return true;
	}
	
	// ---------- path resolution ----------
	
	// Turns a raw command line (quotes, arguments, env vars, \SystemRoot\ ...) into a file path.
	fs::path resolve_exec_path(std::wstring cmd) {
		cmd = trim_w(cmd);
		if (cmd.empty()) return {};
		
		if (starts_with_ci(cmd, L"\\??\\")) cmd = cmd.substr(4);
		if (cmd.empty()) return {};
		
		std::wstring candidate;
		if (cmd[0] == L'"') {
			size_t close = cmd.find(L'"', 1);
			candidate = cmd.substr(1, close == std::wstring::npos ? std::wstring::npos : close - 1);
		} else {
			candidate = cmd;
			// Cut the command at the first executable extension that ends a word,
			// so "C:\Program Files\x\app.exe --silent" becomes "C:\Program Files\x\app.exe".
			static const wchar_t* exts[] = {
				L".exe", L".dll", L".sys", L".scr", L".bat", L".cmd",
				L".com", L".ps1", L".vbs", L".msi", L".js",  L".cpl"
			};
			const std::wstring low = lower_w(cmd);
			size_t best = std::wstring::npos;
			for (const wchar_t* ext : exts) {
				const size_t elen = wcslen(ext);
				size_t p = 0;
				while ((p = low.find(ext, p)) != std::wstring::npos) {
					size_t e = p + elen;
					if (e == low.size() || low[e] == L' ' || low[e] == L'"' || low[e] == L',') {
						best = std::min(best, e);
						break;
					}
					++p;
				}
			}
			if (best != std::wstring::npos) candidate = cmd.substr(0, best);
		}
		
		candidate = expand_env(trim_w(candidate));
		if (candidate.empty()) return {};
		
		if (starts_with_ci(candidate, L"\\SystemRoot\\")) {
			candidate = getenv_w(L"SystemRoot") + candidate.substr(11);
		} else if (starts_with_ci(candidate, L"system32\\")) {
			candidate = getenv_w(L"SystemRoot") + L"\\" + candidate;
		}
		
		fs::path p(candidate);
		if (!p.has_parent_path()) {
			// Bare name like "cmd.exe": look it up on the PATH
			wchar_t buf[MAX_PATH] = {};
			DWORD n = SearchPathW(nullptr, candidate.c_str(), L".exe", MAX_PATH, buf, nullptr);
			if (n > 0 && n < MAX_PATH) return fs::path(buf);
		}
		return p;
	}
	
	bool in_suspicious_location(const fs::path& p) {
		if (p.empty()) return false;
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

void PersistenceAudit::run() {
	const std::string db_file = "hashes.txt";
	std::cout << "\033[96m[*] Starting Startup & Persistence Audit...\033[0m\n";
	
	std::unordered_set<std::string> db;
	std::cout << "[*] Loading SHA-256 database from " << db_file << "...\n";
	if (!load_hash_db(db_file, db)) {
		std::cout << "\033[91m[!] No valid hashes found in '" << db_file
		<< "'. Select option [4] first to download.\033[0m\n\n";
		return;
	}
	std::cout << "[*] Loaded " << db.size() << " SHA-256 hashes.\n";
	
	const HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
	const bool com_started = SUCCEEDED(hr);
	
	std::cout << "[*] Collecting startup entries...\n";
	std::vector<Entry> entries;
	collect_run_keys(entries);
	collect_startup_folders(entries);
	collect_services(entries);
	const bool tasks_ok = collect_tasks(entries);
	if (!tasks_ok) {
		std::cout << "\033[93m[!] Could not read the Scheduled Tasks folder. "
		"Run as Administrator to include tasks.\033[0m\n";
	}
	std::cout << "[*] Found " << entries.size() << " startup entries. Checking files...\n";
	
	std::ofstream report("closerlook_persistence_report.txt", std::ios::trunc);
	std::unordered_map<std::wstring, std::string> hash_cache;
	std::map<std::string, size_t> per_category;
	size_t flagged = 0, missing = 0, suspicious = 0;
	
	for (const Entry& e : entries) {
		++per_category[e.category];
		
		const fs::path path = resolve_exec_path(e.command);
		std::string status = "OK";
		std::string sha;
		
		if (path.empty()) {
			status = "UNRESOLVED";
		} else {
			std::error_code ec;
			if (!fs::is_regular_file(path, ec) || ec) {
				status = "MISSING";
				++missing;
			} else {
				const std::wstring key = lower_w(path.wstring());
				auto it = hash_cache.find(key);
				if (it == hash_cache.end()) {
					it = hash_cache.emplace(key, sha256_file(path)).first;
				}
				sha = it->second;
				if (sha.empty()) status = "UNREADABLE";
				else if (db.count(sha)) { status = "FLAGGED"; ++flagged; }
			}
		}
		
		const bool odd_location = (status != "MISSING") && in_suspicious_location(path);
		if (odd_location) ++suspicious;
		
		const std::string where = e.category + " | " + to_utf8(e.name);
		const std::string path_str = to_utf8(path.wstring());
		
		if (report) {
			report << "[" << status << (odd_location ? "+SUSPICIOUS_LOCATION" : "") << "] "
			<< where << " | " << (path_str.empty() ? to_utf8(e.command) : path_str)
			<< (sha.empty() ? "" : " | " + sha) << "\n";
		}
		
		if (status == "FLAGGED") {
			std::cout << "\n\033[91m[FLAGGED] " << where << "\033[0m\n"
			<< "          " << path_str << "\n"
			<< "          SHA256: " << sha << "\n";
		} else if (odd_location) {
			std::cout << "\033[93m[SUSPICIOUS LOCATION] " << where << "\033[0m\n"
			<< "          " << path_str << "\n";
		} else if (status == "MISSING") {
			std::cout << "\033[93m[MISSING FILE] " << where << "\033[0m\n"
			<< "          " << (path_str.empty() ? to_utf8(e.command) : path_str) << "\n";
		}
	}
	
	std::cout << "\n\033[96m[*] Entries by source:\033[0m\n";
	for (const auto& kv : per_category) {
		std::cout << "    " << kv.first << ": " << kv.second << "\n";
	}
	
	std::cout << "\n\033[92m[*] Audit complete. Checked: " << entries.size()
	<< " | Flagged: " << flagged
	<< " | Suspicious location: " << suspicious
	<< " | Missing files: " << missing << "\033[0m\n"
	<< "[*] Full list saved to closerlook_persistence_report.txt\n"
	<< "[*] Note: \"no match\" means not in the database, not that a file is guaranteed safe.\n\n";
	
	if (com_started) CoUninitialize();
}
