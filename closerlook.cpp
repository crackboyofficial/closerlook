#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>
#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <unordered_set>
#include <vector>

#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif

namespace fs = std::filesystem;

// ============================================================================
// Class 1: Logo (Terminal Color + Animated ASCII Banner)
// ============================================================================
class Logo {
public:
	static void enable_colors() {
		HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
		if (hOut == INVALID_HANDLE_VALUE) return;
		DWORD mode = 0;
		if (GetConsoleMode(hOut, &mode)) {
			SetConsoleMode(hOut, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
		}
	}
	
	static void Printlogo() {
		enable_colors();
		
		const std::vector<std::string> lines = {
			R"(                                   .-')      ('-.  _  .-')                                            .-. .-')",
			R"(                                  ( OO ).  _(  OO)( \( -O )                                           \  ( OO ))",
			R"(   .-----. ,--.      .-'),-----. (_)---\_)(,------.,------.        ,--.      .-'),-----.  .-'),-----. ,--. ,--.)",
			R"(  '  .--./ |  |.-') ( OO'  .-.  '/    _ |  |  .---'|   /`. '       |  |.-') ( OO'  .-.  '( OO'  .-.  '|  .'   /)",
			R"(  |  |('-. |  | OO )/   |  | |  |\  :` `.  |  |    |  /  | |       |  | OO )/   |  | |  |/   |  | |  ||      /,) ",
            R"( /_) |OO  )|  |`-' |\_) |  |\|  | '..`''.)(|  '--. |  |_.' |       |  |`-' |\_) |  |\|  |\_) |  |\|  ||     ' _))",
			R"( ||  |`-'|(|  '---.'  \ |  | |  |.-._)   \ |  .--' |  .  '.'      (|  '---.'  \ |  | |  |  \ |  | |  ||  .   \)",
			R"((_'  '--'\ |      |    `'  '-'  '\       / |  `---.|  |\  \        |      |    `'  '-'  '   `'  '-'  '|  |\   \)",
			R"(   `-----' `------'      `-----'  `-----'  `------'`--' '--'       `------'      `-----'      `-----' `--' '--')"
		};
		
		const char* gradient[] = {
			"\033[96m", "\033[96m", "\033[36m",
			"\033[94m", "\033[94m", "\033[34m",
			"\033[95m", "\033[95m", "\033[35m"
		};
		
		std::cout << "\n";
		for (size_t i = 0; i < lines.size(); ++i) {
			std::cout << gradient[i] << lines[i] << "\033[0m\n" << std::flush;
			Sleep(45);
		}
		
		const std::string tag = "                                                                                                  by Crackboy:)";
		std::cout << "\033[92m";
		for (char c : tag) {
			std::cout << c << std::flush;
			Sleep(10);
		}
		std::cout << "\033[0m\n\n";
	}
};

// ============================================================================
// Class 2: CloserLookScanner (All Binary Scanning, Hashing, API & DB Logic)
// ============================================================================
class CloserLookScanner {
public:
	void run() {
		while (true) {
			print_menu();
			std::string choice;
			std::getline(std::cin, choice);
			choice = trim(choice);
			
			if (choice == "1") {
				run_offline_scan("C:\\", "hashes.txt");
			} else if (choice == "2") {
				std::cout << "\033[96mEnter folder path to scan (e.g. C:\\Users\\Dennis\\Downloads): \033[0m";
				std::string path;
				std::getline(std::cin, path);
				path = trim(path);
				if (!path.empty()) run_offline_scan(path, "hashes.txt");
			} else if (choice == "3") {
				single_hash_lookup();
			} else if (choice == "4") {
				update_database();
			} else if (choice == "5") {
				configure_api_key();
			} else if (choice == "0") {
				std::cout << "\033[92mExiting CloserLook. Stay safe!\033[0m\n";
				break;
			} else {
				std::cout << "\033[91m[!] Invalid option. Choose 0-5.\033[0m\n";
			}
		}
	}
	
private:
	struct HashCheckResult {
		bool flagged = false;
		DWORD http_status = 0;
		std::string query_status;
		std::string sha256;
		std::string signature;
		std::string file_type;
		std::string file_name;
		std::string error;
	};
	
	void print_menu() const {
		std::cout << "\033[93m================[ CloserLook Malware Scanner ]================\033[0m\n"
		<< "  [1] Scan Whole System (C:\\)\n"
		<< "  [2] Scan Custom Folder\n"
		<< "  [3] Check Single Hash (SHA-256 / SHA-1 / MD5)\n"
		<< "  [4] Update Hash Database (MalwareBazaar)\n"
		<< "  [5] Set / Update MalwareBazaar Auth-Key\n"
		<< "  [0] Exit\n"
		<< "\033[93m==============================================================\033[0m\n"
		<< "Select option: ";
	}
	
	static std::string trim(std::string s) {
		auto not_space = [](unsigned char c) { return !std::isspace(c); };
		s.erase(s.begin(), std::find_if(s.begin(), s.end(), not_space));
		s.erase(std::find_if(s.rbegin(), s.rend(), not_space).base(), s.end());
		return s;
	}
	
	static std::string to_lower(std::string s) {
		std::transform(s.begin(), s.end(), s.begin(),
					   [](unsigned char c) { return std::tolower(c); });
		return s;
	}
	
	static bool is_running_as_admin() {
		BOOL elevated = FALSE;
		HANDLE token = nullptr;
		if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
			TOKEN_ELEVATION elevation{};
			DWORD size = sizeof(elevation);
			if (GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size)) {
				elevated = elevation.TokenIsElevated;
			}
			CloseHandle(token);
		}
		return elevated != FALSE;
	}
	
	static bool is_binary_extension(const fs::path& p) {
		static const std::unordered_set<std::string> exts = {
			".exe", ".dll", ".sys", ".scr", ".msi", ".bat", ".ps1", ".vbs", ".com"
		};
		return exts.count(to_lower(p.extension().string())) > 0;
	}
	
	static std::string compute_file_sha256(const fs::path& filepath) {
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
	
	static std::string extract_json_string(const std::string& json, const std::string& key) {
		std::string pattern = "\"" + key + "\"";
		size_t pos = json.find(pattern);
		if (pos == std::string::npos) return "";
		pos = json.find(':', pos + pattern.size());
		if (pos == std::string::npos) return "";
		++pos;
		while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) ++pos;
		if (pos >= json.size() || json[pos] != '"') return "";
		++pos;
		
		std::string value;
		while (pos < json.size()) {
			char c = json[pos++];
			if (c == '\\' && pos < json.size()) value.push_back(json[pos++]);
			else if (c == '"') break;
			else value.push_back(c);
		}
		return value;
	}
	
	static std::string key_file_path() {
		const char* home = std::getenv("USERPROFILE");
		if (home && *home) return std::string(home) + "\\.closerlook_key";
		return "closerlook.key";
	}
	
	static bool save_key(const std::string& key) {
		std::ofstream out(key_file_path(), std::ios::trunc);
		if (!out) return false;
		out << trim(key) << "\n";
		return out.good();
	}
	
	static std::string load_key() {
		const char* env_key = std::getenv("MB_AUTH_KEY");
		if (env_key && !trim(env_key).empty()) return trim(env_key);
		std::ifstream in(key_file_path());
		if (!in) return "";
		std::string key;
		std::getline(in, key);
		return trim(key);
	}
	
	std::string ensure_api_key() {
		std::string key = load_key();
		if (key.empty()) {
			std::cout << "\033[93m[*] No MalwareBazaar Auth-Key found (https://auth.abuse.ch/).\033[0m\n"
			<< "Enter Auth-Key (saved for future runs): ";
			std::getline(std::cin, key);
			key = trim(key);
			if (!key.empty()) save_key(key);
		}
		return key;
	}
	
	void configure_api_key() {
		std::cout << "Enter your abuse.ch Auth-Key: ";
		std::string key;
		std::getline(std::cin, key);
		key = trim(key);
		if (key.empty() || !save_key(key)) {
			std::cout << "\033[91m[!] Failed to save Auth-Key.\033[0m\n\n";
			return;
		}
		std::cout << "\033[92m[+] Auth-Key saved to " << key_file_path() << "\033[0m\n\n";
	}
	
	HashCheckResult query_single_hash(const std::string& auth_key, const std::string& raw_hash) const {
		HashCheckResult res;
		std::string hash = trim(raw_hash);
		
		HINTERNET hSession = WinHttpOpen(L"CloserLook/1.0",
										 WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
										 WINHTTP_NO_PROXY_NAME,
										 WINHTTP_NO_PROXY_BYPASS, 0);
		if (!hSession) { res.error = "WinHttpOpen failed"; return res; }
		
		HINTERNET hConnect = WinHttpConnect(hSession, L"mb-api.abuse.ch",
											INTERNET_DEFAULT_HTTPS_PORT, 0);
		if (!hConnect) {
			WinHttpCloseHandle(hSession);
			res.error = "WinHttpConnect failed";
			return res;
		}
		
		HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"POST", L"/api/v1/",
												nullptr, WINHTTP_NO_REFERER,
												WINHTTP_DEFAULT_ACCEPT_TYPES,
												WINHTTP_FLAG_SECURE);
		if (!hRequest) {
			WinHttpCloseHandle(hConnect);
			WinHttpCloseHandle(hSession);
			res.error = "WinHttpOpenRequest failed";
			return res;
		}
		
		std::wstring wkey(auth_key.begin(), auth_key.end());
		std::wstring headers =
		L"Content-Type: application/x-www-form-urlencoded\r\n"
		L"Auth-Key: " + wkey + L"\r\n";
		std::string post_data = "query=get_info&hash=" + hash;
		
		BOOL ok = WinHttpSendRequest(
									 hRequest,
									 headers.c_str(), static_cast<DWORD>(headers.length()),
									 const_cast<char*>(post_data.data()), static_cast<DWORD>(post_data.size()),
									 static_cast<DWORD>(post_data.size()), 0);
		if (ok) ok = WinHttpReceiveResponse(hRequest, nullptr);
		
		std::string body;
		if (ok) {
			DWORD status_size = sizeof(res.http_status);
			WinHttpQueryHeaders(hRequest,
								WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
								WINHTTP_HEADER_NAME_BY_INDEX,
								&res.http_status, &status_size, WINHTTP_NO_HEADER_INDEX);
			DWORD dwSize = 0;
			do {
				dwSize = 0;
				if (!WinHttpQueryDataAvailable(hRequest, &dwSize) || dwSize == 0) break;
				std::vector<char> buf(dwSize);
				DWORD dwDownloaded = 0;
				if (WinHttpReadData(hRequest, buf.data(), dwSize, &dwDownloaded)) {
					body.append(buf.data(), dwDownloaded);
				}
			} while (dwSize > 0);
		} else {
			res.error = "HTTP request failed (error " + std::to_string(GetLastError()) + ")";
		}
		
		WinHttpCloseHandle(hRequest);
		WinHttpCloseHandle(hConnect);
		WinHttpCloseHandle(hSession);
		if (!res.error.empty()) return res;
		
		res.query_status = extract_json_string(body, "query_status");
		if (res.query_status == "ok") {
			res.flagged = true;
			res.sha256 = extract_json_string(body, "sha256_hash");
			res.signature = extract_json_string(body, "signature");
			res.file_type = extract_json_string(body, "file_type");
			res.file_name = extract_json_string(body, "file_name");
		} else if (res.query_status != "hash_not_found") {
			res.error = res.query_status.empty()
			? ("Unexpected HTTP " + std::to_string(res.http_status))
			: ("API status: " + res.query_status);
		}
		return res;
	}
	
	void single_hash_lookup() {
		std::string key = ensure_api_key();
		if (key.empty()) return;
		
		std::cout << "Enter hash (SHA-256 / SHA-1 / MD5): ";
		std::string hash;
		std::getline(std::cin, hash);
		hash = trim(hash);
		if (hash.empty()) return;
		
		std::cout << "[*] Querying MalwareBazaar API...\n";
		HashCheckResult res = query_single_hash(key, hash);
		if (!res.error.empty()) {
			std::cout << "\033[91m[!] Lookup failed: " << res.error << "\033[0m\n\n";
			return;
		}
		if (res.flagged) {
			std::cout << "\033[91m\n[FLAGGED] Known malware on MalwareBazaar!\033[0m\n"
			<< "  SHA256   : " << res.sha256 << "\n"
			<< "  Family   : " << (res.signature.empty() ? "N/A" : res.signature) << "\n"
			<< "  Type     : " << (res.file_type.empty() ? "N/A" : res.file_type) << "\n"
			<< "  Filename : " << (res.file_name.empty() ? "N/A" : res.file_name) << "\n"
			<< "  URL      : https://bazaar.abuse.ch/sample/" << res.sha256 << "/\n\n";
		} else {
			std::cout << "\033[92m\n[CLEAN/UNKNOWN] Hash not found on MalwareBazaar.\033[0m\n\n";
		}
	}
	
	void update_database() {
		std::string key = ensure_api_key();
		if (key.empty()) return;
		
		std::cout << "Download [1] Recent 48h (fast) or [2] Full database: ";
		std::string mode;
		std::getline(std::cin, mode);
		bool full_dump = (trim(mode) == "2");
		
		std::cout << "[*] Downloading MalwareBazaar "
		<< (full_dump ? "full.csv" : "recent.csv") << "...\n";
		
		HINTERNET hSession = WinHttpOpen(L"CloserLook/1.0",
										 WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
										 WINHTTP_NO_PROXY_NAME,
										 WINHTTP_NO_PROXY_BYPASS, 0);
		if (!hSession) { std::cout << "\033[91m[!] WinHttpOpen failed.\033[0m\n\n"; return; }
		
		HINTERNET hConnect = WinHttpConnect(hSession, L"mb-api.abuse.ch",
											INTERNET_DEFAULT_HTTPS_PORT, 0);
		if (!hConnect) { WinHttpCloseHandle(hSession); return; }
		
		std::wstring wkey(key.begin(), key.end());
		std::wstring path = L"/v2/files/exports/" + wkey + (full_dump ? L"/full.csv" : L"/recent.csv");
		HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"GET", path.c_str(),
												nullptr, WINHTTP_NO_REFERER,
												WINHTTP_DEFAULT_ACCEPT_TYPES,
												WINHTTP_FLAG_SECURE);
		if (!hRequest) {
			WinHttpCloseHandle(hConnect);
			WinHttpCloseHandle(hSession);
			return;
		}
		
		DWORD status_code = 0;
		std::string body;
		BOOL ok = WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
									 WINHTTP_NO_REQUEST_DATA, 0, 0, 0);
		if (ok) ok = WinHttpReceiveResponse(hRequest, nullptr);
		if (ok) {
			DWORD status_size = sizeof(status_code);
			WinHttpQueryHeaders(hRequest,
								WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
								WINHTTP_HEADER_NAME_BY_INDEX,
								&status_code, &status_size, WINHTTP_NO_HEADER_INDEX);
			DWORD dwSize = 0;
			do {
				dwSize = 0;
				if (!WinHttpQueryDataAvailable(hRequest, &dwSize) || dwSize == 0) break;
				std::vector<char> buf(dwSize);
				DWORD dwDownloaded = 0;
				if (WinHttpReadData(hRequest, buf.data(), dwSize, &dwDownloaded)) {
					body.append(buf.data(), dwDownloaded);
				}
			} while (dwSize > 0);
		}
		
		WinHttpCloseHandle(hRequest);
		WinHttpCloseHandle(hConnect);
		WinHttpCloseHandle(hSession);
		
		if (!ok || status_code != 200 || body.empty()) {
			std::cout << "\033[91m[!] Download failed (HTTP " << status_code << ").\033[0m\n\n";
			return;
		}
		
		std::ofstream out("hashes.txt", std::ios::binary | std::ios::trunc);
		if (!out) {
			std::cout << "\033[91m[!] Failed to write hashes.txt.\033[0m\n\n";
			return;
		}
		out.write(body.data(), static_cast<std::streamsize>(body.size()));
		std::cout << "\033[92m[+] Saved feed to hashes.txt\033[0m\n\n";
	}
	
	static bool load_hash_db(const std::string& db_file, std::unordered_set<std::string>& out_db) {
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
						out_db.insert(to_lower(line.substr(start, 64)));
						break;
					}
				} else {
					++i;
				}
			}
		}
		return !out_db.empty();
	}
	
	void run_offline_scan(const std::string& root_dir, const std::string& db_file) {
		if (!is_running_as_admin()) {
			std::cout << "\033[93m[!] Warning: Not running as Administrator. Protected system folders may be skipped.\033[0m\n";
		} else {
			std::cout << "\033[92m[*] Running with Administrator privileges.\033[0m\n";
		}
		
		std::unordered_set<std::string> db;
		std::cout << "[*] Loading SHA-256 database from " << db_file << "...\n";
		if (!load_hash_db(db_file, db)) {
			std::cout << "\033[91m[!] No valid hashes found in '" << db_file
			<< "'. Select option [4] first to download.\033[0m\n\n";
			return;
		}
		std::cout << "[*] Loaded " << db.size() << " SHA-256 hashes.\n";
		
		std::ofstream report("closerlook_report.txt", std::ios::trunc);
		size_t scanned = 0, flagged_count = 0;
		
		std::vector<fs::path> stack;
		stack.push_back(root_dir);
		
		std::cout << "[*] Scanning binaries under: " << root_dir << "\n";
		while (!stack.empty()) {
			fs::path current = std::move(stack.back());
			stack.pop_back();
			
			std::error_code ec;
			fs::directory_iterator dir_it(
										  current, fs::directory_options::skip_permission_denied, ec);
			if (ec) continue;
			
			for (fs::directory_iterator end; dir_it != end; dir_it.increment(ec)) {
				if (ec) { ec.clear(); continue; }
				
				std::error_code entry_ec;
				const fs::directory_entry& entry = *dir_it;
				if (entry.is_symlink(entry_ec) || entry_ec) continue;
				
				if (entry.is_directory(entry_ec) && !entry_ec) {
					stack.push_back(entry.path());
				} else if (entry.is_regular_file(entry_ec) && !entry_ec &&
						   is_binary_extension(entry.path())) {
					std::string sha = compute_file_sha256(entry.path());
					if (sha.empty()) continue;
					++scanned;
					
					if (scanned % 100 == 0) {
						std::cout << "\r\033[96m[*] Scanned: " << scanned
						<< " binaries | Flagged: " << flagged_count << "\033[0m" << std::flush;
					}
					
					if (db.count(sha)) {
						++flagged_count;
						std::cout << "\n\033[91m[FLAGGED] " << entry.path().string()
						<< " (SHA256: " << sha << ")\033[0m\n";
						if (report) {
							report << "[FLAGGED] " << sha << " | " << entry.path().string() << "\n";
						}
					}
				}
			}
		}
		
		std::cout << "\n\n\033[92m[*] Scan complete. Binaries scanned: " << scanned
		<< " | Flagged: " << flagged_count << "\033[0m\n"
		<< "[*] Report saved to closerlook_report.txt\n\n";
	}
};

// ============================================================================
// Simple Entry Point (ready for additional tool classes)
// ============================================================================
int main() {
	Logo::Printlogo();
	CloserLookScanner scanner;
	scanner.run();
	return 0;
}
