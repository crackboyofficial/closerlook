#include <windows.h>
#include <winhttp.h>
#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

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


static std::string extract_json_string(const std::string& json, const std::string& key) {
	std::string pattern = "\"" + key + "\"";
	size_t pos = json.find(pattern);
	if (pos == std::string::npos) return "";
	
	pos = json.find(':', pos + pattern.size());
	if (pos == std::string::npos) return "";
	++pos;
	
	while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) {
		++pos;
	}
	if (pos >= json.size() || json[pos] != '"') return ""; // null or non-string
	++pos;
	
	std::string value;
	while (pos < json.size()) {
		char c = json[pos++];
		if (c == '\\' && pos < json.size()) {
			value.push_back(json[pos++]);
		} else if (c == '"') {
			break;
		} else {
			value.push_back(c);
		}
	}
	return value;
}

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

class KeyStore {
public:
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
};

class MalwareBazaarClient {
public:
	explicit MalwareBazaarClient(std::string auth_key)
	: auth_key_(std::move(auth_key)) {}
	
	HashCheckResult check_hash(const std::string& raw_hash) const {
		HashCheckResult res;
		std::string hash = trim(raw_hash);
		
		HINTERNET hSession = WinHttpOpen(L"CloserLook/1.0",
										 WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
										 WINHTTP_NO_PROXY_NAME,
										 WINHTTP_NO_PROXY_BYPASS, 0);
		if (!hSession) {
			res.error = "WinHttpOpen failed";
			return res;
		}
		
		HINTERNET hConnect = WinHttpConnect(hSession, L"mb-api.abuse.ch",
											INTERNET_DEFAULT_HTTPS_PORT, 0);
		if (!hConnect) {
			WinHttpCloseHandle(hSession);
			res.error = "WinHttpConnect failed";
			return res;
		}
		
		HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"POST", L"/api/v1/",
												NULL, WINHTTP_NO_REFERER,
												WINHTTP_DEFAULT_ACCEPT_TYPES,
												WINHTTP_FLAG_SECURE);
		if (!hRequest) {
			WinHttpCloseHandle(hConnect);
			WinHttpCloseHandle(hSession);
			res.error = "WinHttpOpenRequest failed";
			return res;
		}
		
		std::wstring wkey(auth_key_.begin(), auth_key_.end());
		std::wstring headers =
		L"Content-Type: application/x-www-form-urlencoded\r\n"
		L"Auth-Key: " + wkey + L"\r\n";
		
		std::string post_data = "query=get_info&hash=" + hash;
		
		BOOL ok = WinHttpSendRequest(
									 hRequest,
									 headers.c_str(), static_cast<DWORD>(headers.length()),
									 const_cast<char*>(post_data.data()), static_cast<DWORD>(post_data.size()),
									 static_cast<DWORD>(post_data.size()), 0);
		
		if (ok) ok = WinHttpReceiveResponse(hRequest, NULL);
		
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
				if (!WinHttpQueryDataAvailable(hRequest, &dwSize) || dwSize == 0)
					break;
				std::vector<char> buf(dwSize);
				DWORD dwDownloaded = 0;
				if (WinHttpReadData(hRequest, buf.data(), dwSize, &dwDownloaded)) {
					body.append(buf.data(), dwDownloaded);
				}
			} while (dwSize > 0);
		} else {
			res.error = "HTTP request failed (error code " + std::to_string(GetLastError()) + ")";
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
	
private:
	std::string auth_key_;
};

class Logo {
public:
	static void Printlogo() {
		std::cout << R"LOGO(
                                   .-')      ('-.  _  .-')                                            .-. .-')
                                  ( OO ).  _(  OO)( \( -O )                                           \  ( OO )
   .-----. ,--.      .-'),-----. (_)---\_)(,------.,------.        ,--.      .-'),-----.  .-'),-----. ,--. ,--.
  '  .--./ |  |.-') ( OO'  .-.  '/    _ |  |  .---'|   /`. '       |  |.-') ( OO'  .-.  '( OO'  .-.  '|  .'   /
  |  |('-. |  | OO )/   |  | |  |\  :` `.  |  |    |  /  | |       |  | OO )/   |  | |  |/   |  | |  ||      /,
 /_) |OO  )|  |`-' |\_) |  |\|  | '..`''.)(|  '--. |  |_.' |       |  |`-' |\_) |  |\|  |\_) |  |\|  ||     ' _)
 ||  |`-'|(|  '---.'  \ |  | |  |.-._)   \ |  .--' |  .  '.'      (|  '---.'  \ |  | |  |  \ |  | |  ||  .   \
(_'  '--'\ |      |    `'  '-'  '\       / |  `---.|  |\  \        |      |    `'  '-'  '   `'  '-'  '|  |\   \
   `-----' `------'      `-----'  `-----'  `------'`--' '--'       `------'      `-----'      `-----' `--' '--'
                                                                                                  by Crackboy:)
)LOGO" << "\n";
	}
};

int main(int argc, char* argv[]) {
	Logo::Printlogo();
	
	// Handle: closerlook.exe --set-key <YOUR_KEY>
	if (argc >= 2 && std::string(argv[1]) == "--set-key") {
		std::string new_key;
		if (argc >= 3) {
			new_key = argv[2];
		} else {
			std::cout << "Enter your abuse.ch Auth-Key: ";
			std::getline(std::cin, new_key);
		}
		new_key = trim(new_key);
		if (new_key.empty()) {
			std::cerr << "[!] API key cannot be empty.\n";
			return 1;
		}
		if (KeyStore::save_key(new_key)) {
			std::cout << "[+] Auth-Key saved to " << KeyStore::key_file_path() << "\n";
			return 0;
		}
		std::cerr << "[!] Failed to save Auth-Key.\n";
		return 1;
	}
	
	// Load saved key or prompt once if missing
	std::string api_key = KeyStore::load_key();
	if (api_key.empty()) {
		std::cout << "[*] No MalwareBazaar Auth-Key found.\n"
		<< "    Get a free key at https://auth.abuse.ch/\n"
		<< "Enter Auth-Key (will be saved for future runs): ";
		std::getline(std::cin, api_key);
		api_key = trim(api_key);
		if (api_key.empty()) {
			std::cerr << "[!] Auth-Key is required.\n";
			return 1;
		}
		if (KeyStore::save_key(api_key)) {
			std::cout << "[+] Saved key to " << KeyStore::key_file_path() << "\n\n";
		}
	}
	
	std::string target_hash;
	if (argc >= 2) {
		target_hash = argv[1];
	} else {
		std::cout << "Enter hash (SHA256 / SHA1 / MD5): ";
		std::getline(std::cin, target_hash);
	}
	target_hash = trim(target_hash);
	
	if (target_hash.empty()) {
		std::cerr << "[!] No hash provided.\n";
		return 1;
	}
	
	std::cout << "[*] Querying MalwareBazaar API...\n";
	MalwareBazaarClient client(api_key);
	HashCheckResult res = client.check_hash(target_hash);
	
	if (!res.error.empty()) {
		std::cerr << "[!] Lookup failed: " << res.error << "\n";
		return 1;
	}
	
	if (res.flagged) {
		std::cout << "\n[FLAGGED] Known malware on MalwareBazaar!\n"
		<< "  SHA256   : " << res.sha256 << "\n"
		<< "  Family   : " << (res.signature.empty() ? "N/A" : res.signature) << "\n"
		<< "  Type     : " << (res.file_type.empty() ? "N/A" : res.file_type) << "\n"
		<< "  Filename : " << (res.file_name.empty() ? "N/A" : res.file_name) << "\n"
		<< "  URL      : https://bazaar.abuse.ch/sample/" << res.sha256 << "/\n";
		return 2;
	}
	
	std::cout << "\n[CLEAN/UNKNOWN] Hash not found on MalwareBazaar.\n";
	return 0;
}
