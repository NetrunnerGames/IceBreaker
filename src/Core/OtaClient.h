#pragma once
#include <string>
#include <vector>
#include <unordered_map>
#include <windows.h>
#include <wininet.h>
#include <shlwapi.h>
#include <wincrypt.h>
#include <sstream>
#include <fstream>
#include <iomanip>
#include "HookManager.h"

#pragma comment(lib, "wininet.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "advapi32.lib")

namespace IceBreaker {

struct MonitorPattern {
    std::string sig;
    uint64_t rva = 0;
};

class OtaClient {
public:
    static constexpr const char* OTA_URL = "https://raw.githubusercontent.com/NetrunnerGames/OTA/main/icebreaker_patterns.json";
    static constexpr const char* MONITOR_BASE_URL = "https://raw.githubusercontent.com/DepotBoxNew/DepotBox-Steam-Monitor/main/pattern/";

    /// Fetches per-build patterns + RVAs from DepotBoxNew/DepotBox-Steam-Monitor
    /// keyed by the loaded module's SHA-256 hash, with local disk caching.
    static std::unordered_map<std::string, MonitorPattern> FetchMonitorPatterns(HMODULE hMod, const char* moduleSubdir) {
        if (!hMod || !moduleSubdir) return {};
        std::string sha = ComputeModuleSha256Hex(hMod);
        if (sha.empty()) return {};

        std::wstring cachePath = GetMonitorCacheFilePath(moduleSubdir, sha);
        std::string toml = LoadFromCache(cachePath);
        if (toml.empty()) {
            std::string url = std::string(MONITOR_BASE_URL) + moduleSubdir + "/" + sha + ".toml";
            toml = DownloadJson(url);
            if (!toml.empty()) {
                SaveToCache(cachePath, toml);
                HookManager::Log(std::string("Monitor: fetched ") + moduleSubdir + "/" + sha + ".toml");
            } else {
                HookManager::Log(std::string("Monitor: failed to fetch ") + moduleSubdir + "/" + sha + ".toml");
            }
        } else {
            HookManager::Log(std::string("Monitor: loaded cached ") + moduleSubdir + "/" + sha + ".toml");
        }
        if (toml.empty()) return {};
        return ParseMonitorToml(toml);
    }

    /// Attempts to fetch the latest patterns JSON from OTA endpoint.
    /// Falls back to local cached copy if offline.
    /// Returns map of pattern name -> vector of hex signatures.
    static std::unordered_map<std::string, std::vector<std::string>> FetchPatterns() {
        std::string jsonContent = DownloadJson(OTA_URL);
        std::wstring cachePath = GetCacheFilePath();

        if (!jsonContent.empty()) {
            SaveToCache(cachePath, jsonContent);
        } else {
            HookManager::Log("OTA: Network fetch failed or offline, loading from local cache...");
            jsonContent = LoadFromCache(cachePath);
        }

        if (jsonContent.empty()) {
            return {};
        }

        return ParsePatternsJson(jsonContent);
    }

    /// Appends or updates a newly synthesized pattern in the local cache file
    static void CacheSynthesizedPattern(const std::string& name, const std::string& pattern) {
        if (name.empty() || pattern.empty()) return;

        std::wstring cachePath = GetCacheFilePath();
        std::string jsonContent = LoadFromCache(cachePath);
        auto map = ParsePatternsJson(jsonContent);

        // Check if pattern is already present
        auto& list = map[name];
        for (const auto& existing : list) {
            if (existing == pattern) return;
        }
        list.insert(list.begin(), pattern); // Put newly synthesized at front

        // Serialize back to JSON
        std::ostringstream ss;
        ss << "{\n";
        size_t count = 0;
        for (const auto& [k, v] : map) {
            ss << "  \"" << k << "\": [\n";
            for (size_t i = 0; i < v.size(); ++i) {
                ss << "    \"" << v[i] << "\"" << (i + 1 < v.size() ? "," : "") << "\n";
            }
            count++;
            ss << "  ]" << (count < map.size() ? "," : "") << "\n";
        }
        ss << "}\n";

        SaveToCache(cachePath, ss.str());
        HookManager::Log("OTA Cache: Stored synthesized pattern for " + name);
    }

private:
    static std::wstring GetCacheFilePath() {
        wchar_t steamPath[MAX_PATH] = { 0 };
        DWORD pathSize = sizeof(steamPath);
        if (RegGetValueW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", L"SteamPath",
                         RRF_RT_REG_SZ, nullptr, steamPath, &pathSize) == ERROR_SUCCESS) {
            std::wstring cache = std::wstring(steamPath) + L"\\config\\icebreaker_patterns_cache.json";
            return cache;
        }

        wchar_t currentDir[MAX_PATH] = { 0 };
        GetModuleFileNameW(nullptr, currentDir, MAX_PATH);
        PathRemoveFileSpecW(currentDir);
        return std::wstring(currentDir) + L"\\config\\icebreaker_patterns_cache.json";
    }

    static void SaveToCache(const std::wstring& path, const std::string& content) {
        HANDLE hFile = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                                   CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            WriteFile(hFile, content.data(), static_cast<DWORD>(content.size()), &written, nullptr);
            CloseHandle(hFile);
        }
    }

    static std::string LoadFromCache(const std::wstring& path) {
        HANDLE hFile = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                                   nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile == INVALID_HANDLE_VALUE) return "";

        DWORD size = GetFileSize(hFile, nullptr);
        if (size == 0 || size > 2 * 1024 * 1024) { // 2MB max
            CloseHandle(hFile);
            return "";
        }

        std::string buffer(size, '\0');
        DWORD read = 0;
        ReadFile(hFile, &buffer[0], size, &read, nullptr);
        CloseHandle(hFile);
        return buffer;
    }

    static std::string DownloadJson(const std::string& url) {
        HINTERNET hInternet = InternetOpenA("IceBreaker-OTA/1.0", INTERNET_OPEN_TYPE_PRECONFIG, nullptr, nullptr, 0);
        if (!hInternet) return "";

        DWORD timeoutMs = 2000;
        InternetSetOptionA(hInternet, INTERNET_OPTION_CONNECT_TIMEOUT, &timeoutMs, sizeof(timeoutMs));
        InternetSetOptionA(hInternet, INTERNET_OPTION_SEND_TIMEOUT, &timeoutMs, sizeof(timeoutMs));
        InternetSetOptionA(hInternet, INTERNET_OPTION_RECEIVE_TIMEOUT, &timeoutMs, sizeof(timeoutMs));

        // INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE | INTERNET_FLAG_SECURE
        DWORD flags = INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE | INTERNET_FLAG_SECURE;
        HINTERNET hUrl = InternetOpenUrlA(hInternet, url.c_str(), nullptr, 0, flags, 0);
        if (!hUrl) {
            InternetCloseHandle(hInternet);
            return "";
        }
        InternetSetOptionA(hUrl, INTERNET_OPTION_RECEIVE_TIMEOUT, &timeoutMs, sizeof(timeoutMs));

        DWORD statusCode = 0;
        DWORD statusLen = sizeof(statusCode);
        if (!HttpQueryInfoA(hUrl, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &statusCode, &statusLen, nullptr) ||
            statusCode < 200 || statusCode >= 300) {
            InternetCloseHandle(hUrl);
            InternetCloseHandle(hInternet);
            return "";
        }

        std::string response;
        char buffer[4096];
        DWORD bytesRead = 0;

        while (InternetReadFile(hUrl, buffer, sizeof(buffer), &bytesRead) && bytesRead > 0) {
            if (response.size() + bytesRead > 2 * 1024 * 1024) break;
            response.append(buffer, bytesRead);
        }

        InternetCloseHandle(hUrl);
        InternetCloseHandle(hInternet);
        return response;
    }

    // Lightweight parser specifically for the OTA JSON schema:
    // "name": [ "pat1", "pat2" ]
    static std::unordered_map<std::string, std::vector<std::string>> ParsePatternsJson(const std::string& json) {
        std::unordered_map<std::string, std::vector<std::string>> result;

        size_t pos = 0;
        while (pos < json.size()) {
            size_t keyStart = json.find('"', pos);
            if (keyStart == std::string::npos) break;
            size_t keyEnd = json.find('"', keyStart + 1);
            if (keyEnd == std::string::npos) break;

            std::string key = json.substr(keyStart + 1, keyEnd - keyStart - 1);
            pos = keyEnd + 1;

            // Skip whitespace and find ':'
            while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n')) pos++;
            if (pos >= json.size() || json[pos] != ':') continue;
            pos++;

            // Skip whitespace after ':'
            while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n')) pos++;
            if (pos >= json.size()) break;

            // If the value is an array '['
            if (json[pos] == '[') {
                pos++;
                std::vector<std::string> patterns;
                while (pos < json.size() && json[pos] != ']') {
                    size_t strStart = json.find('"', pos);
                    if (strStart == std::string::npos) break;
                    size_t arrayEnd = json.find(']', pos);
                    if (arrayEnd != std::string::npos && strStart > arrayEnd) {
                        pos = arrayEnd;
                        break;
                    }
                    size_t strEnd = json.find('"', strStart + 1);
                    if (strEnd == std::string::npos) break;

                    patterns.push_back(json.substr(strStart + 1, strEnd - strStart - 1));
                    pos = strEnd + 1;
                    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n' || json[pos] == ',')) {
                        pos++;
                    }
                }
                if (pos < json.size() && json[pos] == ']') pos++;
                if (!patterns.empty()) {
                    result[key] = patterns;
                }
            }
        }

        return result;
    }

    static std::wstring GetMonitorCacheFilePath(const char* moduleSubdir, const std::string& sha) {
        std::string fname = std::string("icebreaker_monitor_") + moduleSubdir + "_" + sha + ".toml";
        std::wstring wfname(fname.begin(), fname.end());
        wchar_t steamPath[MAX_PATH] = { 0 };
        DWORD pathSize = sizeof(steamPath);
        if (RegGetValueW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", L"SteamPath",
                         RRF_RT_REG_SZ, nullptr, steamPath, &pathSize) == ERROR_SUCCESS) {
            return std::wstring(steamPath) + L"\\config\\" + wfname;
        }
        wchar_t currentDir[MAX_PATH] = { 0 };
        GetModuleFileNameW(nullptr, currentDir, MAX_PATH);
        PathRemoveFileSpecW(currentDir);
        return std::wstring(currentDir) + L"\\" + wfname;
    }

    static std::string ComputeModuleSha256Hex(HMODULE hMod) {
        wchar_t modPath[MAX_PATH] = { 0 };
        if (GetModuleFileNameW(hMod, modPath, MAX_PATH) == 0) return "";

        HANDLE hFile = CreateFileW(modPath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile == INVALID_HANDLE_VALUE) return "";

        HCRYPTPROV hProv = 0;
        HCRYPTHASH hHash = 0;
        std::string hex;
        if (CryptAcquireContextW(&hProv, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
            if (CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash)) {
                BYTE buf[65536];
                DWORD read = 0;
                bool ok = true;
                while (ReadFile(hFile, buf, sizeof(buf), &read, nullptr) && read > 0) {
                    if (!CryptHashData(hHash, buf, read, 0)) { ok = false; break; }
                }
                BYTE hash[32];
                DWORD hashLen = sizeof(hash);
                if (ok && CryptGetHashParam(hHash, HP_HASHVAL, hash, &hashLen, 0)) {
                    std::ostringstream ss;
                    ss << std::hex << std::setfill('0');
                    for (DWORD i = 0; i < hashLen; ++i) ss << std::setw(2) << static_cast<unsigned>(hash[i]);
                    hex = ss.str();
                }
                CryptDestroyHash(hHash);
            }
            CryptReleaseContext(hProv, 0);
        }
        CloseHandle(hFile);
        return hex;
    }

    static std::string ExtractTomlString(const std::string& line) {
        size_t q1 = line.find('"');
        if (q1 == std::string::npos) return "";
        size_t q2 = line.find('"', q1 + 1);
        if (q2 == std::string::npos) return "";
        return line.substr(q1 + 1, q2 - q1 - 1);
    }

    static std::unordered_map<std::string, MonitorPattern> ParseMonitorToml(const std::string& toml) {
        std::unordered_map<std::string, MonitorPattern> out;
        std::istringstream iss(toml);
        std::string line;
        std::string curName;
        MonitorPattern curEntry;

        auto flush = [&]() {
            if (!curName.empty() && (!curEntry.sig.empty() || curEntry.rva != 0)) {
                out[curName] = curEntry;
            }
            curName.clear();
            curEntry = MonitorPattern{};
        };

        while (std::getline(iss, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.empty() || line[0] == '#') continue;
            if (line[0] == '[') {
                flush();
                continue;
            }
            if (line.rfind("name", 0) == 0) {
                curName = ExtractTomlString(line);
            } else if (line.rfind("sig", 0) == 0) {
                curEntry.sig = ExtractTomlString(line);
            } else if (line.rfind("rva", 0) == 0) {
                std::string rvaStr = ExtractTomlString(line);
                if (!rvaStr.empty()) {
                    try { curEntry.rva = std::stoull(rvaStr, nullptr, 16); } catch (...) { curEntry.rva = 0; }
                }
            }
        }
        flush();
        return out;
    }
};

} // namespace IceBreaker
