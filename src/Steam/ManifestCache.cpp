#include "ManifestCache.h"
#include "../Core/HookManager.h"
#include "../Core/Zip.h"
#include <windows.h>
#include <wininet.h>
#include <chrono>
#include <mutex>
#include <string>
#include <unordered_set>
#include <vector>

#pragma comment(lib, "wininet.lib")

namespace IceBreaker {

namespace {

constexpr uint32_t kMagicProtobuf = 0x71F617D0u;
constexpr uint32_t kMagicLegacy = 0x16349781u;
constexpr int kMaxAttempts = 2;

std::mutex g_inFlightMutex;
std::unordered_set<uint64_t> g_inFlight;

uint32_t ReadMagic(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

bool IsManifestMagic(uint32_t magic) {
    return magic == kMagicProtobuf || magic == kMagicLegacy;
}

std::wstring CachePath(uint32_t depotId, uint64_t manifestGid) {
    wchar_t exePath[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, exePath, MAX_PATH);
    std::wstring root(exePath);
    size_t slash = root.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return L"";
    root.resize(slash);
    return root + L"\\depotcache\\" + std::to_wstring(depotId) + L"_" + std::to_wstring(manifestGid) + L".manifest";
}

bool AlreadyCached(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    uint8_t head[4] = {};
    DWORD got = 0;
    bool ok = ReadFile(h, head, 4, &got, nullptr) && got == 4 && IsManifestMagic(ReadMagic(head));
    CloseHandle(h);
    return ok;
}

bool WriteAtomic(const std::wstring& path, const std::vector<uint8_t>& data) {
    std::wstring tmp = path + L".ibtmp";
    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    bool ok = WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &written, nullptr) &&
              written == data.size();
    CloseHandle(h);
    if (ok) ok = MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
    if (!ok) DeleteFileW(tmp.c_str());
    return ok;
}

bool Normalize(const std::string& body, std::vector<uint8_t>& out) {
    const uint8_t* raw = reinterpret_cast<const uint8_t*>(body.data());
    if (body.size() < 50) return false;
    std::vector<uint8_t> payload;
    if (raw[0] == 0x50 && raw[1] == 0x4B) {
        if (!Zip::ExtractFirstEntry(raw, body.size(), payload)) return false;
    } else {
        payload.assign(raw, raw + body.size());
    }
    if (payload.size() < 50 || !IsManifestMagic(ReadMagic(payload.data()))) return false;
    out.swap(payload);
    return true;
}

DWORD Download(const std::string& url, DWORD timeoutMs, std::string& body) {
    HINTERNET hInternet = InternetOpenA("IceBreaker/2.0", INTERNET_OPEN_TYPE_PRECONFIG, nullptr, nullptr, 0);
    if (!hInternet) return 0;
    InternetSetOptionA(hInternet, INTERNET_OPTION_CONNECT_TIMEOUT, &timeoutMs, sizeof(timeoutMs));
    InternetSetOptionA(hInternet, INTERNET_OPTION_SEND_TIMEOUT, &timeoutMs, sizeof(timeoutMs));
    InternetSetOptionA(hInternet, INTERNET_OPTION_RECEIVE_TIMEOUT, &timeoutMs, sizeof(timeoutMs));

    DWORD flags = INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE | INTERNET_FLAG_SECURE;
    HINTERNET hUrl = InternetOpenUrlA(hInternet, url.c_str(), nullptr, 0, flags, 0);
    if (!hUrl) {
        InternetCloseHandle(hInternet);
        return 0;
    }

    DWORD status = 0;
    DWORD statusLen = sizeof(status);
    HttpQueryInfoA(hUrl, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &status, &statusLen, nullptr);
    if (status == 200) {
        char buffer[16384];
        DWORD bytesRead = 0;
        while (InternetReadFile(hUrl, buffer, sizeof(buffer), &bytesRead) && bytesRead > 0) {
            if (body.size() + bytesRead > 64u * 1024u * 1024u) break;
            body.append(buffer, bytesRead);
        }
    }

    InternetCloseHandle(hUrl);
    InternetCloseHandle(hInternet);
    return status;
}

}

bool ManifestCache::EnsureCached(uint32_t appId, uint32_t depotId, uint64_t manifestGid, uint32_t timeoutMs) {
    if (!depotId || !manifestGid) return false;
    const std::wstring path = CachePath(depotId, manifestGid);
    if (path.empty()) return false;
    if (AlreadyCached(path)) return true;

    const uint64_t key = (static_cast<uint64_t>(depotId) << 32) ^ manifestGid;
    {
        std::lock_guard<std::mutex> lock(g_inFlightMutex);
        if (!g_inFlight.insert(key).second) return false;
    }

    const std::string url = "https://depotbox.lol/api/tools/v1/public/manifest/" + std::to_string(depotId) + "/" +
                            std::to_string(manifestGid) + "?app_id=" + std::to_string(appId ? appId : depotId);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);

    bool ok = false;
    for (int attempt = 1; attempt <= kMaxAttempts && !ok; ++attempt) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (left < 800) break;

        std::string body;
        const DWORD status = Download(url, static_cast<DWORD>(left), body);
        if (status == 200) {
            std::vector<uint8_t> manifest;
            if (Normalize(body, manifest) && WriteAtomic(path, manifest)) {
                ok = true;
                HookManager::Log("ManifestCache: pre-seeded depot " + std::to_string(depotId) + " manifest " +
                                 std::to_string(manifestGid) + " (" + std::to_string(manifest.size()) + " bytes)");
            } else {
                HookManager::Log("ManifestCache: bad manifest payload for depot " + std::to_string(depotId));
                break;
            }
        } else if (status == 400 || status == 404 || status == 429) {
            HookManager::Log("ManifestCache: depot " + std::to_string(depotId) + " manifest " +
                             std::to_string(manifestGid) + " not available (HTTP " + std::to_string(status) + ")");
            break;
        }
    }

    {
        std::lock_guard<std::mutex> lock(g_inFlightMutex);
        g_inFlight.erase(key);
    }
    return ok;
}

}
