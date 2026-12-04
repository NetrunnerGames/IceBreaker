#include "PatchEngine.h"
#include "Scanner.h"
#include "Patterns.h"
#include "OtaClient.h"
#include "HeuristicResolver.h"
#include "RvaCache.h"
#include "HookManager.h"
#include "../Steam/AppManager.h"
#include "../Steam/Interfaces.h"
#include "../Steam/ManifestCache.h"
#include <sstream>
#include <cstdint>
#include <vector>
#include <deque>
#include <unordered_set>
#include <algorithm>
#include <cstring>
#include <atomic>
#include <mutex>

namespace IceBreaker {

std::unordered_map<std::string, uintptr_t> PatchEngine::s_resolved;

uintptr_t PatchEngine::ResolvedAddress(const std::string& name) {
    auto it = s_resolved.find(name);
    return it != s_resolved.end() ? it->second : 0;
}

void PatchEngine::CacheResolved(const std::string& name, uintptr_t addr) {
    if (addr) s_resolved[name] = addr;
}

uintptr_t PatchEngine::ClientBase() {
    static uintptr_t base = reinterpret_cast<uintptr_t>(GetModuleHandleW(L"steamclient64.dll"));
    return base;
}

uintptr_t PatchEngine::UIBase() {
    return reinterpret_cast<uintptr_t>(GetModuleHandleW(L"steamui.dll"));
}

static std::string Hex(uintptr_t addr) {
    std::ostringstream out;
    out << "0x" << std::hex << addr;
    return out.str();
}

// ── Active Steam Account ID Resolution ────────────────────────────────
// Parses the active user's 32-bit AccountID from Steam's configuration files
// (e.g. loginusers.vdf / userdata directory) so that AppOwnership can explicitly
// assign ownership to the local user. When SteamId32 matches the current user,
// Steam's CEF UI suppresses the "From your Steam Family library" badge entirely.
uint32_t PatchEngine::GetActiveAccountID() {
    static uint32_t s_cachedAccountId = 0;
    if (s_cachedAccountId != 0) return s_cachedAccountId;

    // 1. Try reading SteamPath from Registry
    wchar_t steamPath[MAX_PATH] = { 0 };
    DWORD pathSize = sizeof(steamPath);
    if (RegGetValueW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", L"SteamPath",
                     RRF_RT_REG_SZ, nullptr, steamPath, &pathSize) == ERROR_SUCCESS) {
        std::wstring loginUsersPath = std::wstring(steamPath) + L"\\config\\loginusers.vdf";
        HANDLE hFile = CreateFileW(loginUsersPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile != INVALID_HANDLE_VALUE) {
            DWORD fileSize = GetFileSize(hFile, nullptr);
            if (fileSize > 0 && fileSize < 1024 * 1024) { // safety limit 1MB
                std::string content(fileSize, '\0');
                DWORD bytesRead = 0;
                if (ReadFile(hFile, &content[0], fileSize, &bytesRead, nullptr)) {
                    // Look for 7656119xxxxxxxxxx SteamID64 blocks
                    size_t pos = 0;
                    while ((pos = content.find("\"7656119", pos)) != std::string::npos) {
                        size_t endQuote = content.find('"', pos + 1);
                        if (endQuote != std::string::npos) {
                            std::string idStr = content.substr(pos + 1, endQuote - (pos + 1));
                            // Check if this block has "AutoLogin" "1" or "MostRecent" "1"
                            size_t blockEnd = content.find('}', endQuote);
                            std::string block = (blockEnd != std::string::npos)
                                ? content.substr(endQuote, blockEnd - endQuote)
                                : content.substr(endQuote, 500);

                            bool isRecent = (block.find("\"AutoLogin\"\t\t\"1\"") != std::string::npos ||
                                             block.find("\"AutoLogin\"\t\"1\"") != std::string::npos ||
                                             block.find("\"AutoLogin\" \"1\"") != std::string::npos ||
                                             block.find("\"MostRecent\"\t\t\"1\"") != std::string::npos ||
                                             block.find("\"MostRecent\"\t\"1\"") != std::string::npos ||
                                             block.find("\"MostRecent\" \"1\"") != std::string::npos);

                            if (isRecent || s_cachedAccountId == 0) {
                                try {
                                    uint64_t steamId64 = std::stoull(idStr);
                                    if (steamId64 > 76561197960265728ULL) {
                                        s_cachedAccountId = static_cast<uint32_t>(steamId64 - 76561197960265728ULL);
                                        if (isRecent) break;
                                    }
                                } catch (...) {}
                            }
                        }
                        pos = endQuote;
                    }
                }
            }
            CloseHandle(hFile);
        }
    }

    // 2. Fallback: inspect userdata folder
    if (s_cachedAccountId == 0 && wcslen(steamPath) > 0) {
        std::wstring userDataPath = std::wstring(steamPath) + L"\\userdata\\*";
        WIN32_FIND_DATAW fd;
        HANDLE hFind = FindFirstFileW(userDataPath.c_str(), &fd);
        if (hFind != INVALID_HANDLE_VALUE) {
            do {
                if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
                    fd.cFileName[0] != L'.') {
                    wchar_t* endPtr = nullptr;
                    unsigned long id = wcstoul(fd.cFileName, &endPtr, 10);
                    if (id > 0 && endPtr && *endPtr == L'\0') {
                        s_cachedAccountId = static_cast<uint32_t>(id);
                        break;
                    }
                }
            } while (FindNextFileW(hFind, &fd));
            FindClose(hFind);
        }
    }

    return s_cachedAccountId;
}

// ── Valve internal structures for Package 0 injection ─────────────────────────
template<typename T>
struct CUtlMemory {
    T* m_pMemory;
    uint32_t m_nAllocationCount;
    uint32_t m_nGrowSize;
};

template<typename T>
struct CUtlVector {
    CUtlMemory<T> m_Memory;
    uint32_t m_Size;

    void FastRemove(uint32_t elem) {
        if (elem < m_Size) {
            if (elem != m_Size - 1)
                m_Memory.m_pMemory[elem] = m_Memory.m_pMemory[m_Size - 1];
            --m_Size;
        }
    }

    bool FindAndFastRemove(const T& src) {
        for (uint32_t i = 0; i < m_Size; ++i) {
            if (m_Memory.m_pMemory[i] == src) {
                FastRemove(i);
                return true;
            }
        }
        return false;
    }
};

struct PackageInfo {
    uint32_t PackageId;
    int32_t ChangeNumber;
    uint64_t PICS_token;
    int32_t BillingType;
    int32_t LicenseType;
    int32_t Status; // 0 = Available
    uint8_t SHA_1_Hash[20];
    void* pPackageInfoNodeBegin;
    void* pExtendNodeBegin;
    CUtlVector<uint32_t> AppIdVec;
    CUtlVector<uint32_t> DepotIdVec;
};

enum EPackageStatus : uint32_t {
    PackageStatus_Available = 0,
    PackageStatus_Preorder = 1,
    PackageStatus_Unavailable = 2,
    PackageStatus_Invalid = 3,
};

// ── steamclient64: function pointers for package manipulation ──────────────────
typedef void* (*pfnCUtlMemoryGrow_t)(void* pVec, int grow_size);
typedef int64_t (*pfnMarkLicenseAsChanged_t)(void* pCUser, uint32_t packageId, bool bChanged);
typedef bool (*pfnProcessPendingLicenseUpdates_t)(void* pCUser);
typedef PackageInfo* (__fastcall *pfnGetPackageInfo_t)(void* pThis, uint32_t packageId, uint64_t accessToken);
typedef void (__fastcall *pfnRebuildLicenseMaps_t)(void* pCUser);
typedef bool (__fastcall *pfnBCheckDepotOwnership_t)(void* pCUser, uint32_t depotId, uint32_t appId);

static pfnCUtlMemoryGrow_t oCUtlMemoryGrow = nullptr;
static pfnMarkLicenseAsChanged_t oMarkLicenseAsChanged = nullptr;
static pfnProcessPendingLicenseUpdates_t oProcessPendingLicenseUpdates = nullptr;
static pfnGetPackageInfo_t oGetPackageInfo = nullptr;
static pfnRebuildLicenseMaps_t oRebuildLicenseMaps = nullptr;
static pfnBCheckDepotOwnership_t oBCheckDepotOwnership = nullptr;
static uint32_t g_offNeedMapRebuild = 0;

static bool Hook_BCheckDepotOwnership(void* pCUser, uint32_t depotId, uint32_t appId) {
    bool res = oBCheckDepotOwnership ? oBCheckDepotOwnership(pCUser, depotId, appId) : false;
    if (!res && (AppManager::Get().IsAppUnlocked(depotId) ||
                 (appId != 0 && AppManager::Get().IsAppUnlocked(appId)))) {
        static std::mutex s_logMtx;
        static std::unordered_set<uint32_t> s_loggedDepots;
        bool shouldLog = false;
        {
            std::lock_guard<std::mutex> lk(s_logMtx);
            shouldLog = s_loggedDepots.insert(depotId).second;
        }
        if (shouldLog) {
            HookManager::Log("BCheckDepotOwnership: granted depot " + std::to_string(depotId) +
                             " for app " + std::to_string(appId));
        }
        return true;
    }
    return res;
}

static bool ArmCUserMapRebuildRaw(void* pCUser) {
    if (!pCUser || g_offNeedMapRebuild == 0) return false;
    __try {
        *reinterpret_cast<uint8_t*>(reinterpret_cast<uintptr_t>(pCUser) + g_offNeedMapRebuild) = 1;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static bool IsCUserMapRebuildArmedRaw(void* pCUser) {
    if (!pCUser || g_offNeedMapRebuild == 0) return false;
    __try {
        return *reinterpret_cast<uint8_t*>(reinterpret_cast<uintptr_t>(pCUser) + g_offNeedMapRebuild) != 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static bool InvokeRebuildLicenseMapsRaw(void* pCUser) {
    if (!pCUser || !oRebuildLicenseMaps) return false;
    __try {
        oRebuildLicenseMaps(pCUser);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static void* g_pCPackageInfo = nullptr;
static void* g_pCUser = nullptr;
static PackageInfo* g_pInjectedPackageInfo = nullptr;
static bool g_licenseInitialized = false;
static std::atomic<bool> g_licenseChangeRequested{ false };
static std::mutex g_licenseMutex;
static std::atomic<int> g_maintenanceAttempts{ 0 };
static std::atomic<bool> g_licenseDone{ false };
static std::atomic<bool> g_licenseForceReset{ false };
static std::atomic<uint64_t> g_licenseStateVersion{ 1 };

// ── App Download State Sanitizer ──────────────────────────────────────────
// When an app download fails while IceBreaker was not hooked or missing a key,
// Steam writes UpdateResult 6 ("No connection" / Access Denied) and StateFlags 6
// into appmanifest_<appId>.acf, and creates a dead-locked downloading/<appId> folder.
// Even after fixing IceBreaker, Steam locks that app in an exponential backoff error state.
// This function resets the ACF error flags back to 4 (clean state) and cleans empty
// staging residue so Steam immediately requests fresh tokens and downloads normally.
static std::wstring GetSteamRootPath() {
    wchar_t exePath[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, exePath, MAX_PATH);
    std::wstring path(exePath);
    size_t lastSlash = path.find_last_of(L"\\/");
    if (lastSlash != std::wstring::npos) {
        return path.substr(0, lastSlash);
    }
    return L"";
}

void PatchEngine::SanitizeAppDownloadState(uint32_t appId) {
    if (appId == 0) return;
    std::wstring steamRoot = GetSteamRootPath();
    if (steamRoot.empty()) return;

    std::wstring manifestPath = steamRoot + L"\\steamapps\\appmanifest_" + std::to_wstring(appId) + L".acf";
    std::wstring downloadingDir = steamRoot + L"\\steamapps\\downloading\\" + std::to_wstring(appId);

    // 1. Check if appmanifest exists and has UpdateResult / StateFlags error
    HANDLE hFile = CreateFileW(manifestPath.c_str(), GENERIC_READ | GENERIC_WRITE,
                               FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile != INVALID_HANDLE_VALUE) {
        DWORD size = GetFileSize(hFile, nullptr);
        if (size > 0 && size < 64 * 1024) { // typical ACF is ~1-2 KB
            std::string content(size, '\0');
            DWORD bytesRead = 0;
            if (ReadFile(hFile, &content[0], size, &bytesRead, nullptr)) {
                bool modified = false;

                // Reset UpdateResult "6" (or non-zero error) to "0"
                size_t urPos = content.find("\"UpdateResult\"");
                if (urPos != std::string::npos) {
                    size_t quote1 = content.find('"', urPos + 14);
                    if (quote1 != std::string::npos) {
                        size_t quote2 = content.find('"', quote1 + 1);
                        if (quote2 != std::string::npos) {
                            std::string currentVal = content.substr(quote1 + 1, quote2 - quote1 - 1);
                            if (currentVal == "6" || currentVal == "1" || currentVal == "2") {
                                content.replace(quote1 + 1, quote2 - quote1 - 1, "0");
                                modified = true;
                            }
                        }
                    }
                }

                // If BytesDownloaded is 0 and StateFlags is 6 (error/update required), reset to 4 (Fully Installed)
                size_t bytesDownPos = content.find("\"BytesDownloaded\"\t\t\"0\"");
                if (bytesDownPos == std::string::npos) {
                    bytesDownPos = content.find("\"BytesDownloaded\" \"0\"");
                }
                if (bytesDownPos != std::string::npos) {
                    size_t sfPos = content.find("\"StateFlags\"");
                    if (sfPos != std::string::npos) {
                        size_t q1 = content.find('"', sfPos + 12);
                        if (q1 != std::string::npos) {
                            size_t q2 = content.find('"', q1 + 1);
                            if (q2 != std::string::npos) {
                                std::string sfVal = content.substr(q1 + 1, q2 - q1 - 1);
                                if (sfVal == "6" || sfVal == "1026" || sfVal == "1030") {
                                    content.replace(q1 + 1, q2 - q1 - 1, "4");
                                    modified = true;
                                }
                            }
                        }
                    }
                }

                if (modified) {
                    SetFilePointer(hFile, 0, nullptr, FILE_BEGIN);
                    DWORD bytesWritten = 0;
                    WriteFile(hFile, content.c_str(), static_cast<DWORD>(content.size()), &bytesWritten, nullptr);
                    SetEndOfFile(hFile);
                    HookManager::Log("SanitizeAppDownloadState: purged stale error StateFlags/UpdateResult in appmanifest_" +
                                     std::to_string(appId) + ".acf");
                }
            }
        }
        CloseHandle(hFile);
    }

    // 2. Clean empty downloading folder if 0 bytes
    WIN32_FIND_DATAW fd;
    std::wstring searchPattern = downloadingDir + L"\\*";
    HANDLE hFind = FindFirstFileW(searchPattern.c_str(), &fd);
    bool hasFiles = false;
    if (hFind != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") != 0 && wcscmp(fd.cFileName, L"..") != 0) {
                hasFiles = true;
                break;
            }
        } while (FindNextFileW(hFind, &fd));
        FindClose(hFind);
    }

    if (!hasFiles && GetFileAttributesW(downloadingDir.c_str()) != INVALID_FILE_ATTRIBUTES) {
        RemoveDirectoryW(downloadingDir.c_str());
    }
}

void PatchEngine::SanitizeAllUnlockedDownloadStates() {
    std::vector<uint32_t> apps;
    AppManager::Get().GetUnlockedApps(apps);
    for (uint32_t appId : apps) {
        SanitizeAppDownloadState(appId);
    }
}

// Defensive validation before touching Valve's package state: if the struct
// layout has drifted or the object looks wrong, refuse to write anything
// (a bad write here corrupts pointer tables and crashes the client later,
// historically as an execute-at-garbage AV during "Loading user data").
static bool ValidateUtlVector(const CUtlVector<uint32_t>& v) {
    if (v.m_Size > v.m_Memory.m_nAllocationCount) return false;
    if (v.m_Memory.m_nAllocationCount > 0x100000u) return false;
    if (v.m_Size > 0 && !v.m_Memory.m_pMemory) return false;
    for (uint32_t i = 0; i < v.m_Size && i < 64; ++i) {
        uint32_t id = v.m_Memory.m_pMemory[i];
        if (id == 0 || id == 0xFFFFFFFFu) return false;
    }
    return true;
}

static bool ValidatePackageInfo(const PackageInfo* pPkg) {
    if (!pPkg) return false;
    if (pPkg->Status > PackageStatus_Invalid) return false;
    if (!ValidateUtlVector(pPkg->AppIdVec)) return false;
    if (!ValidateUtlVector(pPkg->DepotIdVec)) return false;
    return true;
}

static uint32_t AppendIdsToVector(CUtlVector<uint32_t>& vec, const std::vector<uint32_t>& wanted,
                                  std::vector<uint32_t>* newlyAdded = nullptr) {
    uint32_t written = 0;
    for (uint32_t id : wanted) {
        bool exists = false;
        for (uint32_t i = 0; i < vec.m_Size; ++i)
            if (vec.m_Memory.m_pMemory[i] == id) { exists = true; break; }
        if (exists) continue;
        if (vec.m_Size >= vec.m_Memory.m_nAllocationCount) {
            HookManager::Log("LicenseInjection: vector at capacity (" +
                             std::to_string(vec.m_Size) + "/" +
                             std::to_string(vec.m_Memory.m_nAllocationCount) +
                             "), deferring remaining ids");
            break;
        }
        vec.m_Memory.m_pMemory[vec.m_Size++] = id;
        if (newlyAdded) newlyAdded->push_back(id);
        ++written;
    }
    return written;
}

constexpr uint32_t kInjectedPackageId = 0;
constexpr uint64_t kInjectedPkgAccessToken = 10660652434190618804ull;

// Raw SEH wrappers (no C++ objects in scope — C2712).
static bool MarkLicenseRaw(void* pCUser, uint32_t pkgId) {
    __try {
        oMarkLicenseAsChanged(pCUser, pkgId, true);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static bool ProcessPendingRaw(void* pCUser) {
    __try {
        oProcessPendingLicenseUpdates(pCUser);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static bool GrowVectorRaw(CUtlVector<uint32_t>* vec, int growBy) {
    __try {
        oCUtlMemoryGrow(vec, growBy);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// ── Dynamic synthetic package cache for Multi-Package architecture (Solution A)
struct VirtualPkgEntry {
    PackageInfo info{};
    std::vector<uint32_t> storage;
    bool active = false;
    uint64_t version = 0;
};
static std::mutex g_virtualPkgMutex;
static std::unordered_map<uint32_t, VirtualPkgEntry> g_virtualPackages;
static std::deque<std::vector<uint32_t>> g_retiredPkgStorage;
static std::unordered_set<uint32_t> g_injectedPkg0Apps;
static std::unordered_set<uint32_t> g_injectedPkg0Depots;

// ── single-owner license maintenance ─────────────────────────────────
// ALL package-state mutation happens here, always on the thread that invoked
// Hook_CheckAppOwnership (Steam's own license/ownership evaluation thread),
// after the original call has returned. Background threads (IPC RELOAD, file
// watcher, DataJackUI) only raise the request flag — never touch Valve state.
//
// STABILITY RULES learned from crash forensics:
//  * Serialized & Steam-thread-owned: only Hook_CheckAppOwnership mutates Valve's
//    package vector, and only when initialized or notified of a change.
//  * Capacity-only / controlled grow: we write into spare capacity that exists
//    at that moment (or validated Valve grow), and defer the rest.

// Raw SEH fence without C++ objects (C2712) around the whole maintenance flow.
static bool MaintenanceFence(void* pCPackageInfo, void* pCUser);

static void ConsumeLicenseMaintenance() {
    std::lock_guard<std::mutex> lock(g_licenseMutex);
    if (!g_pCPackageInfo || !oGetPackageInfo || !g_pCUser) return;
    static bool gaveUp = false;
    if (g_maintenanceAttempts.load() >= 8) {
        if (!gaveUp) {
            HookManager::Log("LicenseInjection: giving up after repeated maintenance failures");
            gaveUp = true;
            g_licenseInitialized = true;
            g_licenseChangeRequested.store(false);
        }
        return;
    }
    gaveUp = false;
    g_maintenanceAttempts.fetch_add(1);

    // ProcessPendingLicenseUpdates skips rebuilding CUser's app/depot->license RB-tree
    // when vecPendingLicenses is empty unless CUser's dirty-map byte is armed.
    ArmCUserMapRebuildRaw(g_pCUser);

    if (!MaintenanceFence(g_pCPackageInfo, g_pCUser)) {
        HookManager::Log("LicenseInjection: exception inside license maintenance; steady state entered to protect UI");
        g_licenseDone.store(true);
        g_licenseInitialized = true;
        g_licenseChangeRequested.store(false);
    } else if (g_licenseDone.load()) {
        if (IsCUserMapRebuildArmedRaw(g_pCUser) || !oProcessPendingLicenseUpdates) {
            if (InvokeRebuildLicenseMapsRaw(g_pCUser)) {
                HookManager::Log("RebuildLicenseMaps: invoked fallback map rebuild");
            }
        }
        g_maintenanceAttempts.store(0);
        g_licenseChangeRequested.store(false);
        g_licenseInitialized = true;
    } else {
        // partial success: keep requesting so we retry as capacity frees up
        g_licenseChangeRequested.store(true);
        g_licenseInitialized = true;
    }
}

static void SyncPackageVector(CUtlVector<uint32_t>& vec,
                              std::unordered_set<uint32_t>& trackedInjected,
                              const std::vector<uint32_t>& wanted,
                              const std::unordered_set<uint32_t>& wantedSet,
                              const char* label,
                              uint32_t& outRemoved,
                              uint32_t& outMissing,
                              uint32_t& outWritten) {
    for (auto it = trackedInjected.begin(); it != trackedInjected.end(); ) {
        if (wantedSet.find(*it) == wantedSet.end()) {
            if (vec.FindAndFastRemove(*it)) {
                ++outRemoved;
            }
            it = trackedInjected.erase(it);
        } else {
            ++it;
        }
    }

    const int64_t spareNow = static_cast<int64_t>(vec.m_Memory.m_nAllocationCount) - vec.m_Size;
    std::unordered_set<uint32_t> present;
    present.reserve(vec.m_Size);
    for (uint32_t i = 0; i < vec.m_Size; ++i) present.insert(vec.m_Memory.m_pMemory[i]);
    uint32_t missingTotal = 0;
    for (uint32_t id : wanted) {
        if (present.find(id) == present.end()) ++missingTotal;
    }

    std::vector<uint32_t> newlyAdded;
    uint32_t written = 0;
    if (missingTotal > 0) {
        written = AppendIdsToVector(vec, wanted, &newlyAdded);
        if (written < missingTotal && oCUtlMemoryGrow) {
            const int64_t needGrow = missingTotal - written - (spareNow > 0 ? spareNow : 0);
            if (needGrow > 0) {
                const uint32_t oldSize = vec.m_Size;
                const uint32_t oldAlloc = vec.m_Memory.m_nAllocationCount;
                if (GrowVectorRaw(&vec, static_cast<int>(needGrow))) {
                    const uint32_t newAlloc = vec.m_Memory.m_nAllocationCount;
                    const uint32_t newSize = vec.m_Size;
                    const bool allocOnly = (newAlloc >= oldSize + needGrow) && (newSize == oldSize);
                    const bool sizeGrew = (newSize == oldSize + needGrow) && (newAlloc >= newSize);
                    if (sizeGrew) {
                        vec.m_Size = oldSize;
                    }
                    if (allocOnly || sizeGrew) {
                        HookManager::Log(std::string("LicenseInjection (") + label + "): grew vector " +
                                         std::to_string(oldAlloc) + "->" + std::to_string(newAlloc));
                        written += AppendIdsToVector(vec, wanted, &newlyAdded);
                    } else {
                        HookManager::Log(std::string("LicenseInjection (") + label + "): grow postcondition unclear (" +
                                         std::to_string(oldAlloc) + "/" + std::to_string(newAlloc) +
                                         ", size " + std::to_string(oldSize) + "->" +
                                         std::to_string(newSize) + "); keeping capacity-only result");
                        if (newSize != oldSize && newAlloc >= oldSize) {
                            vec.m_Size = oldSize;
                        }
                    }
                } else {
                    HookManager::Log(std::string("LicenseInjection (") + label + "): caught exception growing vector");
                }
            }
        }
    }

    for (uint32_t id : newlyAdded) {
        trackedInjected.insert(id);
    }
    outMissing += missingTotal;
    outWritten += written;
}

static bool MaintenanceBody(void* pCPackageInfo) {
    PackageInfo* pPkg = oGetPackageInfo(pCPackageInfo, kInjectedPackageId, kInjectedPkgAccessToken);
    if (!pPkg) {
        static bool warnedOnce = false;
        if (!warnedOnce) {
            HookManager::Log("LicenseInjection: GetPackageInfo returned null for package 0");
            warnedOnce = true;
        }
        return true;
    }
    if (!g_pInjectedPackageInfo) g_pInjectedPackageInfo = pPkg;

    if (!ValidatePackageInfo(pPkg)) {
        HookManager::Log("LicenseInjection: package object failed sanity validation; injection disabled for this session");
        g_licenseDone.store(true);
        return true;
    }

    static bool injectedOnce = false;
    if (g_licenseForceReset.exchange(false)) {
        injectedOnce = false;
        g_licenseDone.store(false);
    }
    if (injectedOnce) {
        g_licenseDone.store(true);
        return true;
    }

    std::vector<uint32_t> appIds;
    AppManager::Get().GetUnlockedApps(appIds);
    std::unordered_set<uint32_t> wantedSet(appIds.begin(), appIds.end());

    uint32_t removed = 0;
    uint32_t missingTotal = 0;
    uint32_t written = 0;

    SyncPackageVector(pPkg->AppIdVec, g_injectedPkg0Apps, appIds, wantedSet, "AppIdVec", removed, missingTotal, written);
    SyncPackageVector(pPkg->DepotIdVec, g_injectedPkg0Depots, appIds, wantedSet, "DepotIdVec", removed, missingTotal, written);

    if (missingTotal == 0 && removed == 0) {
        static bool announced = false;
        if (!announced && oMarkLicenseAsChanged && g_pCUser && MarkLicenseRaw(g_pCUser, kInjectedPackageId)) {
            announced = true;
            if (oProcessPendingLicenseUpdates) ProcessPendingRaw(g_pCUser);
        }
        injectedOnce = true;
        g_licenseDone.store(true);
        return true;
    }

    if (removed > 0) {
        HookManager::Log("LicenseInjection: removed " + std::to_string(removed) +
                         " locked/deleted ids from package " + std::to_string(kInjectedPackageId));
    }
    if (written < missingTotal) {
        HookManager::Log("LicenseInjection: deferred " + std::to_string(missingTotal - written) +
                         " ids (capacity only)");
    } else if (written > 0) {
        HookManager::Log("LicenseInjection: appended all " + std::to_string(written) +
                         " requested ids to package " + std::to_string(kInjectedPackageId));
    }
    injectedOnce = (written >= missingTotal);
    g_licenseDone.store(injectedOnce);

    if (written > 0 || removed > 0) {
        if (oMarkLicenseAsChanged && g_pCUser && MarkLicenseRaw(g_pCUser, kInjectedPackageId)) {
            HookManager::Log("MarkLicenseAsChanged: updated package " +
                             std::to_string(kInjectedPackageId));
        }
        if (oProcessPendingLicenseUpdates && g_pCUser) {
            if (ProcessPendingRaw(g_pCUser)) {
                HookManager::Log("ProcessPendingLicenseUpdates: invoked");
            } else {
                HookManager::Log("ProcessPendingLicenseUpdates: exception swallowed");
            }
        }
    }
    return true;
}

static bool MaintenanceFence(void* pCPackageInfo, void* /*pCUser*/) {
    __try {
        return MaintenanceBody(pCPackageInfo);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

void PatchEngine::NotifyLicenseChanged(bool forceRescan) {
    // Safe from any thread: only raises requests/versions; actual Valve state
    // mutation runs on Steam's own thread inside Hook_CheckAppOwnership / Hook_GetPackageInfo.
    if (forceRescan) {
        g_maintenanceAttempts.store(0);
    }
    g_licenseStateVersion.fetch_add(1, std::memory_order_acq_rel);
    g_licenseForceReset.store(true);
    g_licenseDone.store(false);
    g_licenseChangeRequested.store(true);
    if (g_licenseInitialized && g_pCUser && g_pCPackageInfo) {
        ConsumeLicenseMaintenance();
    }
}

// ── steamclient64: CheckAppOwnership hook ─────────────────────────────
// Full AppOwnership layout matching steamclient64.dll.
// Setting bBorrowed and bFamilyShared to false prevents Steam from flagging
// unlocked games with "From your Steam Family library".
struct AppOwnership {
    uint32_t PackageId;
    uint32_t ReleaseState;
    uint32_t SteamId32;
    uint32_t MasterSubscriptionAppID;
    uint32_t TrialSeconds;
    uint32_t ExistInPackageNums;
    char PurchaseCountryCode[4];
    uint32_t TimeStamp;
    uint32_t TimeExpire;
    bool bOwnsLicense;
    bool bLicenseExpired;
    bool bIsPermanent;
    bool bLowViolence;
    bool bFreeLicense;
    bool bRegionRestricted;
    bool bFromFreeWeekend;
    bool bLicenseLocked;
    bool bLicensePending;
    bool bRetailLicense;
    bool bAutoGrant;
    bool bLicensePermanent;
    bool bGuestPass;
    bool bBorrowed;
    bool bAnySiteLicense;
    bool bAllSiteLicenses;
    bool bAllActivationRequired;
    bool bFamilyShared;
};

typedef bool (*pfnCheckAppOwnership)(void* pThis, uint32_t appId, AppOwnership* pOwnership);
static pfnCheckAppOwnership oCheckAppOwnership = nullptr;

static bool Hook_CheckAppOwnership(void* pThis, uint32_t appId, AppOwnership* pOwn) {
    if (!g_pCUser) {
        g_pCUser = pThis;
        HookManager::Log("CheckAppOwnership: captured CUser");
    }

    bool result = oCheckAppOwnership ? oCheckAppOwnership(pThis, appId, pOwn) : false;

    // Single-owner rule: package mutation only happens here (Steam's thread,
    // after the original call has fully returned) when a change was requested.
    if (g_licenseChangeRequested.load(std::memory_order_acquire) || !g_licenseInitialized) {
        ConsumeLicenseMaintenance();
    }

    // Genuinely owned via real licenses (present in more than one actual package): leave Steam's
    // answer alone but keep the app marked Released so the library still lists it (OST parity).
    if (result && pOwn && pOwn->ExistInPackageNums > 1) {
        AppManager::Get().MarkOwned(appId);
        if (pOwn) pOwn->ReleaseState = 4; // AppReleaseState_Released
        return result;
    }

    if (AppManager::Get().IsAppUnlocked(appId) && !AppManager::Get().IsMarkedOwned(appId)) {
        if (pOwn) {
            pOwn->PackageId = kInjectedPackageId;
            if (pOwn->ExistInPackageNums == 0) pOwn->ExistInPackageNums = 1;
            pOwn->bOwnsLicense = true;
            pOwn->bLicenseExpired = false;
            pOwn->bRegionRestricted = false;
            pOwn->bFromFreeWeekend = false;
            pOwn->ReleaseState = 4; // AppReleaseState_Released
            pOwn->SteamId32 = PatchEngine::GetActiveAccountID();
            pOwn->bIsPermanent = true;
            pOwn->bLicensePermanent = true;
            pOwn->bFreeLicense = false;
            pOwn->bBorrowed = false;
            pOwn->bFamilyShared = false;
            pOwn->bGuestPass = false;
            pOwn->bLicenseLocked = false;
            pOwn->bLicensePending = false;
        }
        return true;
    }
    return result;
}

// ── steamclient64: GetPackageInfo hook for capturing CPackageInfo ─────
static PackageInfo* Hook_GetPackageInfo(void* pThis, uint32_t packageId, uint64_t accessToken) {
    if (!g_pCPackageInfo) {
        g_pCPackageInfo = pThis;
        HookManager::Log("GetPackageInfo: captured CPackageInfo");
    }

    if (packageId == kInjectedPackageId) {
        return oGetPackageInfo ? oGetPackageInfo(pThis, packageId, accessToken) : nullptr;
    }

    const uint64_t curVer = g_licenseStateVersion.load(std::memory_order_acquire);

    // Fast path: check if this packageId is already up-to-date for the current state version
    {
        std::lock_guard<std::mutex> lock(g_virtualPkgMutex);
        auto it = g_virtualPackages.find(packageId);
        if (it != g_virtualPackages.end() && it->second.version == curVer) {
            if (it->second.active) {
                return &it->second.info;
            }
            return oGetPackageInfo ? oGetPackageInfo(pThis, packageId, accessToken) : nullptr;
        }
    }

    PackageInfo* result = oGetPackageInfo ? oGetPackageInfo(pThis, packageId, accessToken) : nullptr;
    if (result) {
        std::lock_guard<std::mutex> lock(g_virtualPkgMutex);
        auto vit = g_virtualPackages.find(packageId);
        if (vit != g_virtualPackages.end()) {
            vit->second.active = false;
            vit->second.version = curVer;
        }
        return result;
    }

    // If Steam has no record of this packageId, check if it belongs to our unlocked games
    std::unordered_map<uint32_t, std::vector<uint32_t>> packages;
    AppManager::Get().GetPackages(packages);
    auto pkgIt = packages.find(packageId);

    std::lock_guard<std::mutex> lock(g_virtualPkgMutex);
    if (pkgIt != packages.end() && !pkgIt->second.empty()) {
        auto& entry = g_virtualPackages[packageId];
        entry.version = curVer;
        std::vector<uint32_t> sortedApps = pkgIt->second;
        std::sort(sortedApps.begin(), sortedApps.end());

        if (entry.storage != sortedApps) {
            if (!entry.storage.empty()) {
                // Keep previously returned vector buffers alive so cached PackageInfo pointers never dangle
                g_retiredPkgStorage.push_back(std::move(entry.storage));
            }
            entry.storage = std::move(sortedApps);
            entry.info.PackageId = packageId;
            entry.info.ChangeNumber = 1;
            entry.info.BillingType = 12; // FreeOnDemand / BillPrepurchase
            entry.info.LicenseType = 1;  // SinglePurchase
            entry.info.Status = 0;       // Available
            memset(entry.info.SHA_1_Hash, 0, sizeof(entry.info.SHA_1_Hash));
            entry.info.pPackageInfoNodeBegin = nullptr;
            entry.info.pExtendNodeBegin = nullptr;
            entry.info.AppIdVec.m_Memory.m_pMemory = entry.storage.data();
            entry.info.AppIdVec.m_Memory.m_nAllocationCount = static_cast<uint32_t>(entry.storage.size());
            entry.info.AppIdVec.m_Size = static_cast<uint32_t>(entry.storage.size());
            HookManager::Log("GetPackageInfo: synthesized virtual package " + std::to_string(packageId) +
                             " with " + std::to_string(entry.storage.size()) + " appids");
        }
        entry.active = true;
        return &entry.info;
    }

    auto vit = g_virtualPackages.find(packageId);
    if (vit != g_virtualPackages.end()) {
        vit->second.active = false;
        vit->second.version = curVer;
    }
    return nullptr;
}

typedef int64_t (*pfnYldLoadDepotManifest_t)(void* a1, void* a2, int appId, uint32_t depotId,
                                             uint64_t manifestGid, const char* branch);
static pfnYldLoadDepotManifest_t oYldLoadDepotManifest = nullptr;

static int64_t Hook_YldLoadDepotManifest(void* a1, void* a2, int appId, uint32_t depotId,
                                         uint64_t manifestGid, const char* branch) {
    if (depotId && manifestGid && AppManager::Get().IsAppUnlocked(depotId) &&
        !AppManager::Get().IsMarkedOwned(depotId)) {
        ManifestCache::EnsureCached(static_cast<uint32_t>(appId), depotId, manifestGid, 5000);
    }
    return oYldLoadDepotManifest(a1, a2, appId, depotId, manifestGid, branch);
}

// ── steamclient64: ConfigStoreGetBinary hook for depot decryption keys ─
typedef int32_t (*pfnConfigStoreGetBinary_t)(void* pObject, int32_t eConfigStore, const char* KeyName, char* Key, uint32_t KeySize);
static pfnConfigStoreGetBinary_t oConfigStoreGetBinary = nullptr;

static int32_t Hook_ConfigStoreGetBinary(void* pObject, int32_t eConfigStore, const char* KeyName, char* Key, uint32_t KeySize) {
    if (KeyName) {
        std::string name(KeyName);
        // Normalize slashes
        for (char& c : name) {
            if (c == '/') c = '\\';
        }

        // Expected shape: "...\\<DepotId>\\DecryptionKey" or "<DepotId>\\DecryptionKey"
        size_t last = name.find("\\DecryptionKey");
        if (last == std::string::npos) {
            last = name.find("\\decryptionkey");
        }

        if (last != std::string::npos) {
            size_t start = name.find_last_of('\\', last - 1);
            size_t idStart = (start != std::string::npos) ? (start + 1) : 0;
            std::string idStr = name.substr(idStart, last - idStart);
            try {
                uint32_t depotId = std::stoul(idStr);
                std::vector<uint8_t> keyBytes;
                if (AppManager::Get().GetDepotKey(depotId, keyBytes)) {
                    if (KeySize >= keyBytes.size()) {
                        memcpy(Key, keyBytes.data(), keyBytes.size());
                        HookManager::Log("ConfigStoreGetBinary: served decryption key for depot " + std::to_string(depotId));
                        return static_cast<int32_t>(keyBytes.size());
                    }
                }
            } catch (...) {}
        }
    }

    return oConfigStoreGetBinary ? oConfigStoreGetBinary(pObject, eConfigStore, KeyName, Key, KeySize) : 0;
}

// ── steamclient64: CAppInfoCache::GetOrAddAppData skip-flag hook ──────
// Injected package ids (depot ids especially) can have only placeholder appinfo. That keeps
// CClientAppManager::ProcessPendingLicenseUpdates waiting on appinfo that will never arrive,
// which leaves the injected license half-applied and games fail to launch (Steam "Error 56").
// Marking such entries skip_flag makes Steam treat them like PICS unknown_appids instead
// (same fix OpenSteamTool applies in Hooks_Misc::GetOrAddAppData).
struct CAppData {
    void** vfptr;
    uint32_t nAppID;
    uint32_t ChangeNumber;
    uint32_t LastChangeTimeStamp;
    bool bSkipFlag;
    bool bDeniedToken;
    bool bMissingToken;
    uint64_t accessToken;
    uint8_t sha1Hash[20];

    bool HasEmptyAppInfoSha() const {
        static const uint8_t kEmptySha1[20] = {};
        return memcmp(sha1Hash, kEmptySha1, sizeof(sha1Hash)) == 0;
    }
};

typedef void* (*pfnGetOrAddAppData_t)(void* pCache, uint32_t appId, bool bCreate);
static pfnGetOrAddAppData_t oGetOrAddAppData = nullptr;

static void* Hook_GetOrAddAppData(void* pCache, uint32_t appId, bool bCreate) {
    void* result = oGetOrAddAppData ? oGetOrAddAppData(pCache, appId, bCreate) : nullptr;

    CAppData* app = static_cast<CAppData*>(result);
    if (app && !bCreate && AppManager::Get().IsAppUnlocked(appId) &&
        app->HasEmptyAppInfoSha() && !app->bSkipFlag) {
        app->bSkipFlag = true;
        HookManager::Log("GetOrAddAppData: flagged appId " + std::to_string(appId) +
                         " as skip (unresolved appinfo, unblocking license updates)");
    }
    return result;
}

// ── steamclient64: CConnectionTransport::BBuildAndAsyncSendFrame hook ─
// Outgoing CMsgClientPICSProductInfoRequest (eMsg 8903) patcher: injects the PICS access tokens
// configured via addtoken(id, "token") lua lines, so Steam resolves appinfo for token-protected
// injected apps. Packets without tokens are passed through untouched (zero overhead hot path).
struct MsgHdr {
    uint32_t eMsg;
    uint32_t headerLength;
};

constexpr uint32_t kMsgHdrProtoFlag = 0x80000000;
constexpr uint32_t kEMsgClientPICSProductInfoRequest = 8903;

static bool UnpackSendPacket(const uint8_t* data, uint32_t size,
                             uint32_t& eMsg, const uint8_t*& pHdr, uint32_t& cbHdr,
                             const uint8_t*& pBody, uint32_t& cbBody) {
    if (!data || size < sizeof(MsgHdr)) return false;
    const MsgHdr* hdr = reinterpret_cast<const MsgHdr*>(data);
    if (!(hdr->eMsg & kMsgHdrProtoFlag)) return false;
    eMsg = hdr->eMsg & ~kMsgHdrProtoFlag;
    cbHdr = hdr->headerLength;
    uint32_t off = sizeof(MsgHdr) + cbHdr;
    if (off > size) return false;
    pHdr = data + sizeof(MsgHdr);
    pBody = data + off;
    cbBody = size - off;
    return true;
}

static uint64_t ReadVarint(const uint8_t*& p, const uint8_t* end, bool& ok) {
    uint64_t value = 0;
    int shift = 0;
    ok = false;
    while (p < end && shift < 64) {
        uint8_t b = *p++;
        value |= static_cast<uint64_t>(b & 0x7F) << shift;
        if (!(b & 0x80)) { ok = true; break; }
        shift += 7;
    }
    return value;
}

static void WriteVarint(std::vector<uint8_t>& out, uint64_t value) {
    while (true) {
        uint8_t b = static_cast<uint8_t>(value & 0x7F);
        value >>= 7;
        if (value) out.push_back(b | 0x80);
        else { out.push_back(b); break; }
    }
}

// One parsed protobuf field kept as raw bytes so untouched fields round-trip byte-identical.
struct ProtoField {
    uint32_t fieldNumber;
    uint8_t wireType;
    std::vector<uint8_t> raw; // tag + payload
};

static bool ParseProtoFields(const uint8_t* p, const uint8_t* end, std::vector<ProtoField>& out) {
    while (p < end) {
        bool ok = false;
        uint64_t key = ReadVarint(p, end, ok);
        if (!ok) return false;
        ProtoField f;
        f.wireType = static_cast<uint8_t>(key & 7);
        f.fieldNumber = static_cast<uint32_t>(key >> 3);
        f.raw.push_back(static_cast<uint8_t>(key & 0xFF));
        // Re-encode the full tag varint (multi-byte tags are rare; handle via WriteVarint).
        f.raw.clear();
        WriteVarint(f.raw, key);
        switch (f.wireType) {
            case 0: { // varint
                uint64_t v = ReadVarint(p, end, ok);
                if (!ok) return false;
                WriteVarint(f.raw, v);
                break;
            }
            case 1: { // fixed64
                if (end - p < 8) return false;
                f.raw.insert(f.raw.end(), p, p + 8); p += 8;
                break;
            }
            case 2: { // length-delimited
                uint64_t len = ReadVarint(p, end, ok);
                if (!ok || end - p < len) return false;
                WriteVarint(f.raw, len);
                f.raw.insert(f.raw.end(), p, p + len); p += len;
                break;
            }
            case 5: { // fixed32
                if (end - p < 4) return false;
                f.raw.insert(f.raw.end(), p, p + 4); p += 4;
                break;
            }
            default: return false; // groups (3,4) are deprecated and never used here
        }
        out.push_back(std::move(f));
    }
    return true;
}

// Rebuild one apps submessage with the access token forced to the configured value. Returns false
// when the submessage is malformed or needs no change.
static bool PatchAppSubmessage(const std::vector<ProtoField>& fields, std::vector<ProtoField>& out) {
    uint64_t appId = 0, currentToken = 0;
    bool hasAppId = false, hasToken = false;
    for (const auto& f : fields) {
        if (f.fieldNumber == 1 && f.wireType == 0) {
            // decode varint from raw payload
            const uint8_t* q = f.raw.data() + 1;
            const uint8_t* qEnd = f.raw.data() + f.raw.size();
            bool ok = false;
            appId = ReadVarint(q, qEnd, ok);
            hasAppId = ok;
        } else if (f.fieldNumber == 2 && f.wireType == 0) {
            const uint8_t* q = f.raw.data() + 1;
            const uint8_t* qEnd = f.raw.data() + f.raw.size();
            bool ok = false;
            currentToken = ReadVarint(q, qEnd, ok);
            hasToken = ok;
        }
    }
    if (!hasAppId) return false;

    uint64_t wanted = 0;
    if (!AppManager::Get().GetAccessToken(static_cast<uint32_t>(appId), wanted)) return false;
    if (hasToken && currentToken == wanted) return false;

    out.clear();
    bool tokenWritten = false;
    for (const auto& f : fields) {
        if (f.fieldNumber == 2 && f.wireType == 0) {
            if (!tokenWritten) {
                ProtoField tok;
                tok.fieldNumber = 2; tok.wireType = 0;
                WriteVarint(tok.raw, (2ULL << 3) | 0);
                WriteVarint(tok.raw, wanted);
                out.push_back(std::move(tok));
                tokenWritten = true;
            }
            continue; // drop the original token field
        }
        out.push_back(f);
    }
    if (!tokenWritten) {
        ProtoField tok;
        tok.fieldNumber = 2; tok.wireType = 0;
        WriteVarint(tok.raw, (2ULL << 3) | 0);
        WriteVarint(tok.raw, wanted);
        out.push_back(std::move(tok));
    }
    return true;
}

static bool (*oBBuildAndAsyncSendFrame)(void*, uint32_t, uint8_t*, uint32_t) = nullptr;
static uint8_t g_sendPatchBuffer[256 * 1024];

static bool Hook_BBuildAndAsyncSendFrame(void* pObject, uint32_t opCode, uint8_t* pubData, uint32_t cubData) {
    uint32_t eMsg = 0;
    const uint8_t* pHdr = nullptr;
    uint32_t cbHdr = 0;
    const uint8_t* pBody = nullptr;
    uint32_t cbBody = 0;

    if (pubData && cubData >= sizeof(MsgHdr) &&
        UnpackSendPacket(pubData, cubData, eMsg, pHdr, cbHdr, pBody, cbBody) &&
        eMsg == kEMsgClientPICSProductInfoRequest &&
        AppManager::Get().HasAnyAccessToken()) {
        std::vector<ProtoField> top;
        if (ParseProtoFields(pBody, pBody + cbBody, top)) {
            bool changed = false;
            std::vector<std::vector<uint8_t>> rebuilt(top.size());
            for (size_t i = 0; i < top.size(); ++i) {
                if (top[i].fieldNumber == 1 && top[i].wireType == 2) {
                    // strip tag+len (already re-encoded in raw) → payload
                    const uint8_t* q = top[i].raw.data() + 1;
                    const uint8_t* qEnd = top[i].raw.data() + top[i].raw.size();
                    bool ok = false;
                    uint64_t len = ReadVarint(q, qEnd, ok);
                    if (ok) {
                        std::vector<ProtoField> inner;
                        if (ParseProtoFields(q, q + len, inner)) {
                            std::vector<ProtoField> patched;
                            if (PatchAppSubmessage(inner, patched)) {
                                // re-encode submessage payload
                                std::vector<uint8_t> payload;
                                for (const auto& f : patched) payload.insert(payload.end(), f.raw.begin(), f.raw.end());
                                std::vector<uint8_t> nraw;
                                WriteVarint(nraw, (1ULL << 3) | 2);
                                WriteVarint(nraw, payload.size());
                                nraw.insert(nraw.end(), payload.begin(), payload.end());
                                rebuilt[i] = std::move(nraw);
                                changed = true;
                                continue;
                            }
                        }
                    }
                }
            }

            if (changed) {
                std::vector<uint8_t> body;
                for (size_t i = 0; i < top.size(); ++i) {
                    const std::vector<uint8_t>& raw = rebuilt[i].empty() ? top[i].raw : rebuilt[i];
                    body.insert(body.end(), raw.begin(), raw.end());
                }

                uint32_t newSize = sizeof(MsgHdr) + cbHdr + static_cast<uint32_t>(body.size());
                if (newSize <= sizeof(g_sendPatchBuffer)) {
                    uint8_t* out = g_sendPatchBuffer;
                    memcpy(out, pubData, sizeof(MsgHdr) + cbHdr);
                    memcpy(out + sizeof(MsgHdr) + cbHdr, body.data(), body.size());
                    HookManager::Log("PICS: injected access tokens into CMsgClientPICSProductInfoRequest (" +
                                     std::to_string(cbBody) + " -> " + std::to_string(body.size()) + " bytes)");
                    return oBBuildAndAsyncSendFrame
                        ? oBBuildAndAsyncSendFrame(pObject, opCode, out, newSize)
                        : false;
                }
            }
        }
    }

    return oBBuildAndAsyncSendFrame
        ? oBBuildAndAsyncSendFrame(pObject, opCode, pubData, cubData)
        : false;
}

// ── steamui.dll: library visibility hook ──────────────────────────────
typedef bool (*pfnShouldShowAppInLibrary)(void* pThis, uint32_t appId);
static pfnShouldShowAppInLibrary oShouldShowAppInLibrary = nullptr;

typedef BOOL(WINAPI* pfnDeleteFileW)(LPCWSTR lpFileName);
static pfnDeleteFileW oDeleteFileW = nullptr;

static std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), &out[0], needed, nullptr, nullptr);
    return out;
}

static bool EndsWithManifestCI(const wchar_t* s, size_t len) {
    static constexpr wchar_t kExt[] = L".manifest";
    constexpr size_t kExtLen = 9;
    if (len <= kExtLen) return false;
    const wchar_t* tail = s + (len - kExtLen);
    for (size_t i = 0; i < kExtLen; ++i) {
        wchar_t c = tail[i];
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c + (L'a' - L'A'));
        if (c != kExt[i]) return false;
    }
    return true;
}

static BOOL WINAPI Hook_DeleteFileW(LPCWSTR lpFileName) {
    if (lpFileName) {
        size_t len = wcslen(lpFileName);
        if (EndsWithManifestCI(lpFileName, len)) {
            std::wstring lower(lpFileName, len);
            for (auto& ch : lower) {
                if (ch == L'/') ch = L'\\';
                else ch = static_cast<wchar_t>(towlower(ch));
            }

            // Protect .manifest files inside Steam's depotcache belonging to unlocked Lua depots
            if (lower.find(L"\\depotcache\\") != std::wstring::npos ||
                lower.rfind(L"depotcache\\", 0) == 0) {
                size_t slash = lower.find_last_of(L'\\');
                std::wstring fname = (slash != std::wstring::npos) ? lower.substr(slash + 1) : lower;
                size_t underscore = fname.find(L'_');
                if (underscore != std::wstring::npos && underscore > 0 && underscore <= 10) {
                    uint64_t val = 0;
                    bool digitsOnly = true;
                    for (size_t i = 0; i < underscore; ++i) {
                        wchar_t d = fname[i];
                        if (d < L'0' || d > L'9') {
                            digitsOnly = false;
                            break;
                        }
                        val = val * 10 + static_cast<uint64_t>(d - L'0');
                    }
                    if (digitsOnly && val > 0 && val <= 0xFFFFFFFFULL) {
                        uint32_t depotId = static_cast<uint32_t>(val);
                        if (AppManager::Get().IsAppUnlocked(depotId)) {
                            HookManager::Log("DepotCacheProtect: blocked DeleteFileW on unlocked manifest " +
                                             WideToUtf8(fname));
                            SetLastError(ERROR_SUCCESS);
                            return TRUE;
                        }
                    }
                }
            }
        }
    }
    return oDeleteFileW ? oDeleteFileW(lpFileName) : FALSE;
}

static bool Hook_ShouldShowAppInLibrary(void* pThis, uint32_t appId) {
    if (AppManager::Get().IsAppUnlocked(appId)) {
        return true;
    }
    // Delegate all non-Lua apps to Steam's native ownership check so owned games are never hidden.
    return oShouldShowAppInLibrary ? oShouldShowAppInLibrary(pThis, appId) : false;
}

// Names whose address gets DETOURed. For these the match must be unique across
// the executable sections — a generic-prologue multi-match silently hooks an
// unrelated function (the corruption class behind past "Loading user data"
// crashes). Resolver-only names (function pointers we merely call) may keep
// first-match semantics.
static bool IsHookedName(const char* name) {
    static const char* kHooked[] = {
        "ShouldShowAppInLibrary", "CheckAppOwnership", "GetPackageInfo",
        "ConfigStoreGetBinary",   "GetOrAddAppData",   "BBuildAndAsyncSendFrame",
        "YldLoadDepotManifest",
    };
    for (const char* n : kHooked)
        if (strcmp(n, name) == 0) return true;
    return false;
}

static size_t PatternLength(const std::string& sig) {
    size_t count = 0;
    bool inToken = false;
    for (char c : sig) {
        if (c == ' ') {
            inToken = false;
        } else if (!inToken) {
            inToken = true;
            ++count;
        }
    }
    return count;
}

static bool CachedAddressStillMatches(HMODULE hMod, uintptr_t addr, const PatternDefinition& pat) {
    if (pat.patterns.empty()) return true;
    for (const auto& sig : pat.patterns) {
        const size_t len = PatternLength(sig);
        if (len && Scanner::IsInModule(hMod, addr + len - 1) && Scanner::Scan(addr, len, sig) == addr) {
            return true;
        }
    }
    return false;
}

// ── resolution bookkeeping ────────────────────────────────────────────
static void Resolve(const PatternDefinition& pat, uintptr_t base, const char* tag,
                    const std::unordered_map<std::string, std::vector<std::string>>& otaPatterns,
                    const std::unordered_map<std::string, MonitorPattern>& monitorPatterns) {
    if (PatchEngine::ResolvedAddress(pat.name)) return;

    HMODULE hMod = reinterpret_cast<HMODULE>(base);

    // 0. Fast-path: Check PE Timestamp & Size local RVA Cache (0 ms, no network, bounds-checked)
    const uintptr_t cachedAddr = RvaCache::GetCachedLocalAddress(hMod, pat.name);
    if (cachedAddr && CachedAddressStillMatches(hMod, cachedAddr, pat)) {
        PatchEngine::CacheResolved(pat.name, cachedAddr);
        HookManager::Log(std::string(tag) + ": found " + pat.name + " via RVA Cache at " + Hex(cachedAddr));
        return;
    }

    // 0.5. DepotBox-Steam-Monitor (exact SHA-256 build TOML: sig + rva)
    auto monIt = monitorPatterns.find(pat.name);
    if (monIt != monitorPatterns.end()) {
        const auto& mp = monIt->second;
        if (!mp.sig.empty()) {
            uintptr_t addr = Scanner::ScanModule(hMod, mp.sig);
            if (addr && (!IsHookedName(pat.name) || Scanner::CountMatches(hMod, mp.sig) == 1)) {
                PatchEngine::CacheResolved(pat.name, addr);
                RvaCache::SaveAddress(hMod, pat.name, addr);
                HookManager::Log(std::string(tag) + ": found " + pat.name + " via Monitor at " + Hex(addr));
                return;
            }
        }
        if (mp.rva != 0 && RvaCache::IsValidCodeRva(hMod, static_cast<size_t>(mp.rva))) {
            uintptr_t addr = base + static_cast<uintptr_t>(mp.rva);
            PatchEngine::CacheResolved(pat.name, addr);
            RvaCache::SaveAddress(hMod, pat.name, addr);
            HookManager::Log(std::string(tag) + ": found " + pat.name + " via Monitor RVA at " + Hex(addr));
            return;
        }
    }

    // 1. Try local patterns first (offline, deterministic, uniqueness-checked)
    for (const auto& sig : pat.patterns) {
        uintptr_t addr = Scanner::ScanModule(hMod, sig);
        if (addr) {
            if (IsHookedName(pat.name)) {
                size_t hits = Scanner::CountMatches(hMod, sig);
                if (hits != 1) {
                    HookManager::Log(std::string(tag) + ": " + pat.name +
                                     " matched " + std::to_string(hits) +
                                     " locations — ambiguous, hook skipped (non-fatal)");
                    return;
                }
            }
            PatchEngine::CacheResolved(pat.name, addr);
            RvaCache::SaveAddress(hMod, pat.name, addr);
            HookManager::Log(std::string(tag) + ": found " + pat.name + " at " + Hex(addr));
            return;
        }
    }

    if (cachedAddr && strcmp(pat.name, "ProcessPendingLicenseUpdates") != 0) {
        PatchEngine::CacheResolved(pat.name, cachedAddr);
        HookManager::Log(std::string(tag) + ": found " + pat.name + " via RVA Cache at " + Hex(cachedAddr));
        return;
    }

    // 2. Fallback to OTA patterns if provided
    auto it = otaPatterns.find(pat.name);
    if (it != otaPatterns.end()) {
        for (const auto& otaSig : it->second) {
            uintptr_t addr = Scanner::ScanModule(hMod, otaSig);
            if (addr) {
                if (IsHookedName(pat.name)) {
                    size_t hits = Scanner::CountMatches(hMod, otaSig);
                    if (hits != 1) {
                        HookManager::Log(std::string(tag) + ": OTA " + pat.name +
                                         " matched " + std::to_string(hits) +
                                         " locations — ambiguous, skipped");
                        continue;
                    }
                }
                PatchEngine::CacheResolved(pat.name, addr);
                RvaCache::SaveAddress(hMod, pat.name, addr);
                HookManager::Log(std::string(tag) + ": found " + pat.name + " via OTA at " + Hex(addr));
                return;
            }
        }
    }

    // 3. Fallback to Cloudflare KV remote RVA cache only when local patterns missed
    if (uintptr_t remoteAddr = RvaCache::FetchRemoteAddress(hMod, pat.name)) {
        PatchEngine::CacheResolved(pat.name, remoteAddr);
        HookManager::Log(std::string(tag) + ": found " + pat.name + " via Remote RVA Cache at " + Hex(remoteAddr));
        return;
    }

    // 4. Fallback to in-engine heuristic discovery (string / constant xref & prologue back-scan)
    uintptr_t heuristicAddr = 0;
    if (strcmp(pat.name, "ConfigStoreGetBinary") == 0) {
        if (uintptr_t xref = HeuristicResolver::FindXref(hMod, "ConfigStore")) {
            heuristicAddr = HeuristicResolver::FindPrologue(xref);
        }
    } else if (strcmp(pat.name, "ShouldShowAppInLibrary") == 0) {
        // Look for 0x090CD6 constant
        if (uintptr_t xref = HeuristicResolver::FindConst32(hMod, 0x090CD6)) {
            heuristicAddr = HeuristicResolver::FindPrologue(xref);
        }
    } else if (strcmp(pat.name, "GetOrAddAppData") == 0) {
        if (uintptr_t xref = HeuristicResolver::FindXref(hMod, "AppInfo")) {
            heuristicAddr = HeuristicResolver::FindPrologue(xref);
        }
    } else if (strcmp(pat.name, "BBuildAndAsyncSendFrame") == 0) {
        if (uintptr_t xref = HeuristicResolver::FindXref(hMod, "WebSocket")) {
            heuristicAddr = HeuristicResolver::FindPrologue(xref);
        }
    } else if (strcmp(pat.name, "CheckAppOwnership") == 0) {
        if (uintptr_t xref = HeuristicResolver::FindXref(hMod, "CheckAppOwnership")) {
            heuristicAddr = HeuristicResolver::FindPrologue(xref);
        }
    } else if (strcmp(pat.name, "GetPackageInfo") == 0) {
        if (uintptr_t xref = HeuristicResolver::FindXref(hMod, "Package")) {
            heuristicAddr = HeuristicResolver::FindPrologue(xref);
        }
    }

    if (heuristicAddr && heuristicAddr > base &&
        RvaCache::IsValidCodeRva(hMod, heuristicAddr - base)) {
        std::string synthPat = HeuristicResolver::SynthesizePattern(heuristicAddr);
        if (IsHookedName(pat.name) && !synthPat.empty()) {
            size_t hits = Scanner::CountMatches(hMod, synthPat);
            if (hits != 1) {
                HookManager::Log(std::string(tag) + ": heuristic " + pat.name +
                                 " synthesized pattern matched " + std::to_string(hits) +
                                 " locations — ambiguous, skipped");
                return;
            }
        }
        PatchEngine::CacheResolved(pat.name, heuristicAddr);
        RvaCache::SaveAddress(hMod, pat.name, heuristicAddr);
        HookManager::Log(std::string(tag) + ": recovered " + pat.name + " via Heuristic at " + Hex(heuristicAddr));

        if (!synthPat.empty()) {
            OtaClient::CacheSynthesizedPattern(pat.name, synthPat);
        }
        return;
    }

    HookManager::Log(std::string(tag) + ": pattern not matched: " + pat.name + " (non-fatal)");
}

void PatchEngine::ApplyInMemoryPatches() {
    try {
        const uintptr_t ui = UIBase();
        const uintptr_t client = ClientBase();

        if (!ui && !client) {
            HookManager::Log("ApplyInMemoryPatches: neither steamui nor steamclient64 loaded; skipping.");
            return;
        }

        HookManager::Log("Scanning in-memory patterns (steamui=" + Hex(ui) + " steamclient64=" + Hex(client) + ")");

        // Per-build SHA-256 monitor TOML (cached on disk after first fetch)
        std::unordered_map<std::string, std::vector<std::string>> otaPatterns;
        std::unordered_map<std::string, MonitorPattern> uiMonitor;
        std::unordered_map<std::string, MonitorPattern> clientMonitor;
        if (ui) uiMonitor = OtaClient::FetchMonitorPatterns(reinterpret_cast<HMODULE>(ui), "steamui");
        if (client) clientMonitor = OtaClient::FetchMonitorPatterns(reinterpret_cast<HMODULE>(client), "steamclient");

        if (ui) {
            for (const auto& pat : g_SteamUIPatterns) {
                try {
                    Resolve(pat, ui, "steamui", otaPatterns, uiMonitor);
                } catch (...) {
                    HookManager::Log("ApplyInMemoryPatches: exception resolving steamui pattern " + std::string(pat.name));
                }
            }
            if (auto addr = ResolvedAddress("ShouldShowAppInLibrary")) {
                HookManager::CreateHook(reinterpret_cast<void*>(addr),
                                        reinterpret_cast<void*>(&Hook_ShouldShowAppInLibrary),
                                        reinterpret_cast<void**>(&oShouldShowAppInLibrary),
                                        "ShouldShowAppInLibrary");
            }
        }

        // Hook kernelbase!DeleteFileW when available (covers kernel32 forwarding, API-sets/ucrtbase, and DeleteFileA)
        HMODULE hDelMod = GetModuleHandleW(L"kernelbase.dll");
        if (!hDelMod) hDelMod = GetModuleHandleW(L"kernel32.dll");
        if (hDelMod) {
            if (void* pDel = reinterpret_cast<void*>(GetProcAddress(hDelMod, "DeleteFileW"))) {
                HookManager::CreateHook(pDel,
                                        reinterpret_cast<void*>(&Hook_DeleteFileW),
                                        reinterpret_cast<void**>(&oDeleteFileW),
                                        "DeleteFileW");
            }
        }

        if (client) {
            for (const auto& pat : g_SteamClientPatterns) {
                try {
                    Resolve(pat, client, "steamclient64", otaPatterns, clientMonitor);
                } catch (...) {
                    HookManager::Log("ApplyInMemoryPatches: exception resolving steamclient64 pattern " + std::string(pat.name));
                }
            }
            if (auto addr = ResolvedAddress("CheckAppOwnership")) {
                HookManager::CreateHook(reinterpret_cast<void*>(addr),
                                        reinterpret_cast<void*>(&Hook_CheckAppOwnership),
                                        reinterpret_cast<void**>(&oCheckAppOwnership),
                                        "CheckAppOwnership");
                Interfaces::SetOwnershipAnchor(reinterpret_cast<void*>(addr));
            }
            if (auto addr = ResolvedAddress("GetPackageInfo")) {
                HookManager::CreateHook(reinterpret_cast<void*>(addr),
                                        reinterpret_cast<void*>(&Hook_GetPackageInfo),
                                        reinterpret_cast<void**>(&oGetPackageInfo),
                                        "GetPackageInfo");
            }
            if (auto addr = ResolvedAddress("ConfigStoreGetBinary")) {
                HookManager::CreateHook(reinterpret_cast<void*>(addr),
                                        reinterpret_cast<void*>(&Hook_ConfigStoreGetBinary),
                                        reinterpret_cast<void**>(&oConfigStoreGetBinary),
                                        "ConfigStoreGetBinary");
            }
            if (auto addr = ResolvedAddress("YldLoadDepotManifest")) {
                HookManager::CreateHook(reinterpret_cast<void*>(addr),
                                        reinterpret_cast<void*>(&Hook_YldLoadDepotManifest),
                                        reinterpret_cast<void**>(&oYldLoadDepotManifest),
                                        "YldLoadDepotManifest");
            }
            if (auto addr = ResolvedAddress("GetOrAddAppData")) {
                HookManager::CreateHook(reinterpret_cast<void*>(addr),
                                        reinterpret_cast<void*>(&Hook_GetOrAddAppData),
                                        reinterpret_cast<void**>(&oGetOrAddAppData),
                                        "GetOrAddAppData");
            }
            if (auto addr = ResolvedAddress("BBuildAndAsyncSendFrame")) {
                HookManager::CreateHook(reinterpret_cast<void*>(addr),
                                        reinterpret_cast<void*>(&Hook_BBuildAndAsyncSendFrame),
                                        reinterpret_cast<void**>(&oBBuildAndAsyncSendFrame),
                                        "BBuildAndAsyncSendFrame");
            }
            if (auto addr = ResolvedAddress("MarkLicenseAsChanged")) {
                oMarkLicenseAsChanged = reinterpret_cast<pfnMarkLicenseAsChanged_t>(addr);
            }
            HMODULE hModClient = GetModuleHandleW(L"steamclient64.dll");
            if (auto addr = ResolvedAddress("ProcessPendingLicenseUpdates")) {
                oProcessPendingLicenseUpdates = reinterpret_cast<pfnProcessPendingLicenseUpdates_t>(addr);
                const uint8_t* code = reinterpret_cast<const uint8_t*>(addr);
                for (size_t i = 0; i + 26 < 0x500; ++i) {
                    if (code[i] == 0x41 && code[i + 1] == 0x80 && code[i + 2] == 0xBE &&
                        code[i + 7] == 0x00 && code[i + 8] == 0x74 &&
                        code[i + 10] == 0x49 && code[i + 11] == 0x8B && code[i + 12] == 0xCE &&
                        code[i + 13] == 0x41 && code[i + 14] == 0xC6 && code[i + 15] == 0x86 &&
                        code[i + 20] == 0x00 && code[i + 21] == 0xE8) {
                        uint32_t off1 = *reinterpret_cast<const uint32_t*>(code + i + 3);
                        uint32_t off2 = *reinterpret_cast<const uint32_t*>(code + i + 16);
                        if (off1 == off2 && off1 < 0x10000) {
                            g_offNeedMapRebuild = off1;
                            int32_t rel = *reinterpret_cast<const int32_t*>(code + i + 22);
                            uintptr_t target = reinterpret_cast<uintptr_t>(code + i + 26) + rel;
                            if (hModClient && Scanner::IsInModule(hModClient, target)) {
                                oRebuildLicenseMaps = reinterpret_cast<pfnRebuildLicenseMaps_t>(target);
                            }
                            HookManager::Log("ProcessPendingLicenseUpdates: resolved bNeedMapRebuild=" +
                                             Hex(g_offNeedMapRebuild) + " RebuildLicenseMaps=" + Hex(target));
                            break;
                        }
                    }
                }
            }
            if (!oRebuildLicenseMaps && hModClient) {
                if (auto addr = Scanner::ScanModule(hModClient, "48 8B C4 48 89 48 08 55 48 8D 68 E8 48 81 EC 10 01 00 00 4C 89 60 D8")) {
                    oRebuildLicenseMaps = reinterpret_cast<pfnRebuildLicenseMaps_t>(addr);
                    HookManager::Log("steamclient64: found RebuildLicenseMaps at " + Hex(addr));
                }
            }
            if (uintptr_t depotOwnAddr = ResolvedAddress("BCheckDepotOwnership")
                    ? ResolvedAddress("BCheckDepotOwnership")
                    : (hModClient ? Scanner::ScanModule(hModClient, "40 55 53 56 57 41 54 41 55 41 56 41 57 48 8B EC 48 83 EC 68 45 8B F0 4C 8B E9") : 0)) {
                CacheResolved("BCheckDepotOwnership", depotOwnAddr);
                HookManager::CreateHook(reinterpret_cast<void*>(depotOwnAddr),
                                        reinterpret_cast<void*>(&Hook_BCheckDepotOwnership),
                                        reinterpret_cast<void**>(&oBCheckDepotOwnership),
                                        "BCheckDepotOwnership");
            }
            if (auto addr = ResolvedAddress("CUtlMemoryGrow")) {
                oCUtlMemoryGrow = reinterpret_cast<pfnCUtlMemoryGrow_t>(addr);
            }
        }

        HookManager::Log("In-memory patching complete. Resolved " +
                         std::to_string(s_resolved.size()) + " patterns.");
    } catch (const std::exception& ex) {
        HookManager::Log("ApplyInMemoryPatches: fatal exception caught: " + std::string(ex.what()) + "; Steam kept running safely.");
    } catch (...) {
        HookManager::Log("ApplyInMemoryPatches: unknown exception caught; Steam kept running safely.");
    }
}

} // namespace IceBreaker
