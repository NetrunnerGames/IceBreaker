#pragma once
#include <cstdint>

namespace IceBreaker {

class ManifestCache {
public:
    static bool EnsureCached(uint32_t appId, uint32_t depotId, uint64_t manifestGid, uint32_t timeoutMs);
};

}
