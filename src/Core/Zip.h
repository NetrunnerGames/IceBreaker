#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace IceBreaker {
namespace Zip {

bool Inflate(const uint8_t* data, size_t size, std::vector<uint8_t>& out,
             size_t maxOut = 256u * 1024u * 1024u);

bool ExtractFirstEntry(const uint8_t* data, size_t size, std::vector<uint8_t>& out,
                       size_t maxOut = 256u * 1024u * 1024u);

}
}
