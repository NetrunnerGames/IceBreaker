#include "Zip.h"

#include <cstring>

namespace IceBreaker {
namespace Zip {

namespace {

    struct BitReader {
        const uint8_t* data;
        size_t size;
        size_t pos = 0;
        uint32_t bitBuf = 0;
        uint32_t bitCount = 0;
        bool error = false;

        bool Refill(uint32_t need) {
            while (bitCount < need) {
                if (pos >= size) { error = true; return false; }
                bitBuf |= static_cast<uint32_t>(data[pos++]) << bitCount;
                bitCount += 8;
            }
            return true;
        }

        uint32_t Bits(uint32_t n) {
            if (n == 0) return 0;
            if (!Refill(n)) return 0;
            const uint32_t v = bitBuf & ((1u << n) - 1u);
            bitBuf >>= n;
            bitCount -= n;
            return v;
        }

        void AlignToByte() {
            const uint32_t drop = bitCount & 7u;
            bitBuf >>= drop;
            bitCount -= drop;
        }
    };

    struct Huffman {
        uint16_t counts[16]{};
        uint16_t symbols[288]{};
        bool built = false;

        bool Build(const uint8_t* lengths, uint32_t n) {
            std::memset(counts, 0, sizeof(counts));
            for (uint32_t i = 0; i < n; ++i) counts[lengths[i]]++;
            counts[0] = 0;

            uint32_t left = 1;
            for (uint32_t len = 1; len < 16; ++len) {
                left <<= 1;
                if (counts[len] > left) return false;
                left -= counts[len];
            }

            uint16_t offsets[16]{};
            for (uint32_t len = 1; len < 15; ++len) {
                offsets[len + 1] = static_cast<uint16_t>(offsets[len] + counts[len]);
            }
            for (uint32_t i = 0; i < n; ++i) {
                if (lengths[i]) symbols[offsets[lengths[i]]++] = static_cast<uint16_t>(i);
            }
            built = true;
            return true;
        }

        int Decode(BitReader& br) const {
            int code = 0;
            int first = 0;
            int index = 0;
            for (uint32_t len = 1; len < 16; ++len) {
                code |= static_cast<int>(br.Bits(1));
                if (br.error) return -1;
                const int count = counts[len];
                if (code - first < count) return symbols[index + (code - first)];
                index += count;
                first = (first + count) << 1;
                code <<= 1;
            }
            return -1;
        }
    };

    const uint16_t kLenBase[29] = {
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
        35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
    };
    const uint8_t kLenExtra[29] = {
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
    };
    const uint16_t kDistBase[30] = {
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
        257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577
    };
    const uint8_t kDistExtra[30] = {
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
        7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
    };

    bool InflateBlockData(BitReader& br, const Huffman& lit, const Huffman& dist,
                          std::vector<uint8_t>& out, size_t maxOut) {
        for (;;) {
            const int sym = lit.Decode(br);
            if (sym < 0) return false;
            if (sym < 256) {
                if (out.size() >= maxOut) return false;
                out.push_back(static_cast<uint8_t>(sym));
                continue;
            }
            if (sym == 256) return true;

            const uint32_t li = static_cast<uint32_t>(sym - 257);
            if (li >= 29) return false;
            const uint32_t length = kLenBase[li] + br.Bits(kLenExtra[li]);
            if (br.error) return false;

            const int dsym = dist.Decode(br);
            if (dsym < 0 || dsym >= 30) return false;
            const uint32_t distance = kDistBase[dsym] + br.Bits(kDistExtra[dsym]);
            if (br.error) return false;
            if (distance == 0 || distance > out.size()) return false;
            if (out.size() + length > maxOut) return false;

            size_t from = out.size() - distance;
            for (uint32_t i = 0; i < length; ++i) out.push_back(out[from + i]);
        }
    }

    bool BuildFixedTables(Huffman& lit, Huffman& dist) {
        uint8_t litLengths[288];
        for (uint32_t i = 0; i < 144; ++i) litLengths[i] = 8;
        for (uint32_t i = 144; i < 256; ++i) litLengths[i] = 9;
        for (uint32_t i = 256; i < 280; ++i) litLengths[i] = 7;
        for (uint32_t i = 280; i < 288; ++i) litLengths[i] = 8;

        uint8_t distLengths[30];
        for (uint32_t i = 0; i < 30; ++i) distLengths[i] = 5;

        return lit.Build(litLengths, 288) && dist.Build(distLengths, 30);
    }

    bool BuildDynamicTables(BitReader& br, Huffman& lit, Huffman& dist) {
        const uint32_t hlit = br.Bits(5) + 257;
        const uint32_t hdist = br.Bits(5) + 1;
        const uint32_t hclen = br.Bits(4) + 4;
        if (br.error || hlit > 286 || hdist > 30) return false;

        static const uint8_t kOrder[19] = {
            16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
        };

        uint8_t clen[19]{};
        for (uint32_t i = 0; i < hclen; ++i) clen[kOrder[i]] = static_cast<uint8_t>(br.Bits(3));
        if (br.error) return false;

        Huffman codeTable;
        if (!codeTable.Build(clen, 19)) return false;

        uint8_t lengths[318]{};
        uint32_t n = 0;
        const uint32_t total = hlit + hdist;
        while (n < total) {
            const int sym = codeTable.Decode(br);
            if (sym < 0) return false;
            if (sym < 16) {
                lengths[n++] = static_cast<uint8_t>(sym);
            } else if (sym == 16) {
                if (n == 0) return false;
                const uint8_t prev = lengths[n - 1];
                uint32_t repeat = 3 + br.Bits(2);
                while (repeat-- && n < total) lengths[n++] = prev;
            } else if (sym == 17) {
                uint32_t repeat = 3 + br.Bits(3);
                while (repeat-- && n < total) lengths[n++] = 0;
            } else {
                uint32_t repeat = 11 + br.Bits(7);
                while (repeat-- && n < total) lengths[n++] = 0;
            }
            if (br.error) return false;
        }

        return lit.Build(lengths, hlit) && dist.Build(lengths + hlit, hdist);
    }

    uint32_t ReadU32(const uint8_t* p) {
        return static_cast<uint32_t>(p[0])
             | (static_cast<uint32_t>(p[1]) << 8)
             | (static_cast<uint32_t>(p[2]) << 16)
             | (static_cast<uint32_t>(p[3]) << 24);
    }

    uint16_t ReadU16(const uint8_t* p) {
        return static_cast<uint16_t>(static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8));
    }

}

bool Inflate(const uint8_t* data, size_t size, std::vector<uint8_t>& out, size_t maxOut) {
    if (!data || size == 0) return false;
    out.clear();

    BitReader br{ data, size };

    for (;;) {
        const uint32_t final = br.Bits(1);
        const uint32_t type = br.Bits(2);
        if (br.error) return false;

        if (type == 0) {
            br.AlignToByte();
            const uint32_t have = br.bitCount / 8;
            size_t at = br.pos - have;
            if (at + 4 > size) return false;
            const uint16_t len = ReadU16(data + at);
            const uint16_t nlen = ReadU16(data + at + 2);
            if (static_cast<uint16_t>(~len & 0xFFFF) != nlen) return false;
            at += 4;
            if (at + len > size) return false;
            if (out.size() + len > maxOut) return false;
            out.insert(out.end(), data + at, data + at + len);
            br.pos = at + len;
            br.bitBuf = 0;
            br.bitCount = 0;
        } else if (type == 1 || type == 2) {
            Huffman lit;
            Huffman dist;
            const bool built = (type == 1) ? BuildFixedTables(lit, dist)
                                           : BuildDynamicTables(br, lit, dist);
            if (!built) return false;
            if (!InflateBlockData(br, lit, dist, out, maxOut)) return false;
        } else {
            return false;
        }

        if (final) break;
    }

    return true;
}

bool ExtractFirstEntry(const uint8_t* data, size_t size, std::vector<uint8_t>& out, size_t maxOut) {
    if (!data || size < 30) return false;
    if (!(data[0] == 0x50 && data[1] == 0x4B && data[2] == 0x03 && data[3] == 0x04)) return false;

    const uint16_t method = ReadU16(data + 8);
    const uint16_t flags = ReadU16(data + 6);
    uint32_t compressed = ReadU32(data + 18);
    uint32_t uncompressed = ReadU32(data + 22);
    const uint16_t nameLen = ReadU16(data + 26);
    const uint16_t extraLen = ReadU16(data + 28);

    size_t at = 30 + static_cast<size_t>(nameLen) + static_cast<size_t>(extraLen);
    if (at > size) return false;

    if ((flags & 0x0008) != 0 || compressed == 0) {
        compressed = static_cast<uint32_t>(size - at);
    }
    if (at + compressed > size) compressed = static_cast<uint32_t>(size - at);

    if (method == 0) {
        const size_t len = uncompressed && uncompressed <= compressed ? uncompressed : compressed;
        if (len > maxOut) return false;
        out.assign(data + at, data + at + len);
        return !out.empty();
    }

    if (method != 8) return false;
    return Inflate(data + at, compressed, out, maxOut);
}

}
}
