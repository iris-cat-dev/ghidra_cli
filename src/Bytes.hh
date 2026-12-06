#ifndef GHIDRA_CLI_BYTES_H
#define GHIDRA_CLI_BYTES_H

#include "BinaryImage.hh"

#include <cstring>

inline uint16_t read_u16(const uint8_t *p, bool le)
{
	uint16_t v;
	std::memcpy(&v, p, 2);
	if (!le) {
		v = static_cast<uint16_t>((v << 8) | (v >> 8));
	}
	return v;
}

inline uint32_t read_u32(const uint8_t *p, bool le)
{
	uint32_t v;
	std::memcpy(&v, p, 4);
	if (!le) {
		v = ((v & 0x000000FFu) << 24) | ((v & 0x0000FF00u) << 8) |
			((v & 0x00FF0000u) >> 8) | ((v & 0xFF000000u) >> 24);
	}
	return v;
}

inline uint64_t read_u64(const uint8_t *p, bool le)
{
	uint64_t v;
	std::memcpy(&v, p, 8);
	if (!le) {
		v = ((v & 0x00000000000000FFull) << 56) | ((v & 0x000000000000FF00ull) << 40) |
			((v & 0x0000000000FF0000ull) << 24) | ((v & 0x00000000FF000000ull) << 8) |
			((v & 0x000000FF00000000ull) >> 8) | ((v & 0x0000FF0000000000ull) >> 24) |
			((v & 0x00FF000000000000ull) >> 40) | ((v & 0xFF00000000000000ull) >> 56);
	}
	return v;
}

inline bool in_range(size_t offset, size_t need, size_t total)
{
	return offset <= total && need <= total - offset;
}

#endif
