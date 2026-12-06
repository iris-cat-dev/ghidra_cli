#ifndef GHIDRA_CLI_BINARY_IMAGE_H
#define GHIDRA_CLI_BINARY_IMAGE_H

#include <cstdint>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

struct MappedSegment {
	uint64_t vaddr = 0;
	uint64_t vsize = 0;
	uint64_t file_offset = 0;
	uint64_t file_size = 0;
	bool executable = false;
};

struct FuncSymbol {
	uint64_t address = 0;
	uint64_t size = 0;
	std::string name;
	uint32_t type_index = 0;
	bool type_from_ipi = false;
};

struct BinaryImage {
	std::string path;
	std::string format;
	std::string sleigh_id;
	uint64_t image_base = 0;
	int bits = 64;
	bool little_endian = true;
	std::vector<MappedSegment> segments;
	std::vector<FuncSymbol> symbols;
	// PDB section number (1-based) -> RVA
	std::map<int, uint64_t> section_rva;
};

class CliError : public std::runtime_error {
public:
	explicit CliError(const std::string &message) : std::runtime_error(message) {}
};

BinaryImage load_binary(const std::string &path);
std::string detect_sleigh_id(const BinaryImage &image);
std::string default_compiler_id(const std::string &format);

#endif
