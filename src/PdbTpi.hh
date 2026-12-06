#ifndef GHIDRA_CLI_PDB_TPI_H
#define GHIDRA_CLI_PDB_TPI_H

#include "MsfReader.hh"

#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

struct PdbTypeRecord {
	uint16_t kind = 0;
	const uint8_t *payload = nullptr;
	size_t size = 0;
};

class PdbTypeStream {
	std::vector<uint8_t> data_;
	uint32_t index_begin_ = 0x1000;
	std::vector<uint32_t> offsets_;
	std::unordered_map<std::string_view, uint32_t> complete_class_;
	bool index_class_names_ = true;

	void index_records(uint32_t header_size, uint32_t record_bytes);

public:
	void load(std::vector<uint8_t> stream, bool index_class_names = true);
	bool empty() const { return offsets_.empty(); }
	bool get(uint32_t index, PdbTypeRecord &out) const;
	uint32_t complete_class(std::string_view name) const;
};

class PdbTypeIndex {
	PdbTypeStream tpi_;
	PdbTypeStream ipi_;

public:
	void load(MsfReader &msf);
	bool empty() const { return tpi_.empty(); }
	bool get_tpi(uint32_t index, PdbTypeRecord &out) const { return tpi_.get(index, out); }
	bool get_ipi(uint32_t index, PdbTypeRecord &out) const { return ipi_.get(index, out); }
	uint32_t complete_class(std::string_view name) const { return tpi_.complete_class(name); }
};

bool pdb_is_class_kind(uint16_t kind);
bool pdb_read_cstring(const uint8_t *data, size_t size, size_t &offset, std::string &out);
bool pdb_read_numeric(const uint8_t *data, size_t size, size_t &offset, uint64_t &value);

struct PdbClassHeader {
	uint16_t property = 0;
	uint32_t fieldlist = 0;
	uint32_t size = 0;
	std::string name;
	std::string_view name_view;
	bool fwdref = false;
};

bool pdb_parse_class_header(const PdbTypeRecord &rec, PdbClassHeader &out);

#endif
