#ifndef GHIDRA_CLI_PDB_TYPES_H
#define GHIDRA_CLI_PDB_TYPES_H

#include "PdbTpi.hh"

#include "type.hh"

#include <unordered_map>
#include <unordered_set>
#include <vector>

struct PdbMethodType {
	ghidra::Datatype *return_type = nullptr;
	ghidra::Datatype *this_type = nullptr;
	std::string class_name;
	int param_count = 0;
	bool is_method = false;
};

class PdbTypeBuilder {
	PdbTypeIndex *index_;
	ghidra::TypeFactory *types_;
	int pointer_size_;
	std::unordered_map<uint32_t, ghidra::Datatype *> cache_;
	std::unordered_set<uint32_t> completing_;

	std::unordered_set<uint32_t> fieldlist_stack_;
	std::unordered_set<uint32_t> base_stack_;
	int completed_count_ = 0;

	ghidra::Datatype *primitive(uint32_t index);
	ghidra::Datatype *resolve_index(uint32_t index, int pointer_depth, bool through_pointer);
	ghidra::Datatype *complete_class(uint32_t index, const PdbTypeRecord &rec, int pointer_depth);
	ghidra::TypeStruct *struct_stub(const PdbClassHeader &header, uint32_t index, uint32_t complete_index);
	void define_complete_struct(ghidra::TypeStruct *st, const std::vector<ghidra::TypeField> &fields, int size);
	void collect_fields(uint32_t fieldlist, int base_offset, int pointer_depth, std::vector<ghidra::TypeField> &fields);
	uint32_t resolve_ipi_function(uint32_t index);
	ghidra::Datatype *unknown_bytes(int size);

public:
	PdbTypeBuilder(PdbTypeIndex *index, ghidra::TypeFactory *types, int pointer_size);
	PdbMethodType resolve_function(uint32_t type_index, bool from_ipi, int pointer_depth = 2);
};

#endif
