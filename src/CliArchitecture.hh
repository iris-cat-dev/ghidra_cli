#ifndef GHIDRA_CLI_ARCHITECTURE_H
#define GHIDRA_CLI_ARCHITECTURE_H

#include "BinaryImage.hh"
#include "sleigh_arch.hh"

#include <ostream>
#include <string>
#include <vector>

class CliArchitecture : public ghidra::SleighArchitecture {
	const BinaryImage *image_ = nullptr;

	void buildLoader(ghidra::DocumentStorage &store) override;
	void resolveArchitecture() override;

public:
	CliArchitecture(const BinaryImage &image, const std::string &sleigh_id, std::ostream *errors);
};

class PdbTypeIndex;

ghidra::Funcdata *import_and_select_function(
	CliArchitecture &arch,
	const BinaryImage &image,
	const std::vector<FuncSymbol> &extra_symbols,
	const std::string &function_name,
	uint64_t address,
	uint64_t *code_size_out);

void decompile_function(
	CliArchitecture &arch,
	ghidra::Funcdata *fd,
	uint64_t code_size,
	const std::vector<FuncSymbol> &symbols,
	PdbTypeIndex *pdb_types,
	std::ostream &out);

std::string resolve_sleigh_home(const std::string &explicit_path);
void list_languages(std::ostream &out);

#endif
