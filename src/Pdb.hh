#ifndef GHIDRA_CLI_PDB_H
#define GHIDRA_CLI_PDB_H

#include "BinaryImage.hh"
#include "PdbTpi.hh"

std::vector<FuncSymbol> load_pdb_procedures(
	const std::string &pdb_path,
	const BinaryImage &image,
	PdbTypeIndex *types = nullptr);
std::vector<FuncSymbol> load_pdb_cache(const std::string &sqlite_path);

#endif
