#include "BinaryImage.hh"
#include "CliArchitecture.hh"
#include "Pdb.hh"

#include "libdecomp.hh"
#include "xml.hh"

#include <fstream>
#include <iostream>
#include <memory>

using namespace ghidra;

namespace {

void usage(std::ostream &out)
{
	out << "Usage:\n"
		<< "  ghidra_cli langs [--sleigh DIR]\n"
		<< "  ghidra_cli decompile FILE (--addr 0xADDR | --function NAME)\n"
		<< "      [--arch SLEIGH_ID] [--pdb FILE] [--pdb-cache FILE]\n"
		<< "      [--sleigh DIR] [-o FILE]\n";
}

uint64_t parse_address(const std::string &text)
{
	try {
		return std::stoull(text, nullptr, 0);
	} catch (const std::exception &) {
		throw CliError("invalid address: " + text);
	}
}

int cmd_langs(const std::string &sleigh_home)
{
	startDecompilerLibrary(sleigh_home.c_str());
	list_languages(std::cout);
	shutdownDecompilerLibrary();
	return 0;
}

int cmd_decompile(
	const std::string &file,
	const std::string &function_name,
	uint64_t address,
	const std::string &arch_override,
	const std::string &pdb_path,
	const std::string &pdb_cache,
	const std::string &sleigh_home,
	const std::string &output_path)
{
	if (function_name.empty() && address == 0) {
		throw CliError("decompile requires --addr or --function");
	}

	BinaryImage image = load_binary(file);
	if (!arch_override.empty()) {
		image.sleigh_id = arch_override;
	}

	std::vector<FuncSymbol> extra;
	std::unique_ptr<PdbTypeIndex> pdb_types;
	if (!pdb_cache.empty()) {
		extra = load_pdb_cache(pdb_cache);
	} else if (!pdb_path.empty()) {
		pdb_types.reset(new PdbTypeIndex());
		extra = load_pdb_procedures(pdb_path, image, pdb_types.get());
	}

	startDecompilerLibrary(sleigh_home.c_str());
	int rc = 0;
	try {
		CliArchitecture arch(image, image.sleigh_id, &std::cerr);
		DocumentStorage store;
		arch.init(store);

		uint64_t code_size = 0;
		Funcdata *fd = import_and_select_function(
			arch, image, extra, function_name, address, &code_size);

		std::vector<FuncSymbol> named = image.symbols;
		named.insert(named.end(), extra.begin(), extra.end());
		if (output_path.empty()) {
			decompile_function(arch, fd, code_size, named, pdb_types.get(), std::cout);
		} else {
			std::ofstream out(output_path);
			if (!out) {
				throw CliError("unable to write " + output_path);
			}
			decompile_function(arch, fd, code_size, named, pdb_types.get(), out);
		}
	} catch (...) {
		shutdownDecompilerLibrary();
		throw;
	}
	shutdownDecompilerLibrary();
	return rc;
}

} // namespace

int main(int argc, char **argv)
{
	try {
		if (argc < 2) {
			usage(std::cerr);
			return 2;
		}
		std::string command = argv[1];
		if (command == "-h" || command == "--help" || command == "help") {
			usage(std::cout);
			return 0;
		}

		std::string sleigh;
		if (command == "langs") {
			for (int i = 2; i < argc; ++i) {
				std::string arg = argv[i];
				if (arg == "--sleigh" && i + 1 < argc) {
					sleigh = argv[++i];
				} else {
					throw CliError("unknown langs argument: " + arg);
				}
			}
			return cmd_langs(resolve_sleigh_home(sleigh));
		}

		if (command != "decompile") {
			usage(std::cerr);
			return 2;
		}
		if (argc < 3) {
			throw CliError("decompile requires a binary path");
		}

		std::string file = argv[2];
		std::string function_name;
		std::string arch;
		std::string pdb;
		std::string pdb_cache;
		std::string output;
		uint64_t address = 0;
		for (int i = 3; i < argc; ++i) {
			std::string arg = argv[i];
			auto take = [&](std::string &dest) {
				if (i + 1 >= argc) {
					throw CliError("missing value for " + arg);
				}
				dest = argv[++i];
			};
			if (arg == "--function" || arg == "-f") {
				take(function_name);
			} else if (arg == "--addr" || arg == "-a") {
				std::string text;
				take(text);
				address = parse_address(text);
			} else if (arg == "--arch") {
				take(arch);
			} else if (arg == "--pdb") {
				take(pdb);
			} else if (arg == "--pdb-cache") {
				take(pdb_cache);
			} else if (arg == "--sleigh") {
				take(sleigh);
			} else if (arg == "-o" || arg == "--output") {
				take(output);
			} else {
				throw CliError("unknown decompile argument: " + arg);
			}
		}
		return cmd_decompile(
			file, function_name, address, arch, pdb, pdb_cache, resolve_sleigh_home(sleigh), output);
	} catch (const CliError &err) {
		std::cerr << "error: " << err.what() << std::endl;
		return 1;
	} catch (const LowlevelError &err) {
		std::cerr << "error: " << err.explain << std::endl;
		return 1;
	} catch (const std::exception &err) {
		std::cerr << "error: " << err.what() << std::endl;
		return 1;
	}
}
