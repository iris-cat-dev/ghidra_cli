#include "Loaders.hh"

#include <fstream>

namespace {

std::vector<uint8_t> read_file(const std::string &path)
{
	std::ifstream in(path, std::ios::binary);
	if (!in) {
		throw CliError("unable to open " + path);
	}
	in.seekg(0, std::ios::end);
	auto size = in.tellg();
	if (size < 0) {
		throw CliError("unable to size " + path);
	}
	in.seekg(0, std::ios::beg);
	std::vector<uint8_t> data(static_cast<size_t>(size));
	if (size > 0) {
		in.read(reinterpret_cast<char *>(data.data()), size);
		if (!in) {
			throw CliError("unable to read " + path);
		}
	}
	return data;
}

} // namespace

BinaryImage load_binary(const std::string &path)
{
	auto data = read_file(path);
	BinaryImage image;
	if (try_load_elf(path, data, image) || try_load_macho(path, data, image) || try_load_pe(path, data, image)) {
		return image;
	}
	throw CliError("unrecognized binary format: " + path + " (need ELF, Mach-O, or PE)");
}
