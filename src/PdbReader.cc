#include "Pdb.hh"
#include "Bytes.hh"
#include "MsfReader.hh"

#include <algorithm>
#include <cctype>
#include <set>
#include <sstream>

namespace {

std::string read_c_string(const std::vector<uint8_t> &data, size_t position, size_t limit, size_t *next)
{
	if (position >= limit) {
		throw CliError("PDB contains an unterminated DBI module name");
	}
	size_t end = position;
	while (end < limit && data[end] != 0) {
		++end;
	}
	if (end >= limit) {
		throw CliError("PDB contains an unterminated DBI module name");
	}
	*next = end + 1;
	return std::string(data.begin() + position, data.begin() + end);
}

struct DbiModule {
	uint16_t stream_index = 0;
	uint32_t symbols_size = 0;
};

std::vector<DbiModule> parse_dbi_modules(const std::vector<uint8_t> &dbi)
{
	constexpr size_t header_size = 64;
	if (dbi.size() < header_size) {
		throw CliError("PDB DBI stream is truncated");
	}
	uint32_t module_info_size = read_u32(dbi.data() + 24, true);
	size_t end = header_size + module_info_size;
	if (end > dbi.size()) {
		throw CliError("PDB DBI module-info substream is truncated");
	}
	std::vector<DbiModule> modules;
	size_t position = header_size;
	while (position < end) {
		size_t fixed_end = position + 64;
		if (fixed_end > end) {
			throw CliError("PDB DBI module entry is truncated");
		}
		DbiModule mod;
		mod.stream_index = read_u16(dbi.data() + position + 34, true);
		mod.symbols_size = read_u32(dbi.data() + position + 36, true);
		size_t after_name = 0;
		read_c_string(dbi, fixed_end, end, &after_name);
		size_t after_object = 0;
		read_c_string(dbi, after_name, end, &after_object);
		position = (after_object + 3) & ~static_cast<size_t>(3);
		if (position > end) {
			throw CliError("PDB DBI module entry alignment exceeds its substream");
		}
		if (mod.stream_index != 0xFFFF && mod.symbols_size) {
			modules.push_back(mod);
		}
	}
	return modules;
}

std::string normalize_symbol_name(std::string name)
{
	while (!name.empty() && std::isspace(static_cast<unsigned char>(name.front()))) {
		name.erase(name.begin());
	}
	while (!name.empty() && std::isspace(static_cast<unsigned char>(name.back()))) {
		name.pop_back();
	}
	if (!name.empty() && name[0] == '?') {
		auto at1 = name.find('@', 1);
		auto at2 = name.find('@', at1 == std::string::npos ? 0 : at1 + 1);
		if (at1 != std::string::npos && at2 != std::string::npos && at1 > 1) {
			return name.substr(at1 + 1, at2 - at1 - 1) + "::" + name.substr(1, at1 - 1);
		}
	}
	return name;
}

const std::set<uint16_t> kProcedureKinds = {0x110F, 0x1110, 0x1146, 0x1147, 0x1155, 0x1156};
const std::set<uint16_t> kProcedureIdKinds = {0x1146, 0x1147, 0x1156};
constexpr uint16_t kPub32 = 0x110E;
constexpr uint32_t kPubCode = 1u;
constexpr uint32_t kPubFunction = 2u;

bool append_mapped_symbol(
	const BinaryImage &image,
	uint16_t section,
	uint32_t offset,
	uint32_t code_size,
	const std::string &raw_name,
	uint32_t type_index,
	bool type_from_ipi,
	std::vector<FuncSymbol> &out)
{
	if (raw_name.empty() || section == 0) {
		return false;
	}
	auto it = image.section_rva.find(section);
	if (it == image.section_rva.end()) {
		return false;
	}
	FuncSymbol sym;
	sym.address = image.image_base + it->second + offset;
	sym.size = code_size;
	sym.name = normalize_symbol_name(raw_name);
	if (sym.name.empty()) {
		sym.name = raw_name;
	}
	sym.type_index = type_index;
	sym.type_from_ipi = type_from_ipi;
	out.push_back(std::move(sym));
	return true;
}

void iter_public_records(
	const std::vector<uint8_t> &stream,
	const BinaryImage &image,
	std::vector<FuncSymbol> &out)
{
	size_t position = 0;
	while (position + 2 <= stream.size()) {
		uint16_t length = read_u16(stream.data() + position, true);
		size_t record_end = position + 2 + length;
		if (length < 2 || record_end > stream.size()) {
			return;
		}
		uint16_t kind = read_u16(stream.data() + position + 2, true);
		size_t payload = position + 4;
		if (kind == kPub32 && payload + 11 <= record_end) {
			uint32_t flags = read_u32(stream.data() + payload, true);
			if ((flags & (kPubCode | kPubFunction)) != 0) {
				uint32_t offset = read_u32(stream.data() + payload + 4, true);
				uint16_t section = read_u16(stream.data() + payload + 8, true);
				auto name_end = std::find(stream.begin() + payload + 10, stream.begin() + record_end, 0);
				std::string name(stream.begin() + payload + 10, name_end);
				append_mapped_symbol(image, section, offset, 0, name, 0, false, out);
			}
		}
		position = record_end;
	}
}

void iter_procedure_records(
	const std::vector<uint8_t> &stream,
	uint32_t symbols_size,
	const BinaryImage &image,
	std::vector<FuncSymbol> &out)
{
	if (symbols_size < 4 || stream.size() < 4) {
		return;
	}
	size_t limit = std::min(static_cast<size_t>(symbols_size), stream.size());
	size_t position = 4;
	while (position + 2 <= limit) {
		uint16_t length = read_u16(stream.data() + position, true);
		size_t record_end = position + 2 + length;
		if (length < 2 || record_end > limit) {
			return;
		}
		uint16_t kind = read_u16(stream.data() + position + 2, true);
		size_t payload = position + 4;
		if (kProcedureKinds.count(kind) && payload + 35 <= record_end) {
			uint32_t code_size = read_u32(stream.data() + payload + 12, true);
			uint32_t type_index = read_u32(stream.data() + payload + 24, true);
			uint32_t offset = read_u32(stream.data() + payload + 28, true);
			uint16_t section = read_u16(stream.data() + payload + 32, true);
			auto name_end = std::find(stream.begin() + payload + 35, stream.begin() + record_end, 0);
			std::string name(stream.begin() + payload + 35, name_end);
			if (code_size != 0) {
				append_mapped_symbol(
					image,
					section,
					offset,
					code_size,
					name,
					type_index,
					kProcedureIdKinds.count(kind) != 0,
					out);
			}
		}
		position = record_end;
	}
}

} // namespace

std::vector<FuncSymbol> load_pdb_procedures(
	const std::string &pdb_path,
	const BinaryImage &image,
	PdbTypeIndex *types)
{
	if (image.section_rva.empty()) {
		throw CliError("PDB import requires a PE image with section headers");
	}
	MsfReader reader(pdb_path);
	auto dbi = reader.read_stream(3);
	std::vector<FuncSymbol> symbols;
	symbols.reserve(1 << 20);
	if (dbi.size() >= 22) {
		uint16_t sym_record_stream = read_u16(dbi.data() + 20, true);
		if (sym_record_stream != 0xFFFF) {
			try {
				iter_public_records(reader.read_stream(sym_record_stream), image, symbols);
			} catch (const CliError &) {
			}
		}
	}
	for (const auto &mod : parse_dbi_modules(dbi)) {
		std::vector<uint8_t> stream;
		try {
			stream = reader.read_stream(mod.stream_index);
		} catch (const CliError &) {
			continue;
		}
		iter_procedure_records(stream, mod.symbols_size, image, symbols);
	}
	if (types != nullptr) {
		types->load(reader);
	}
	return symbols;
}
