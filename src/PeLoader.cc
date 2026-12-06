#include "Loaders.hh"
#include "Bytes.hh"

#include <algorithm>
#include <cstdint>

namespace {

constexpr uint16_t IMAGE_FILE_MACHINE_I386 = 0x14c;
constexpr uint16_t IMAGE_FILE_MACHINE_AMD64 = 0x8664;
constexpr uint16_t IMAGE_FILE_MACHINE_ARM = 0x1c0;
constexpr uint16_t IMAGE_FILE_MACHINE_ARMNT = 0x1c4;
constexpr uint16_t IMAGE_FILE_MACHINE_ARM64 = 0xaa64;
constexpr uint32_t IMAGE_SCN_MEM_EXECUTE = 0x20000000;

std::string pe_sleigh_id(uint16_t machine)
{
	switch (machine) {
	case IMAGE_FILE_MACHINE_AMD64:
		return "x86:LE:64:default:windows";
	case IMAGE_FILE_MACHINE_I386:
		return "x86:LE:32:default:windows";
	case IMAGE_FILE_MACHINE_ARM64:
		return "AARCH64:LE:64:v8A:windows";
	case IMAGE_FILE_MACHINE_ARM:
	case IMAGE_FILE_MACHINE_ARMNT:
		return "ARM:LE:32:v7:windows";
	default:
		throw CliError("unsupported PE machine type 0x" + std::to_string(machine));
	}
}

uint64_t rva_to_offset(const BinaryImage &image, uint64_t rva)
{
	for (const auto &seg : image.segments) {
		uint64_t seg_rva = seg.vaddr - image.image_base;
		if (rva >= seg_rva && rva < seg_rva + std::max(seg.vsize, seg.file_size)) {
			uint64_t delta = rva - seg_rva;
			if (delta < seg.file_size) {
				return seg.file_offset + delta;
			}
		}
	}
	return UINT64_MAX;
}

} // namespace

bool try_load_pe(const std::string &path, const std::vector<uint8_t> &data, BinaryImage &out)
{
	if (data.size() < 0x40 || data[0] != 'M' || data[1] != 'Z') {
		return false;
	}
	uint32_t pe_off = read_u32(data.data() + 0x3c, true);
	if (!in_range(pe_off, 24, data.size()) ||
		data[pe_off] != 'P' || data[pe_off + 1] != 'E' || data[pe_off + 2] != 0 || data[pe_off + 3] != 0) {
		return false;
	}

	const uint8_t *coff = data.data() + pe_off + 4;
	uint16_t machine = read_u16(coff, true);
	uint16_t nsections = read_u16(coff + 2, true);
	uint16_t optional_size = read_u16(coff + 16, true);
	size_t opt = pe_off + 24;
	if (!in_range(opt, optional_size, data.size()) || optional_size < 32) {
		throw CliError("truncated PE optional header in " + path);
	}
	uint16_t magic = read_u16(data.data() + opt, true);
	bool pe32plus = magic == 0x20b;
	if (magic != 0x10b && magic != 0x20b) {
		throw CliError("unsupported PE optional header in " + path);
	}

	out.path = path;
	out.format = "pe";
	out.little_endian = true;
	out.bits = pe32plus ? 64 : 32;
	out.sleigh_id = pe_sleigh_id(machine);
	out.image_base = pe32plus ? read_u64(data.data() + opt + 24, true) : read_u32(data.data() + opt + 28, true);
	uint32_t entry_rva = read_u32(data.data() + opt + 16, true);

	size_t sect = opt + optional_size;
	for (uint16_t i = 0; i < nsections; ++i) {
		size_t p = sect + static_cast<size_t>(i) * 40;
		if (!in_range(p, 40, data.size())) {
			throw CliError("truncated PE section table in " + path);
		}
		uint32_t vsize = read_u32(data.data() + p + 8, true);
		uint32_t vaddr = read_u32(data.data() + p + 12, true);
		uint32_t raw_size = read_u32(data.data() + p + 16, true);
		uint32_t raw_ptr = read_u32(data.data() + p + 20, true);
		uint32_t chars = read_u32(data.data() + p + 36, true);
		MappedSegment seg;
		seg.vaddr = out.image_base + vaddr;
		seg.vsize = vsize ? vsize : raw_size;
		seg.file_offset = raw_ptr;
		seg.file_size = raw_size;
		seg.executable = (chars & IMAGE_SCN_MEM_EXECUTE) != 0;
		out.segments.push_back(seg);
		out.section_rva[i + 1] = vaddr;
	}
	if (out.segments.empty()) {
		throw CliError("PE has no sections: " + path);
	}
	if (entry_rva != 0) {
		out.symbols.push_back(FuncSymbol{out.image_base + entry_rva, 0, "entry"});
	}

	uint32_t export_rva = 0;
	uint32_t export_size = 0;
	size_t dd = opt + (pe32plus ? 112 : 96);
	if (in_range(dd, 8, data.size())) {
		export_rva = read_u32(data.data() + dd, true);
		export_size = read_u32(data.data() + dd + 4, true);
	}
	if (export_rva == 0 || export_size < 40) {
		return true;
	}
	uint64_t export_off = rva_to_offset(out, export_rva);
	if (export_off == UINT64_MAX || !in_range(static_cast<size_t>(export_off), 40, data.size())) {
		return true;
	}
	const uint8_t *edir = data.data() + export_off;
	uint32_t nfuncs = read_u32(edir + 20, true);
	uint32_t nnames = read_u32(edir + 24, true);
	uint32_t addr_funcs = read_u32(edir + 28, true);
	uint32_t addr_names = read_u32(edir + 32, true);
	uint32_t addr_ords = read_u32(edir + 36, true);
	uint64_t funcs_off = rva_to_offset(out, addr_funcs);
	uint64_t names_off = rva_to_offset(out, addr_names);
	uint64_t ords_off = rva_to_offset(out, addr_ords);
	if (funcs_off == UINT64_MAX || names_off == UINT64_MAX || ords_off == UINT64_MAX) {
		return true;
	}
	for (uint32_t i = 0; i < nnames; ++i) {
		size_t np = static_cast<size_t>(names_off) + i * 4;
		size_t op = static_cast<size_t>(ords_off) + i * 2;
		if (!in_range(np, 4, data.size()) || !in_range(op, 2, data.size())) {
			break;
		}
		uint32_t name_rva = read_u32(data.data() + np, true);
		uint16_t ordinal = read_u16(data.data() + op, true);
		if (ordinal >= nfuncs) {
			continue;
		}
		size_t fp = static_cast<size_t>(funcs_off) + static_cast<size_t>(ordinal) * 4;
		if (!in_range(fp, 4, data.size())) {
			continue;
		}
		uint32_t func_rva = read_u32(data.data() + fp, true);
		if (func_rva == 0) {
			continue;
		}
		uint64_t name_off = rva_to_offset(out, name_rva);
		if (name_off == UINT64_MAX || name_off >= data.size()) {
			continue;
		}
		auto end = std::find(data.begin() + static_cast<size_t>(name_off), data.end(), 0);
		std::string name(data.begin() + static_cast<size_t>(name_off), end);
		if (!name.empty()) {
			out.symbols.push_back(FuncSymbol{out.image_base + func_rva, 0, name});
		}
	}
	return true;
}
