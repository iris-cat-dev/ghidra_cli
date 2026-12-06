#include "Loaders.hh"
#include "Bytes.hh"

#include <algorithm>

namespace {

constexpr uint16_t EM_386 = 3;
constexpr uint16_t EM_MIPS = 8;
constexpr uint16_t EM_PPC = 20;
constexpr uint16_t EM_PPC64 = 21;
constexpr uint16_t EM_ARM = 40;
constexpr uint16_t EM_X86_64 = 62;
constexpr uint16_t EM_AARCH64 = 183;
constexpr uint16_t EM_RISCV = 243;

constexpr uint32_t PT_LOAD = 1;
constexpr uint32_t PF_X = 1;
constexpr uint32_t SHT_SYMTAB = 2;
constexpr uint32_t SHT_DYNSYM = 11;
constexpr uint8_t STT_FUNC = 2;
constexpr uint16_t SHN_UNDEF = 0;

std::string elf_sleigh_id(uint16_t machine, bool le, int bits, const std::string &compiler)
{
	auto with = [&](const std::string &base) { return base + ":" + compiler; };
	switch (machine) {
	case EM_X86_64:
		return with("x86:LE:64:default");
	case EM_386:
		return with("x86:LE:32:default");
	case EM_AARCH64:
		return le ? with("AARCH64:LE:64:v8A") : with("AARCH64:BE:64:v8A");
	case EM_ARM:
		return le ? with("ARM:LE:32:v7") : with("ARM:BE:32:v7");
	case EM_MIPS:
		if (bits == 64) {
			return le ? with("MIPS:LE:64:default") : with("MIPS:BE:64:default");
		}
		return le ? with("MIPS:LE:32:default") : with("MIPS:BE:32:default");
	case EM_PPC64:
		return le ? with("PowerPC:LE:64:default") : with("PowerPC:BE:64:default");
	case EM_PPC:
		return le ? with("PowerPC:LE:32:default") : with("PowerPC:BE:32:default");
	case EM_RISCV:
		if (bits == 64) {
			return with("RISCV:LE:64:default");
		}
		return with("RISCV:LE:32:default");
	default:
		throw CliError("unsupported ELF machine type " + std::to_string(machine));
	}
}

std::string read_strtab(const std::vector<uint8_t> &data, uint64_t off, uint64_t size, uint32_t name)
{
	if (static_cast<uint64_t>(name) >= size) {
		return {};
	}
	size_t start = static_cast<size_t>(off + name);
	if (start >= data.size()) {
		return {};
	}
	auto end = std::find(data.begin() + start, data.end(), 0);
	return std::string(data.begin() + start, end);
}

void parse_symtab(
	const std::vector<uint8_t> &data,
	bool le,
	bool elf64,
	uint64_t offset,
	uint64_t size,
	uint64_t entsize,
	uint64_t str_off,
	uint64_t str_size,
	std::vector<FuncSymbol> &symbols)
{
	if (entsize == 0) {
		entsize = elf64 ? 24 : 16;
	}
	for (uint64_t pos = 0; pos + entsize <= size; pos += entsize) {
		size_t p = static_cast<size_t>(offset + pos);
		if (!in_range(p, static_cast<size_t>(entsize), data.size())) {
			break;
		}
		uint32_t name;
		uint64_t value;
		uint64_t sz;
		uint8_t info;
		uint16_t shndx;
		if (elf64) {
			name = read_u32(data.data() + p, le);
			info = data[p + 4];
			shndx = read_u16(data.data() + p + 6, le);
			value = read_u64(data.data() + p + 8, le);
			sz = read_u64(data.data() + p + 16, le);
		} else {
			name = read_u32(data.data() + p, le);
			value = read_u32(data.data() + p + 4, le);
			sz = read_u32(data.data() + p + 8, le);
			info = data[p + 12];
			shndx = read_u16(data.data() + p + 14, le);
		}
		if ((info & 0xf) != STT_FUNC || shndx == SHN_UNDEF || value == 0) {
			continue;
		}
		std::string nm = read_strtab(data, str_off, str_size, name);
		if (nm.empty() || nm[0] == '.') {
			continue;
		}
		symbols.push_back(FuncSymbol{value, sz, nm});
	}
}

} // namespace

bool try_load_elf(const std::string &path, const std::vector<uint8_t> &data, BinaryImage &out)
{
	if (data.size() < 64 || data[0] != 0x7f || data[1] != 'E' || data[2] != 'L' || data[3] != 'F') {
		return false;
	}

	bool elf64 = data[4] == 2;
	bool le = data[5] != 2;
	if (data[4] != 1 && data[4] != 2) {
		throw CliError("unsupported ELF class in " + path);
	}

	const uint8_t *eh = data.data();
	uint16_t machine = read_u16(eh + 18, le);
	uint64_t phoff = elf64 ? read_u64(eh + 32, le) : read_u32(eh + 28, le);
	uint64_t shoff = elf64 ? read_u64(eh + 40, le) : read_u32(eh + 32, le);
	uint64_t entry = elf64 ? read_u64(eh + 24, le) : read_u32(eh + 24, le);
	uint16_t phentsize = read_u16(eh + (elf64 ? 54 : 42), le);
	uint16_t phnum = read_u16(eh + (elf64 ? 56 : 44), le);
	uint16_t shentsize = read_u16(eh + (elf64 ? 58 : 46), le);
	uint16_t shnum = read_u16(eh + (elf64 ? 60 : 48), le);

	out.path = path;
	out.format = "elf";
	out.bits = elf64 ? 64 : 32;
	out.little_endian = le;
	out.image_base = 0;
	out.sleigh_id = elf_sleigh_id(machine, le, out.bits, "gcc");

	for (uint16_t i = 0; i < phnum; ++i) {
		size_t p = static_cast<size_t>(phoff + static_cast<uint64_t>(i) * phentsize);
		if (!in_range(p, phentsize, data.size())) {
			throw CliError("truncated ELF program headers in " + path);
		}
		uint32_t type = read_u32(data.data() + p, le);
		if (type != PT_LOAD) {
			continue;
		}
		MappedSegment seg;
		if (elf64) {
			uint32_t flags = read_u32(data.data() + p + 4, le);
			seg.file_offset = read_u64(data.data() + p + 8, le);
			seg.vaddr = read_u64(data.data() + p + 16, le);
			seg.file_size = read_u64(data.data() + p + 32, le);
			seg.vsize = read_u64(data.data() + p + 40, le);
			seg.executable = (flags & PF_X) != 0;
		} else {
			seg.file_offset = read_u32(data.data() + p + 4, le);
			seg.vaddr = read_u32(data.data() + p + 8, le);
			seg.file_size = read_u32(data.data() + p + 16, le);
			seg.vsize = read_u32(data.data() + p + 20, le);
			uint32_t flags = read_u32(data.data() + p + 24, le);
			seg.executable = (flags & PF_X) != 0;
		}
		if (i == 0 || out.image_base == 0) {
			out.image_base = seg.vaddr;
		}
		out.segments.push_back(seg);
	}
	if (out.segments.empty()) {
		throw CliError("ELF has no PT_LOAD segments: " + path);
	}

	struct Section {
		uint32_t type = 0;
		uint32_t link = 0;
		uint64_t offset = 0;
		uint64_t size = 0;
		uint64_t entsize = 0;
	};
	std::vector<Section> sections(shnum);
	for (uint16_t i = 0; i < shnum; ++i) {
		size_t p = static_cast<size_t>(shoff + static_cast<uint64_t>(i) * shentsize);
		if (!in_range(p, shentsize, data.size())) {
			break;
		}
		Section &sec = sections[i];
		if (elf64) {
			sec.type = read_u32(data.data() + p + 4, le);
			sec.offset = read_u64(data.data() + p + 24, le);
			sec.size = read_u64(data.data() + p + 32, le);
			sec.link = read_u32(data.data() + p + 40, le);
			sec.entsize = read_u64(data.data() + p + 56, le);
		} else {
			sec.type = read_u32(data.data() + p + 4, le);
			sec.offset = read_u32(data.data() + p + 16, le);
			sec.size = read_u32(data.data() + p + 20, le);
			sec.link = read_u32(data.data() + p + 24, le);
			sec.entsize = read_u32(data.data() + p + 36, le);
		}
	}

	for (const auto &sec : sections) {
		if (sec.type != SHT_SYMTAB && sec.type != SHT_DYNSYM) {
			continue;
		}
		if (sec.link >= sections.size()) {
			continue;
		}
		const Section &strtab = sections[sec.link];
		parse_symtab(data, le, elf64, sec.offset, sec.size, sec.entsize, strtab.offset, strtab.size, out.symbols);
	}
	bool has_main = false;
	for (const auto &sym : out.symbols) {
		if (sym.name == "main") {
			has_main = true;
			break;
		}
	}
	if (!has_main && entry != 0) {
		out.symbols.push_back(FuncSymbol{entry, 0, "main"});
	}
	return true;
}
