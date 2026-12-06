#include "Loaders.hh"
#include "Bytes.hh"

#include <algorithm>

namespace {

constexpr uint32_t MH_MAGIC_64 = 0xfeedfacf;
constexpr uint32_t MH_CIGAM_64 = 0xcffaedfe;
constexpr uint32_t FAT_MAGIC = 0xcafebabe;
constexpr uint32_t FAT_CIGAM = 0xbebafeca;
constexpr uint32_t LC_SYMTAB = 0x2;
constexpr uint32_t LC_SEGMENT_64 = 0x19;
constexpr uint32_t LC_MAIN = 0x80000028;
constexpr int32_t CPU_TYPE_X86 = 7;
constexpr int32_t CPU_TYPE_X86_64 = static_cast<int32_t>(0x01000007);
constexpr int32_t CPU_TYPE_ARM = 12;
constexpr int32_t CPU_TYPE_ARM64 = static_cast<int32_t>(0x0100000c);
constexpr uint8_t N_STAB = 0xe0;
constexpr uint8_t N_TYPE = 0x0e;
constexpr uint8_t N_SECT = 0x0e;
constexpr uint32_t S_ATTR_PURE_INSTRUCTIONS = 0x80000000u;
constexpr uint32_t S_ATTR_SOME_INSTRUCTIONS = 0x00000400u;

std::string macho_sleigh_id(int32_t cputype)
{
	if (cputype == CPU_TYPE_X86_64) {
		return "x86:LE:64:default:gcc";
	}
	if (cputype == CPU_TYPE_X86) {
		return "x86:LE:32:default:gcc";
	}
	if (cputype == CPU_TYPE_ARM64) {
		return "AARCH64:LE:64:v8A:default";
	}
	if (cputype == CPU_TYPE_ARM) {
		return "ARM:LE:32:v7:default";
	}
	throw CliError("unsupported Mach-O CPU type " + std::to_string(cputype));
}

bool parse_thin_macho(const std::string &path, const std::vector<uint8_t> &data, size_t base, BinaryImage &out);

int32_t preferred_cputype()
{
#if defined(__aarch64__)
	return CPU_TYPE_ARM64;
#elif defined(__x86_64__)
	return CPU_TYPE_X86_64;
#else
	return CPU_TYPE_ARM64;
#endif
}

bool select_fat_slice(const std::string &path, const std::vector<uint8_t> &data, BinaryImage &out)
{
	uint32_t magic = read_u32(data.data(), true);
	bool le = magic == FAT_MAGIC;
	if (data.size() < 8) {
		throw CliError("truncated fat Mach-O: " + path);
	}
	uint32_t nfat = read_u32(data.data() + 4, le);
	int32_t want = preferred_cputype();
	size_t chosen_off = 0;
	uint32_t chosen_size = 0;
	bool found = false;
	for (uint32_t i = 0; i < nfat; ++i) {
		size_t p = 8 + static_cast<size_t>(i) * 20;
		if (!in_range(p, 20, data.size())) {
			throw CliError("truncated fat Mach-O architecture table: " + path);
		}
		int32_t cputype = static_cast<int32_t>(read_u32(data.data() + p, le));
		uint32_t offset = read_u32(data.data() + p + 8, le);
		uint32_t size = read_u32(data.data() + p + 12, le);
		if (cputype == want) {
			chosen_off = offset;
			chosen_size = size;
			found = true;
		}
	}
	if (!found) {
		throw CliError("fat Mach-O has no slice for this host architecture: " + path);
	}
	if (!in_range(chosen_off, chosen_size, data.size()) || chosen_size < 32) {
		throw CliError("fat Mach-O slice is truncated: " + path);
	}
	return parse_thin_macho(path, data, chosen_off, out);
}

bool parse_thin_macho(const std::string &path, const std::vector<uint8_t> &data, size_t base, BinaryImage &out)
{
	if (!in_range(base, 32, data.size())) {
		return false;
	}
	const uint8_t *hdr = data.data() + base;
	uint32_t magic = read_u32(hdr, true);
	if (magic != MH_MAGIC_64 && magic != MH_CIGAM_64) {
		return false;
	}
	bool le = magic == MH_MAGIC_64;
	int32_t cputype = static_cast<int32_t>(read_u32(hdr + 4, le));
	uint32_t ncmds = read_u32(hdr + 16, le);
	uint32_t sizeofcmds = read_u32(hdr + 20, le);

	out.path = path;
	out.format = "macho";
	out.bits = 64;
	out.little_endian = le;
	out.sleigh_id = macho_sleigh_id(cputype);

	if (!in_range(base + 32, sizeofcmds, data.size())) {
		throw CliError("truncated Mach-O load commands in " + path);
	}

	struct SectionInfo {
		uint64_t addr = 0;
		uint32_t flags = 0;
	};
	std::vector<SectionInfo> sections;
	uint32_t symoff = 0;
	uint32_t nsyms = 0;
	uint32_t stroff = 0;
	uint32_t strsize = 0;
	uint64_t entryoff = 0;

	size_t cursor = base + 32;
	for (uint32_t i = 0; i < ncmds; ++i) {
		if (!in_range(cursor, 8, data.size())) {
			throw CliError("truncated Mach-O load command in " + path);
		}
		uint32_t cmd = read_u32(data.data() + cursor, le);
		uint32_t cmdsize = read_u32(data.data() + cursor + 4, le);
		if (cmdsize < 8 || !in_range(cursor, cmdsize, data.size())) {
			throw CliError("invalid Mach-O load command size in " + path);
		}

		if (cmd == LC_SEGMENT_64 && cmdsize >= 72) {
			uint64_t vmaddr = read_u64(data.data() + cursor + 24, le);
			uint64_t vmsize = read_u64(data.data() + cursor + 32, le);
			uint64_t fileoff = read_u64(data.data() + cursor + 40, le);
			uint64_t filesize = read_u64(data.data() + cursor + 48, le);
			uint32_t initprot = read_u32(data.data() + cursor + 60, le);
			uint32_t nsects = read_u32(data.data() + cursor + 64, le);
			MappedSegment seg;
			seg.vaddr = vmaddr;
			seg.vsize = vmsize;
			seg.file_offset = base + fileoff;
			seg.file_size = filesize;
			seg.executable = (initprot & 0x4) != 0;
			if (out.segments.empty()) {
				out.image_base = vmaddr;
			}
			out.segments.push_back(seg);

			size_t sect = cursor + 72;
			for (uint32_t s = 0; s < nsects; ++s) {
				if (!in_range(sect, 80, data.size())) {
					break;
				}
				SectionInfo info;
				info.addr = read_u64(data.data() + sect + 32, le);
				info.flags = read_u32(data.data() + sect + 64, le);
				sections.push_back(info);
				sect += 80;
			}
		} else if (cmd == LC_SYMTAB && cmdsize >= 24) {
			symoff = read_u32(data.data() + cursor + 8, le);
			nsyms = read_u32(data.data() + cursor + 12, le);
			stroff = read_u32(data.data() + cursor + 16, le);
			strsize = read_u32(data.data() + cursor + 20, le);
		} else if (cmd == LC_MAIN && cmdsize >= 24) {
			entryoff = read_u64(data.data() + cursor + 8, le);
		}
		cursor += cmdsize;
	}

	if (out.segments.empty()) {
		throw CliError("Mach-O has no segments: " + path);
	}

	uint64_t str_abs = base + stroff;
	if (nsyms == 0 || !in_range(static_cast<size_t>(str_abs), strsize, data.size())) {
		return true;
	}
	for (uint32_t i = 0; i < nsyms; ++i) {
		size_t p = static_cast<size_t>(base + symoff) + static_cast<size_t>(i) * 16;
		if (!in_range(p, 16, data.size())) {
			break;
		}
		uint32_t n_strx = read_u32(data.data() + p, le);
		uint8_t n_type = data[p + 4];
		uint8_t n_sect = data[p + 5];
		uint64_t n_value = read_u64(data.data() + p + 8, le);
		if ((n_type & N_STAB) != 0 || (n_type & N_TYPE) != N_SECT || n_value == 0) {
			continue;
		}
		if (n_sect == 0 || n_sect > sections.size()) {
			continue;
		}
		uint32_t flags = sections[n_sect - 1].flags;
		if ((flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS)) == 0) {
			continue;
		}
		if (n_strx >= strsize) {
			continue;
		}
		size_t start = static_cast<size_t>(str_abs) + n_strx;
		if (start >= data.size()) {
			continue;
		}
		auto end = std::find(data.begin() + start, data.end(), 0);
		std::string name(data.begin() + start, end);
		if (name.empty()) {
			continue;
		}
		if (name[0] == '_') {
			name.erase(name.begin());
		}
		out.symbols.push_back(FuncSymbol{n_value, 0, name});
	}
	if (entryoff != 0) {
		for (const auto &seg : out.segments) {
			uint64_t local_off = seg.file_offset - base;
			if (entryoff >= local_off && entryoff < local_off + seg.file_size) {
				uint64_t entry_va = seg.vaddr + (entryoff - local_off);
				bool has_main = false;
				for (const auto &sym : out.symbols) {
					if (sym.name == "main") {
						has_main = true;
						break;
					}
				}
				if (!has_main) {
					out.symbols.push_back(FuncSymbol{entry_va, 0, "main"});
				}
				break;
			}
		}
	}
	return true;
}

} // namespace

bool try_load_macho(const std::string &path, const std::vector<uint8_t> &data, BinaryImage &out)
{
	if (data.size() < 8) {
		return false;
	}
	uint32_t magic = read_u32(data.data(), true);
	if (magic == FAT_MAGIC || magic == FAT_CIGAM) {
		return select_fat_slice(path, data, out);
	}
	return parse_thin_macho(path, data, 0, out);
}
