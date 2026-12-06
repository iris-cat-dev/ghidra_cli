#include "MappedLoadImage.hh"

#include <algorithm>
#include <cstring>
#include <sstream>

using namespace ghidra;

MappedLoadImage::MappedLoadImage(const std::string &path, const std::vector<MappedSegment> &segments)
	: LoadImage(path), path_(path), segments_(segments)
{
	file_.open(path_, std::ios::binary);
	if (!file_) {
		throw CliError("unable to open image: " + path_);
	}
}

void MappedLoadImage::loadFill(uint1 *ptr, int4 size, const Address &addr)
{
	uintb cur = addr.getOffset();
	int4 remaining = size;
	int4 written = 0;
	std::memset(ptr, 0, size);

	while (remaining > 0) {
		const MappedSegment *hit = nullptr;
		for (const auto &seg : segments_) {
			if (cur >= seg.vaddr && cur < seg.vaddr + seg.vsize) {
				hit = &seg;
				break;
			}
		}
		if (hit == nullptr) {
			if (written == 0) {
				std::ostringstream errmsg;
				errmsg << "Unable to load " << size << " bytes at " << addr.getShortcut();
				addr.printRaw(errmsg);
				throw DataUnavailError(errmsg.str());
			}
			return;
		}

		uint64_t seg_off = cur - hit->vaddr;
		int4 chunk = remaining;
		if (seg_off + static_cast<uint64_t>(chunk) > hit->vsize) {
			chunk = static_cast<int4>(hit->vsize - seg_off);
		}

		if (seg_off < hit->file_size) {
			uint64_t file_avail = hit->file_size - seg_off;
			int4 file_chunk = chunk;
			if (static_cast<uint64_t>(file_chunk) > file_avail) {
				file_chunk = static_cast<int4>(file_avail);
			}
			file_.seekg(static_cast<std::streamoff>(hit->file_offset + seg_off));
			file_.read(reinterpret_cast<char *>(ptr + written), file_chunk);
			if (file_.gcount() != file_chunk) {
				throw DataUnavailError("short read from " + path_);
			}
		}

		written += chunk;
		remaining -= chunk;
		cur += static_cast<uintb>(chunk);
	}
}

std::string MappedLoadImage::getArchType() const
{
	return "mapped";
}

void MappedLoadImage::adjustVma(long adjust)
{
	for (auto &seg : segments_) {
		seg.vaddr += static_cast<uint64_t>(adjust);
	}
}
