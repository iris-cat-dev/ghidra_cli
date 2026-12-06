#include "PdbTpi.hh"

namespace {

constexpr uint16_t kLfClass = 0x1504;
constexpr uint16_t kLfStructure = 0x1505;
constexpr uint16_t kLfUnion = 0x1506;
constexpr uint16_t kLfInterface = 0x1519;
constexpr uint16_t kPropFwdref = 0x0080;
constexpr uint16_t kPropUniqueName = 0x0200;

} // namespace

bool pdb_is_class_kind(uint16_t kind)
{
	return kind == kLfClass || kind == kLfStructure || kind == kLfUnion || kind == kLfInterface;
}

bool pdb_read_cstring(const uint8_t *data, size_t size, size_t &offset, std::string &out)
{
	if (offset >= size) {
		return false;
	}
	size_t end = offset;
	while (end < size && data[end] != 0) {
		++end;
	}
	if (end >= size) {
		return false;
	}
	out.assign(reinterpret_cast<const char *>(data + offset), end - offset);
	offset = end + 1;
	return true;
}

bool pdb_read_numeric(const uint8_t *data, size_t size, size_t &offset, uint64_t &value)
{
	if (offset + 2 > size) {
		return false;
	}
	uint16_t leaf = read_u16(data + offset, true);
	if (leaf < 0x8000) {
		offset += 2;
		value = leaf;
		return true;
	}
	offset += 2;
	switch (leaf) {
	case 0x8000:
		if (offset >= size) {
			return false;
		}
		value = static_cast<uint64_t>(static_cast<int8_t>(data[offset]));
		offset += 1;
		return true;
	case 0x8001:
		if (offset + 2 > size) {
			return false;
		}
		value = static_cast<uint64_t>(static_cast<int16_t>(read_u16(data + offset, true)));
		offset += 2;
		return true;
	case 0x8002:
		if (offset + 2 > size) {
			return false;
		}
		value = read_u16(data + offset, true);
		offset += 2;
		return true;
	case 0x8003:
		if (offset + 4 > size) {
			return false;
		}
		value = static_cast<uint64_t>(static_cast<int32_t>(read_u32(data + offset, true)));
		offset += 4;
		return true;
	case 0x8004:
		if (offset + 4 > size) {
			return false;
		}
		value = read_u32(data + offset, true);
		offset += 4;
		return true;
	case 0x8009:
		if (offset + 8 > size) {
			return false;
		}
		value = static_cast<uint64_t>(static_cast<int64_t>(read_u64(data + offset, true)));
		offset += 8;
		return true;
	case 0x800a:
		if (offset + 8 > size) {
			return false;
		}
		value = read_u64(data + offset, true);
		offset += 8;
		return true;
	default:
		return false;
	}
}

bool pdb_parse_class_header(const PdbTypeRecord &rec, PdbClassHeader &out)
{
	if (rec.payload == nullptr || rec.size < 14) {
		return false;
	}
	out.property = read_u16(rec.payload + 2, true);
	out.fwdref = (out.property & kPropFwdref) != 0;
	out.fieldlist = read_u32(rec.payload + 4, true);
	size_t offset = 8;
	if (rec.kind != kLfUnion) {
		if (rec.size < 20) {
			return false;
		}
		offset = 16; // skip derived + vshape
	}
	uint64_t size = 0;
	if (!pdb_read_numeric(rec.payload, rec.size, offset, size)) {
		return false;
	}
	out.size = static_cast<uint32_t>(size);
	size_t name_off = offset;
	if (!pdb_read_cstring(rec.payload, rec.size, offset, out.name)) {
		return false;
	}
	out.name_view = std::string_view(
		reinterpret_cast<const char *>(rec.payload + name_off), out.name.size());
	if ((out.property & kPropUniqueName) != 0) {
		std::string unique;
		pdb_read_cstring(rec.payload, rec.size, offset, unique);
	}
	return !out.name.empty();
}

void PdbTypeStream::index_records(uint32_t header_size, uint32_t record_bytes)
{
	size_t begin = header_size;
	size_t end = header_size + record_bytes;
	if (end > data_.size()) {
		end = data_.size();
	}
	size_t position = begin;
	uint32_t expected = static_cast<uint32_t>(offsets_.size());
	uint32_t seen = 0;
	while (position + 4 <= end && seen < expected) {
		uint16_t length = read_u16(data_.data() + position, true);
		if (length < 2 || position + 2 + length > end) {
			break;
		}
		offsets_[seen] = static_cast<uint32_t>(position);
		if (index_class_names_) {
			uint16_t kind = read_u16(data_.data() + position + 2, true);
			if (pdb_is_class_kind(kind)) {
				PdbTypeRecord rec;
				rec.kind = kind;
				rec.payload = data_.data() + position + 4;
				rec.size = length - 2;
				PdbClassHeader header;
				if (pdb_parse_class_header(rec, header) && !header.fwdref && !header.name_view.empty()) {
					complete_class_.emplace(header.name_view, index_begin_ + seen);
				}
			}
		}
		position += 2 + length;
		++seen;
	}
}

void PdbTypeStream::load(std::vector<uint8_t> stream, bool index_class_names)
{
	data_ = std::move(stream);
	offsets_.clear();
	complete_class_.clear();
	index_class_names_ = index_class_names;
	index_begin_ = 0x1000;
	if (data_.size() < 20) {
		return;
	}
	uint32_t header_size = read_u32(data_.data() + 4, true);
	index_begin_ = read_u32(data_.data() + 8, true);
	uint32_t index_end = read_u32(data_.data() + 12, true);
	uint32_t record_bytes = read_u32(data_.data() + 16, true);
	if (header_size < 20 || header_size > data_.size() || index_end < index_begin_) {
		return;
	}
	offsets_.assign(index_end - index_begin_, 0);
	if (index_class_names_) {
		complete_class_.reserve(1 << 18);
	}
	index_records(header_size, record_bytes);
}

bool PdbTypeStream::get(uint32_t index, PdbTypeRecord &out) const
{
	if (index < index_begin_) {
		return false;
	}
	uint32_t slot = index - index_begin_;
	if (slot >= offsets_.size()) {
		return false;
	}
	uint32_t position = offsets_[slot];
	if (position == 0 || position + 4 > data_.size()) {
		return false;
	}
	uint16_t length = read_u16(data_.data() + position, true);
	if (length < 2 || position + 2 + static_cast<uint32_t>(length) > data_.size()) {
		return false;
	}
	out.kind = read_u16(data_.data() + position + 2, true);
	out.payload = data_.data() + position + 4;
	out.size = length - 2;
	return true;
}

uint32_t PdbTypeStream::complete_class(std::string_view name) const
{
	auto it = complete_class_.find(name);
	if (it == complete_class_.end()) {
		return 0;
	}
	return it->second;
}

void PdbTypeIndex::load(MsfReader &msf)
{
	if (msf.stream_count() > 2) {
		tpi_.load(msf.read_stream(2), true);
	}
	if (msf.stream_count() > 4) {
		try {
			ipi_.load(msf.read_stream(4), false);
		} catch (const CliError &) {
		}
	}
}
