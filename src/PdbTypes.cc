#include "PdbTypes.hh"

#include "error.hh"

#include <algorithm>
#include <sstream>

using namespace ghidra;

namespace {

class TypeFactoryCli : public TypeFactory {
public:
	static void define_struct(
		TypeFactory *factory,
		const std::vector<TypeField> &fields,
		TypeStruct *st,
		int4 size,
		int4 align)
	{
		static_cast<TypeFactoryCli *>(factory)->setFields(
			fields, std::vector<TypeBitField>{}, st, size, align, 0);
	}
};

constexpr uint16_t kLfModifier = 0x1001;
constexpr uint16_t kLfPointer = 0x1002;
constexpr uint16_t kLfProcedure = 0x1008;
constexpr uint16_t kLfMfunction = 0x1009;
constexpr uint16_t kLfArglist = 0x1201;
constexpr uint16_t kLfFieldlist = 0x1203;
constexpr uint16_t kLfBitfield = 0x1205;
constexpr uint16_t kLfArray = 0x1503;
constexpr uint16_t kLfUnion = 0x1506;
constexpr uint16_t kLfEnum = 0x1507;
constexpr uint16_t kLfBclass = 0x1400;
constexpr uint16_t kLfVbclass = 0x1401;
constexpr uint16_t kLfIvbclass = 0x1402;
constexpr uint16_t kLfFriendfcn = 0x1403;
constexpr uint16_t kLfIndex = 0x1404;
constexpr uint16_t kLfMember = 0x1405;
constexpr uint16_t kLfStmember = 0x1406;
constexpr uint16_t kLfMethod = 0x1407;
constexpr uint16_t kLfNesttype = 0x1408;
constexpr uint16_t kLfVfunctab = 0x1409;
constexpr uint16_t kLfFriendcls = 0x140a;
constexpr uint16_t kLfOnemethod = 0x140b;
constexpr uint16_t kLfVfuncoff = 0x140c;
constexpr uint16_t kLfNesttypeex = 0x140d;
constexpr uint16_t kLfMembermodify = 0x140e;
constexpr uint16_t kLfEnumerate = 0x1502;
constexpr uint16_t kLfFriendfcnLong = 0x150c;
constexpr uint16_t kLfMemberLong = 0x150d;
constexpr uint16_t kLfStmemberLong = 0x150e;
constexpr uint16_t kLfMethodLong = 0x150f;
constexpr uint16_t kLfNesttypeLong = 0x1510;
constexpr uint16_t kLfOnemethodLong = 0x1511;
constexpr uint16_t kLfNesttypeexLong = 0x1512;
constexpr uint16_t kLfMembermodifyLong = 0x1513;
constexpr uint16_t kLfBinterface = 0x151a;
constexpr uint16_t kLfFuncId = 0x1601;
constexpr uint16_t kLfMfuncId = 0x1602;
constexpr int kMaxCompletedClasses = 1024;

bool leaf_is(uint16_t kind, uint16_t a, uint16_t b)
{
	return kind == a || kind == b;
}

void align4(size_t &offset)
{
	offset = (offset + 3) & ~static_cast<size_t>(3);
}

void skip_fieldlist_padding(const uint8_t *data, size_t size, size_t &offset)
{
	while (offset < size && data[offset] >= 0xf0) {
		unsigned n = static_cast<unsigned>(data[offset] & 0x0f);
		if (n == 0) {
			++offset;
			continue;
		}
		if (offset + n > size) {
			offset = size;
			return;
		}
		offset += n;
	}
}

bool intro_virtual(uint16_t attrs)
{
	uint16_t mprop = (attrs >> 2) & 7;
	return mprop == 4 || mprop == 6;
}

std::string field_name_or_offset(const std::string &name, int offset)
{
	if (!name.empty()) {
		return name;
	}
	std::ostringstream oss;
	oss << "field_0x" << std::hex << offset;
	return oss.str();
}

} // namespace

PdbTypeBuilder::PdbTypeBuilder(PdbTypeIndex *index, TypeFactory *types, int pointer_size)
	: index_(index), types_(types), pointer_size_(pointer_size > 0 ? pointer_size : 8)
{
}

Datatype *PdbTypeBuilder::unknown_bytes(int size)
{
	if (size <= 0) {
		size = 1;
	}
	return types_->getBase(size, TYPE_UNKNOWN);
}

Datatype *PdbTypeBuilder::primitive(uint32_t index)
{
	uint32_t mode = (index >> 8) & 7;
	uint32_t base = index & 0xff;
	Datatype *dt = nullptr;
	switch (base) {
	case 0x03:
		dt = types_->getTypeVoid();
		break;
	case 0x08:
	case 0x22:
	case 0x75:
		dt = types_->getBase(4, TYPE_UINT);
		break;
	case 0x10:
	case 0x68:
	case 0x70:
		dt = types_->getBase(1, TYPE_INT);
		break;
	case 0x11:
	case 0x72:
		dt = types_->getBase(2, TYPE_INT);
		break;
	case 0x12:
	case 0x74:
		dt = types_->getBase(4, TYPE_INT);
		break;
	case 0x13:
	case 0x76:
		dt = types_->getBase(8, TYPE_INT);
		break;
	case 0x20:
	case 0x69:
		dt = types_->getBase(1, TYPE_UINT);
		break;
	case 0x21:
	case 0x73:
		dt = types_->getBase(2, TYPE_UINT);
		break;
	case 0x23:
	case 0x77:
		dt = types_->getBase(8, TYPE_UINT);
		break;
	case 0x30:
		dt = types_->getBase(1, TYPE_BOOL);
		break;
	case 0x31:
		dt = types_->getBase(2, TYPE_BOOL);
		break;
	case 0x32:
		dt = types_->getBase(4, TYPE_BOOL);
		break;
	case 0x33:
		dt = types_->getBase(8, TYPE_BOOL);
		break;
	case 0x40:
		dt = types_->getBase(4, TYPE_FLOAT);
		break;
	case 0x41:
		dt = types_->getBase(8, TYPE_FLOAT);
		break;
	case 0x71:
		dt = types_->getBase(2, TYPE_UINT);
		break;
	case 0x7a:
		dt = types_->getBase(2, TYPE_UINT);
		break;
	case 0x7b:
		dt = types_->getBase(4, TYPE_UINT);
		break;
	case 0x00:
	case 0x07:
		dt = types_->getTypeVoid();
		break;
	default:
		dt = unknown_bytes(pointer_size_);
		break;
	}
	if (mode == 0) {
		return dt;
	}
	return types_->getTypePointer(pointer_size_, dt, 1);
}

uint32_t PdbTypeBuilder::resolve_ipi_function(uint32_t index)
{
	PdbTypeRecord rec;
	if (index_ == nullptr || !index_->get_ipi(index, rec)) {
		return 0;
	}
	if ((rec.kind == kLfFuncId || rec.kind == kLfMfuncId) && rec.size >= 8) {
		return read_u32(rec.payload + 4, true);
	}
	return 0;
}

void PdbTypeBuilder::define_complete_struct(
	TypeStruct *st,
	const std::vector<TypeField> &fields,
	int size)
{
	if (st == nullptr || !st->isIncomplete()) {
		return;
	}
	int struct_size = size > 0 ? size : pointer_size_;
	try {
		TypeFactoryCli::define_struct(types_, fields, st, struct_size, pointer_size_);
	} catch (const LowlevelError &) {
	}
}

TypeStruct *PdbTypeBuilder::struct_stub(const PdbClassHeader &header, uint32_t index, uint32_t complete_index)
{
	std::string name = header.name;
	if (name.empty()) {
		std::ostringstream oss;
		oss << "anon_" << std::hex << complete_index;
		name = oss.str();
	}
	TypeStruct *st = nullptr;
	Datatype *existing = types_->findByName(name);
	if (existing != nullptr && existing->getMetatype() == TYPE_STRUCT) {
		st = static_cast<TypeStruct *>(existing);
	} else {
		st = types_->getTypeStruct(name);
	}
	cache_[index] = st;
	cache_[complete_index] = st;
	return st;
}

void PdbTypeBuilder::collect_fields(
	uint32_t fieldlist,
	int base_offset,
	int pointer_depth,
	std::vector<TypeField> &fields)
{
	if (fieldlist == 0 || index_ == nullptr) {
		return;
	}
	if (!fieldlist_stack_.insert(fieldlist).second) {
		return;
	}
	PdbTypeRecord rec;
	if (!index_->get_tpi(fieldlist, rec) || rec.kind != kLfFieldlist) {
		fieldlist_stack_.erase(fieldlist);
		return;
	}
	size_t offset = 0;
	int guard = 0;
	while (offset + 2 <= rec.size && guard++ < 100000) {
		skip_fieldlist_padding(rec.payload, rec.size, offset);
		if (offset + 2 > rec.size) {
			break;
		}
		uint16_t kind = read_u16(rec.payload + offset, true);
		size_t item = offset + 2;
		if (kind == kLfIndex) {
			if (item + 6 > rec.size) {
				break;
			}
			uint32_t next = read_u32(rec.payload + item + 2, true);
			collect_fields(next, base_offset, pointer_depth, fields);
			break;
		}
		if (kind == kLfBclass || kind == kLfBinterface) {
			if (item + 6 > rec.size) {
				break;
			}
			uint32_t base_type = read_u32(rec.payload + item + 2, true);
			size_t num_off = item + 6;
			uint64_t rel = 0;
			if (!pdb_read_numeric(rec.payload, rec.size, num_off, rel)) {
				break;
			}
			PdbTypeRecord base_rec;
			if (index_->get_tpi(base_type, base_rec) && pdb_is_class_kind(base_rec.kind)) {
				PdbClassHeader header;
				if (pdb_parse_class_header(base_rec, header)) {
					uint32_t complete = header.fwdref ? index_->complete_class(header.name) : base_type;
					if (complete == 0) {
						complete = base_type;
					}
					if (base_stack_.insert(complete).second) {
						PdbTypeRecord complete_rec;
						if (index_->get_tpi(complete, complete_rec)) {
							PdbClassHeader full;
							if (pdb_parse_class_header(complete_rec, full) && full.fieldlist) {
								collect_fields(
									full.fieldlist, base_offset + static_cast<int>(rel), pointer_depth, fields);
							}
						}
						base_stack_.erase(complete);
					}
				}
			}
			align4(num_off);
			offset = num_off;
			continue;
		}
		if (leaf_is(kind, kLfMember, kLfMemberLong)) {
			if (item + 6 > rec.size) {
				break;
			}
			uint32_t type_index = read_u32(rec.payload + item + 2, true);
			size_t num_off = item + 6;
			uint64_t rel = 0;
			std::string name;
			if (!pdb_read_numeric(rec.payload, rec.size, num_off, rel) ||
				!pdb_read_cstring(rec.payload, rec.size, num_off, name)) {
				break;
			}
			int abs_off = base_offset + static_cast<int>(rel);
			if (abs_off >= 0) {
				Datatype *dt = nullptr;
				try {
					dt = resolve_index(type_index, pointer_depth, false);
				} catch (const LowlevelError &) {
					dt = nullptr;
				}
				if (dt == nullptr) {
					dt = unknown_bytes(pointer_size_);
				}
				fields.emplace_back(
					static_cast<int4>(fields.size()), abs_off, field_name_or_offset(name, abs_off), dt);
			}
			align4(num_off);
			offset = num_off;
			continue;
		}
		if (leaf_is(kind, kLfStmember, kLfStmemberLong)) {
			if (item + 6 > rec.size) {
				break;
			}
			size_t name_off = item + 6;
			std::string name;
			if (!pdb_read_cstring(rec.payload, rec.size, name_off, name)) {
				break;
			}
			align4(name_off);
			offset = name_off;
			continue;
		}
		if (leaf_is(kind, kLfOnemethod, kLfOnemethodLong)) {
			if (item + 6 > rec.size) {
				break;
			}
			uint16_t attrs = read_u16(rec.payload + item, true);
			size_t name_off = item + 6;
			if (intro_virtual(attrs)) {
				if (name_off + 4 > rec.size) {
					break;
				}
				name_off += 4;
			}
			std::string name;
			if (!pdb_read_cstring(rec.payload, rec.size, name_off, name)) {
				break;
			}
			align4(name_off);
			offset = name_off;
			continue;
		}
		if (leaf_is(kind, kLfMethod, kLfMethodLong)) {
			if (item + 6 > rec.size) {
				break;
			}
			size_t name_off = item + 6;
			std::string name;
			if (!pdb_read_cstring(rec.payload, rec.size, name_off, name)) {
				break;
			}
			align4(name_off);
			offset = name_off;
			continue;
		}
		if (leaf_is(kind, kLfNesttype, kLfNesttypeLong) ||
			leaf_is(kind, kLfNesttypeex, kLfNesttypeexLong) ||
			leaf_is(kind, kLfMembermodify, kLfMembermodifyLong)) {
			if (item + 6 > rec.size) {
				break;
			}
			size_t name_off = item + 6;
			std::string name;
			if (!pdb_read_cstring(rec.payload, rec.size, name_off, name)) {
				break;
			}
			align4(name_off);
			offset = name_off;
			continue;
		}
		if (kind == kLfEnumerate) {
			if (item + 2 > rec.size) {
				break;
			}
			size_t num_off = item + 2;
			uint64_t dummy = 0;
			std::string name;
			if (!pdb_read_numeric(rec.payload, rec.size, num_off, dummy) ||
				!pdb_read_cstring(rec.payload, rec.size, num_off, name)) {
				break;
			}
			align4(num_off);
			offset = num_off;
			continue;
		}
		if (kind == kLfVfunctab) {
			offset = item + 6;
			align4(offset);
			continue;
		}
		if (kind == kLfVfuncoff) {
			offset = item + 10;
			align4(offset);
			continue;
		}
		if (kind == kLfFriendcls) {
			offset = item + 6;
			align4(offset);
			continue;
		}
		if (leaf_is(kind, kLfFriendfcn, kLfFriendfcnLong)) {
			if (item + 6 > rec.size) {
				break;
			}
			size_t name_off = item + 6;
			std::string name;
			if (!pdb_read_cstring(rec.payload, rec.size, name_off, name)) {
				break;
			}
			align4(name_off);
			offset = name_off;
			continue;
		}
		if (kind == kLfVbclass || kind == kLfIvbclass) {
			if (item + 10 > rec.size) {
				break;
			}
			size_t num_off = item + 10;
			uint64_t dummy = 0;
			if (!pdb_read_numeric(rec.payload, rec.size, num_off, dummy) ||
				!pdb_read_numeric(rec.payload, rec.size, num_off, dummy)) {
				break;
			}
			align4(num_off);
			offset = num_off;
			continue;
		}
		break;
	}
	fieldlist_stack_.erase(fieldlist);
}

Datatype *PdbTypeBuilder::complete_class(uint32_t index, const PdbTypeRecord &rec, int pointer_depth)
{
	PdbClassHeader header;
	if (!pdb_parse_class_header(rec, header)) {
		return unknown_bytes(pointer_size_);
	}
	uint32_t complete_index = index;
	if (header.fwdref) {
		uint32_t found = index_->complete_class(header.name);
		if (found != 0) {
			complete_index = found;
		}
	}
	auto cached = cache_.find(complete_index);
	if (cached != cache_.end() && cached->second != nullptr) {
		Datatype *dt = cached->second;
		if (!dt->isIncomplete() || completing_.count(complete_index)) {
			return dt;
		}
	}

	PdbTypeRecord full_rec = rec;
	PdbClassHeader full = header;
	if (complete_index != index) {
		if (!index_->get_tpi(complete_index, full_rec) || !pdb_parse_class_header(full_rec, full)) {
			full = header;
			full_rec = rec;
		}
	}

	TypeStruct *st = struct_stub(full.name.empty() ? header : full, index, complete_index);
	if (!st->isIncomplete()) {
		return st;
	}
	if (!completing_.insert(complete_index).second) {
		return st;
	}
	++completed_count_;

	std::vector<TypeField> fields;
	if (full.fieldlist != 0) {
		collect_fields(full.fieldlist, 0, pointer_depth, fields);
	}
	std::sort(fields.begin(), fields.end(), [](const TypeField &a, const TypeField &b) {
		if (a.offset != b.offset) {
			return a.offset < b.offset;
		}
		return a.ident < b.ident;
	});
	std::vector<TypeField> kept;
	int next_free = 0;
	for (auto &field : fields) {
		if (field.offset < next_free || field.type == nullptr) {
			continue;
		}
		int sz = field.type->getSize();
		if (sz <= 0) {
			sz = 1;
		}
		field.ident = static_cast<int4>(kept.size());
		kept.push_back(field);
		next_free = field.offset + sz;
	}
	int struct_size = static_cast<int>(full.size);
	if (struct_size < next_free) {
		struct_size = next_free;
	}
	define_complete_struct(st, kept, struct_size);
	completing_.erase(complete_index);
	return st;
}

Datatype *PdbTypeBuilder::resolve_index(uint32_t index, int pointer_depth, bool through_pointer)
{
	if (index == 0 || types_ == nullptr) {
		return unknown_bytes(pointer_size_);
	}
	if (index < 0x1000) {
		return primitive(index);
	}
	auto cached = cache_.find(index);
	if (cached != cache_.end() && cached->second != nullptr) {
		Datatype *dt = cached->second;
		type_metatype meta = dt->getMetatype();
		if (meta == TYPE_PTR) {
			if (pointer_depth <= 0) {
				return dt;
			}
			auto *pt = dynamic_cast<TypePointer *>(dt);
			if (pt != nullptr && pt->getPtrTo() != nullptr && !pt->getPtrTo()->isIncomplete()) {
				return dt;
			}
		} else if (meta == TYPE_STRUCT) {
			if (!dt->isIncomplete()) {
				return dt;
			}
			if (through_pointer && (pointer_depth <= 0 || completing_.count(index))) {
				return dt;
			}
		} else {
			return dt;
		}
	}

	PdbTypeRecord rec;
	if (index_ == nullptr || !index_->get_tpi(index, rec)) {
		return unknown_bytes(pointer_size_);
	}

	if (rec.kind == kLfModifier && rec.size >= 4) {
		uint32_t modified = read_u32(rec.payload, true);
		Datatype *dt = resolve_index(modified, pointer_depth, through_pointer);
		cache_[index] = dt;
		return dt;
	}
	if (rec.kind == kLfPointer && rec.size >= 8) {
		uint32_t utype = read_u32(rec.payload, true);
		uint32_t attr = read_u32(rec.payload + 4, true);
		int size = static_cast<int>((attr >> 13) & 0x3f);
		if (size == 0) {
			size = pointer_size_;
		}
		int follow = pointer_depth;
		if (completed_count_ >= kMaxCompletedClasses) {
			follow = 0;
		}
		Datatype *inner = resolve_index(utype, follow, true);
		Datatype *dt = types_->getTypePointer(size, inner, 1);
		cache_[index] = dt;
		return dt;
	}
	if (rec.kind == kLfArray && rec.size >= 8) {
		uint32_t elem = read_u32(rec.payload, true);
		size_t num_off = 8;
		uint64_t nbytes = 0;
		pdb_read_numeric(rec.payload, rec.size, num_off, nbytes);
		Datatype *elem_dt = resolve_index(elem, pointer_depth, false);
		int elem_size = elem_dt != nullptr ? elem_dt->getSize() : 0;
		if (elem_size <= 0 || nbytes == 0) {
			Datatype *dt = unknown_bytes(static_cast<int>(nbytes == 0 ? pointer_size_ : nbytes));
			cache_[index] = dt;
			return dt;
		}
		int count = static_cast<int>(nbytes / static_cast<uint64_t>(elem_size));
		if (count <= 0) {
			count = 1;
		}
		Datatype *dt = types_->getTypeArray(count, elem_dt);
		cache_[index] = dt;
		return dt;
	}
	if (rec.kind == kLfBitfield && rec.size >= 6) {
		uint32_t underlying = read_u32(rec.payload, true);
		Datatype *dt = resolve_index(underlying, pointer_depth, false);
		cache_[index] = dt;
		return dt;
	}
	if (rec.kind == kLfEnum && rec.size >= 12) {
		uint32_t utype = read_u32(rec.payload + 4, true);
		Datatype *dt = resolve_index(utype, pointer_depth, false);
		cache_[index] = dt;
		return dt;
	}
	if (pdb_is_class_kind(rec.kind)) {
		PdbClassHeader header;
		if (!pdb_parse_class_header(rec, header)) {
			return unknown_bytes(pointer_size_);
		}
		uint32_t complete = header.fwdref ? index_->complete_class(header.name) : index;
		if (complete == 0) {
			complete = index;
		}
		PdbClassHeader named = header;
		PdbTypeRecord named_rec = rec;
		if (complete != index && index_->get_tpi(complete, named_rec)) {
			pdb_parse_class_header(named_rec, named);
		}
		if (through_pointer) {
			TypeStruct *st = struct_stub(named.name.empty() ? header : named, index, complete);
			int follow = pointer_depth;
			if (completed_count_ >= kMaxCompletedClasses) {
				follow = 0;
			}
			if (follow > 0 && st->isIncomplete()) {
				return complete_class(
					complete, named_rec.payload != nullptr ? named_rec : rec, follow - 1);
			}
			return st;
		}
		if (pointer_depth <= 0) {
			TypeStruct *st = struct_stub(named.name.empty() ? header : named, index, complete);
			if (st->isIncomplete() && completing_.count(complete) == 0) {
				int sz = static_cast<int>(named.size != 0 ? named.size : header.size);
				define_complete_struct(st, {}, sz);
			}
			return st;
		}
		return complete_class(complete, named_rec.payload != nullptr ? named_rec : rec, pointer_depth);
	}
	return unknown_bytes(pointer_size_);
}

PdbMethodType PdbTypeBuilder::resolve_function(uint32_t type_index, bool from_ipi, int pointer_depth)
{
	PdbMethodType result;
	if (index_ == nullptr || types_ == nullptr || type_index == 0) {
		return result;
	}
	uint32_t tpi_index = type_index;
	if (from_ipi) {
		tpi_index = resolve_ipi_function(type_index);
		if (tpi_index == 0) {
			return result;
		}
	}
	PdbTypeRecord rec;
	if (!index_->get_tpi(tpi_index, rec)) {
		return result;
	}
	while (rec.kind == kLfModifier && rec.size >= 4) {
		uint32_t modified = read_u32(rec.payload, true);
		if (!index_->get_tpi(modified, rec)) {
			return result;
		}
	}
	if (rec.kind == kLfMfunction && rec.size >= 24) {
		uint32_t rv = read_u32(rec.payload, true);
		uint32_t classtype = read_u32(rec.payload + 4, true);
		uint32_t this_index = read_u32(rec.payload + 8, true);
		uint16_t parmcount = read_u16(rec.payload + 14, true);
		result.param_count = parmcount;
		result.is_method = this_index != 0;
		result.return_type = resolve_index(rv, 0, false);
		Datatype *cls = nullptr;
		if (classtype >= 0x1000) {
			PdbTypeRecord class_rec;
			if (index_->get_tpi(classtype, class_rec) && pdb_is_class_kind(class_rec.kind)) {
				PdbClassHeader header;
				if (pdb_parse_class_header(class_rec, header)) {
					result.class_name = header.name;
				}
				if (result.is_method) {
					int depth = pointer_depth < 0 ? 0 : pointer_depth;
					try {
						cls = complete_class(classtype, class_rec, depth);
					} catch (const LowlevelError &) {
						cls = nullptr;
					}
				}
			}
		}
		if (cls != nullptr) {
			result.this_type = types_->getTypePointer(pointer_size_, cls, 1);
		}
		return result;
	}
	if (rec.kind == kLfProcedure && rec.size >= 8) {
		uint32_t rv = read_u32(rec.payload, true);
		uint16_t parmcount = read_u16(rec.payload + 6, true);
		result.param_count = parmcount;
		result.return_type = resolve_index(rv, 0, false);
		result.is_method = false;
		return result;
	}
	return result;
}
