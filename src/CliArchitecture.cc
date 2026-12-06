#include "CliArchitecture.hh"
#include "MappedLoadImage.hh"
#include "PdbTypes.hh"

#include "funcdata.hh"
#include "libdecomp.hh"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <map>
#include <memory>
#include <sstream>

using namespace ghidra;

namespace {

std::string fold(std::string value)
{
	std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) {
		return static_cast<char>(std::tolower(c));
	});
	return value;
}

bool prefer_symbol_name(const std::string &candidate, const std::string &current)
{
	bool cand_ns = candidate.find("::") != std::string::npos;
	bool cur_ns = current.find("::") != std::string::npos;
	if (cand_ns != cur_ns) {
		return cand_ns;
	}
	return candidate.size() > current.size();
}

const FuncSymbol *better_symbol(const FuncSymbol *current, const FuncSymbol *candidate)
{
	if (current == nullptr) {
		return candidate;
	}
	if (candidate->size != current->size) {
		return candidate->size > current->size ? candidate : current;
	}
	if (candidate->type_index != current->type_index) {
		return candidate->type_index != 0 ? candidate : current;
	}
	if (prefer_symbol_name(candidate->name, current->name)) {
		return candidate;
	}
	return current;
}

void remember_symbol(std::map<uint64_t, const FuncSymbol *> &by_addr, const FuncSymbol *sym)
{
	auto it = by_addr.find(sym->address);
	if (it == by_addr.end()) {
		by_addr[sym->address] = sym;
	} else {
		it->second = better_symbol(it->second, sym);
	}
}

const FuncSymbol *unique_or_ambiguous(
	const std::map<uint64_t, const FuncSymbol *> &by_addr,
	const std::string &function_name)
{
	if (by_addr.size() == 1) {
		return by_addr.begin()->second;
	}
	if (by_addr.size() > 1) {
		std::ostringstream oss;
		oss << "ambiguous function '" << function_name << "', matches:";
		size_t shown = 0;
		for (const auto &entry : by_addr) {
			oss << "\n  0x" << std::hex << entry.first << " " << entry.second->name;
			if (++shown >= 10) {
				oss << "\n  ...";
				break;
			}
		}
		throw CliError(oss.str());
	}
	return nullptr;
}

const FuncSymbol *find_symbol(
	const std::vector<FuncSymbol> &symbols,
	const std::string &function_name,
	uint64_t address)
{
	if (address != 0) {
		const FuncSymbol *best = nullptr;
		for (const auto &sym : symbols) {
			if (sym.address == address) {
				best = better_symbol(best, &sym);
			}
		}
		return best;
	}

	std::map<uint64_t, const FuncSymbol *> exact;
	std::map<uint64_t, const FuncSymbol *> partial;
	std::string wanted = fold(function_name);
	for (const auto &sym : symbols) {
		std::string full = fold(sym.name);
		if (full == wanted) {
			remember_symbol(exact, &sym);
			continue;
		}
		auto slash = sym.name.rfind("::");
		std::string leaf = slash == std::string::npos ? full : fold(sym.name.substr(slash + 2));
		if (leaf == wanted || full.find(wanted) != std::string::npos) {
			remember_symbol(partial, &sym);
		}
	}
	if (const FuncSymbol *found = unique_or_ambiguous(exact, function_name)) {
		return found;
	}
	return unique_or_ambiguous(partial, function_name);
}

std::map<uint64_t, std::string> build_name_map(const std::vector<FuncSymbol> &symbols)
{
	std::map<uint64_t, std::string> names;
	for (const auto &sym : symbols) {
		if (sym.address == 0 || sym.name.empty()) {
			continue;
		}
		auto it = names.find(sym.address);
		if (it == names.end() || prefer_symbol_name(sym.name, it->second)) {
			names[sym.address] = sym.name;
		}
	}
	return names;
}

Funcdata *add_named_function(CliArchitecture &arch, uint64_t va, const std::string &name)
{
	if (va == 0 || name.empty()) {
		return nullptr;
	}
	Address addr(arch.getDefaultCodeSpace(), va);
	Scope *global = arch.symboltab->getGlobalScope();
	Funcdata *fd = global->queryFunction(addr);
	if (fd == nullptr) {
		fd = global->addFunction(addr, name)->getFunction();
	}
	return fd;
}

std::map<uint64_t, const FuncSymbol *> build_symbol_map(const std::vector<FuncSymbol> &symbols)
{
	std::map<uint64_t, const FuncSymbol *> by_addr;
	for (const auto &sym : symbols) {
		if (sym.address == 0 || sym.name.empty()) {
			continue;
		}
		remember_symbol(by_addr, &sym);
	}
	return by_addr;
}

bool looks_like_method(const std::string &name)
{
	return name.find("::") != std::string::npos;
}

void apply_pdb_prototype(
	CliArchitecture &arch,
	Funcdata *fd,
	const FuncSymbol *sym,
	PdbTypeBuilder *builder,
	int pointer_depth)
{
	if (fd == nullptr) {
		return;
	}
	PdbMethodType method;
	if (builder != nullptr && sym != nullptr && sym->type_index != 0) {
		method = builder->resolve_function(sym->type_index, sym->type_from_ipi, pointer_depth);
	}
	ProtoModel *thiscall = arch.getModel("__thiscall");
	bool as_method = method.is_method;
	if ((sym == nullptr || sym->type_index == 0) && looks_like_method(fd->getName())) {
		as_method = true;
	}
	if (as_method && thiscall != nullptr && !fd->getFuncProto().isModelLocked()) {
		fd->getFuncProto().setModel(thiscall);
	}
	if (method.this_type == nullptr || thiscall == nullptr) {
		return;
	}
	if (!fd->getFuncProto().hasModel()) {
		fd->getFuncProto().setModel(thiscall);
	}
	if (method.param_count == 0) {
		PrototypePieces pieces;
		pieces.model = thiscall;
		pieces.outtype =
			method.return_type != nullptr ? method.return_type : arch.types->getTypeVoid();
		pieces.intypes.push_back(method.this_type);
		pieces.innames.emplace_back("this");
		pieces.firstVarArgSlot = -1;
		fd->getFuncProto().setPieces(pieces);
	} else {
		Address storage = fd->getFuncProto().getThisPointerStorage(method.this_type);
		if (!storage.isInvalid()) {
			fd->getScopeLocal()->addTypeRecommendation(storage, method.this_type);
		}
	}
}

void import_call_targets(
	CliArchitecture &arch,
	Funcdata *fd,
	const std::map<uint64_t, const FuncSymbol *> &symbols,
	PdbTypeBuilder *builder)
{
	for (int4 i = 0; i < fd->numCalls(); ++i) {
		FuncCallSpecs *fc = fd->getCallSpecs(i);
		if (fc == nullptr) {
			continue;
		}
		uint64_t va = 0;
		const Address &entry = fc->getEntryAddress();
		if (!entry.isInvalid()) {
			va = entry.getOffset();
		} else {
			PcodeOp *op = fc->getOp();
			if (op != nullptr && op->code() == CPUI_CALLIND && op->numInput() > 0) {
				const Varnode *vn = op->getIn(0);
				if (vn != nullptr && vn->isConstant()) {
					va = vn->getOffset();
				}
			}
		}
		if (va == 0) {
			continue;
		}
		auto it = symbols.find(va);
		if (it == symbols.end()) {
			continue;
		}
		const FuncSymbol *sym = it->second;
		Funcdata *callee = add_named_function(arch, sym->address, sym->name);
		if (callee != nullptr) {
			apply_pdb_prototype(arch, callee, sym, builder, 0);
			if (fc->getFuncdata() == nullptr) {
				fc->setFuncdata(callee);
			}
		}
	}
}

} // namespace

CliArchitecture::CliArchitecture(const BinaryImage &image, const std::string &sleigh_id, std::ostream *errors)
	: SleighArchitecture(image.path, sleigh_id, errors), image_(&image)
{
}

void CliArchitecture::buildLoader(DocumentStorage &store)
{
	(void)store;
	collectSpecFiles(*errorstream);
	loader = new MappedLoadImage(image_->path, image_->segments);
}

void CliArchitecture::resolveArchitecture()
{
	archid = getTarget();
	SleighArchitecture::resolveArchitecture();
}

ghidra::Funcdata *import_and_select_function(
	CliArchitecture &arch,
	const BinaryImage &image,
	const std::vector<FuncSymbol> &extra_symbols,
	const std::string &function_name,
	uint64_t address,
	uint64_t *code_size_out)
{
	std::vector<FuncSymbol> all = image.symbols;
	all.insert(all.end(), extra_symbols.begin(), extra_symbols.end());

	const FuncSymbol *selected = find_symbol(all, function_name, address);
	uint64_t target = address;
	uint64_t code_size = 0;
	std::string name = function_name;
	if (selected != nullptr) {
		target = selected->address;
		code_size = selected->size;
		name = selected->name;
	}
	if (target == 0) {
		throw CliError("function not found: " + function_name);
	}
	if (name.empty()) {
		std::ostringstream oss;
		oss << "FUN_" << std::hex << target;
		name = oss.str();
	}

	auto names = build_name_map(all);
	constexpr uint64_t kWindow = 0x20000;
	AddrSpace *space = arch.getDefaultCodeSpace();
	Scope *global = arch.symboltab->getGlobalScope();
	for (const auto &entry : names) {
		bool nearby = (entry.first >= target ? entry.first - target : target - entry.first) <= kWindow;
		if (!nearby && entry.first != target) {
			continue;
		}
		add_named_function(arch, entry.first, entry.second);
	}

	Address addr(space, target);
	Funcdata *fd = global->queryFunction(addr);
	if (fd == nullptr) {
		fd = global->addFunction(addr, name)->getFunction();
	} else if (fd->getName() != name && !function_name.empty()) {
		// Keep the PDB/binary name already attached.
	}
	if (code_size_out != nullptr) {
		*code_size_out = code_size;
	}
	return fd;
}

void decompile_function(
	CliArchitecture &arch,
	Funcdata *fd,
	uint64_t code_size,
	const std::vector<FuncSymbol> &symbols,
	PdbTypeIndex *pdb_types,
	std::ostream &out)
{
	if (fd->hasNoCode()) {
		throw CliError("no code for " + fd->getName());
	}
	std::unique_ptr<PdbTypeBuilder> builder;
	if (pdb_types != nullptr && !pdb_types->empty() && arch.types != nullptr) {
		int pointer_size = arch.getDefaultCodeSpace() != nullptr ? arch.getDefaultCodeSpace()->getAddrSize() : 8;
		builder.reset(new PdbTypeBuilder(pdb_types, arch.types, pointer_size));
	}
	auto symbol_map = build_symbol_map(symbols);
	auto selected = symbol_map.find(fd->getAddress().getOffset());
	apply_pdb_prototype(
		arch,
		fd,
		selected == symbol_map.end() ? nullptr : selected->second,
		builder.get(),
		2);
	Address start = fd->getAddress();
	if (code_size != 0) {
		fd->followFlow(start, start + static_cast<int8>(code_size));
	} else {
		Address baddr(start.getSpace(), 0);
		Address eaddr(start.getSpace(), start.getSpace()->getHighest());
		fd->followFlow(baddr, eaddr);
	}
	import_call_targets(arch, fd, symbol_map, builder.get());
	arch.allacts.getCurrent()->reset(*fd);
	int4 res = arch.allacts.getCurrent()->perform(*fd);
	if (res < 0) {
		std::ostringstream oss;
		oss << "decompiler stopped early for " << fd->getName();
		throw CliError(oss.str());
	}
	arch.print->setOutputStream(&out);
	arch.print->docFunction(fd);
	out << std::endl;
}

std::string resolve_sleigh_home(const std::string &explicit_path)
{
	if (!explicit_path.empty()) {
		return explicit_path;
	}
	if (const char *env = std::getenv("SLEIGHHOME")) {
		if (env[0] != '\0') {
			return env;
		}
	}
	return GHIDRA_CLI_SLEIGHHOME;
}

void list_languages(std::ostream &out)
{
	const auto &langs = SleighArchitecture::getDescriptions();
	for (const auto &lang : langs) {
		out << lang.getId();
		for (int4 i = 0; i < lang.numCompilers(); ++i) {
			out << "\n  compiler " << lang.getCompiler(i).getId()
				<< " (" << lang.getCompiler(i).getName() << ")";
		}
		out << "\n  " << lang.getDescription() << "\n";
	}
}
