#include "Pdb.hh"

#include <sqlite3.h>

#include <memory>
#include <sstream>

namespace {

struct SqliteCloser {
	void operator()(sqlite3 *db) const
	{
		if (db) {
			sqlite3_close(db);
		}
	}
};

struct StmtCloser {
	void operator()(sqlite3_stmt *stmt) const
	{
		if (stmt) {
			sqlite3_finalize(stmt);
		}
	}
};

std::string column_text(sqlite3_stmt *stmt, int index)
{
	const unsigned char *text = sqlite3_column_text(stmt, index);
	if (text == nullptr) {
		return {};
	}
	return reinterpret_cast<const char *>(text);
}

} // namespace

std::vector<FuncSymbol> load_pdb_cache(const std::string &sqlite_path)
{
	sqlite3 *raw = nullptr;
	if (sqlite3_open_v2(sqlite_path.c_str(), &raw, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
		std::string err = raw ? sqlite3_errmsg(raw) : "unknown sqlite error";
		if (raw) {
			sqlite3_close(raw);
		}
		throw CliError("unable to open PDB cache " + sqlite_path + ": " + err);
	}
	std::unique_ptr<sqlite3, SqliteCloser> db(raw);

	const char *sql =
		"SELECT name, display_name, va, code_size FROM symbols WHERE is_function = 1";
	sqlite3_stmt *raw_stmt = nullptr;
	if (sqlite3_prepare_v2(db.get(), sql, -1, &raw_stmt, nullptr) != SQLITE_OK) {
		throw CliError("PDB cache is missing a symbols table: " + sqlite_path);
	}
	std::unique_ptr<sqlite3_stmt, StmtCloser> stmt(raw_stmt);

	std::vector<FuncSymbol> symbols;
	while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
		FuncSymbol sym;
		std::string name = column_text(stmt.get(), 0);
		std::string display = column_text(stmt.get(), 1);
		sym.name = display.empty() ? name : display;
		sym.address = static_cast<uint64_t>(sqlite3_column_int64(stmt.get(), 2));
		if (sqlite3_column_type(stmt.get(), 3) != SQLITE_NULL) {
			sym.size = static_cast<uint64_t>(sqlite3_column_int64(stmt.get(), 3));
		}
		if (!sym.name.empty() && sym.address != 0) {
			symbols.push_back(std::move(sym));
		}
	}
	return symbols;
}
