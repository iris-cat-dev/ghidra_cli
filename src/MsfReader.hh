#ifndef GHIDRA_CLI_MSF_READER_H
#define GHIDRA_CLI_MSF_READER_H

#include "Bytes.hh"

#include <fstream>
#include <string>
#include <vector>

class MsfReader {
	std::ifstream file_;
	uint32_t block_size_ = 0;
	uint32_t num_blocks_ = 0;
	std::vector<std::vector<uint32_t>> stream_blocks_;
	std::vector<uint32_t> stream_sizes_;

	std::vector<uint8_t> read_at(uint64_t offset, uint32_t length)
	{
		std::vector<uint8_t> data(length);
		file_.seekg(static_cast<std::streamoff>(offset));
		file_.read(reinterpret_cast<char *>(data.data()), length);
		if (file_.gcount() != static_cast<std::streamsize>(length)) {
			throw CliError("PDB ended while reading an MSF stream");
		}
		return data;
	}

public:
	explicit MsfReader(const std::string &path)
	{
		file_.open(path, std::ios::binary);
		if (!file_) {
			throw CliError("unable to open PDB: " + path);
		}
		auto header = read_at(0, 32 + 6 * 4);
		if (std::string(header.begin(), header.begin() + 24).find("Microsoft C/C++ MSF 7.00") != 0) {
			throw CliError(path + " is not an MSF 7 PDB");
		}
		block_size_ = read_u32(header.data() + 32, true);
		num_blocks_ = read_u32(header.data() + 40, true);
		uint32_t directory_size = read_u32(header.data() + 44, true);
		uint32_t block_map_address = read_u32(header.data() + 52, true);
		if (!block_size_ || !num_blocks_ || !directory_size) {
			throw CliError(path + " has an invalid MSF superblock");
		}
		uint32_t directory_blocks = (directory_size + block_size_ - 1) / block_size_;
		auto block_map = read_at(static_cast<uint64_t>(block_map_address) * block_size_, directory_blocks * 4);
		std::vector<uint8_t> directory;
		directory.reserve(directory_size);
		for (uint32_t i = 0; i < directory_blocks; ++i) {
			uint32_t block = read_u32(block_map.data() + i * 4, true);
			if (block >= num_blocks_) {
				throw CliError("PDB references a directory block outside the file");
			}
			auto chunk = read_at(static_cast<uint64_t>(block) * block_size_, block_size_);
			directory.insert(directory.end(), chunk.begin(), chunk.end());
		}
		directory.resize(directory_size);

		if (directory.size() < 4) {
			throw CliError("PDB has a truncated stream directory");
		}
		uint32_t count = read_u32(directory.data(), true);
		size_t position = 4;
		if (directory.size() < position + count * 4) {
			throw CliError("PDB has invalid stream-size metadata");
		}
		for (uint32_t i = 0; i < count; ++i) {
			uint32_t raw_size = read_u32(directory.data() + position + i * 4, true);
			uint32_t size = raw_size == 0xFFFFFFFFu ? 0 : raw_size;
			stream_sizes_.push_back(size);
			stream_blocks_.emplace_back();
		}
		position += count * 4;
		for (uint32_t i = 0; i < count; ++i) {
			uint32_t size = stream_sizes_[i];
			uint32_t block_count = size ? (size + block_size_ - 1) / block_size_ : 0;
			if (directory.size() < position + block_count * 4) {
				throw CliError("PDB has a truncated stream block list");
			}
			for (uint32_t b = 0; b < block_count; ++b) {
				uint32_t block = read_u32(directory.data() + position, true);
				position += 4;
				if (block >= num_blocks_) {
					throw CliError("PDB references a stream block outside the file");
				}
				stream_blocks_[i].push_back(block);
			}
		}
	}

	uint32_t stream_count() const { return static_cast<uint32_t>(stream_sizes_.size()); }

	std::vector<uint8_t> read_stream(uint32_t index)
	{
		if (index >= stream_sizes_.size()) {
			throw CliError("PDB references unavailable stream " + std::to_string(index));
		}
		uint32_t size = stream_sizes_[index];
		if (size == 0) {
			return {};
		}
		std::vector<uint8_t> data;
		data.reserve(size);
		for (uint32_t block : stream_blocks_[index]) {
			auto chunk = read_at(static_cast<uint64_t>(block) * block_size_, block_size_);
			data.insert(data.end(), chunk.begin(), chunk.end());
		}
		data.resize(size);
		return data;
	}
};

#endif
