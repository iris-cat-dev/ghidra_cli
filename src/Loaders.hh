#ifndef GHIDRA_CLI_LOADERS_H
#define GHIDRA_CLI_LOADERS_H

#include "BinaryImage.hh"

bool try_load_elf(const std::string &path, const std::vector<uint8_t> &data, BinaryImage &out);
bool try_load_macho(const std::string &path, const std::vector<uint8_t> &data, BinaryImage &out);
bool try_load_pe(const std::string &path, const std::vector<uint8_t> &data, BinaryImage &out);

#endif
