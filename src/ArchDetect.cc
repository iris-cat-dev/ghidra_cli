#include "BinaryImage.hh"

#include <algorithm>

std::string default_compiler_id(const std::string &format)
{
	if (format == "pe") {
		return "windows";
	}
	if (format == "elf" || format == "macho") {
		return "gcc";
	}
	return "default";
}

std::string detect_sleigh_id(const BinaryImage &image)
{
	return image.sleigh_id;
}
