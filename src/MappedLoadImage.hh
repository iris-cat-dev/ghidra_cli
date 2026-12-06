#ifndef GHIDRA_CLI_MAPPED_LOAD_IMAGE_H
#define GHIDRA_CLI_MAPPED_LOAD_IMAGE_H

#include "BinaryImage.hh"
#include "loadimage.hh"

#include <fstream>

class MappedLoadImage : public ghidra::LoadImage {
	std::string path_;
	std::vector<MappedSegment> segments_;
	mutable std::ifstream file_;

public:
	MappedLoadImage(const std::string &path, const std::vector<MappedSegment> &segments);
	void loadFill(ghidra::uint1 *ptr, ghidra::int4 size, const ghidra::Address &addr) override;
	std::string getArchType() const override;
	void adjustVma(long adjust) override;
};

#endif
