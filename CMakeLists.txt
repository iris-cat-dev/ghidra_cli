cmake_minimum_required(VERSION 3.16)
project(ghidra_cli CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(BUILD_SLASPECS "Compile SLEIGH processor specs" ON)

find_package(ZLIB REQUIRED)
find_package(SQLite3 REQUIRED)

set(SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/decompiler/cpp")

set(SOURCE_BASE_CXX
	marshal.cc
	space.cc
	float.cc
	address.cc
	pcoderaw.cc
	translate.cc
	opcodes.cc
	globalcontext.cc
	xml.cc
)

set(SOURCE_DECOMPILER_CXX
	capability.cc
	architecture.cc
	options.cc
	graph.cc
	cover.cc
	block.cc
	cast.cc
	typeop.cc
	database.cc
	cpool.cc
	comment.cc
	fspec.cc
	action.cc
	loadimage.cc
	varnode.cc
	op.cc
	type.cc
	variable.cc
	varmap.cc
	jumptable.cc
	emulate.cc
	emulateutil.cc
	flow.cc
	userop.cc
	funcdata.cc
	funcdata_block.cc
	funcdata_varnode.cc
	unionresolve.cc
	funcdata_op.cc
	pcodeinject.cc
	heritage.cc
	prefersplit.cc
	rangeutil.cc
	ruleaction.cc
	subflow.cc
	blockaction.cc
	merge.cc
	double.cc
	coreaction.cc
	condexe.cc
	override.cc
	dynamic.cc
	crc32.cc
	prettyprint.cc
	printlanguage.cc
	printc.cc
	printjava.cc
	memstate.cc
	opbehavior.cc
	paramid.cc
	transform.cc
	string_ghidra.cc
	stringmanage.cc
	bitfield.cc
	expression.cc
	multiprecision.cc
	modelrules.cc
	constseq.cc
)

set(SOURCE_LIBDECOMP_CXX
	libdecomp.cc
)

set(SOURCE_SLEIGH_CXX
	sleigh_arch.cc
	sleigh.cc
	inject_sleigh.cc
	filemanage.cc
	semantics.cc
	slaformat.cc
	compression.cc
	slghsymbol.cc
	context.cc
	sleighbase.cc
	slghpatexpress.cc
	slghpattern.cc
	pcodecompile.cc
	pcodeparse.cc
	grammar.cc
)

set(SLEIGH_COMPILER_SOURCE_CXX
	slgh_compile.cc
	slghparse.cc
	slghscan.cc
)

function(prepend_src_dir list_name)
	set(tmp)
	foreach(r ${${list_name}})
		list(APPEND tmp "${SOURCE_DIR}/${r}")
	endforeach()
	set(${list_name} "${tmp}" PARENT_SCOPE)
endfunction()

prepend_src_dir(SOURCE_BASE_CXX)
prepend_src_dir(SOURCE_DECOMPILER_CXX)
prepend_src_dir(SOURCE_LIBDECOMP_CXX)
prepend_src_dir(SOURCE_SLEIGH_CXX)
prepend_src_dir(SLEIGH_COMPILER_SOURCE_CXX)

add_library(ghidra_base STATIC ${SOURCE_BASE_CXX})
target_include_directories(ghidra_base PUBLIC "${SOURCE_DIR}")
set_target_properties(ghidra_base PROPERTIES POSITION_INDEPENDENT_CODE ON)

add_library(ghidra_decompiler STATIC ${SOURCE_DECOMPILER_CXX})
target_link_libraries(ghidra_decompiler PUBLIC ghidra_base)
target_include_directories(ghidra_decompiler PUBLIC "${SOURCE_DIR}")
set_target_properties(ghidra_decompiler PROPERTIES POSITION_INDEPENDENT_CODE ON)

add_library(ghidra_sleigh STATIC ${SOURCE_SLEIGH_CXX})
target_link_libraries(ghidra_sleigh PUBLIC ghidra_base ZLIB::ZLIB)
target_include_directories(ghidra_sleigh PUBLIC "${SOURCE_DIR}" ${ZLIB_INCLUDE_DIRS})
set_target_properties(ghidra_sleigh PROPERTIES POSITION_INDEPENDENT_CODE ON)

add_library(ghidra_libdecomp STATIC ${SOURCE_LIBDECOMP_CXX})
target_link_libraries(ghidra_libdecomp PUBLIC ghidra_decompiler ghidra_sleigh)
set_target_properties(ghidra_libdecomp PROPERTIES POSITION_INDEPENDENT_CODE ON)

add_executable(sleighc ${SLEIGH_COMPILER_SOURCE_CXX})
target_link_libraries(sleighc PRIVATE ghidra_sleigh)

set(CLI_SOURCES
	src/main.cc
	src/MappedLoadImage.cc
	src/ElfLoader.cc
	src/MachOLoader.cc
	src/PeLoader.cc
	src/ArchDetect.cc
	src/BinaryLoader.cc
	src/PdbReader.cc
	src/PdbCache.cc
	src/PdbTpi.cc
	src/PdbTypes.cc
	src/CliArchitecture.cc
)

add_executable(ghidra_cli ${CLI_SOURCES})
target_include_directories(ghidra_cli PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_link_libraries(ghidra_cli PRIVATE ghidra_libdecomp SQLite::SQLite3)

set(SLEIGH_BASE "${CMAKE_CURRENT_BINARY_DIR}/sleigh")
file(MAKE_DIRECTORY "${SLEIGH_BASE}")

if(BUILD_SLASPECS)
	file(GLOB_RECURSE SLASPEC_FILES "${CMAKE_CURRENT_SOURCE_DIR}/processors/*.slaspec")
	file(GLOB_RECURSE CSPEC_FILES "${CMAKE_CURRENT_SOURCE_DIR}/processors/*.cspec")
	file(GLOB_RECURSE LDEFS_FILES "${CMAKE_CURRENT_SOURCE_DIR}/processors/*.ldefs")
	file(GLOB_RECURSE PSPEC_FILES "${CMAKE_CURRENT_SOURCE_DIR}/processors/*.pspec")

	set(SLAFILES "")
	foreach(slaspec ${SLASPEC_FILES})
		get_filename_component(sleigh_name "${slaspec}" NAME_WE)
		get_filename_component(sleigh_dir "${slaspec}" DIRECTORY)
		set(sla_file "${SLEIGH_BASE}/${sleigh_name}.sla")
		add_custom_command(OUTPUT "${sla_file}"
			COMMAND sleighc "${slaspec}" "${sla_file}"
			MAIN_DEPENDENCY "${slaspec}"
			WORKING_DIRECTORY "${sleigh_dir}"
			DEPENDS sleighc)
		list(APPEND SLAFILES "${sla_file}")
	endforeach()

	set(SPEC_COPIES "")
	foreach(spec ${CSPEC_FILES} ${LDEFS_FILES} ${PSPEC_FILES})
		get_filename_component(spec_name "${spec}" NAME)
		set(dest "${SLEIGH_BASE}/${spec_name}")
		if(NOT dest IN_LIST SPEC_COPIES)
			add_custom_command(OUTPUT "${dest}"
				COMMAND ${CMAKE_COMMAND} -E copy_if_different "${spec}" "${dest}"
				MAIN_DEPENDENCY "${spec}")
			list(APPEND SPEC_COPIES "${dest}")
		endif()
	endforeach()

	add_custom_target(sla ALL DEPENDS ${SLAFILES} ${SPEC_COPIES})
	add_dependencies(ghidra_cli sla)

	install(FILES ${SLAFILES} ${CSPEC_FILES} ${LDEFS_FILES} ${PSPEC_FILES}
		DESTINATION share/ghidra_cli/sleigh)
endif()

target_compile_definitions(ghidra_cli PRIVATE
	GHIDRA_CLI_SLEIGHHOME="${SLEIGH_BASE}")

install(TARGETS ghidra_cli RUNTIME DESTINATION bin)
