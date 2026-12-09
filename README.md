# ghidra_cli

Standalone Ghidra C++ CLI that decompiles one function at a time from ELF,
64-bit Mach-O, or Windows PE binaries. No Java, Rizin, BFD, or full Ghidra
installation required.

## Build from source

Run the commands from the repository root. The project needs a C++17 compiler,
CMake 3.16 or newer, and the zlib and SQLite3 development libraries. Use a fresh
build directory when switching toolchains or CMake generators.

### Linux

Install dependencies for your distribution:

```sh
# Debian / Ubuntu
sudo apt install build-essential cmake zlib1g-dev libsqlite3-dev

# Fedora
sudo dnf install gcc-c++ make cmake zlib-devel sqlite-devel

# Arch Linux
sudo pacman -S --needed base-devel cmake zlib sqlite
```

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
./build/ghidra_cli --help
```

### macOS

Install the Xcode Command Line Tools (`xcode-select --install`) and [Homebrew](https://brew.sh/).
Point CMake at Homebrew's zlib and SQLite3 installations:

```sh
brew install cmake zlib sqlite
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
  -DZLIB_ROOT="$(brew --prefix zlib)" \
  -DCMAKE_PREFIX_PATH="$(brew --prefix sqlite)"
cmake --build build --parallel
./build/ghidra_cli --help
```

### Windows (Visual Studio 2022, x64)

Install Visual Studio 2022 with **Desktop development with C++**, CMake 3.21 or
newer, and a bootstrapped [vcpkg](https://github.com/microsoft/vcpkg) checkout.
In Developer PowerShell, set `VCPKG_ROOT` to that checkout and run:

```powershell
$env:VCPKG_ROOT = 'C:\tools\vcpkg'
& "$env:VCPKG_ROOT\vcpkg.exe" install zlib:x64-windows sqlite3:x64-windows
cmake -S . -B build -G "Visual Studio 17 2022" -A x64 `
  "-DCMAKE_TOOLCHAIN_FILE=$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=x64-windows
cmake --build build --config Release --parallel
.\build\Release\ghidra_cli.exe --help
```

If you already have compatible x64 zlib and SQLite3 headers and libraries,
pass `-DCMAKE_PREFIX_PATH=C:/path/to/deps` instead of the two vcpkg CMake
arguments.

**MSVC linker workaround:** If `decompile` reports `No print languages registered`,
open `build/ghidra_cli.sln`. In the `ghidra_cli` project properties for
**Release | x64**, add this under **Linker → Command Line → Additional Options**:

```text
/INCLUDE:?printCCapability@PrintCCapability@ghidra@@0V12@A
```

Rebuild `ghidra_cli` to retain the C printer registration. Apply the option to
`ghidra_cli` only, not `sleighc`. CMake regeneration can overwrite the setting.
To check actual decompilation, try the PE entry point of the executable itself:

```powershell
.\build\Release\ghidra_cli.exe decompile .\build\Release\ghidra_cli.exe --function entry
```

## Usage

Use `./build/ghidra_cli` on Linux/macOS or `.\build\Release\ghidra_cli.exe` on
Windows in place of `ghidra_cli` below, unless it is already on your `PATH`.

```text
ghidra_cli --help
ghidra_cli langs [--sleigh DIR]
ghidra_cli decompile FILE (--function NAME | --addr 0xADDR)
    [--arch SLEIGH_ID] [--pdb FILE | --pdb-cache FILE] [--sleigh DIR] [-o FILE]
```

On Linux or macOS, make a small binary with a known symbol to try it:

```sh
printf '%s\n' 'int main(void) { return 42; }' | cc -x c - -o build/demo
./build/ghidra_cli decompile build/demo --function main
```

More examples (substitute your own binary, symbol, or address):

```text
ghidra_cli langs
ghidra_cli decompile program.elf --function main
ghidra_cli decompile program.elf --addr 0x401130 --arch x86:LE:64:default:gcc -o function.c
ghidra_cli decompile game.exe --pdb game.pdb --function "Game::Tick"
ghidra_cli decompile game.exe --pdb-cache game.pdb.sqlite --function "Game::Tick"
```

- `--function` (`-f`) uses available symbols. For stripped binaries or ambiguous
  names, use `--addr` (`-a`) with the function's virtual address in the image,
  not a file offset. For PE, add the image base to the function's RVA.
- `--arch` overrides the detected SLEIGH language and compiler spec. `langs`
  lists language IDs and their compiler IDs; append `:<compiler>` to select
  one explicitly. For a universal Mach-O, use a thin 64-bit slice if the loader
  does not select the architecture you want.
- `--pdb` reads function symbols and available type information from a matching
  Windows PDB. `--pdb-cache` reads an existing SQLite symbol cache instead; it
  does not generate a cache or import PDB types. The cache must contain a
  `symbols` table with `name`, `display_name`, `va`, `code_size`, and
  `is_function` columns; only rows with `is_function = 1` are read. `va` is
  the virtual address in the matching image.
- Output goes to standard output unless you set `-o FILE` (or `--output FILE`).

### SLEIGH processor specs

The default build generates specs in `build/sleigh`, and the executable
remembers that directory's absolute path. `--sleigh DIR` takes precedence over
`SLEIGHHOME`, which takes precedence over the compiled-in path. Set either
override if you move the build or use `-DBUILD_SLASPECS=OFF` with existing specs.
Use a directory containing the matching `.sla`, `.ldefs`, `.pspec`, and
`.cspec` files.

To install the executable and the generated specs under `stage/`:

```sh
cmake --install build --config Release --prefix stage
./stage/bin/ghidra_cli langs --sleigh stage/share/ghidra_cli/sleigh
```

On Windows, invoke `.\stage\bin\ghidra_cli.exe` instead. If linked dynamically
with vcpkg, keep the required DLLs beside the executable or add
`<vcpkg-root>\installed\x64-windows\bin` to `PATH`; the install step does not
copy dependency DLLs.
