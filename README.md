# ghidra_cli

Standalone Ghidra C++ decompiler CLI. No Java, Rizin, or BFD.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
./build/ghidra_cli langs
./build/ghidra_cli decompile /bin/ls --function main
./build/ghidra_cli decompile program.elf --function main
./build/ghidra_cli decompile game.exe --pdb game.pdb --function 'Game::Tick'
./build/ghidra_cli decompile game.exe --pdb-cache game.pdb.sqlite --function 'Game::Tick'
```

Fat Mach-O files use the host architecture slice. `SLEIGHHOME` or `--sleigh` overrides the compiled-in spec directory (`build/sleigh`).
