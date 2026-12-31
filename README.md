# iPod Video emulator, C++ port

## Build on Windows (MSYS2)
1. Install MSYS2 from https://www.msys2.org
2. Open the **MSYS2 UCRT64** terminal (not "MSYS") and run:

       pacman -Syu
       pacman -S mingw-w64-ucrt-x86_64-{gcc,cmake,ninja,pkgconf,unicorn,SDL2,zlib}

   If `pacman -Syu` closes the terminal, reopen it and run it again.
3. Unzip this folder, then (example path):

       cd /c/Users/YOU/Downloads/ipod_emu_cpp
       cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
       cmake --build build

## Run

    ipod_emu.exe internal_rom.bin iPod_25.1.3.ipsw
    ipod_emu.exe internal_rom.bin iPod_20.1.3.ipsw --disk-image video.img
    ipod_emu.exe internal_rom.bin iPod_20.1.3.ipsw --boot-bin loader.bin --disk-image video.img
    make_disk.exe iPod_20.1.3.ipsw video.img

To run by double-click or from cmd, add `C:\msys64\ucrt64\bin` to PATH.

Options are the same as the Python script, plus `--speed` (default 1 = real time, 0.5 = half, 0 = unlimited).

## Differences from the Python version
- `crash.txt` has raw instruction words, not Capstone disassembly.
- Only XML `manifest.plist` is read (binary plist gives an error).
- The unused "Busiest hardware reads" report line is gone (nothing filled it).
- The report's lists are formatted a bit differently.
- The screenshot is always `screen.png`; Pillow and pygame are not needed.

## Testing status
Works, but no sound. Fast.
