// Boot an iPod Video from a 1 MiB NOR dump (port of bootrom_m25_restore_ma146_fixed_v9.py).
#include "ipod_disk.hpp"
#include "machine.hpp"
#include "nor_identity.hpp"
#ifdef USE_SDL
#define SDL_MAIN_HANDLED
#include <SDL2/SDL.h>
#endif

#ifdef USE_SDL
struct Window {
    SDL_Window* win = nullptr;
    SDL_Renderer* ren = nullptr;
    SDL_Texture* tex = nullptr;
    u64 last_frame = ~0ull;
    double fraction = 0;
    u32 release_at = 0;

    Window() {
        SDL_SetMainReady();
        if (SDL_Init(SDL_INIT_VIDEO)) fail(SDL_GetError());
        win = SDL_CreateWindow("iPod Video - scroll to use Click Wheel", SDL_WINDOWPOS_CENTERED,
                               SDL_WINDOWPOS_CENTERED, 640, 480, SDL_WINDOW_RESIZABLE);
        ren = win ? SDL_CreateRenderer(win, -1, 0) : nullptr;
        if (!ren) fail(SDL_GetError());
        SDL_RenderSetLogicalSize(ren, PANEL_W, PANEL_H);  // keeps 4:3
        tex = SDL_CreateTexture(ren, SDL_PIXELFORMAT_RGB565, SDL_TEXTUREACCESS_STREAMING, PANEL_W, PANEL_H);
        if (!tex) fail(SDL_GetError());
    }
    ~Window() { SDL_Quit(); }

    static u32 button(SDL_Keycode k) {
        switch (k) {
            case SDLK_RETURN: return 0x100;
            case SDLK_RIGHT: return 0x200;
            case SDLK_LEFT: return 0x400;
            case SDLK_SPACE: case SDLK_DOWN: return 0x800;
            case SDLK_UP: case SDLK_m: case SDLK_ESCAPE: return 0x1000;
            default: return 0;
        }
    }
    bool update(Machine& m) {
        SDL_Event e;
        bool expose = false;
        while (SDL_PollEvent(&e)) {
            if (e.type == SDL_QUIT) return false;
            if (e.type == SDL_WINDOWEVENT) expose = true;
            if ((e.type == SDL_KEYDOWN || e.type == SDL_KEYUP) && button(e.key.keysym.sym))
                m.press(button(e.key.keysym.sym), e.type == SDL_KEYDOWN);
            if (e.type == SDL_MOUSEWHEEL) {
                double amount = e.wheel.preciseY;
                if (e.wheel.direction == SDL_MOUSEWHEEL_FLIPPED) amount = -amount;
                fraction -= amount * 4;  // one notch = 4 of the 96 wheel clicks
                int clicks = int(fraction);
                fraction -= clicks;
                if (clicks) {
                    m.scroll_wheel(clicks);
                    release_at = SDL_GetTicks() + 150;
                }
            }
        }
        if (release_at && SDL_GetTicks() >= release_at) {
            m.release_wheel();
            release_at = 0;
            fraction = 0;
        }
        if (expose || m.video.frames != last_frame) {
            SDL_UpdateTexture(tex, nullptr, m.video.panel.data(), PANEL_W * 2);
            SDL_RenderClear(ren);
            SDL_RenderCopy(ren, tex, nullptr, nullptr);
            SDL_RenderPresent(ren);
            last_frame = m.video.frames;
        }
        return true;
    }
};
#endif

// Put a bootloader behind Apple's OSOS image (ipodpatcher layout). Returns the end of P1.
static size_t add_boot_bin(Bytes& disk, const std::string& path) {
    Bytes loader = read_file(path);
    if (loader.size() >= 8 && !memcmp(&loader[4], "ipvd", 4)) {
        u32 stored = (u32(loader[0]) << 24) | (loader[1] << 16) | (loader[2] << 8) | loader[3];
        loader.erase(loader.begin(), loader.begin() + 8);
        u32 sum = 5;
        for (u8 b : loader) sum += b;
        if (sum != stored) fail("bootloader checksum is wrong (damaged file?)");
    }
    if (loader.empty()) fail("bootloader file is empty");
    auto check = [&](u64 off, u64 n) { if (off + n > disk.size()) fail("firmware directory points outside the disk"); };
    auto u32at = [&](u64 off) { check(off, 4); return u64(le32(&disk[off])); };
    auto set = [&](u64 off, u64 v) { check(off, 4); put32(&disk[off], u32(v)); };

    u64 part_start = u32at(0x1BE + 8) * 512, part_end = part_start + u32at(0x1BE + 12) * 512;
    check(part_start, 0x10C);
    if (memcmp(&disk[part_start + 0x100], "]ih[", 4)) fail("no firmware directory in partition 1");
    u16 version = le16(&disk[part_start + 0x10A]);
    u64 directory = part_start + u32at(part_start + 0x104) + 0x200;
    std::vector<u64> entries;
    std::optional<u64> osos;
    for (int i = 0; i < 10; i++) {
        u64 e = directory + i * 40;
        check(e, 40);
        if (memcmp(&disk[e], "!ATA", 4)) break;
        entries.push_back(e);
        if (!osos && !memcmp(&disk[e + 4], "soso", 4)) osos = e;
    }
    if (!osos) fail("no OSOS image in the firmware directory");
    u64 base = (version == 2 && entries.size() > 1) ? part_start : part_start + 512;
    u64 offset = u32at(*osos + 12), length = u32at(*osos + 16), entry_offset = u32at(*osos + 24);
    u64 keep = entry_offset ? entry_offset : (length + 511) & ~u64(511);
    check(base + offset, keep);
    Bytes combined(disk.begin() + base + offset, disk.begin() + base + offset + keep);
    combined.insert(combined.end(), loader.begin(), loader.end());
    u64 padded = (combined.size() + 511) & ~u64(511);

    std::vector<u64> later;
    for (u64 e : entries)
        if (u32at(e + 12) > offset) later.push_back(e);
    u64 first = 0, last = 0, delta = 0;
    if (!later.empty()) {
        first = ~u64(0);
        for (u64 e : later) {
            first = std::min(first, u32at(e + 12));
            last = std::max(last, u32at(e + 12) + u32at(e + 16));
        }
        delta = offset + padded + 512 > first ? offset + padded + 512 - first : 0;
        delta = (delta + 511) & ~u64(511);
    }
    u64 needed = base + std::max(offset + padded, later.empty() ? 0 : last + delta + 512);
    needed = (needed + 511) & ~u64(511);
    if (needed > part_end) {
        u64 limit = disk.size();
        for (int i = 1; i < 4; i++) {
            u64 s = u32at(0x1BE + i * 16 + 8) * 512;
            if (s > part_start) limit = std::min(limit, s);
        }
        if (needed > limit) fail("firmware partition is too small for this bootloader");
        part_end = needed;
        set(0x1BE + 12, (part_end - part_start) / 512);
    }
    if (delta) {
        check(base + first, last - first + delta);
        memmove(&disk[base + first + delta], &disk[base + first], last - first);
        for (u64 e : later) set(e + 12, u32at(e + 12) + delta);
    }
    u32 sum = 0;
    for (u8 b : combined) sum += b;
    u64 combined_size = combined.size();
    combined.resize(padded, 0);
    check(base + offset, padded);
    std::copy(combined.begin(), combined.end(), disk.begin() + base + offset);
    set(*osos + 12, offset); set(*osos + 16, combined_size); set(*osos + 24, keep);
    set(*osos + 28, sum); set(*osos + 36, 0xFFFFFFFF);
    printf("[boot-bin] %s: %zu bytes at OSOS+%#llx\n", path.c_str(), loader.size(), (unsigned long long)keep);
    return size_t(part_end);
}

struct Args {
    std::string rom, ipsw, flash_output = "updated_nor.bin", disk_image, iram_state, dump_iram, boot_bin;
    u64 instructions = 10000000000ull, chunk = 20000;
    bool no_window = false, trace = false, leave_aupd = false, allow_prototype = false;
    std::optional<int> family;
};

static Args parse(int argc, char** argv) {
    Args a;
    std::vector<std::string> pos;
    for (int i = 1; i < argc; i++) {
        std::string s = argv[i];
        auto next = [&]() -> std::string { if (i + 1 >= argc) fail(s + " needs a value"); return argv[++i]; };
        auto number = [&] {
            std::string v = next();
            long long n = std::stoll(v);
            if (n <= 0) fail(s + " must be positive");
            return u64(n);
        };
        if (s == "-n" || s == "--instructions") a.instructions = number();
        else if (s == "--chunk") a.chunk = number();
        else if (s == "--speed") g_speed = std::stod(next());
        else if (s == "--no-window") a.no_window = true;
        else if (s == "--trace-blocks") a.trace = true;
        else if (s == "--firmware-family") {
            a.family = int(number());
            if (*a.family != 20 && *a.family != 25) fail("--firmware-family must be 20 or 25");
        } else if (s == "--flash-output") a.flash_output = next();
        else if (s == "--disk-image") a.disk_image = next();
        else if (s == "--leave-aupd") a.leave_aupd = true;
        else if (s == "--allow-known-prototype-rom") a.allow_prototype = true;
        else if (s == "--iram-state") a.iram_state = next();
        else if (s == "--dump-iram") a.dump_iram = next();
        else if (s == "--boot-bin") a.boot_bin = next();
        else if (s.size() > 1 && s[0] == '-') fail("unknown option " + s);
        else pos.push_back(s);
    }
    if (pos.size() != 2) fail("usage: ipod_emu <rom.bin> <ipsw> [-n N] [--chunk N] [--no-window] [--disk-image F] [--firmware-family 20|25] ...");
    a.rom = pos[0];
    a.ipsw = pos[1];
    if (a.boot_bin.size() && a.leave_aupd) fail("--boot-bin cannot be used with --leave-aupd");
    return a;
}

int main(int argc, char** argv) {
    try {
        Args a = parse(argc, argv);
        auto absolute = [](const std::string& p) { return fs::absolute(p).lexically_normal(); };
        fs::path rom_path = absolute(a.rom), ipsw_path = absolute(a.ipsw);
        if (rom_path == ipsw_path) fail("ROM dump and IPSW must be different files");
        Bytes rom = read_file(rom_path);
        if (rom.size() != FLASH_SIZE) fail(a.rom + " is not a 1 MiB internal ROM dump");

        auto identity = inspect_nor_syscfg(rom);
        if (!a.family) {
            a.family = recommended_updater_family(identity);
            if (!a.family) fail("Cannot safely infer UpdaterFamilyID from this NOR; pass --firmware-family 20 or 25");
            printf("[firmware family] inferred UpdaterFamilyID=%d from Mod#=%s\n", *a.family, identity->model->c_str());
        }
        if (auto fatal = classify_nor_for_firmware(rom, *a.family); fatal && !a.allow_prototype)
            fail(*fatal + " Re-run with --allow-known-prototype-rom only to continue diagnosis.");

        Bytes disk = build_restore_disk(ipsw_path, a.family, 256, true, !a.leave_aupd);
        std::optional<fs::path> image, flash_out;
        if (!a.disk_image.empty()) image = absolute(a.disk_image);
        if (!a.flash_output.empty()) flash_out = absolute(a.flash_output);
        if (flash_out && (*flash_out == rom_path || *flash_out == ipsw_path || (image && *flash_out == *image)))
            fail("Flash output path must not overwrite the ROM, IPSW, or disk image");
        if (image) {
            if (*image == rom_path || *image == ipsw_path) fail("Disk image path must not overwrite the ROM or IPSW input");
            if (fs::exists(*image)) {
                Bytes existing = read_file(*image);
                auto fw = inspect_ipsw(ipsw_path, a.family, true, !a.leave_aupd);
                auto expected = verify_restore_disk(disk, &fw.data);
                auto found = verify_restore_disk(existing, &fw.data, true);
                if (!(found == expected)) fail("Existing disk image has different partition geometry; rebuild it");
                disk = std::move(existing);
                printf("[disk] reusing persistent image %s\n", image->string().c_str());
            } else {
                fs::create_directories(image->parent_path());
                write_atomic(*image, disk);
                printf("[disk] created persistent image %s\n", image->string().c_str());
            }
        }
        Bytes backup;
        if (!a.boot_bin.empty()) {
            Bytes original = disk;
            size_t end = add_boot_bin(disk, a.boot_bin);
            backup.assign(original.begin(), original.begin() + end);
        }

        auto machine = std::make_unique<Machine>(rom, disk, a.trace);
        if (!a.iram_state.empty()) machine->load_iram_state(a.iram_state);
        std::function<bool(Machine&)> on_frame;
#ifdef USE_SDL
        std::unique_ptr<Window> window;
        if (!a.no_window) {
            window = std::make_unique<Window>();
            on_frame = [&](Machine& m) { return window->update(m); };
        }
#else
        if (!a.no_window) printf("No window: built without SDL2\n");
#endif
        for (int boot = 0; boot < 5; boot++) {
            machine->run(a.instructions, a.chunk, on_frame);
            if (!machine->reset_requested) break;
            printf("\n[reset] the firmware reset the iPod; booting again\n");
            Bytes flashed = machine->flash.data;
            machine.reset();
            machine = std::make_unique<Machine>(flashed, disk, a.trace);
        }
        if (!a.dump_iram.empty()) machine->dump_iram(a.dump_iram);
        if (image) {
            std::copy(backup.begin(), backup.end(), disk.begin());  // keep the saved image reusable
            write_atomic(*image, disk);
            printf("[disk saved] %s (%zu bytes)\n", image->string().c_str(), disk.size());
        }
        printf("Interrupts taken: CPU %llu, COP %llu; enabled [[%u, %u], [%u, %u]]\n",
               (unsigned long long)machine->taken[0], (unsigned long long)machine->taken[1],
               machine->en[0][0], machine->en[0][1], machine->en[1][0], machine->en[1][1]);
        machine->report();
        if (flash_out) {
            write_file(*flash_out, machine->flash.data.data(), machine->flash.data.size());
            printf("[NOR saved] %s (%zu bytes)\n", flash_out->string().c_str(), machine->flash.data.size());
        }
        return 0;
    } catch (const std::exception& e) {
        fprintf(stderr, "[error] %s\n", e.what());
        return 2;
    }
}
