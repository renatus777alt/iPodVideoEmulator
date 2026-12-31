// NOR flash, BCM2722 video and ATA models. None of these depend on Unicorn.
#pragma once
#include "common.hpp"
#include <array>
#include <memory>
#include <unordered_map>

constexpr u32 FLASH_SIZE = 0x100000;
constexpr int PANEL_W = 320, PANEL_H = 240;
constexpr u32 BCMA_COMMAND = 0x1F8, BCMA_STATUS = 0x1FC, BCMA_CMDPARAM = 0xE0000;

struct Range { u32 start, length; };

struct NorFlash {
    enum Mode { ARRAY, AUTOSELECT, CFI };
    Bytes data;
    const u16 mfr = 0x00BF, dev = 0x273F;
    const u32 sector = 0x1000;
    Mode mode = ARRAY;
    int seq = 0;
    std::optional<std::pair<u32, u8>> pending_low;
    u64 erase_count = 0, program_count = 0, unknown = 0;

    explicit NorFlash(const Bytes& image) : data(image) {
        if (image.size() != FLASH_SIZE) fail("Boot ROM/NOR image must be exactly 1 MiB");
    }
    const char* mode_name() const { return mode == ARRAY ? "array" : mode == CFI ? "cfi" : "autoselect"; }

    u8 read_byte(u32 off) const {  // only meaningful outside array mode
        u16 word;
        if (mode == AUTOSELECT) {
            const u16 ids[4] = {mfr, dev, 0, 0};
            word = ids[(off >> 1) & 3];
        } else word = cfi((off >> 1) & 0x7F);
        return u8(word >> (8 * (off & 1)));
    }
    u16 cfi(u32 a) const {
        u32 blocks = FLASH_SIZE / sector - 1;
        switch (a) {
            case 0x10: return 0x51; case 0x11: return 0x52; case 0x12: return 0x59;
            case 0x13: return 0x02; case 0x15: return 0x40;
            case 0x1B: return 0x27; case 0x1C: return 0x36;
            case 0x1F: return 0x04; case 0x21: return 0x0A;
            case 0x23: return 0x05; case 0x25: return 0x04;
            case 0x27: return 0x14; case 0x28: return 0x01;
            case 0x2C: return 0x01; case 0x2D: return blocks & 0xFF;
            case 0x2E: return u16(blocks >> 8); case 0x2F: return (sector >> 8) & 0xFF;
            case 0x40: return 0x50; case 0x41: return 0x52; case 0x42: return 0x49;
            case 0x43: return 0x31; case 0x44: return 0x30;
            default: return 0;
        }
    }
    std::optional<Range> erase(u32 off, u32 n) {
        u64 end = std::min<u64>(u64(off) + n, data.size());
        if (off >= end) return std::nullopt;
        std::fill(data.begin() + off, data.begin() + end, 0xFF);
        erase_count++;
        return Range{off, u32(end - off)};
    }
    std::optional<Range> program(u32 off, u16 value) {
        if (u64(off) + 2 > data.size()) return std::nullopt;
        put16(&data[off], le16(&data[off]) & value);
        program_count++;
        return Range{off, 2};
    }
    std::optional<Range> cycle(u32 off, u16 value) {
        if (seq == 6) {  // the word after 0xA0 is data, even if it looks like a reset
            seq = 0; mode = ARRAY;
            return program(off, value);
        }
        u32 cmd = value & 0xFF, wa = (off >> 1) & 0x7FF;
        auto is = [&](int s, u32 a, u32 c) { return seq == s && wa == a && cmd == c; };
        if (cmd == 0xF0 || cmd == 0xFF) { seq = 0; mode = ARRAY; }
        else if (is(0, 0x555, 0xAA) || is(3, 0x555, 0xAA)) seq++;
        else if (is(1, 0x2AA, 0x55) || is(4, 0x2AA, 0x55)) seq++;
        else if (is(2, 0x555, 0x90)) { seq = 0; mode = AUTOSELECT; }
        else if (is(2, 0x555, 0x98)) { seq = 0; mode = CFI; }
        else if (is(2, 0x555, 0x80)) seq = 3;
        else if (is(2, 0x555, 0xA0)) seq = 6;
        else if (is(5, 0x555, 0x10)) { seq = 0; mode = ARRAY; return erase(0, FLASH_SIZE); }
        else if (seq == 5 && cmd == 0x30) { seq = 0; mode = ARRAY; return erase(off & ~(sector - 1), sector); }
        else { unknown++; seq = 0; }
        return std::nullopt;
    }
    std::optional<Range> write(u32 off, u64 value, int size) {
        std::optional<Range> changed;
        if (size == 1) {
            if (!(off & 1)) pending_low = {off, u8(value)};
            else {
                auto pending = pending_low;
                pending_low.reset();
                if (pending && pending->first == off - 1)
                    changed = cycle(off - 1, u16(pending->second | ((value & 0xFF) << 8)));
                else seq = 0;
            }
        } else {
            pending_low.reset();
            for (int p = 0; p < size; p += 2)
                if (auto r = cycle(off + p, u16(value >> (p * 8)))) changed = r;
        }
        return changed;
    }
};

// Sparse 16-bit memory keyed by byte address, replacing the Python dict.
struct SparseMem {
    using Page = std::array<u16, 0x10000>;
    std::unordered_map<u32, std::unique_ptr<Page>> pages;
    u32 last_key = 0xFFFFFFFF;
    Page* last = nullptr;

    Page* find(u32 key, bool create) {
        if (key == last_key && last) return last;
        auto it = pages.find(key);
        if (it == pages.end()) {
            if (!create) return nullptr;
            it = pages.emplace(key, std::make_unique<Page>()).first;
            it->second->fill(0);
        }
        last_key = key;
        return last = it->second.get();
    }
    u16 get(u32 a) { Page* p = find(a >> 16, false); return p ? (*p)[a & 0xFFFF] : 0; }
    void set(u32 a, u32 v) { (*find(a >> 16, true))[a & 0xFFFF] = u16(v); }
};

constexpr u32 GENCMD_REG_BASE = 0x40000, GENCMD_REC2 = 0x100, TEXT_REC = 0x200;
constexpr u32 GENCMD_TX_LO = 0x1000, GENCMD_TX_HI = 0x3000, GENCMD_RX_LO = 0x3000, GENCMD_RX_HI = 0x5000;
constexpr u32 TEXT_TX_LO = 0x5000, TEXT_TX_HI = 0x6000, TEXT_RX_LO = 0x6000, TEXT_RX_HI = 0x7000;
constexpr u32 GENCMD_MAGIC = 0xF1A55A1F, GENCMD_SURFACE_BASE = 0xE0000;

struct VideoCore {
    SparseMem mem;
    std::vector<u16> panel = std::vector<u16>(PANEL_W * PANEL_H);
    u32 wr_addr = 0, rd_addr = 0;
    bool wr_high = false, rd_high = false;
    std::vector<u32> commands;
    u64 frames = 0, rejected = 0, dropped = 0;
    std::optional<u16> pending_read;
    std::optional<std::pair<u32, u8>> pending_write;
    std::vector<std::pair<u32, u32>> gencmd;  // opcode, length
    u32 next_handle = 1, next_surface = GENCMD_SURFACE_BASE;
    struct Surface { u32 address, width, height, pitch; };
    std::unordered_map<u32, Surface> surfaces;

    u16 get16(u32 a) {
        u16 v = mem.get(a);
        // The bootstrap firmware waits for these two locations to become non-zero.
        return (!v && (a == 0x10000C00 || a == BCMA_COMMAND)) ? 1 : v;
    }
    u32 get32(u32 a) { return mem.get(a) | (u32(mem.get(a + 2)) << 16); }
    void set32(u32 a, u32 v) { mem.set(a, v); mem.set(a + 2, v >> 16); }

    u32 read_data(int size) {
        u32 result = 0;
        for (int i = 0; i < size; i++) {
            u16 half = 0;
            if (i % 2 == 0) { half = get16(rd_addr); pending_read = half; rd_addr += 2; }
            else if (pending_read) { half = *pending_read; pending_read.reset(); }
            result |= u32((half >> (8 * (i & 1))) & 0xFF) << (8 * i);
        }
        return result;
    }
    void publish_panel() {
        for (size_t i = 0; i < panel.size(); i++) mem.set(BCMA_CMDPARAM + u32(i) * 2, panel[i]);
    }
    void lcd_update() {
        for (size_t i = 0; i < panel.size(); i++) panel[i] = mem.get(BCMA_CMDPARAM + u32(i) * 2);
        publish_panel();
    }
    void lcd_update_rect() {
        u32 h[8];
        for (int i = 0; i < 8; i++) h[i] = get32(BCMA_CMDPARAM + i * 4);
        u32 x0 = h[1], y0 = h[2], x1 = h[3], y1 = h[4], length = h[7];
        if (x0 > x1 || y0 > y1 || x1 >= PANEL_W || y1 >= PANEL_H) { rejected++; return; }
        u32 w = x1 - x0 + 1, ht = y1 - y0 + 1;
        if (length != w * ht * 2) { rejected++; return; }
        for (u32 row = 0; row < ht; row++)
            for (u32 col = 0; col < w; col++)
                panel[(y0 + row) * PANEL_W + x0 + col] = mem.get(BCMA_CMDPARAM + 0x20 + row * w * 2 + col * 2);
        publish_panel();
    }
    static long ring_used(u32 lo, u32 hi, u32 rd, u32 wr) {
        return wr < rd ? long(hi) - rd + (long(wr) - lo) : long(wr) - rd;
    }
    void publish_registry() {
        set32(BCMA_COMMAND, 1);
        set32(BCMA_STATUS, GENCMD_REG_BASE);
        for (u32 i = 0; i < 8; i++) mem.set(GENCMD_REG_BASE + i * 2, i == 0 ? GENCMD_REC2 : 0);
        mem.set(GENCMD_REG_BASE + 2, TEXT_REC);
        u32 text = GENCMD_REG_BASE + TEXT_REC;
        set32(text, 0);
        const u32 t[][2] = {{4, 1}, {6, TEXT_TX_LO}, {8, TEXT_TX_HI}, {0x0A, TEXT_RX_LO}, {0x0C, TEXT_RX_HI},
                            {0x0E, 0}, {0x10, TEXT_TX_LO}, {0x20, TEXT_TX_LO}, {0x30, TEXT_RX_LO}, {0x40, TEXT_RX_LO}};
        for (auto& e : t) mem.set(text + e[0], e[1]);
        u32 rec = GENCMD_REG_BASE + GENCMD_REC2;
        set32(rec, 0);
        const u32 r[][2] = {{4, 2}, {6, GENCMD_TX_LO}, {8, GENCMD_TX_HI}, {0x0A, GENCMD_RX_LO}, {0x0C, GENCMD_RX_HI},
                            {0x0E, 0}, {0x10, GENCMD_TX_LO}, {0x20, GENCMD_TX_LO}, {0x30, GENCMD_RX_LO}, {0x40, GENCMD_RX_LO}};
        for (auto& e : r) mem.set(rec + e[0], e[1]);
    }
    Bytes ring_read(u32 p, u32 lo, u32 hi, size_t count) {
        Bytes out;
        out.reserve(count + 1);
        while (out.size() < count) {
            if (p >= hi) p = lo;
            u16 half = mem.get(GENCMD_REG_BASE + p);
            out.push_back(u8(half));
            out.push_back(u8(half >> 8));
            p += 2;
        }
        out.resize(count);
        return out;
    }
    void text_pump() {
        u32 rec = GENCMD_REG_BASE + TEXT_REC;
        for (;;) {
            u32 rd = mem.get(rec + 0x10), wr = mem.get(rec + 0x20);
            long used = ring_used(TEXT_TX_LO, TEXT_TX_HI, rd, wr);
            if (used < 0x10) return;
            Bytes h = ring_read(rd, TEXT_TX_LO, TEXT_TX_HI, 0x10);
            u32 magic = le32(&h[0]), seq = le32(&h[4]), opcode = le32(&h[8]), length = le16(&h[12]);
            long total = 0x10 + ((length + 0x0F) & ~0x0Fu);
            if (magic != GENCMD_MAGIC || used < total) return;
            rd += u32(total);
            if (rd >= TEXT_TX_HI) rd -= TEXT_TX_HI - TEXT_TX_LO;
            mem.set(rec + 0x10, rd);
            u8 reply[0x20] = {};
            put32(reply, GENCMD_MAGIC); put32(reply + 4, seq); put32(reply + 8, opcode); put16(reply + 12, 0x10);
            u32 p = mem.get(rec + 0x40);
            for (int i = 0; i < 0x20; i += 2) {
                if (p >= TEXT_RX_HI) p = TEXT_RX_LO;
                mem.set(GENCMD_REG_BASE + p, le16(reply + i));
                p += 2;
            }
            mem.set(rec + 0x40, p >= TEXT_RX_HI ? TEXT_RX_LO : p);
        }
    }
    void gencmd_pump() {
        u32 rec = GENCMD_REG_BASE + GENCMD_REC2;
        for (;;) {
            u32 rd = mem.get(rec + 0x10), wr = mem.get(rec + 0x20);
            long used = ring_used(GENCMD_TX_LO, GENCMD_TX_HI, rd, wr);
            if (used < 0x10) return;
            Bytes h = ring_read(rd, GENCMD_TX_LO, GENCMD_TX_HI, 0x10);
            u32 magic = le32(&h[0]), seq = le32(&h[4]), opcode = le32(&h[8]), length = le16(&h[12]);
            if (magic != GENCMD_MAGIC) { dropped++; return; }
            u32 padded = (length + 0x0F) & ~0x0Fu;
            if (used < long(0x10 + padded)) return;
            u32 pp = rd + 0x10;
            if (pp >= GENCMD_TX_HI) pp = GENCMD_TX_LO + (pp - GENCMD_TX_HI);
            Bytes payload = ring_read(pp, GENCMD_TX_LO, GENCMD_TX_HI, padded);
            u32 nrd = rd + 0x10 + padded;
            while (nrd >= GENCMD_TX_HI) nrd -= GENCMD_TX_HI - GENCMD_TX_LO;
            mem.set(rec + 0x10, nrd);
            gencmd.push_back({opcode, length});
            gencmd_reply(opcode, seq, payload);
        }
    }
    void gencmd_reply(u32 opcode, u32 seq, const Bytes& payload) {
        u8 msg[0x20] = {};
        put32(msg, GENCMD_MAGIC); put32(msg + 4, seq); put32(msg + 8, opcode); put16(msg + 12, 0x10);
        u32 handle = next_handle++;
        put32(msg + 0x10, handle);
        if (opcode == 3 && payload.size() >= 0x10) {  // show a surface
            auto it = surfaces.find(le32(&payload[0x0C]));
            if (it != surfaces.end()) show_surface(it->second);
        }
        if (opcode == 8 && payload.size() >= 0x20) {  // create an RGB565 surface
            u32 width = le32(&payload[8]), height = le32(&payload[12]), pitch = le32(&payload[16]);
            u32 address = le32(&payload[0x18]);
            if (!address) {
                address = next_surface;
                next_surface += u32((u64(height) * pitch + 0x0FFF) & ~u64(0x0FFF));
            }
            put32(msg + 0x14, address);
            surfaces[handle] = {address, width, height, pitch};
        }
        u32 rec = GENCMD_REG_BASE + GENCMD_REC2;
        u32 rd = mem.get(rec + 0x30), wr = mem.get(rec + 0x40);
        long free_bytes = long(GENCMD_RX_HI - GENCMD_RX_LO) - 0x10 - ring_used(GENCMD_RX_LO, GENCMD_RX_HI, rd, wr);
        if (0x20 > free_bytes) { dropped++; return; }
        u32 p = wr;
        for (int i = 0; i < 0x20; i += 2) {
            if (p >= GENCMD_RX_HI) p = GENCMD_RX_LO;
            mem.set(GENCMD_REG_BASE + p, le16(msg + i));
            p += 2;
        }
        if (p >= GENCMD_RX_HI) p = GENCMD_RX_LO;
        mem.set(rec + 0x40, p);
    }
    void show_surface(const Surface& s) {
        u32 w = std::min<u32>(s.width, PANEL_W), h = std::min<u32>(s.height, PANEL_H);
        for (u32 y = 0; y < h; y++)
            for (u32 x = 0; x < w; x++) panel[y * PANEL_W + x] = mem.get(s.address + y * s.pitch + x * 2);
        frames++;
        publish_panel();
    }
    void kick() {
        u32 raw = get32(BCMA_COMMAND), cmd = raw & 0xFFFF;
        if (raw && (raw >> 16) == (~cmd & 0xFFFF)) {
            commands.push_back(cmd);
            if (cmd == 0 || cmd == 5) frames++;
            if (cmd == 0) lcd_update();
            else if (cmd == 5) lcd_update_rect();
        }
        set32(BCMA_COMMAND, 0);
        set32(BCMA_STATUS, 0);
    }
    void on_internal_write(u32 a) {
        if ((a & ~2u) == 0x10000C00) mem.set(0x10000C00, mem.get(0x10000C00) | 1);
        if ((a & ~2u) == 0x10000400) {
            set32(BCMA_COMMAND, 1);
            set32(BCMA_STATUS, 1);
            publish_registry();
        }
        if (a == GENCMD_REG_BASE + TEXT_REC + 0x20) text_pump();
        if (a == GENCMD_REG_BASE + GENCMD_REC2 + 0x20) gencmd_pump();
    }
    u32 read_register(u32 offset, int size) {
        switch (offset & 0x70000) {
            case 0x00000: case 0x40000: return read_data(size);
            case 0x10000: case 0x50000: case 0x20000: case 0x60000: return 1;
            case 0x30000: case 0x70000: return 0x52;
        }
        return 0;
    }
    void write_word(u32 word) {
        u32 a = wr_addr;
        mem.set(a, word);
        wr_addr += 2;
        on_internal_write(a);
    }
    static void set_address(u32& addr, bool& high, u32 value, int size) {
        if (size == 4) { addr = value; high = false; }
        else if (size == 2) {
            addr = high ? (addr & 0xFFFF) | (value << 16) : (addr & 0xFFFF0000) | (value & 0xFFFF);
            high = !high;
        }
    }
    void write_register(u32 offset, u32 value, int size) {
        switch (offset & 0x70000) {
            case 0x10000: case 0x50000: set_address(wr_addr, wr_high, value, size); break;
            case 0x20000: case 0x60000: set_address(rd_addr, rd_high, value, size); break;
            case 0x30000: case 0x70000: if ((value & 0xFFFF) == 0x31) kick(); break;
            case 0x00000: case 0x40000:
                if (size != 1) {
                    for (int p = 0; p < size; p += 2) write_word((value >> (p * 8)) & 0xFFFF);
                } else if (!(offset & 1)) {
                    pending_write = {wr_addr, u8(value)};
                } else {
                    auto pending = pending_write;
                    pending_write.reset();
                    if (pending && pending->first == wr_addr) write_word(pending->second | ((value & 0xFF) << 8));
                }
                break;
        }
    }
};

struct AtaCommand { u32 command, lba, sectors; };
struct DmaRequest { bool read; u32 lba, sectors; };

struct Disk {
    Bytes& d;  // owned by main, so it survives a guest reset
    u32 r[8] = {};
    Bytes buf;
    size_t pos = 0;
    std::optional<u64> writing;
    std::vector<AtaCommand> log;
    std::optional<DmaRequest> dma_request;
    bool dma_armed = false;

    explicit Disk(Bytes& image) : d(image) {}

    static bool is_dma(u32 c) { return c == 0xC8 || c == 0x25 || c == 0xCA || c == 0x35; }

    Bytes sectors_at(u64 offset, u64 n) const {  // zero-padded past the end
        Bytes out(n, 0);
        if (offset < d.size()) std::copy_n(d.begin() + offset, std::min<u64>(n, d.size() - offset), out.begin());
        return out;
    }
    void store(u64 offset, const u8* src, u64 n) {
        if (offset < d.size()) memcpy(&d[offset], src, size_t(std::min<u64>(n, d.size() - offset)));
    }
    void command(u32 cmd) {
        u32 lba = r[3] | (r[4] << 8) | (r[5] << 16) | ((r[6] & 15) << 24);
        u32 n = r[2] ? r[2] : 256;
        log.push_back({cmd, lba, n});
        pos = 0;
        buf.clear();
        writing.reset();
        if (!is_dma(cmd)) { dma_request.reset(); dma_armed = false; }

        if (cmd == 0xEC) {  // IDENTIFY DEVICE
            u16 w[256] = {};
            w[1] = 16383; w[3] = 16; w[6] = 63;
            auto text = [&](int base, std::string s, size_t count) {
                s.resize(count * 2, ' ');
                for (size_t i = 0; i < count; i++) w[base + i] = u16((s[i * 2] << 8) | u8(s[i * 2 + 1]));
            };
            text(10, "EMU0001", 10);
            text(23, "1.0", 4);
            text(27, "EMULATED IPOD DISK", 20);
            u64 total = d.size() / 512;
            w[49] = 0x0200; w[53] = 6;
            w[60] = u16(total); w[61] = u16(total >> 16);
            buf.resize(512);
            for (int i = 0; i < 256; i++) put16(&buf[i * 2], w[i]);
        } else if (cmd == 0x20 || cmd == 0x21 || cmd == 0xC4) {
            buf = sectors_at(u64(lba) * 512, u64(n) * 512);
        } else if (cmd == 0xC8 || cmd == 0x25) {
            dma_request = DmaRequest{true, lba, n};
        } else if (cmd == 0xCA || cmd == 0x35) {
            dma_request = DmaRequest{false, lba, n};
        } else if (cmd == 0x30 || cmd == 0x31 || cmd == 0xC5) {
            writing = u64(lba) * 512;
            buf.assign(size_t(n) * 512, 0);
        }
    }
    u32 read(u32 reg, int size) {
        if (reg == 0) {
            u32 v = 0;
            for (int i = 0; i < size; i++)
                if (pos + i < buf.size()) v |= u32(buf[pos + i]) << (8 * i);
            pos += size;
            return v;
        }
        if (reg == 7) return pos < buf.size() ? 0x58 : 0x50;
        return reg == 1 ? 0 : r[reg & 7];
    }
    void write(u32 reg, u32 value, int size) {
        if (reg == 7) command(value & 0xFF);
        else if (reg == 0 && writing) {
            for (int i = 0; i < size && pos < buf.size(); i++) buf[pos++] = u8(value >> (8 * i));
            if (pos >= buf.size()) {
                store(*writing, buf.data(), buf.size());
                writing.reset();
                buf.clear();
            }
        } else r[reg & 7] = value & 0xFF;
    }
};
