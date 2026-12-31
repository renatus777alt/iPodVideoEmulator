#include "machine.hpp"
#include <zlib.h>
#include <chrono>
#include <thread>

namespace {
u32 reg(uc_engine* uc, int id) { u32 v = 0; uc_reg_read(uc, id, &v); return v; }
void set_reg(uc_engine* uc, int id, u32 v) { uc_reg_write(uc, id, &v); }
u32 size_mask(int size) { return size >= 4 ? 0xFFFFFFFFu : (1u << (size * 8)) - 1; }
u32 merge(u32 old, u32 address, u32 base, int size, u32 value) {
    u32 shift = (address - base) * 8, mask = size_mask(size) << shift;
    return (old & ~mask) | ((value << shift) & mask);
}
bool in_word(u32 a, u32 base) { return a >= base && a < base + 4; }
bool is_dma_channel(u32 a) {
    return a == 0x60009000 || a == 0x60009020 || (a >= 0x6000B000 && a < 0x6000B080 && !(a & 0x1F));
}
int dma_irq(u32 channel) { return (channel & ~0xFFu) == 0x60009000 ? 27 : 26; }

// ---- Unicorn callbacks ----
uint64_t cb_read(uc_engine* uc, uint64_t offset, unsigned size, void* user) {
    auto* c = static_cast<Machine::Ctx*>(user);
    return c->m->mmio_read(uc, c->core, c->base + u32(offset), int(size));
}
void cb_write(uc_engine* uc, uint64_t offset, unsigned size, uint64_t value, void* user) {
    auto* c = static_cast<Machine::Ctx*>(user);
    c->m->mmio_write(uc, c->core, c->base + u32(offset), int(size), u32(value));
}
void cb_nor_write(uc_engine* uc, uc_mem_type, uint64_t address, int size, int64_t value, void* user) {
    auto* c = static_cast<Machine::Ctx*>(user);
    Machine& m = *c->m;
    if (c->base == 0 && m.remapped[c->core]) return;
    u32 offset = u32(address) - c->base;
    if (u64(offset) + size > FLASH_SIZE) return;
    auto old_mode = m.flash.mode;
    if (auto changed = m.flash.write(offset, u64(value), size)) m.sync_flash_range(changed->start, changed->length);
    if (m.flash.mode != old_mode) m.refresh_nor_overlay();
    // The CPU store still lands in mapped memory, so undo it on the next instruction.
    m.schedule_nor_restore(uc, c->core, offset, size);
}
void cb_nor_read(uc_engine* uc, uc_mem_type, uint64_t address, int size, int64_t, void* user) {
    auto* c = static_cast<Machine::Ctx*>(user);
    Machine& m = *c->m;
    if (c->base == 0 && m.remapped[c->core]) return;
    if (m.flash.mode != NorFlash::CFI) return;
    u32 offset = u32(address) - c->base;
    if (u64(offset) + size > FLASH_SIZE) return;
    for (int i = 0; i < size; i++) m.rom[offset + i] = m.flash.read_byte(offset + i);
    m.schedule_nor_restore(uc, c->core, offset, size);
}
void cb_restore(uc_engine* uc, uint64_t, uint32_t, void* user) {
    auto* c = static_cast<Machine::Ctx*>(user);
    Machine& m = *c->m;
    for (auto [off, size] : m.nor_restore[c->core]) {
        u32 n = std::min(size, FLASH_SIZE - off);
        memcpy(&m.rom[off], &m.flash.data[off], n);
    }
    m.nor_restore[c->core].clear();
    if (m.flash.mode == NorFlash::AUTOSELECT) m.refresh_nor_overlay();
    if (m.restore_hooked[c->core]) uc_hook_del(uc, m.restore_hook[c->core]);
    m.restore_hooked[c->core] = false;
}
bool cb_unmapped(uc_engine* uc, uc_mem_type type, uint64_t address, int, int64_t, void* user) {
    Machine& m = *static_cast<Machine::Ctx*>(user)->m;
    m.faults.push_back({u32(address), reg(uc, UC_ARM_REG_PC)});
    if (type == UC_MEM_FETCH_UNMAPPED || m.faults.size() > 40) return false;
    return uc_mem_map(uc, address & ~u64(0xFFF), 0x1000, UC_PROT_ALL) == UC_ERR_OK;
}
void cb_block(uc_engine*, uint64_t address, uint32_t, void* user) {
    auto* c = static_cast<Machine::Ctx*>(user);
    c->m->trail.push_back({c->core, u32(address)});
    if (c->m->trail.size() > 60) c->m->trail.pop_front();
}
void cb_intr(uc_engine* uc, uint32_t number, void* user) {
    Machine& m = *static_cast<Machine::Ctx*>(user)->m;
    u32 pc = reg(uc, UC_ARM_REG_PC), cpsr = reg(uc, UC_ARM_REG_CPSR);
    u8 insn[4] = {};
    // ARM semihosting SVC 0x123456: RetailOS prints panics and exits with it.
    if (number == 2 && !(cpsr & 0x20) && uc_mem_read(uc, pc - 4, insn, 4) == UC_ERR_OK && le32(insn) == 0xEF123456) {
        u32 op = reg(uc, UC_ARM_REG_R0), arg = reg(uc, UC_ARM_REG_R1);
        if (op == 3 || op == 4) {
            for (int i = 0; i < (op == 3 ? 1 : 4096); i++) {
                u8 b = 0;
                if (uc_mem_read(uc, arg + i, &b, 1) != UC_ERR_OK || (op == 4 && !b)) break;
                putchar(b);
            }
            fflush(stdout);
            return;
        }
        if (op == 0x18 || op == 0x20) {
            Machine::SemihostExit e{op, arg, pc, cpsr, {}, std::nullopt};
            if (op == 0x20) {
                u8 block[8];
                if (uc_mem_read(uc, arg, block, 8) == UC_ERR_OK) e.reason = {le32(block), le32(block + 4)};
                else e.reason = {0xFFFFFFFF, 0xFFFFFFFF};
            }
            for (int i = 0; i < 13; i++) e.reg[i] = reg(uc, UC_ARM_REG_R0 + i);
            m.semihost_exit = e;
            uc_emu_stop(uc);
            return;
        }
    }
    set_reg(uc, UC_ARM_REG_CPSR, (cpsr & ~0x3Fu) | (number == 2 ? 0x93 : 0x9B));
    set_reg(uc, UC_ARM_REG_SPSR, cpsr);
    set_reg(uc, UC_ARM_REG_LR, pc);
    set_reg(uc, UC_ARM_REG_PC, number == 2 ? 0x08 : 0x04);
}
}  // namespace

Machine::Machine(const Bytes& rom_image, Bytes& disk_image, bool trace)
    : flash(rom_image), rom(rom_image), ram(RAM_SIZE), iram(IRAM_SIZE), disk(disk_image), trace_blocks(trace) {
    make_core(0);
    make_core(1);
}
Machine::~Machine() {
    for (auto* uc : cores)
        if (uc) uc_close(uc);
}

void Machine::make_core(int index) {
    uc_engine* uc = nullptr;
    uc_check(uc_open(UC_ARCH_ARM, UC_MODE_ARM, &uc));
    cores[index] = uc;
    uc_check(uc_ctl_set_cpu_model(uc, UC_CPU_ARM_TI925T));
    const std::pair<u32, Bytes*> maps[] = {{0, &rom}, {FLASH_ALIAS, &rom}, {SDRAM, &ram},
                                           {0x14000000, &ram}, {0x90000000, &ram}, {IRAM, &iram}};
    for (auto& [base, buffer] : maps)
        uc_check(uc_mem_map_ptr(uc, base, buffer->size(), UC_PROT_ALL, buffer->data()));
    for (u32 base : {0x30000000u, 0x60000000u, 0x64000000u, 0x70000000u, 0xC0000000u, 0xC3000000u,
                     0xC5000000u, 0xC6000000u, 0xCF000000u, 0xF0000000u}) {
        contexts.push_back({this, index, base});
        void* ctx = &contexts.back();
        uc_check(uc_mmio_map(uc, base, base == BCM_BASE ? 0x100000 : 0x10000, cb_read, ctx, cb_write, ctx));
    }
    for (u32 base : {0u, FLASH_ALIAS}) {
        contexts.push_back({this, index, base});
        void* ctx = &contexts.back();
        uc_hook wh, rh;
        uc_check(uc_hook_add(uc, &wh, UC_HOOK_MEM_WRITE, (void*)cb_nor_write, ctx, base, base + FLASH_SIZE - 1));
        uc_check(uc_hook_add(uc, &rh, UC_HOOK_MEM_READ, (void*)cb_nor_read, ctx, base, base + FLASH_SIZE - 1));
        if (base == 0) low_nor_hooks[index] = {wh, rh};
    }
    contexts.push_back({this, index, 0});
    void* ctx = &contexts.back();
    uc_hook h;
    uc_check(uc_hook_add(uc, &h, UC_HOOK_MEM_UNMAPPED, (void*)cb_unmapped, ctx, 1, 0));
    uc_check(uc_hook_add(uc, &h, UC_HOOK_INTR, (void*)cb_intr, ctx, 1, 0));
    if (trace_blocks) uc_check(uc_hook_add(uc, &h, UC_HOOK_BLOCK, (void*)cb_block, ctx, 1, 0));
}

void Machine::load_iram_state(const fs::path& path) {
    Bytes raw = read_file(path);
    if (raw.size() != IRAM_SIZE) fail("IRAM state must be exactly 131072 bytes");
    std::copy(raw.begin(), raw.end(), iram.begin());
    printf("[IRAM] loaded state from %s\n", path.string().c_str());
}
void Machine::dump_iram(const fs::path& path) {
    write_file(path, iram.data(), iram.size());
    printf("[IRAM] saved %u bytes to %s\n[IRAM] stack-table @0x40006000:", IRAM_SIZE, path.string().c_str());
    for (int i = 0; i < 16; i++) printf(" %08x", le32(&iram[0x6000 + 4 * i]));
    printf("\n[IRAM] top tag/pointer @0x4001FF18: %08x/%08x\n", le32(&iram[0x1FF18]), le32(&iram[0x1FF1C]));
}

void Machine::sync_flash_range(u32 start, u32 length) {
    u32 end = u32(std::min<u64>(FLASH_SIZE, u64(start) + length));
    if (!length || start >= end) return;
    if (flash.mode == NorFlash::AUTOSELECT && start < 6) start = 6;  // keep the ID words visible
    if (start < end) memcpy(&rom[start], &flash.data[start], end - start);
}
void Machine::refresh_nor_overlay() {
    if (flash.mode == NorFlash::AUTOSELECT) {
        put16(&rom[0], flash.mfr);
        put16(&rom[2], flash.dev);
        put16(&rom[4], 0);
    } else memcpy(&rom[0], &flash.data[0], 6);
}
void Machine::schedule_nor_restore(uc_engine* uc, int core, u32 offset, u32 size) {
    nor_restore[core].push_back({offset, size});
    if (restore_hooked[core]) return;
    // Any context for this core works: the callback only needs the machine and core number.
    for (auto& c : contexts)
        if (c.core == core) {
            if (uc_hook_add(uc, &restore_hook[core], UC_HOOK_CODE, (void*)cb_restore, &c, 1, 0) == UC_ERR_OK)
                restore_hooked[core] = true;
            break;
        }
}

u32 Machine::irq_bits(int core) const {
    u32 low = pending[0] | forced[0];
    if (mailbox || (cpu_queue & MBX_MSG) || (cop_queue & MBX_MSG)) low |= 1u << MBX_IRQ;
    u32 bits = low & en[core][0];
    if ((pending[1] | forced[1]) & en[core][1]) bits |= 1u << 30;
    return bits;
}

u32 Machine::position_frame(bool touching) const {
    u32 frame = 0x8000001Au | (u32(wheel_position % WHEEL_CLICKS) << 16);
    if (touching) frame |= 0x40000000;
    return frame | buttons;
}
void Machine::scroll_wheel(int clicks) {
    if (!clicks || !wheel_reporting) return;
    u64 now = usec;
    if (!wheel_touching) { wheel_touching = true; wheel_post(position_frame(true)); }
    wheel_position = ((wheel_position + clicks) % WHEEL_CLICKS + WHEEL_CLICKS) % WHEEL_CLICKS;
    u64 due = now + WHEEL_FRAME_DELAY_USEC;
    if (!wheel_frames.empty()) due = std::max(due, wheel_frames.back().first + WHEEL_FRAME_DELAY_USEC);
    wheel_frames.push_back({due, position_frame(true)});
    wheel_scroll_clicks += u64(std::abs(clicks));
}
void Machine::release_wheel() {
    if (!wheel_touching) return;
    wheel_touching = false;
    u64 due = usec + WHEEL_FRAME_DELAY_USEC;
    if (!wheel_frames.empty()) due = std::max(due, wheel_frames.back().first + WHEEL_FRAME_DELAY_USEC);
    wheel_frames.push_back({due, position_frame(false)});
}
void Machine::wheel_post(u32 frame) {
    wheel_rx = frame;
    wheel_status |= WHEEL_RX_READY;
    if (wheel_ctrl & WHEEL_ARM) pending[1] |= 1u << 8;
}
void Machine::wheel_transmit() {
    wheel_commands++;
    if (wheel_reply) { wheel_post(wheel_reply->first); wheel_reply.reset(); }
    if ((wheel_tx & 0x8000FFFF) == WHEEL_QUERY) {
        u32 frame = 0x0000023Au | (((buttons >> 8) & 0x1F) << 16) | (1u << 31);  // hold switch off
        wheel_reply = {frame, (usec + WHEEL_REPLY_USEC) & 0xFFFFFFFF};
    } else if ((wheel_tx & 0xFFFF) == WHEEL_SET_REPORT) {
        wheel_reporting = ((wheel_tx >> 16) & 0xFF) != 0;
    } else if (wheel_unknown.size() < 16 && !std::count(wheel_unknown.begin(), wheel_unknown.end(), wheel_tx)) {
        wheel_unknown.push_back(wheel_tx);
    }
}
void Machine::press(u32 bit, bool down) {
    buttons = down ? (buttons | bit) : (buttons & ~bit);
    if (wheel_reporting && (wheel_ctrl & WHEEL_ARM)) wheel_post(position_frame(wheel_touching));
}

u32 Machine::mmio_read(uc_engine*, int core, u32 a, int size) {
    if (a >= 0x64000000 && a < 0x64100000) a -= 0x04000000;
    auto stored = [&](u32 key) { auto it = regs.find(key); return it == regs.end() ? 0u : it->second; };
    auto event = [&](const char* what, u32 v) {
        mailbox_events.push_back({usec, what, v});
        if (mailbox_events.size() > 32) mailbox_events.pop_front();
    };
    // CPU_QUEUE is acknowledged by a CPU read, COP_QUEUE by a COP read.
    auto queue_read = [&](u32& q, u32 base, int owner, const char* what) {
        u32 v = q >> ((a - base) * 8);
        queue_reads[core]++;
        if (core == owner && a <= base + 3 && base + 3 < a + size) {
            if (q & MBX_MSG) {
                q &= ~MBX_MSG;
                mailbox &= ~MBX_MSG;
                queue_acks[core]++;
                event(what, q);
            }
            pending[0] &= ~(1u << MBX_IRQ);
        }
        return v;
    };
    u32 v;
    if (a == 0x60000000) v = core ? 0xAAAAAAAA : 0x55555555;
    else if (a == 0x70000000) v = 0x3232432D;  // PP5022C chip ID
    else if (a == 0x70000004) v = 0x50503530;
    else if (a == 0x70000028) v = stored(a) | 0x80;
    else if (a == 0x6000603C) v = stored(a) | 0x80000000;
    else if (a == 0x70000030) v = stored(a) | 0x08000000;
    else if (a == 0x7000003C) v = stored(a) | 0x80000000;
    else if (a == 0x70006014 && uart_line_status_ready) v = 0x60;
    else if (a == 0x60005010) { usec += 10; v = u32(usec); }
    else if (a == 0x60005004 || a == 0x6000500C) {
        int i = int((a - 0x60005004) / 8);
        pending[0] &= ~(1u << i);
        v = (timers[i].active && timers[i].due > usec) ? u32(timers[i].due - usec) : 0;
    } else if (a == 0x60004000 || a == 0x60004004) v = irq_bits((a >> 2) & 1);
    else if (a == 0x60004100 || a == 0x60004104) v = pending[1] & en[(a >> 2) & 1][1];
    else if (a == 0x60004020) v = en[0][0];
    else if (a == 0x60004030) v = en[1][0];
    else if (a == 0x60004120) v = en[0][1];
    else if (a == 0x60004130) v = en[1][1];
    else if (in_word(a, MBX_BASE)) v = mailbox >> ((a - MBX_BASE) * 8);
    else if (in_word(a, MBX_CPU_QUEUE)) v = queue_read(cpu_queue, MBX_CPU_QUEUE, 0, "CPU_QUEUE ack");
    else if (in_word(a, MBX_COP_QUEUE)) v = queue_read(cop_queue, MBX_COP_QUEUE, 1, "COP_QUEUE ack");
    else if (in_word(a, WHEEL_CTRL)) v = wheel_ctrl >> ((a - WHEEL_CTRL) * 8);
    else if (in_word(a, WHEEL_STATUS)) v = wheel_status >> ((a - WHEEL_STATUS) * 8);
    else if (in_word(a, WHEEL_TX)) v = wheel_tx >> ((a - WHEEL_TX) * 8);
    else if (in_word(a, WHEEL_DATA)) v = wheel_rx >> ((a - WHEEL_DATA) * 8);
    else if (a >= BCM_BASE && a < BCM_BASE + BCM_WINDOW) v = video.read_register(a - BCM_BASE, size);
    else if (a == 0x60004014 || a == 0x60004114) v = forced[(a >> 8) & 1];
    else if (a == 0x60008004 || a == 0x6000A004) {  // DMA master status
        u32 base = a == 0x60008004 ? 0x60009000 : 0x6000B000;
        v = 0;
        for (u32 c : dma_done)
            if (c >= base && c < base + 0x100) v += 1u << (24 + (c - base) / 0x20);
    } else if (is_dma_channel(a - 4)) {  // bit 30 = finished; reading acknowledges
        u32 ch = a - 4;
        v = dma_done.count(ch) ? 0x40000000 : 0;
        dma_done.erase(ch);
        bool other = false;
        for (u32 c : dma_done) other = other || (c & ~0xFFu) == (ch & ~0xFFu);
        if (!other) pending[0] &= ~(1u << dma_irq(ch));
    } else if (a == 0x6000D030) v = 0xFF;
    else if (a == 0x7000C00C) v = 0xD0;
    else if (a == 0x7000C010) v = 0x80;
    else if (a == 0xC5000140) v = stored(a) & ~2u;
    else if (a >= 0xC30001E0 && a <= 0xC30001FC) {
        v = disk.read((a - 0xC30001E0) / 4, size);
        if (a == 0xC30001FC) pending[0] &= ~(1u << 23);
    } else if (a == 0xC30003F8) v = disk.read(7, size);
    else v = stored(a);
    return v & size_mask(size);
}

void Machine::try_dma(uc_engine* uc) {
    if (!disk.dma_request || !disk.dma_armed) return;
    DmaRequest rq = *disk.dma_request;
    u64 bytes = u64(rq.sectors) * 512;
    auto length = regs.find(0xC3000408);
    if (length != regs.end()) bytes = std::min<u64>(bytes, (length->second & 0x3FFFF) + 4);
    u32 address = regs[0xC300040C];
    u64 off = u64(rq.lba) * 512;
    Bytes payload = rq.read ? disk.sectors_at(off, bytes) : Bytes(bytes);
    uc_err err = rq.read ? uc_mem_write(uc, address, payload.data(), payload.size())
                         : uc_mem_read(uc, address, payload.data(), payload.size());
    if (err != UC_ERR_OK) {
        error = fmt("IDE DMA at %08x: %s", address, uc_strerror(err));
        uc_emu_stop(uc);
        return;
    }
    if (!rq.read) disk.store(off, payload.data(), payload.size());
    last_dma = LastDma{rq.read, rq.lba, rq.sectors, u32(bytes), address};
    disk.dma_request.reset();
    disk.dma_armed = false;
    if (regs[0xC3000208] & 0x8000) pending[0] |= 1u << 23;
}

void Machine::mmio_write(uc_engine* uc, int core, u32 a, int size, u32 value) {
    if (a >= 0x64000000 && a < 0x64100000) a -= 0x04000000;
    auto event = [&](const char* what, u32 v) {
        mailbox_events.push_back({usec, what, v});
        if (mailbox_events.size() > 32) mailbox_events.pop_front();
    };
    if (a == 0x60004024 || a == 0x60004034 || a == 0x60004124 || a == 0x60004134)
        en[(a >> 4) & 1][(a >> 8) & 1] |= value;
    else if (a == 0x60004028 || a == 0x60004038 || a == 0x60004128 || a == 0x60004138)
        en[((a >> 4) & 0xF) == 3][(a >> 8) & 1] &= ~value;

    if (in_word(a, MBX_BASE + 4)) {
        u32 shift = (a - MBX_BASE - 4) * 8;
        mailbox |= (value << shift) & (size_mask(size) << shift);
        event("MSG_SET", mailbox);
        return;
    }
    if (in_word(a, MBX_BASE + 8)) {
        u32 shift = (a - MBX_BASE - 8) * 8;
        mailbox &= ~((value << shift) & (size_mask(size) << shift));
        event("MSG_CLR", mailbox);
        return;
    }
    auto queue_write = [&](u32& q, u32 base, const char* what) {
        q = merge(q, a, base, size, value);
        queue_writes[core]++;
        if (q & MBX_MSG) { mailbox |= MBX_MSG; pending[0] |= 1u << MBX_IRQ; }
        event(what, q);
    };
    if (in_word(a, MBX_CPU_QUEUE)) return queue_write(cpu_queue, MBX_CPU_QUEUE, "CPU_QUEUE write");
    if (in_word(a, MBX_COP_QUEUE)) return queue_write(cop_queue, MBX_COP_QUEUE, "COP_QUEUE write");

    if (in_word(a, WHEEL_CTRL)) {
        u32 old = wheel_ctrl;
        wheel_ctrl = merge(old, a, WHEEL_CTRL, size, value);
        if ((wheel_ctrl & WHEEL_START) && !(old & WHEEL_START)) wheel_transmit();
        return;
    }
    if (in_word(a, WHEEL_STATUS)) {
        u32 old = wheel_status, shift = (a - WHEEL_STATUS) * 8, access = size_mask(size) << shift;
        u32 written = (value << shift) & access, normal = access & ~WHEEL_W1C;
        wheel_status = (old & ~normal & ~(written & WHEEL_W1C)) | (written & normal);  // bits 26/27 are W1C
        if ((old & WHEEL_RX_READY) && !(wheel_status & WHEEL_RX_READY)) { wheel_acks++; pending[1] &= ~(1u << 8); }
        return;
    }
    if (in_word(a, WHEEL_TX)) { wheel_tx = merge(wheel_tx, a, WHEEL_TX, size, value); return; }
    if (in_word(a, WHEEL_DATA)) return;

    if (a == 0x60005000 || a == 0x60005008) {
        Timer& t = timers[(a - 0x60005000) / 8];
        u64 period = u64(value & 0x1FFFFFFF) + 1;
        if (value & 0x80000000) t = {true, usec + period, period, (value & 0x40000000) != 0};
        else t.active = false;
    }

    if (a == 0xC3000400) {
        regs[a] = value;
        if (value & 1) { disk.dma_armed = true; try_dma(uc); }
    } else if (a == 0xC3000408 || a == 0xC300040C) {
        regs[a] = value;
    } else if (a >= BCM_BASE && a < BCM_BASE + BCM_WINDOW) {
        video.write_register(a - BCM_BASE, value, size);
    } else if (a >= 0xC30001E0 && a <= 0xC30001FC) {
        disk.write((a - 0xC30001E0) / 4, value, size);
        if (a == 0xC30001FC) {
            if (!Disk::is_dma(value & 0xFF)) pending[0] |= 1u << 23;
            try_dma(uc);
        }
    } else {
        regs[a] = value;
        if (a == 0x60004018 || a == 0x60004118) forced[(a >> 8) & 1] |= value;
        else if (a == 0x6000401C || a == 0x6000411C) forced[(a >> 8) & 1] &= ~value;
        if (is_dma_channel(a) && (value & 0x80000000)) run_dma(uc, a, value);
        if (a == 0x60006004 && (value & 0x4)) { reset_requested = true; uc_emu_stop(uc); }
        if (a == 0x60007000 || a == 0x60007004) {  // CPU_CTL / COP_CTL
            int other = int((a - 0x60007000) / 4);
            bool was = asleep[other], now = (value & 0xC0000000) != 0;
            if (other != core && was && !now) {
                slept = reg(uc, UC_ARM_REG_PC);
                uc_emu_stop(uc);
            }
            asleep[other] = now;
            if (value & 0x40000000) wake_at[other] = usec + 100;
            else wake_at[other].reset();
            if (now && !was) core_sleeps[other]++;
            else if (was && !now) core_wakes[other]++;
            if (other == core && asleep[other]) { slept = reg(uc, UC_ARM_REG_PC); uc_emu_stop(uc); }
        }
        // Memory controller: logical address zero now points at SDRAM.
        if (a >= 0xF000F000 && a < 0xF000F040 && (a & 4) && (value & 0xF0000000) == SDRAM) {
            auto it = regs.find(a - 4);
            u32 lower = it == regs.end() ? 0 : it->second;
            if (!(lower & 0x3FFF0000) && !remapped[core]) { remap = true; uc_emu_stop(uc); }
        }
    }
}

void Machine::tick() {
    while (!wheel_frames.empty() && usec >= wheel_frames.front().first) {
        u32 frame = wheel_frames.front().second;
        wheel_frames.pop_front();
        wheel_post(frame);
    }
    if (wheel_reply && usec >= wheel_reply->second) { wheel_post(wheel_reply->first); wheel_reply.reset(); }
    for (int i = 0; i < 2; i++) {
        Timer& t = timers[i];
        if (t.active && usec >= t.due) {
            pending[0] |= 1u << i;
            if (t.repeat) t.due = usec + t.period;
            else t.active = false;
        }
    }
}

// DMA: +0 control, +4 status, +0x10 RAM address, +0x18 peripheral.
void Machine::run_dma(uc_engine* uc, u32 channel, u32 control) {
    u32 length = (control & 0xFFFF) + 4, ram_addr = regs[channel + 0x10], port = regs[channel + 0x18];
    if (port >= BCM_BASE && port < BCM_BASE + BCM_WINDOW && (control & 0x08000000)) {
        Bytes data((length + 3) & ~3u);
        uc_err err = uc_mem_read(uc, ram_addr, data.data(), length);
        if (err != UC_ERR_OK) {
            error = fmt("DMA read at %08x: %s", ram_addr, uc_strerror(err));
            uc_emu_stop(uc);
            return;
        }
        for (u32 k = 0; k < length; k += 4) video.write_register(port - BCM_BASE, le32(&data[k]), 4);
    } else {
        printf("[dma] unhandled transfer: ram=%08x port=%08x len=%u control=%08x\n", ram_addr, port, length, control);
    }
    regs[channel] = control & ~0x80000000u;
    dma_done.insert(channel);
    if (control & 0x40000000) pending[0] |= 1u << dma_irq(channel);
}

void Machine::start(uc_engine* uc, u32 pc, size_t count) {
    uc_err err = uc_emu_start(uc, pc, 0xFFFFFFFF, 0, count);
    if (!error.empty()) fail(error);
    uc_check(err);
}

// A waiting interrupt must be taken right after the guest re-enables IRQs.
u32 Machine::step_until_unmasked(uc_engine* uc, u32 pc, int limit) {
    for (int i = 0; i < limit; i++) {
        if (!(reg(uc, UC_ARM_REG_CPSR) & 0x80)) break;
        start(uc, pc, 1);
        bool thumb = reg(uc, UC_ARM_REG_CPSR) & 0x20;
        u32 here = reg(uc, UC_ARM_REG_PC);
        if (slept && here == *slept) return (here + (thumb ? 2 : 4)) | (thumb ? 1 : 0);
        pc = here | (thumb ? 1 : 0);
        if (slept || remap || reset_requested) break;
    }
    return pc;
}

void Machine::run(u64 limit, u64 chunk, const std::function<bool(Machine&)>& window) {
    u32 pcs[2] = {0, 0};
    u64 done = 0, idle = 0;
    int ci = 0;
    auto t0 = std::chrono::steady_clock::now();
    u64 u0 = usec;
    try {
        while (done < limit) {
            tick();
            for (ci = 0; ci < 2; ci++) {
                uc_engine* uc = cores[ci];
                u32 irq = irq_bits(ci);
                if (asleep[ci]) {
                    if (!(irq || (wake_at[ci] && usec >= *wake_at[ci]))) continue;
                    asleep[ci] = false;
                    core_wakes[ci]++;
                    wake_at[ci].reset();
                }
                slept.reset();
                if (irq) {
                    pcs[ci] = step_until_unmasked(uc, pcs[ci]);
                    if (slept || remap || reset_requested) irq = 0;
                }
                u32 cpsr = reg(uc, UC_ARM_REG_CPSR);
                if (irq && !(cpsr & 0x80)) {
                    set_reg(uc, UC_ARM_REG_CPSR, (cpsr & ~0x3Fu) | 0x92);
                    set_reg(uc, UC_ARM_REG_SPSR, cpsr);
                    set_reg(uc, UC_ARM_REG_LR, (pcs[ci] & ~1u) + 4);
                    pcs[ci] = 0x18;
                    taken[ci]++;
                }
                if (!slept && !(remap || reset_requested)) start(uc, pcs[ci], size_t(chunk));
                if (semihost_exit || reset_requested) break;
                u32 pc = reg(uc, UC_ARM_REG_PC);
                bool thumb = reg(uc, UC_ARM_REG_CPSR) & 0x20;
                if (slept && pc == *slept) pc += thumb ? 2 : 4;
                pcs[ci] = pc | (thumb ? 1 : 0);

                if (remap) {
                    for (int c = 0; c < 2; c++) {
                        uc_engine* m = cores[c];
                        uc_check(uc_mem_unmap(m, 0, rom.size()));
                        for (u32 view : {0x0u, 0x04000000u, 0x80000000u, 0x84000000u})
                            uc_check(uc_mem_map_ptr(m, view, RAM_SIZE, UC_PROT_ALL, ram.data()));
                        uc_check(uc_ctl_remove_cache(m, u64(0), u64(rom.size())));
                        remapped[c] = true;
                        for (uc_hook h : low_nor_hooks[c]) uc_hook_del(m, h);
                    }
                    remap = false;
                    printf("[remap] address 0 is now SDRAM (pc=%08x)\n", pc);
                    fflush(stdout);
                }
            }
            if (semihost_exit || reset_requested) break;
            if (asleep[0] && asleep[1]) {
                idle++;
                usec += std::max<u64>(1, (500 * chunk) / 2000);
                if (idle > std::max<u64>(1, 4000000 / chunk)) { asleep[0] = false; idle = 0; }
            } else idle = 0;
            done += chunk;
            usec += std::max<u64>(1, (40 * chunk) / 2000);
            if (g_speed > 0) {  // hold the guest clock to wall time
                auto now = std::chrono::steady_clock::now();
                auto due = t0 + std::chrono::microseconds((long long)((usec - u0) / g_speed));
                if (due - now > std::chrono::milliseconds(2)) std::this_thread::sleep_until(due);
                else if (now - due > std::chrono::milliseconds(100)) { t0 = now; u0 = usec; }  // too slow: no catch-up burst
            }
            if (window && done % 100000 < chunk && !window(*this)) break;
        }
    } catch (const std::exception& e) {
        printf("[stop] core %d: %s\n", ci & 1, e.what());
        dump(ci & 1, e.what());
    }
    for (int i = 0; i < 2; i++) printf("core %d pc=%08x%s\n", i, pcs[i], asleep[i] ? " (asleep)" : "");
    if (semihost_exit) {
        auto& d = *semihost_exit;
        printf("[guest semihost exit] op=%#x arg=0x%08x pc=0x%08x cpsr=0x%08x\n", d.operation, d.argument, d.pc, d.cpsr);
        std::string s = fmt("operation=%#x\nargument=0x%08x\npc=0x%08x\ncpsr=0x%08x\nregisters=", d.operation, d.argument, d.pc, d.cpsr);
        for (int i = 0; i < 13; i++) s += fmt("%sr%d=%08x", i ? " " : "", i, d.reg[i]);
        s += "\n";
        if (d.reason) s += fmt("reason=0x%08x\nsubcode=0x%08x\n", d.reason->first, d.reason->second);
        write_file("guest_exit.txt", (const u8*)s.data(), s.size());
        printf("[guest semihost exit details saved to guest_exit.txt]\n");
    }
}

void Machine::dump(int core, const std::string& reason) {
    uc_engine* uc = cores[core];
    std::string s = fmt("core %d: %s\n", core, reason.c_str());
    for (int i = 0; i < 13; i++) s += fmt("r%d=%08x ", i, reg(uc, UC_ARM_REG_R0 + i));
    s += fmt("\nsp=%08x lr=%08x pc=%08x\n", reg(uc, UC_ARM_REG_SP), reg(uc, UC_ARM_REG_LR), reg(uc, UC_ARM_REG_PC));
    s += fmt("cpsr=%08x spsr=%08x\ntrail:", reg(uc, UC_ARM_REG_CPSR), reg(uc, UC_ARM_REG_SPSR));
    for (auto& [c, a] : trail)
        if (c == core) s += fmt(" %08x", a);
    s += "\nunmapped:";
    for (size_t i = faults.size() > 20 ? faults.size() - 20 : 0; i < faults.size(); i++)
        s += fmt(" %08x@%08x", faults[i].first, faults[i].second);
    s += "\n";
    for (u32 a : {reg(uc, UC_ARM_REG_PC), reg(uc, UC_ARM_REG_LR)}) {  // raw bytes, no disassembler
        u32 begin = (a - 64) & ~3u;
        u8 code[96];
        if (uc_mem_read(uc, begin, code, sizeof code) != UC_ERR_OK) { s += fmt("--- %08x not readable\n", a); continue; }
        s += "---\n";
        for (int i = 0; i < 96; i += 4) s += fmt("%08x %08x\n", begin + i, le32(code + i));
    }
    write_file("crash.txt", (const u8*)s.data(), s.size());
    printf("[details saved to crash.txt]\n");
}

int Machine::save_screen() {
    Bytes raw;
    int lit = 0;
    for (int y = 0; y < PANEL_H; y++) {
        raw.push_back(0);  // PNG filter type
        for (int x = 0; x < PANEL_W; x++) {
            u16 p = video.panel[y * PANEL_W + x];
            lit += p != 0;
            raw.push_back(u8((p >> 8) & 0xF8));
            raw.push_back(u8((p >> 3) & 0xFC));
            raw.push_back(u8((p << 3) & 0xF8));
        }
    }
    Bytes z(compressBound(uLong(raw.size())));
    uLongf n = uLongf(z.size());
    compress(z.data(), &n, raw.data(), uLong(raw.size()));
    z.resize(n);
    Bytes png = {0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'};
    auto be = [&](u32 v) { for (int s = 24; s >= 0; s -= 8) png.push_back(u8(v >> s)); };
    auto chunk = [&](const char* type, const Bytes& data) {
        be(u32(data.size()));
        size_t from = png.size();
        png.insert(png.end(), type, type + 4);
        png.insert(png.end(), data.begin(), data.end());
        be(u32(crc32(0, &png[from], uInt(png.size() - from))));
    };
    chunk("IHDR", {0, 0, PANEL_W >> 8, PANEL_W & 0xFF, 0, 0, 0, PANEL_H, 8, 2, 0, 0, 0});
    chunk("IDAT", z);
    chunk("IEND", {});
    write_file("screen.png", png.data(), png.size());
    return lit;
}

void Machine::report() {
    printf("Boot path: cold NOR reset-vector\n");
    auto ata = [&](const char* title, size_t from, size_t to) {
        printf("%s", title);
        for (size_t i = from; i < to; i++) printf(" (%#x,%u,%u)", disk.log[i].command, disk.log[i].lba, disk.log[i].sectors);
        printf("\n");
    };
    size_t n = disk.log.size();
    printf("ATA commands: total=%zu\n", n);
    ata("ATA first 12:", 0, std::min<size_t>(n, 12));
    ata("ATA last 20:", n > 20 ? n - 20 : 0, n);
    std::map<u32, u64> counts;
    for (auto& c : disk.log) counts[c.command]++;
    printf("ATA opcode counts:");
    for (auto& [op, c] : counts) printf(" %02X=%llu", op, (unsigned long long)c);
    printf("\n");
    if (last_dma)
        printf("DMA: last=(%s, %u, %u, %u, %#x), ", last_dma->read ? "read" : "write", last_dma->lba, last_dma->sectors, last_dma->bytes, last_dma->address);
    else printf("DMA: last=none, ");
    printf("pending=%s, armed=%d\n", disk.dma_request ? "yes" : "none", disk.dma_armed);
    if (!faults.empty()) {
        printf("Unmapped:");
        for (size_t i = 0; i < std::min<size_t>(faults.size(), 6); i++) printf(" %08x@%08x", faults[i].first, faults[i].second);
        printf("\n");
    }
    using ull = unsigned long long;
    printf("NOR: mode=%s, JEDEC=%04x/%04x, erase operations=%llu, programmed words=%llu, unknown command cycles=%llu\n",
           flash.mode_name(), flash.mfr, flash.dev, (ull)flash.erase_count, (ull)flash.program_count, (ull)flash.unknown);
    printf("BCM: commands=%zu, frame updates=%llu, rejected rectangles=%llu\n", video.commands.size(), (ull)video.frames, (ull)video.rejected);
    printf("BCM GENCMD: requests=%zu, dropped=%llu, surfaces=%zu\n", video.gencmd.size(), (ull)video.dropped, video.surfaces.size());
    printf("Mailbox: MSG_STAT=0x%08x, CPU_QUEUE=0x%08x, COP_QUEUE=0x%08x, IRQ4=%d\n", mailbox, cpu_queue, cop_queue, (irq_bits(0) >> MBX_IRQ) & 1);
    printf("Mailbox accesses: reads %llu/%llu, writes %llu/%llu, acks %llu/%llu\n", (ull)queue_reads[0], (ull)queue_reads[1],
           (ull)queue_writes[0], (ull)queue_writes[1], (ull)queue_acks[0], (ull)queue_acks[1]);
    for (auto& e : mailbox_events) printf("  mailbox %llu %s 0x%08x\n", (ull)e.usec, e.what, e.value);
    printf("PP5022 cores: CPU sleeps/wakes=%llu/%llu, COP sleeps/wakes=%llu/%llu, COP parked=%d\n",
           (ull)core_sleeps[0], (ull)core_wakes[0], (ull)core_sleeps[1], (ull)core_wakes[1], asleep[1]);
    printf("Click wheel: commands=%llu, acks=%llu, status=0x%08x, reply_pending=%d, scroll-clicks=%llu, position=%d, touching=%d, queued=%zu, unknown=",
           (ull)wheel_commands, (ull)wheel_acks, wheel_status, wheel_reply.has_value(), (ull)wheel_scroll_clicks, wheel_position, wheel_touching, wheel_frames.size());
    for (u32 u : wheel_unknown) printf(" %#x", u);
    printf("\n");
    printf("lit pixels: %d -> screen.png\n", save_screen());
}
