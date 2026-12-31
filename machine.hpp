// The PP5022 machine: two Unicorn ARM cores sharing memory and peripherals.
#pragma once
#include "devices.hpp"
#include <unicorn/unicorn.h>
#include <deque>
#include <functional>
#include <map>
#include <set>

constexpr u32 SDRAM = 0x10000000, IRAM = 0x40000000, FLASH_ALIAS = 0x20000000;
constexpr u32 RAM_SIZE = 64u << 20, IRAM_SIZE = 0x20000;
constexpr u32 BCM_BASE = 0x30000000, BCM_WINDOW = 0x80000;
constexpr u32 MBX_BASE = 0x60001000, MBX_CPU_QUEUE = MBX_BASE + 0x10, MBX_COP_QUEUE = MBX_BASE + 0x20;
constexpr u32 MBX_MSG = 1u << 29, MBX_IRQ = 4;
constexpr u32 WHEEL_CTRL = 0x7000C100, WHEEL_STATUS = 0x7000C104, WHEEL_TX = 0x7000C120, WHEEL_DATA = 0x7000C140;
constexpr u32 WHEEL_START = 0x80000000, WHEEL_ARM = 0x40000000, WHEEL_RX_READY = 0x04000000, WHEEL_W1C = 0x0C000000;
constexpr u32 WHEEL_QUERY = 0x8000023A, WHEEL_SET_REPORT = 0x052A;
constexpr u64 WHEEL_REPLY_USEC = 100, WHEEL_FRAME_DELAY_USEC = 100;
constexpr int WHEEL_CLICKS = 96;
inline double g_speed = 1.0;  // 1 = real time, 0 = unlimited

inline void uc_check(uc_err err) {
    if (err != UC_ERR_OK) fail(uc_strerror(err));
}

struct Machine {
    struct Ctx { Machine* m; int core; u32 base; };
    struct Timer { bool active = false; u64 due = 0, period = 0; bool repeat = false; };
    struct SemihostExit {
        u32 operation, argument, pc, cpsr, reg[13];
        std::optional<std::pair<u32, u32>> reason;
    };

    NorFlash flash;
    Bytes rom, ram, iram;
    Disk disk;
    std::unordered_map<u32, u32> regs;
    VideoCore video;
    u64 usec = 0;
    bool asleep[2] = {false, false};
    u64 core_sleeps[2] = {}, core_wakes[2] = {};
    bool remap = false, remapped[2] = {false, false};
    std::vector<std::pair<u32, u32>> faults;  // address, pc
    u32 pending[2] = {}, en[2][2] = {}, forced[2] = {};
    Timer timers[2];
    u32 mailbox = 0, cpu_queue = 0, cop_queue = 0;
    u64 queue_reads[2] = {}, queue_writes[2] = {}, queue_acks[2] = {};
    struct MbxEvent { u64 usec; const char* what; u32 value; };
    std::deque<MbxEvent> mailbox_events;
    std::optional<u64> wake_at[2];
    u64 taken[2] = {};
    u32 buttons = 0, wheel_ctrl = 0, wheel_status = 0, wheel_tx = 0, wheel_rx = 0;
    std::optional<std::pair<u32, u64>> wheel_reply;  // frame, deadline
    bool wheel_reporting = true, wheel_touching = false;
    u64 wheel_commands = 0, wheel_acks = 0, wheel_scroll_clicks = 0;
    std::vector<u32> wheel_unknown;
    int wheel_position = 0;
    std::deque<std::pair<u64, u32>> wheel_frames;
    std::deque<std::pair<int, u32>> trail;
    bool trace_blocks = false;
    std::vector<std::pair<u32, u32>> nor_restore[2];  // offset, size
    uc_hook restore_hook[2] = {};
    bool restore_hooked[2] = {false, false};
    std::vector<uc_hook> low_nor_hooks[2];
    bool uart_line_status_ready = false;
    std::optional<SemihostExit> semihost_exit;
    bool reset_requested = false;
    std::set<u32> dma_done;
    std::optional<u32> slept;
    std::string error;  // set inside callbacks: C++ exceptions must not cross Unicorn
    struct LastDma { bool read; u32 lba, sectors, bytes, address; };
    std::optional<LastDma> last_dma;
    std::deque<Ctx> contexts;  // deque keeps addresses stable
    uc_engine* cores[2] = {nullptr, nullptr};

    Machine(const Bytes& rom_image, Bytes& disk_image, bool trace);
    ~Machine();
    Machine(const Machine&) = delete;

    void make_core(int index);
    void load_iram_state(const fs::path& path);
    void dump_iram(const fs::path& path);
    void sync_flash_range(u32 start, u32 length);
    void refresh_nor_overlay();
    void schedule_nor_restore(uc_engine* uc, int core, u32 offset, u32 size);
    u32 irq_bits(int core) const;
    u32 position_frame(bool touching) const;
    void scroll_wheel(int clicks);
    void release_wheel();
    void wheel_post(u32 frame);
    void wheel_transmit();
    void press(u32 bit, bool down);
    u32 mmio_read(uc_engine* uc, int core, u32 address, int size);
    void mmio_write(uc_engine* uc, int core, u32 address, int size, u32 value);
    void try_dma(uc_engine* uc);
    void run_dma(uc_engine* uc, u32 channel, u32 control);
    void tick();
    u32 step_until_unmasked(uc_engine* uc, u32 pc, int limit = 400);
    void start(uc_engine* uc, u32 pc, size_t count);
    void run(u64 limit, u64 chunk, const std::function<bool(Machine&)>& window);
    void dump(int core, const std::string& reason);
    int save_screen();
    void report();
};
