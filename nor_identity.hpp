// Read-only identity checks for iPod Video 5G/5.5G NOR dumps (port of nor_identity.py).
#pragma once
#include "common.hpp"
#include <set>

constexpr size_t NOR_SIZE = 1 << 20;

struct NorIdentity {
    std::optional<std::string> model;
    std::optional<u32> hw_vr;
    std::optional<bool> hw_id_present;
    std::vector<std::string> tags;
    size_t offset = 0;
    u32 record_count = 0;
};

inline const std::set<std::string> VIDEO_5G_MODELS = {"MA002", "MA003", "MA146", "MA147", "MA452"};
inline const std::set<std::string> VIDEO_55G_MODELS = {"MA444", "MA446", "MA664", "MA448", "MA450"};

inline std::optional<NorIdentity> inspect_nor_syscfg(const Bytes& nor) {
    if (nor.size() != NOR_SIZE) return std::nullopt;
    auto magic_at = [&](size_t off) { return !memcmp(&nor[off], "gfCS", 4); };
    std::optional<size_t> base;
    if (magic_at(0x4000)) base = 0x4000;
    else if (magic_at(0)) base = 0;
    else
        for (size_t off = 0; off < NOR_SIZE - 0x18; off += 16) {
            if (!magic_at(off)) continue;
            u32 count = le32(&nor[off + 0x14]);
            if (count >= 1 && count <= 64) { base = off; break; }
        }
    if (!base) return std::nullopt;

    NorIdentity id;
    id.offset = *base;
    id.record_count = le32(&nor[*base + 0x14]);
    for (u32 i = 0; i < std::min<u32>(id.record_count, 64); i++) {
        size_t pos = *base + 0x18 + i * 0x14;
        if (pos + 0x14 > nor.size()) break;
        const u8* rec = &nor[pos];
        const u8* payload = rec + 4;
        std::string tag;
        bool ascii = true;
        for (int k = 3; k >= 0; k--) { ascii = ascii && rec[k] < 0x80; tag += char(rec[k]); }
        if (!ascii) continue;
        if (tag == "Mod#") {
            std::string raw;
            for (int k = 0; k < 16 && payload[k]; k++) raw += payload[k] < 0x80 ? char(payload[k]) : '?';
            size_t a = raw.find_first_not_of(" \t\r\n"), b = raw.find_last_not_of(" \t\r\n");
            if (a != std::string::npos) id.model = raw.substr(a, b - a + 1);
            else id.model.reset();
        } else if (tag == "HwVr") {
            id.hw_vr = le32(payload + 4);
        } else if (tag == "HwId") {
            bool present = false;  // never print the per-device identifier itself
            for (int k = 0; k < 4; k++) present = present || (payload[k] != 0 && payload[k] != 0xFF);
            id.hw_id_present = present;
        }
        id.tags.push_back(tag);
    }
    return id;
}

inline void print_nor_image_tags(const Bytes& nor) {
    if (nor.size() != NOR_SIZE) return;
    std::string summary;
    for (int i = 0; i < 16; i++) {
        const u8* rec = &nor[0xFFE00 + i * 40];
        if (memcmp(rec, "hslf", 4)) break;
        std::string tag;
        bool ascii = true;
        for (int k = 7; k >= 4; k--) { ascii = ascii && rec[k] < 0x80; tag += char(rec[k]); }
        u32 offset = le32(rec + 12), length = le32(rec + 16);
        if (!ascii || offset >= nor.size() || length > nor.size() - offset) break;
        summary += (summary.empty() ? "" : ", ") + tag + ":" + std::to_string(length);
    }
    if (!summary.empty()) printf("[NOR images] %s\n", summary.c_str());
}

// Returns the fatal reason, or nullopt when nothing blocks booting.
inline std::optional<std::string> classify_nor_for_firmware(const Bytes& nor, int family) {
    auto id = inspect_nor_syscfg(nor);
    if (!id) {
        printf("[NOR identity] SysCfg not found; model/family cannot be verified\n");
        return std::nullopt;
    }
    std::string model = id->model.value_or("");
    std::string tags;
    for (auto& t : id->tags) tags += (tags.empty() ? "" : ",") + t;
    std::string vr = id->hw_vr ? fmt("0x%08X", *id->hw_vr) : "missing";
    const char* hwid = !id->hw_id_present ? "missing" : (*id->hw_id_present ? "present" : "blank");
    printf("[NOR identity] SysCfg@%#zx: Mod#=%s, HwVr=%s, HwId=%s, records=%s\n", id->offset,
           model.empty() ? "missing" : model.c_str(), vr.c_str(), hwid, tags.empty() ? "none" : tags.c_str());
    print_nor_image_tags(nor);

    auto block = [](std::string reason) {
        printf("[NOR compatibility] BLOCKED: %s\n", reason.c_str());
        return std::optional<std::string>(reason);
    };
    bool is5 = VIDEO_5G_MODELS.count(model), is55 = VIDEO_55G_MODELS.count(model);
    if (model == "M8976" && id->hw_vr == u32(0x000B0011) && id->hw_id_present == false)
        return block("This is the known M25 factory/prototype NOR signature (Mod# M8976, HwVr 0x000B0011, "
                     "blank HwId). It is documented not to boot a pristine firmware partition. The PP5022-C/M25 "
                     "banner does not make it a retail 5.5G identity. Use a retail 5.5G NOR dump from the target device.");
    if (is5 && family == 25) return block("NOR model " + model + " is a 5G model; firmware family 25 is for 5.5G.");
    if (is55 && family != 25) return block("NOR model " + model + " is a 5.5G model; firmware family 25 is required.");

    if (is55 && id->hw_vr && *id->hw_vr != 0x000B0010)
        printf("[NOR compatibility] WARNING: %s is 5.5G but HwVr=%s; the identity fields disagree or are from an unmeasured revision.\n", model.c_str(), vr.c_str());
    else if (is5 && id->hw_vr && *id->hw_vr != 0x000B0005)
        printf("[NOR compatibility] WARNING: %s is 5G but HwVr=%s; the identity fields disagree or are from an unmeasured revision.\n", model.c_str(), vr.c_str());
    else if (is55 && family == 25)
        printf("[NOR compatibility] model and firmware family agree (5.5G / family 25)\n");
    else if (is5 && (family == 13 || family == 20))
        printf("[NOR compatibility] model and firmware family agree (5G / family 13 or 20)\n");
    else
        printf("[NOR compatibility] model is not in the known Video 5G/5.5G list; no compatibility verdict is being guessed.\n");
    return std::nullopt;
}

inline std::optional<int> recommended_updater_family(const std::optional<NorIdentity>& id) {
    if (!id || !id->model) return std::nullopt;
    if (*id->model == "MA146" && id->hw_vr == u32(0x000B0005)) return 20;
    if (VIDEO_55G_MODELS.count(*id->model) && (!id->hw_vr || *id->hw_vr == 0x000B0010)) return 25;
    return std::nullopt;
}
