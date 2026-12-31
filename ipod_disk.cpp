#include "ipod_disk.hpp"
#include "hashes.hpp"
#include <map>
#include <regex>
#include <set>
#include <zlib.h>

namespace {
constexpr size_t SECTOR = 512, DIR_OFF = 0x4200, DIR_BYTES = 0x200, ENTRY = 40;
constexpr u32 LOAD_ADDRESS_5G = 0x10000000, FW_LBA = 63, DATA_LBA = 32768;
const char* SHA1_25 = "0f2dd984c5d56475bdf3c14b4bc7541b799f2c85";
const char* SHA256_20 = "351b19ec7f3eb6e4089a9598334a1f83aef097d88802826e51737f0420978142";
constexpr size_t BYTES_20 = 6526335;

std::string lower(std::string s) {
    for (auto& c : s) c = char(tolower((unsigned char)c));
    return s;
}
std::string leaf(std::string s) {
    std::replace(s.begin(), s.end(), '\\', '/');
    return s.substr(s.find_last_of('/') + 1);
}

// ---- ZIP (stored + deflate, CRC checked) ----
struct Member { std::string name; u16 method; u32 crc, csize, usize, offset; };

std::vector<Member> zip_list(const Bytes& z) {
    if (z.size() < 22) fail("not a zip file");
    size_t eocd = z.size() - 22;
    while (le32(&z[eocd]) != 0x06054b50) {
        if (eocd == 0 || z.size() - eocd > 65557) fail("not a zip file");
        eocd--;
    }
    u32 count = le16(&z[eocd + 10]);
    size_t p = le32(&z[eocd + 16]);
    std::vector<Member> out;
    for (u32 i = 0; i < count; i++) {
        if (p + 46 > z.size() || le32(&z[p]) != 0x02014b50) fail("corrupt zip central directory");
        u16 nlen = le16(&z[p + 28]), elen = le16(&z[p + 30]), clen = le16(&z[p + 32]);
        if (p + 46 + nlen > z.size()) fail("corrupt zip central directory");
        out.push_back({std::string((const char*)&z[p + 46], nlen), le16(&z[p + 10]), le32(&z[p + 16]),
                       le32(&z[p + 20]), le32(&z[p + 24]), le32(&z[p + 42])});
        p += 46 + nlen + elen + clen;
    }
    return out;
}

Bytes zip_read(const Bytes& z, const Member& m) {
    size_t p = m.offset;
    if (p + 30 > z.size() || le32(&z[p]) != 0x04034b50) fail("corrupt zip member " + m.name);
    size_t start = p + 30 + le16(&z[p + 26]) + le16(&z[p + 28]);
    if (start + m.csize > z.size()) fail("truncated zip member " + m.name);
    Bytes out(m.usize);
    if (m.method == 0) {
        if (m.csize != m.usize) fail("bad stored member " + m.name);
        std::copy_n(z.begin() + start, m.usize, out.begin());
    } else if (m.method == 8) {
        z_stream s{};
        if (inflateInit2(&s, -MAX_WBITS) != Z_OK) fail("zlib init failed");
        u8 dummy = 0;
        s.next_in = const_cast<u8*>(z.data() + start);
        s.avail_in = m.csize;
        s.next_out = out.empty() ? &dummy : out.data();
        s.avail_out = out.empty() ? 1 : u32(out.size());
        int rc = inflate(&s, Z_FINISH);
        u64 produced = s.total_out;
        inflateEnd(&s);
        if (rc != Z_STREAM_END || produced != m.usize) fail("cannot inflate " + m.name);
    } else fail("unsupported zip compression in " + m.name);
    if (crc32(0, out.data(), u32(out.size())) != m.crc) fail("IPSW CRC failed for member '" + m.name + "'");
    return out;
}

// ---- XML plist: string/integer values of the top-level dictionary only ----
std::map<std::string, std::string> plist_top(const Bytes& data, const std::string& name) {
    std::string x(data.begin(), data.end());
    if (x.rfind("bplist", 0) == 0) fail("'" + name + "' is a binary plist, which this port does not read");
    if (x.find("<plist") == std::string::npos) fail("Cannot parse '" + name + "' in IPSW");
    std::map<std::string, std::string> out;
    std::regex tag("<(/?)(dict|array)\\s*(/?)>|<(key|string|integer)>([^<]*)</\\4>");
    std::string key;
    int depth = 0;
    for (std::sregex_iterator it(x.begin(), x.end(), tag), end; it != end; ++it) {
        auto& m = *it;
        if (m[2].matched) {
            if (m[3].length() == 0) depth += m[1].length() ? -1 : 1;
            key.clear();
        } else if (depth == 1) {
            if (m[4] == "key") key = m[5];
            else { if (!key.empty()) out[key] = m[5]; key.clear(); }
        }
    }
    return out;
}

std::optional<int> family_from_name(const std::string& name, const char* pattern) {
    std::smatch m;
    std::string l = leaf(name);
    if (std::regex_search(l, m, std::regex(pattern, std::regex::icase))) return std::stoi(m[1]);
    return std::nullopt;
}

// ---- !ATA firmware directory ----
struct Image { u32 index; std::string tag; u32 offset, length; };

std::vector<Image> parse_directory(const Bytes& fw) {
    if (fw.size() < DIR_OFF + DIR_BYTES) fail("Firmware is too short for its !ATA directory at 0x4200");
    std::vector<Image> entries;
    for (u32 i = 0; i < DIR_BYTES / ENTRY; i++) {
        const u8* r = &fw[DIR_OFF + i * ENTRY];
        if (memcmp(r, "!ATA", 4)) break;
        std::string tag;
        for (int k = 7; k >= 4; k--) {
            if (!isalpha(r[k]) || r[k] >= 0x80) fail("Invalid firmware image tag");
            tag += char(r[k]);
        }
        u32 offset = le32(r + 12), length = le32(r + 16);
        if (offset >= fw.size() || !length) fail("Invalid " + tag + " image bounds");
        entries.push_back({i, tag, offset, length});
    }
    if (entries.empty()) fail("No !ATA images found in firmware directory");
    std::set<std::string> tags;
    for (auto& e : entries) tags.insert(e.tag);
    if (!tags.count("osos") || !tags.count("rsrc")) fail("Firmware directory missing required images");
    return entries;
}

std::map<std::string, Image> by_tag(const std::vector<Image>& v) {
    std::map<std::string, Image> m;
    for (auto& e : v) m.insert_or_assign(e.tag, e);
    return m;
}

Bytes probe_window(const Bytes& fw, const Image& img) {
    size_t n = std::min<size_t>(img.length, 0x2000);
    if (size_t(img.offset) + n > fw.size()) fail(img.tag + " header probe is outside the firmware payload");
    return Bytes(fw.begin() + img.offset, fw.begin() + img.offset + n);
}

Bytes normalise(Bytes out, bool post_restore) {
    auto tags = by_tag(parse_directory(out));
    Image osos = tags.at("osos"), rsrc = tags.at("rsrc");
    std::optional<size_t> osos_h, rsrc_h;
    Bytes w = probe_window(out, osos);
    for (size_t p = 0; p + 8 < w.size(); p += 4)
        if (w[p + 3] == 0xEA && w[p + 7] == 0xEA) { osos_h = p; break; }
    if (!osos_h) fail("Could not find OSOS ARM vector table within 0x2000 bytes");
    w = probe_window(out, rsrc);
    for (size_t p = 0; p + 0x200 < w.size(); p += 0x200)
        if (w[p] == 0xEB && w[p + 2] == 0x90 && w[p + 0x1FE] == 0x55 && w[p + 0x1FF] == 0xAA) { rsrc_h = p; break; }
    if (!rsrc_h) fail("Could not find RSRC FAT boot sector within 0x2000 bytes");

    printf("[firmware] !ATA directory=0x%zx\n", DIR_OFF);
    printf("[firmware] OSOS offset=0x%x header=0x%zx len=0x%x\n", osos.offset, *osos_h, osos.length);
    printf("[firmware] RSRC offset=0x%x FAT-header=0x%zx len=0x%x\n", rsrc.offset, *rsrc_h, rsrc.length);

    for (auto [img, header] : {std::pair{osos, *osos_h}, std::pair{rsrc, *rsrc_h}}) {
        if (header <= 0x200) continue;
        u32 new_offset = img.offset + u32(header - 0x200);
        long long new_length = (long long)img.length + (long long)*osos_h - (long long)header;
        if (new_length <= 0) fail("Header normalisation makes " + img.tag + " length invalid");
        if (new_offset + 0x200 + new_length != (long long)img.offset + (long long)*osos_h + img.length)
            fail("Image-end preservation check failed");
        size_t rec = DIR_OFF + img.index * ENTRY;
        put32(&out[rec + 0x0C], new_offset);
        put32(&out[rec + 0x10], u32(new_length));
        printf("[normalise] %s: offset %#x->%#x; len %#x->%#x; data not moved\n", img.tag.c_str(),
               img.offset, new_offset, img.length, u32(new_length));
    }

    auto after = by_tag(parse_directory(out));
    if (post_restore && after.count("aupd")) {
        size_t aupd = DIR_OFF + after.at("aupd").index * ENTRY, res = DIR_OFF + after.at("rsrc").index * ENTRY;
        put32(&out[aupd + 0x08], 1);
        put32(&out[res + 0x14], LOAD_ADDRESS_5G);
        put32(&out[res + 0x18], 0);
        printf("[post-restore] AUPD consumed; RSRC runtime metadata set (5.5G value inferred)\n");
    } else {
        printf("%s\n", post_restore ? "[post-restore] no AUPD entry found" : "[restore-mode] AUPD left armed");
    }
    for (auto& img : parse_directory(out))
        if ((img.tag == "osos" || img.tag == "rsrc") && u64(img.offset) + 0x200 + img.length > out.size())
            fail("Normalised " + img.tag + " range exceeds firmware payload");
    return out;
}

void write_mbr(Bytes& disk, u64 fw_sectors, u64 data_sectors) {
    const u64 parts[2][3] = {{0x00, FW_LBA, fw_sectors}, {0x0B, DATA_LBA, data_sectors}};
    for (int i = 0; i < 2; i++) {
        if (!parts[i][2] || parts[i][1] + parts[i][2] > 0xFFFFFFFFull) fail("Partition exceeds MBR LBA limits");
        u8* r = &disk[446 + i * 16];
        const u8 head[8] = {0, 0xFE, 0xFF, 0xFF, u8(parts[i][0]), 0xFE, 0xFF, 0xFF};
        memcpy(r, head, 8);
        put32(r + 8, u32(parts[i][1]));
        put32(r + 12, u32(parts[i][2]));
    }
    disk[510] = 0x55; disk[511] = 0xAA;
}

void format_fat32(Bytes& disk, u64 start, u64 total) {
    const u64 reserved = 32, fats = 2;
    const char* label = "IPOD       ";
    u64 fat_sectors = 1, clusters = 0;
    for (;;) {
        clusters = total - reserved - fats * fat_sectors;
        u64 needed = ((clusters + 2) * 4 + SECTOR - 1) / SECTOR;
        if (needed == fat_sectors) break;
        fat_sectors = needed;
    }
    if (clusters < 65525) fail("FAT32 requires at least 65525 clusters");
    u8 boot[512] = {}, info[512] = {};
    memcpy(boot, "\xeb\x58\x90MSDOS5.0", 11);
    put16(boot + 11, 512); boot[13] = 1; put16(boot + 14, reserved); boot[16] = fats;
    boot[21] = 0xF8; put16(boot + 24, 63); put16(boot + 26, 255);
    put32(boot + 28, u32(start)); put32(boot + 32, u32(total));
    put32(boot + 36, u32(fat_sectors)); put32(boot + 44, 2); put16(boot + 48, 1); put16(boot + 50, 6);
    boot[64] = 0x80; boot[66] = 0x29; put32(boot + 67, 0x25A55A25);
    memcpy(boot + 71, label, 11); memcpy(boot + 82, "FAT32   ", 8);
    boot[510] = 0x55; boot[511] = 0xAA;
    memcpy(info, "RRaA", 4); memcpy(info + 484, "rrAa", 4);
    put32(info + 488, u32(clusters - 1)); put32(info + 492, 3);
    info[510] = 0x55; info[511] = 0xAA;
    u8* base = &disk[start * 512];
    memcpy(base, boot, 512); memcpy(base + 512, info, 512);
    memcpy(base + 6 * 512, boot, 512); memcpy(base + 7 * 512, info, 512);
    for (u64 i = 0; i < fats; i++) {
        u8* fat = &disk[(start + reserved + i * fat_sectors) * 512];
        put32(fat, 0x0FFFFFF8); put32(fat + 4, 0x0FFFFFFF); put32(fat + 8, 0x0FFFFFFF);
    }
    u8* root = &disk[(start + reserved + fats * fat_sectors) * 512];
    memcpy(root, label, 11);
    root[11] = 0x08;
}
}  // namespace

PreparedFirmware inspect_ipsw(const fs::path& path, std::optional<int> expected, bool verify_sha, bool post_restore) {
    if (!fs::is_regular_file(path)) fail("no such file: " + path.string());
    const std::string file = path.filename().string();
    const Bytes archive = read_file(path);
    auto members = zip_list(archive);
    for (auto& m : members) zip_read(archive, m);  // same as testzip()

    const Member* manifest = nullptr;
    std::vector<const Member*> firmware;
    auto depth = [](const std::string& s) { return std::count(s.begin(), s.end(), '/'); };
    for (auto& m : members) {
        if (m.name.empty() || m.name.back() == '/') continue;
        std::string l = lower(leaf(m.name));
        if (l == "manifest.plist" &&
            (!manifest || std::pair(depth(m.name), m.name.size()) < std::pair(depth(manifest->name), manifest->name.size())))
            manifest = &m;
        if (l.rfind("firmware-", 0) == 0) firmware.push_back(&m);
    }
    std::map<std::string, std::string> plist;
    if (manifest) plist = plist_top(zip_read(archive, *manifest), manifest->name);
    if (firmware.empty()) fail("IPSW has no Firmware-* payload");

    const Member* selected = nullptr;
    if (plist.count("FirmwareName") && !plist["FirmwareName"].empty()) {
        std::string wanted = plist["FirmwareName"];
        std::replace(wanted.begin(), wanted.end(), '\\', '/');
        wanted = lower(wanted);
        std::vector<const Member*> hits;
        for (auto* m : firmware)
            if (lower(m->name) == wanted || lower(leaf(m->name)) == leaf(wanted)) hits.push_back(m);
        if (hits.size() == 1) selected = hits[0];
    }
    if (!selected) {
        if (firmware.size() != 1) fail("Cannot safely select firmware member");
        selected = firmware[0];
    }

    std::vector<std::pair<std::string, int>> evidence;
    if (auto f = family_from_name(file, "^iPod_(\\d+)(?:[._-]|$)")) evidence.push_back({"IPSW filename", *f});
    if (auto f = family_from_name(selected->name, "^Firmware[-_](\\d+)(?:[._-]|$)")) evidence.push_back({"firmware member", *f});
    if (plist.count("UpdaterFamilyID")) {
        try { evidence.push_back({"manifest UpdaterFamilyID", std::stoi(plist["UpdaterFamilyID"])}); }
        catch (const std::logic_error&) { fail("Invalid UpdaterFamilyID in manifest"); }
    }
    if (evidence.empty()) fail("Cannot determine UpdaterFamilyID; refusing to guess");
    std::string why;
    std::set<int> families;
    for (auto& [k, v] : evidence) {
        why += (why.empty() ? "" : ", ") + k + "=" + std::to_string(v);
        families.insert(v);
    }
    if (families.size() != 1) fail("Conflicting family metadata: " + why);
    int family = *families.begin();
    if (family != 20 && family != 25) fail("Unsupported Video iPod UpdaterFamilyID; only 20 (5G) and 25 (5.5G)");
    if (expected && family != *expected)
        fail("Wrong firmware family (" + why + "); the selected device requires family " + std::to_string(*expected));
    Bytes payload = zip_read(archive, *selected);
    if (payload.empty()) fail("Firmware payload is empty");

    std::string digest = sha1_hex(archive), digest256 = sha256_hex(archive), name = lower(file);
    if (verify_sha && name == "ipod_25.1.3.ipsw" && digest != SHA1_25) fail("iPod_25.1.3.ipsw SHA-1 mismatch: got " + digest);
    if (verify_sha && name == "ipod_20.1.3.ipsw") {
        if (archive.size() != BYTES_20) fail("iPod_20.1.3.ipsw size mismatch");
        if (digest256 != SHA256_20) fail("iPod_20.1.3.ipsw SHA-256 mismatch: got " + digest256);
    }
    printf("[IPSW] %s (%s)\n", leaf(selected->name).c_str(), why.c_str());
    printf("[IPSW] archive SHA-1=%s\n", digest.c_str());
    if (name == "ipod_20.1.3.ipsw") printf("[IPSW] archive SHA-256=%s\n", digest256.c_str());
    printf("[IPSW] manifest=%s\n", manifest ? manifest->name.c_str() : "not present");

    Bytes prepared;
    if (family == 20) {
        prepared = std::move(payload);
        parse_directory(prepared);
        printf("[firmware] Family 20 / 5G Video: keeping firmware directory and payload unchanged\n");
    } else prepared = normalise(std::move(payload), post_restore);
    if (prepared.size() % SECTOR) fail("Firmware payload is not 512-byte aligned");
    if (family == 20 && name == "ipod_20.1.3.ipsw" && prepared.size() != 13895680) fail("Firmware-20.6.3 size mismatch");
    return {std::move(prepared), leaf(selected->name), digest};
}

Bytes build_restore_disk(const fs::path& ipsw, std::optional<int> expected, int mib, bool verify_sha, bool post_restore) {
    if (mib < 128) fail("Data partition must be at least 128 MiB for a valid FAT32 volume");
    auto fw = inspect_ipsw(ipsw, expected, verify_sha, post_restore);
    u64 fw_sectors = fw.data.size() / 512, data_sectors = u64(mib) * 2048;
    if (FW_LBA + fw_sectors >= DATA_LBA) fail("Firmware partition overlaps the data partition at LBA 32768");
    Bytes disk((DATA_LBA + data_sectors) * 512);
    write_mbr(disk, fw_sectors, data_sectors);
    std::copy(fw.data.begin(), fw.data.end(), disk.begin() + FW_LBA * 512);
    format_fat32(disk, DATA_LBA, data_sectors);
    auto g = verify_restore_disk(disk, &fw.data);
    printf("[restore] firmware=%s, P1 byte offset=%u\n", fw.name.c_str(), FW_LBA * 512);
    printf("[verified] P1 LBA %llu + %llu sectors\n", (unsigned long long)g.p1_start, (unsigned long long)g.p1_sectors);
    printf("[verified] P2 LBA %llu + %llu sectors\n", (unsigned long long)g.p2_start, (unsigned long long)g.p2_sectors);
    printf("[verified] disk=%llu bytes\n", (unsigned long long)g.disk_bytes);
    return disk;
}

DiskGeometry verify_restore_disk(const Bytes& disk, const Bytes* expected, bool allow_updates) {
    if (disk.size() < 512 || disk[510] != 0x55 || disk[511] != 0xAA) fail("Invalid MBR signature");
    u64 start[2], count[2];
    for (int i = 0; i < 2; i++) {
        const u8* r = &disk[446 + 16 * i];
        start[i] = le32(r + 8);
        count[i] = le32(r + 12);
        if (!count[i] || (start[i] + count[i]) * 512 > disk.size()) fail("Partition has invalid bounds");
    }
    if (disk[446] != 0 || disk[450] != 0x00 || start[0] != FW_LBA) fail("P1 must be inactive type 0x00 at LBA 63");
    if (disk[462] != 0 || disk[466] != 0x0B || start[1] != DATA_LBA) fail("P2 must be inactive FAT32 type 0x0B at LBA 32768");
    if (start[0] + count[0] > start[1] || (start[1] + count[1]) * 512 != disk.size())
        fail("Partition extents overlap or do not match disk size");
    const u8* b = &disk[start[1] * 512];
    if (b[510] != 0x55 || b[511] != 0xAA || le16(b + 11) != 512 || b[13] != 1 || le16(b + 14) != 32 ||
        b[16] != 2 || le32(b + 32) != count[1] || memcmp(b + 71, "IPOD       ", 11))
        fail("FAT32 BPB or IPOD label failed verification");
    if (expected) {
        if (expected->size() != count[0] * 512) fail("Prepared firmware length does not equal P1 sector count");
        Bytes actual(disk.begin() + start[0] * 512, disk.begin() + start[0] * 512 + expected->size());
        if (actual != *expected) {
            bool outside = !std::equal(actual.begin(), actual.begin() + std::min(DIR_OFF, actual.size()), expected->begin());
            if (actual.size() > DIR_OFF + SECTOR)
                outside = outside || !std::equal(actual.begin() + DIR_OFF + SECTOR, actual.end(), expected->begin() + DIR_OFF + SECTOR);
            if (!allow_updates || outside)
                fail("Firmware partition does not match prepared IPSW bytes (only the !ATA directory sector may differ)");
            auto a = parse_directory(actual), e = parse_directory(*expected);
            std::set<std::string> at, et;
            for (auto& x : a) at.insert(x.tag);
            for (auto& x : e) et.insert(x.tag);
            if (at != et) fail("Updater-modified !ATA directory has an unexpected image table");
            for (auto& x : a)
                if (u64(x.offset) + 0x200 + x.length > actual.size()) fail("Updater-modified !ATA entry exceeds firmware partition");
            printf("[disk] accepted updater-written !ATA directory sector (P1 offset=0x4200, absolute LBA=%llu)\n",
                   (unsigned long long)(start[0] + DIR_OFF / SECTOR));
        }
    }
    return {start[0], count[0], start[1], count[1], disk.size()};
}
