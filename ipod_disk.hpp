// Video iPod internal ATA disk image builder (port of ipod_m25_restore.py).
#pragma once
#include "common.hpp"

struct PreparedFirmware { Bytes data; std::string name, sha1; };
struct DiskGeometry {
    u64 p1_start, p1_sectors, p2_start, p2_sectors, disk_bytes;
    bool operator==(const DiskGeometry& o) const {
        return p1_start == o.p1_start && p1_sectors == o.p1_sectors && p2_start == o.p2_start &&
               p2_sectors == o.p2_sectors && disk_bytes == o.disk_bytes;
    }
};

PreparedFirmware inspect_ipsw(const fs::path& ipsw, std::optional<int> expected_family,
                              bool verify_known_sha1, bool post_restore);
Bytes build_restore_disk(const fs::path& ipsw, std::optional<int> expected_family, int data_partition_mib,
                         bool verify_known_sha1, bool post_restore);
DiskGeometry verify_restore_disk(const Bytes& disk, const Bytes* expected_firmware,
                                 bool allow_firmware_directory_updates = false);
