#pragma once
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

using u8 = uint8_t;
using u16 = uint16_t;
using u32 = uint32_t;
using u64 = uint64_t;
using Bytes = std::vector<u8>;
namespace fs = std::filesystem;

inline u16 le16(const u8* p) { return u16(p[0] | (p[1] << 8)); }
inline u32 le32(const u8* p) { return p[0] | (p[1] << 8) | (p[2] << 16) | (u32(p[3]) << 24); }
inline void put16(u8* p, u32 v) { p[0] = u8(v); p[1] = u8(v >> 8); }
inline void put32(u8* p, u32 v) { put16(p, v); put16(p + 2, v >> 16); }

inline std::string fmt(const char* f, ...) __attribute__((format(printf, 1, 2)));
#include <cstdarg>
inline std::string fmt(const char* f, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, f);
    vsnprintf(buf, sizeof buf, f, ap);
    va_end(ap);
    return buf;
}

[[noreturn]] inline void fail(const std::string& message) { throw std::runtime_error(message); }

inline Bytes read_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) fail("cannot open " + path.string());
    in.seekg(0, std::ios::end);
    Bytes data(size_t(in.tellg()));
    in.seekg(0);
    in.read(reinterpret_cast<char*>(data.data()), std::streamsize(data.size()));
    if (!in) fail("cannot read " + path.string());
    return data;
}

inline void write_file(const fs::path& path, const u8* data, size_t size) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(data), std::streamsize(size));
    out.close();
    if (!out) fail("cannot write " + path.string());
}

// Write via "<file>.tmp" so an interrupted save never leaves half an image.
inline void write_atomic(const fs::path& path, const Bytes& data) {
    fs::path temp = path;
    temp += ".tmp";
    write_file(temp, data.data(), data.size());
    std::error_code ec;
    fs::rename(temp, path, ec);
    if (ec) {  // some Windows runtimes will not rename over an existing file
        fs::remove(path);
        fs::rename(temp, path);
    }
}
