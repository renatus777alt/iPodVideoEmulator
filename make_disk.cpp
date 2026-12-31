// Command-line disk builder, same options as ipod_m25_restore.py.
#include "ipod_disk.hpp"

int main(int argc, char** argv) {
    try {
        std::vector<std::string> pos;
        std::optional<int> family;
        int mib = 256;
        bool leave = false, skip = false, force = false;
        for (int i = 1; i < argc; i++) {
            std::string a = argv[i];
            auto next = [&] { if (i + 1 >= argc) fail(a + " needs a value"); return std::stoi(argv[++i]); };
            if (a == "--firmware-family") {
                family = next();
                if (*family != 20 && *family != 25) fail("--firmware-family must be 20 or 25");
            } else if (a == "--data-partition-mib") mib = next();
            else if (a == "--leave-aupd") leave = true;
            else if (a == "--skip-known-sha1") skip = true;
            else if (a == "--force") force = true;
            else if (a.rfind("--", 0) == 0) fail("unknown option " + a);
            else pos.push_back(a);
        }
        if (pos.size() != 2) fail("usage: make_disk <ipsw> <output> [--firmware-family 20|25] [--data-partition-mib N] [--leave-aupd] [--skip-known-sha1] [--force]");
        fs::path source = fs::absolute(pos[0]).lexically_normal(), output = fs::absolute(pos[1]).lexically_normal();
        if (source == output) fail("Output cannot overwrite the IPSW");
        if (fs::exists(output) && !force) fail(output.string() + " exists; choose another name or pass --force");
        Bytes disk = build_restore_disk(source, family, mib, !skip, !leave);
        fs::create_directories(output.parent_path());
        write_atomic(output, disk);
        printf("[saved] %s (%zu bytes)\n", output.string().c_str(), disk.size());
        return 0;
    } catch (const std::exception& e) {
        fprintf(stderr, "[error] %s\n", e.what());
        return 2;
    }
}
