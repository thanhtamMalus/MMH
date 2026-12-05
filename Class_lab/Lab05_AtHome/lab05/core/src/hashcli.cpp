#include "hash.h"

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {

void print_usage(const char *prog) {
    std::cerr
        << "Usage:\n"
        << "  " << prog << " <ALG> -s \"text\" [-l OUTLEN]\n"
        << "  " << prog << " <ALG> -f <file>  [-l OUTLEN]\n"
        << "  " << prog << " <ALG> --bench   [-l OUTLEN]\n"
        << "\n"
        << "Supported algorithms:\n"
        << "  MD5, SHA1, SHA224, SHA256, SHA384, SHA512, SHA512-256,\n"
        << "  SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE128, SHAKE256\n"
        << "\n"
        << "OpenSSL: " << hash_openssl_version() << "\n";
}

void print_hex(const uint8_t *buf, size_t len) {
    std::ios_base::fmtflags flags(std::cout.flags());
    std::cout << std::hex << std::setfill('0');
    for (size_t i = 0; i < len; ++i) {
        std::cout << std::setw(2) << static_cast<unsigned int>(buf[i]);
    }
    std::cout.flags(flags);
}

bool parse_size_t(const char *s, size_t &val) {
    if (!s || *s == '\0') {
        return false;
    }
    char *end = nullptr;
    unsigned long long parsed = std::strtoull(s, &end, 10);
    if (*end != '\0' || parsed == 0) {
        return false;
    }
    val = static_cast<size_t>(parsed);
    return true;
}

int run_benchmark(const char *alg, size_t outlen) {
    constexpr size_t kBenchBytes = 64ULL * 1024ULL * 1024ULL; /* 64 MiB */

    size_t default_len = 0;
    int is_xof = 0;
    int info_rc = hash_alg_info(alg, &default_len, &is_xof);
    if (info_rc != HASH_OK) {
        std::cerr << "Error: " << hash_strerror(info_rc) << " (" << alg << ")\n";
        return 1;
    }

    size_t target_len = (outlen == 0) ? default_len : outlen;
    if (!is_xof && outlen != 0 && outlen != default_len) {
        std::cerr << "Error: -l OUTLEN is only adjustable for XOF algorithms (expected "
                  << default_len << " for " << alg << ")\n";
        return 1;
    }

    std::vector<uint8_t> buffer(kBenchBytes);
    for (size_t i = 0; i < buffer.size(); ++i) {
        buffer[i] = static_cast<uint8_t>((i * 131U + 17U) & 0xFFU);
    }

    std::vector<uint8_t> digest(target_len);
    size_t written = 0;

    auto t0 = std::chrono::steady_clock::now();
    int rc = hash_digest(alg, buffer.data(), buffer.size(),
                         digest.data(), digest.size(), outlen, &written);
    auto t1 = std::chrono::steady_clock::now();

    if (rc != HASH_OK) {
        std::cerr << "Error: " << hash_strerror(rc) << "\n";
        return 1;
    }

    double seconds = std::chrono::duration<double>(t1 - t0).count();
    if (seconds <= 0.0) {
        seconds = 1e-9;
    }
    double mb_per_sec = (static_cast<double>(kBenchBytes) / 1e6) / seconds;
    double mib_per_sec = (static_cast<double>(kBenchBytes) / (1024.0 * 1024.0)) / seconds;

    std::cout << "Algorithm : " << alg << "\n"
              << "Buffer    : 64 MiB (" << kBenchBytes << " bytes)\n"
              << "Time      : " << std::fixed << std::setprecision(4) << seconds << " s\n"
              << "Speed     : " << std::setprecision(2) << mb_per_sec << " MB/s ("
              << mib_per_sec << " MiB/s)\n"
              << "Digest    : ";
    print_hex(digest.data(), written);
    std::cout << "\n";
    return 0;
}

} /* namespace */

int main(int argc, char *argv[]) {
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    std::string first = argv[1];
    if (first == "-h" || first == "--help") {
        print_usage(argv[0]);
        return 0;
    }

    if (argc < 3) {
        print_usage(argv[0]);
        return 1;
    }

    const char *alg = argv[1];
    enum class Mode { None, String, File, Bench };
    Mode mode = Mode::None;
    const char *input_arg = nullptr;
    size_t outlen = 0;

    for (int i = 2; i < argc; ++i) {
        std::string opt = argv[i];
        if (opt == "-s") {
            if (mode != Mode::None || i + 1 >= argc) {
                print_usage(argv[0]);
                return 1;
            }
            mode = Mode::String;
            input_arg = argv[++i];
        } else if (opt == "-f") {
            if (mode != Mode::None || i + 1 >= argc) {
                print_usage(argv[0]);
                return 1;
            }
            mode = Mode::File;
            input_arg = argv[++i];
        } else if (opt == "--bench") {
            if (mode != Mode::None) {
                print_usage(argv[0]);
                return 1;
            }
            mode = Mode::Bench;
        } else if (opt == "-l") {
            if (i + 1 >= argc || !parse_size_t(argv[++i], outlen)) {
                std::cerr << "Error: invalid -l OUTLEN value\n";
                return 1;
            }
        } else {
            std::cerr << "Error: unknown option '" << opt << "'\n";
            print_usage(argv[0]);
            return 1;
        }
    }

    if (mode == Mode::None) {
        print_usage(argv[0]);
        return 1;
    }

    if (mode == Mode::Bench) {
        return run_benchmark(alg, outlen);
    }

    size_t default_len = 0;
    int is_xof = 0;
    int info_rc = hash_alg_info(alg, &default_len, &is_xof);
    if (info_rc != HASH_OK) {
        std::cerr << "Error: " << hash_strerror(info_rc) << " (" << alg << ")\n";
        return 1;
    }

    size_t target_len = (outlen == 0) ? default_len : outlen;
    if (!is_xof && outlen != 0 && outlen != default_len) {
        std::cerr << "Error: -l OUTLEN is only adjustable for XOF algorithms (expected "
                  << default_len << " for " << alg << ")\n";
        return 1;
    }

    std::vector<uint8_t> out(target_len);
    size_t written = 0;
    int rc = HASH_OK;

    if (mode == Mode::String) {
        const auto *bytes = reinterpret_cast<const uint8_t *>(input_arg);
        rc = hash_digest(alg, bytes, std::strlen(input_arg),
                         out.data(), out.size(), outlen, &written);
        if (rc != HASH_OK) {
            std::cerr << "Error: " << hash_strerror(rc) << "\n";
            return 1;
        }
        print_hex(out.data(), written);
        std::cout << "\n";
    } else if (mode == Mode::File) {
        rc = hash_digest_file(alg, input_arg, out.data(), out.size(), outlen, &written);
        if (rc != HASH_OK) {
            std::cerr << "Error: " << hash_strerror(rc) << " (" << input_arg << ")\n";
            return 1;
        }
        print_hex(out.data(), written);
        std::cout << "  " << input_arg << "\n";
    }

    return 0;
}
