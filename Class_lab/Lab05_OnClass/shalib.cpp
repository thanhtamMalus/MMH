#include <openssl/evp.h>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#ifdef _WIN32
  #define API extern "C" __declspec(dllexport)
#else
  #define API extern "C" __attribute__((visibility("default")))
#endif

enum { OK = 0, ERR_ALGO = -1, ERR_FILE = -2, ERR_BUF = -3, ERR_OTHER = -4 };

/* ---------- class cua ban (giu nguyen) ---------- */
class Hasher {
    struct CtxDeleter { void operator()(EVP_MD_CTX *c) const { EVP_MD_CTX_free(c); } };
    std::unique_ptr<EVP_MD_CTX, CtxDeleter> ctx_;
public:
    explicit Hasher(const std::string &algo) : ctx_(EVP_MD_CTX_new()) {
        const EVP_MD *md = EVP_get_digestbyname(algo.c_str());
        if (!md) throw std::invalid_argument("algo");
        if (!ctx_ || !EVP_DigestInit_ex(ctx_.get(), md, nullptr))
            throw std::runtime_error("init");
    }
    Hasher &update(const void *d, size_t n) {
        if (!EVP_DigestUpdate(ctx_.get(), d, n)) throw std::runtime_error("update");
        return *this;
    }
    std::string hex() {
        unsigned char out[EVP_MAX_MD_SIZE];
        unsigned n = 0;
        if (!EVP_DigestFinal_ex(ctx_.get(), out, &n)) throw std::runtime_error("final");
        std::ostringstream ss;
        for (unsigned i = 0; i < n; i++)
            ss << std::hex << std::setw(2) << std::setfill('0') << (int)out[i];
        return ss.str();
    }
};

/* Chep chuoi ket qua vao buffer cua Python */
static int put(const std::string &s, char *out, size_t size) {
    if (!out || size < s.size() + 1) return ERR_BUF;
    std::memcpy(out, s.c_str(), s.size() + 1);
    return OK;
}

/* Tach "SHA256,SHA3-256" thanh danh sach ten */
static std::vector<std::string> split(const std::string &s) {
    std::vector<std::string> v; std::string cur;
    for (char c : s) {
        if (c == ',') { if (!cur.empty()) v.push_back(cur); cur.clear(); }
        else cur += c;
    }
    if (!cur.empty()) v.push_back(cur);
    return v;
}

/* ---------- ham export ---------- */

/* Bam bo nho, 1 thuat toan. out >= 129 byte. */
API int sha_buf(const char *algo, const unsigned char *data, size_t len,
                char *out, size_t size) {
    try { return put(Hasher(algo).update(data, len).hex(), out, size); }
    catch (const std::invalid_argument &) { return ERR_ALGO; }
    catch (...) { return ERR_OTHER; }
}

/* Bam file, 1 thuat toan, doc theo khoi 64KB. */
API int sha_file(const char *algo, const char *path, char *out, size_t size) {
    try {
        std::ifstream f(path, std::ios::binary);
        if (!f) return ERR_FILE;
        Hasher h(algo);
        std::vector<char> buf(65536);
        while (f.read(buf.data(), buf.size()) || f.gcount() > 0)
            h.update(buf.data(), (size_t)f.gcount());
        return put(h.hex(), out, size);
    }
    catch (const std::invalid_argument &) { return ERR_ALGO; }
    catch (...) { return ERR_OTHER; }
}

/* Bam file voi NHIEU thuat toan, doc file 1 lan. algos = "SHA256,SHA3-256". Ket qua: "SHA256:hex\nSHA3-256:hex\n". out >= 1024 byte. */
API int sha_file_multi(const char *algos, const char *path, char *out, size_t size) {
    try {
        auto names = split(algos);
        if (names.empty()) return ERR_ALGO;
        std::ifstream f(path, std::ios::binary);
        if (!f) return ERR_FILE;

        std::vector<Hasher> hs;
        hs.reserve(names.size());
        for (auto &n : names) hs.emplace_back(n);

        std::vector<char> buf(65536);
        while (f.read(buf.data(), buf.size()) || f.gcount() > 0)
            for (auto &h : hs) h.update(buf.data(), (size_t)f.gcount());

        std::string res;
        for (size_t i = 0; i < names.size(); i++)
            res += names[i] + ":" + hs[i].hex() + "\n";
        return put(res, out, size);
    }
    catch (const std::invalid_argument &) { 
        return ERR_ALGO; 
    }
    catch (...) { 
        return ERR_OTHER; 
    }
}