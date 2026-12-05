#include <openssl/evp.h>
#include <fstream>
#include <iostream>
#include <iomanip>
#include <cctype>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#include <utility>

class hash{
   private:
   struct ctxDeleter {
    void operator()(EVP_MD_CTX *c) const{
        EVP_MD_CTX_free(c);
    }
   };
   std::unique_ptr<EVP_MD_CTX, ctxDeleter> ctx_;
   
   public:
   explicit hash(const std::string &algo) : ctx_(EVP_MD_CTX_new()){
    const EVP_MD *md = EVP_get_digestbyname(algo.c_str());
    if (!md)
        throw std::runtime_error("Not found aglo: " + algo);
        if (!ctx_ || !EVP_DigestInit_ex(ctx_.get(), md, nullptr))
            throw std::runtime_error("Init failed");
   }

   hash &update(const void *data, size_t len){
        if (!EVP_DigestUpdate(ctx_.get(), data, len))
            throw std::runtime_error("Update failed");
        return *this;
   }
    std::string hex() {
        unsigned char out[EVP_MAX_MD_SIZE];
        unsigned int n = 0;
        if (!EVP_DigestFinal_ex(ctx_.get(), out, &n))
            throw std::runtime_error("Final failed");
        std::ostringstream ss;
        for (unsigned i = 0; i < n; i++)
            ss << std::hex << std::setw(2) << std::setfill('0') << (int)out[i];
        return ss.str();
    }
};


std::string hash_string(const std::string &algo, const std::string &s) {
    return hash(algo).update(s.data(), s.size()).hex();
}

std::string hash_file(const std::string &algo, const std::string &path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("Cannot open " + path);
    hash h(algo);
    std::vector<char> buf(65536);
    while (f.read(buf.data(), buf.size()) || f.gcount() > 0)
        h.update(buf.data(), (size_t)f.gcount());
    return h.hex();
}

int read_choice(const std::string &prompt, int lo, int hi) {
    std::string line;
    while (true) {
        std::cout << prompt;
        if (!std::getline(std::cin, line)) return -1;
        try {
            int v = std::stoi(line);
            if (v >= lo && v <= hi) return v;
        } catch (...) {}
        std::cout << "  Lua chon khong hop le, nhap " << lo << "-" << hi << ".\n";
    }
}

// Danh sach thuat toan dung chung (label hien thi, ten OpenSSL)
struct Algo { const char *label; const char *name; };
static const Algo ALGOS[] = {
    {"SHA-224",  "SHA224"},   {"SHA-256",  "SHA256"},
    {"SHA-384",  "SHA384"},   {"SHA-512",  "SHA512"},
    {"SHA3-224", "SHA3-224"}, {"SHA3-256", "SHA3-256"},
    {"SHA3-384", "SHA3-384"}, {"SHA3-512", "SHA3-512"},
};
static const int NALGOS = sizeof(ALGOS) / sizeof(ALGOS[0]);

using Result = std::vector<std::pair<std::string, std::string>>; // label, hex

// Bam chuoi voi nhieu thuat toan
Result hash_string_multi(const std::vector<int> &idx, const std::string &s) {
    Result r;
    for (int i : idx)
        r.emplace_back(ALGOS[i].label, hash_string(ALGOS[i].name, s));
    return r;
}

// Bam file: doc 1 lan, cap nhat tat ca hasher cung luc
Result hash_file_multi(const std::vector<int> &idx, const std::string &path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("Cannot open " + path);

    std::vector<hash> hs;
    hs.reserve(idx.size());
    for (int i : idx) hs.emplace_back(ALGOS[i].name);

    std::vector<char> buf(65536);
    while (f.read(buf.data(), buf.size()) || f.gcount() > 0)
        for (auto &h : hs) h.update(buf.data(), (size_t)f.gcount());

    Result r;
    for (size_t k = 0; k < idx.size(); k++)
        r.emplace_back(ALGOS[idx[k]].label, hs[k].hex());
    return r;
}

void print_result(const Result &r) {
    std::cout << "\n";
    for (auto &p : r)
        std::cout << std::left << std::setw(9) << p.first << ": " << p.second << "\n";
}

// Bo khoang trang va dau " ' o hai dau (khi keo tha file hoac Copy as path)
std::string clean_path(std::string s) {
    auto is_junk = [](unsigned char c) {
        return std::isspace(c) || c == '"' || c == '\'';
    };
    while (!s.empty() && is_junk(s.front())) s.erase(s.begin());
    while (!s.empty() && is_junk(s.back()))  s.pop_back();
    return s;
}

// Nhap danh sach thuat toan: "all" hoac "2 4 6" hoac "2,4,6"
std::vector<int> read_algo_list(const std::string &line) {
    std::vector<int> idx;
    std::string t = line;
    for (char &c : t) if (c == ',') c = ' ';
    std::string low = t;
    for (char &c : low) c = (char)std::tolower((unsigned char)c);
    if (low.find("all") != std::string::npos) {
        for (int i = 0; i < NALGOS; i++) idx.push_back(i);
        return idx;
    }
    std::istringstream ss(t);
    int v;
    while (ss >> v)
        if (v >= 1 && v <= NALGOS) idx.push_back(v - 1);
    return idx;
}
void run_menu() {
    while (true) {
        std::cout << "\n SHA-2 / SHA-3 (OpenSSL)\n";
        for (int i = 0; i < NALGOS; i++)
            std::cout << "  " << (i + 1) << ". " << ALGOS[i].label << "\n";
        std::cout << "  9. Nhieu thuat toan (1 lan nhap)\n";
        std::cout << "  0. Thoat\n";

        int n = read_choice("Chon: ", 0, 9);
        if (n <= 0) break;

        std::vector<int> idx;
        if (n == 9) {
            std::cout << "Nhap cac so cach nhau dau cach/phay (vd: 2 6) hoac 'all': ";
            std::string line;
            if (!std::getline(std::cin, line)) break;
            idx = read_algo_list(line);
            if (idx.empty()) { std::cout << "  Khong co thuat toan hop le.\n"; continue; }
        } else {
            idx.push_back(n - 1);
        }

        std::cout << "\n  1. Bam chuoi (text)\n  2. Bam file\n";
        int m = read_choice("Chon kieu dau vao: ", 1, 2);
        if (m < 0) break;

        std::string val;
        std::cout << (m == 1 ? "Nhap chuoi: " : "Nhap duong dan file: ");
        if (!std::getline(std::cin, val)) break;
        if (m == 2) val = clean_path(val);

        try {
            Result r = (m == 2) ? hash_file_multi(idx, val)
                                : hash_string_multi(idx, val);
            print_result(r);
        } catch (const std::exception &e) {
            std::cerr << "Loi: " << e.what() << "\n";
        }
    }
}

// Tach "SHA256,SHA3-256" thanh cac ten; "all" -> tat ca
std::vector<std::string> split_algos(const std::string &s) {
    std::vector<std::string> v;
    if (s == "all") {
        for (int i = 0; i < NALGOS; i++) v.push_back(ALGOS[i].name);
        return v;
    }
    std::string cur;
    for (char c : s) {
        if (c == ',') { if (!cur.empty()) v.push_back(cur); cur.clear(); }
        else cur += c;
    }
    if (!cur.empty()) v.push_back(cur);
    return v;
}

int main(int argc, char **argv) {
    try {
        if (argc >= 4) {
            std::string mode = argv[2], val = argv[3];
            if (mode == "file") val = clean_path(val);
            auto names = split_algos(argv[1]);

            if (names.size() == 1) {                     // 1 thuat toan: chi in hash
                std::cout << (mode == "file" ? hash_file(names[0], val)
                                             : hash_string(names[0], val)) << "\n";
            } else {                                     // nhieu: in "ten: hash"
                for (auto &a : names)
                    std::cout << std::left << std::setw(9) << a << ": "
                              << (mode == "file" ? hash_file(a, val)
                                                 : hash_string(a, val)) << "\n";
            }
        } else {
            run_menu();
        }
    } catch (const std::exception &e) {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
}