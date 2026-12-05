#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>

static void print_hex(const unsigned char *d, unsigned int n) {
    for (unsigned int i = 0; i < n; i++) printf("%02x", d[i]);
    putchar('\n');
}

/* Hash a memory buffer. Returns digest length or 0 on error. */
unsigned int hash_buf(const char *algo, const void *data, size_t len,
                      unsigned char out[EVP_MAX_MD_SIZE]) {
    const EVP_MD *md = EVP_get_digestbyname(algo);
    unsigned int n = 0;
    if (!md || !EVP_Digest(data, len, out, &n, md, NULL)) return 0;
    return n;
}

/* Hash a file in chunks. Returns digest length or 0 on error. */
unsigned int hash_file(const char *algo, const char *path,
                       unsigned char out[EVP_MAX_MD_SIZE]) {
    const EVP_MD *md = EVP_get_digestbyname(algo);
    FILE *f = fopen(path, "rb");
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned char buf[65536];
    unsigned int n = 0;
    size_t r;

    if (!md || !f || !ctx) goto done;
    if (!EVP_DigestInit_ex(ctx, md, NULL)) goto fail;
    while ((r = fread(buf, 1, sizeof buf, f)) > 0)
        if (!EVP_DigestUpdate(ctx, buf, r)) goto fail;
    if (!EVP_DigestFinal_ex(ctx, out, &n)) n = 0;
    goto done;
fail:
    n = 0;
done:
    if (f) fclose(f);
    EVP_MD_CTX_free(ctx);
    return n;
}

int main(int argc, char **argv) {
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int n;

    if (argc < 4) {
        printf("usage: %s <algo> text|file <value>\n"
               "algo: SHA256 SHA512 SHA3-256 SHA3-512 ...\n", argv[0]);
        return 1;
    }
    if (strcmp(argv[2], "file") == 0)
        n = hash_file(argv[1], argv[3], out);
    else
        n = hash_buf(argv[1], argv[3], strlen(argv[3]), out);

    if (!n) { fputs("error: bad algorithm or file\n", stderr); return 1; }
    print_hex(out, n);
    return 0;
}