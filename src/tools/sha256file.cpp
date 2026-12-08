#include <cstdio>
#include <cstdlib>
#include <errno.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include "sha256file.h"
#include <photon/common/alog.h>
#include <string>
#include <sys/stat.h>
#include <sys/file.h>
#include <unistd.h>
#include <vector>

using namespace photon::fs;
using namespace std;

static std::string format_sha256(const unsigned char sha[SHA256_DIGEST_LENGTH]) {
    char res[SHA256_DIGEST_LENGTH * 2 + 1];
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        snprintf(res + (i * 2), 3, "%02x", sha[i]);
    }
    return "sha256:" + std::string(res, SHA256_DIGEST_LENGTH * 2);
}

class SHA256CheckedFile: public SHA256File {
public:
    IFile *m_file;
    SHA256_CTX ctx = {0};
    size_t total_read = 0;
    bool m_ownership = false;

    SHA256CheckedFile(IFile *file, bool ownership): m_file(file), m_ownership(ownership) {
        SHA256_Init(&ctx);
    }
    ~SHA256CheckedFile() {
        if (m_ownership) delete m_file;
    }
    virtual IFileSystem *filesystem() override {
        return nullptr;
    }
    ssize_t read(void *buf, size_t count) override {
        auto rc = m_file->read(buf, count);
        if (rc > 0 && SHA256_Update(&ctx, buf, rc) < 0) {
            LOG_ERROR("sha256 calculate error");
            return -1;
        }
        return rc;
    }
    off_t lseek(off_t offset, int whence) override {
        return m_file->lseek(offset, whence);
    }
    virtual std::string sha256_checksum() override{
        // read trailing data
        char buf[64*1024];
        auto rc = m_file->read(buf, 64*1024);
        while (rc > 0) {
        // if (rc == 64*1024) {
        //     LOG_WARN("too much trailing data");
        // }
            if (rc > 0 && SHA256_Update(&ctx, buf, rc) < 0) {
                LOG_ERROR("sha256 calculate error");
                return "";
            }
            rc = m_file->read(buf, 64*1024);
        }
        // calc sha256 result
        unsigned char sha[SHA256_DIGEST_LENGTH];
        SHA256_Final(sha, &ctx);
        return format_sha256(sha);
    }
    int fstat(struct stat *buf) override {
        return m_file->fstat(buf);
    }
};

SHA256File *new_sha256_file(IFile *file, bool ownership = true) {
    return new SHA256CheckedFile(file, ownership);
}

class SHA256WriteFileImpl : public SHA256WriteFile {
public:
    EVP_MD_CTX *m_ctx = nullptr;
    bool m_own_file = false, m_failed = false, m_finalized = false;
    std::string m_digest;

    SHA256WriteFileImpl(IFile *file, bool ownership)
        : SHA256WriteFile(file, ownership), m_own_file(ownership) {
        m_ctx = EVP_MD_CTX_new();
        struct stat st;
        if (!m_ctx || EVP_DigestInit_ex(m_ctx, EVP_sha256(), nullptr) != 1 ||
            (m_file->fstat(&st) == 0 && st.st_size != 0))
            m_failed = true;
    }
    ~SHA256WriteFileImpl() override {
        if (m_ctx) EVP_MD_CTX_free(m_ctx);
    }

    ssize_t write(const void *buf, size_t count) override {
        if (m_failed || m_finalized || !m_ctx) {
            errno = EINVAL;
            return -1;
        }
        ssize_t rc = m_file->write(buf, count);
        if (rc < 0) {
            m_failed = true;
            return rc;
        }
        if (rc > 0 && EVP_DigestUpdate(m_ctx, buf, (size_t)rc) != 1) {
            m_failed = true;
            errno = EIO;
            return -1;
        }
        return rc;
    }

    ssize_t writev(const struct iovec *iov, int iovcnt) override {
        if (m_failed || m_finalized || !m_ctx || iovcnt < 0) {
            errno = EINVAL;
            return -1;
        }
        ssize_t total = 0;
        for (int i = 0; i < iovcnt; i++) {
            if (iov[i].iov_len == 0) continue;
            ssize_t rc = write(iov[i].iov_base, iov[i].iov_len);
            if (rc < 0) return total > 0 ? total : -1;
            total += rc;
            if ((size_t)rc < iov[i].iov_len) break;
        }
        return total;
    }

    // Fail closed on any non-sequential mutation that would invalidate the digest.
    ssize_t reject_mutation() { m_failed = true; errno = EINVAL; return -1; }
    ssize_t pwrite(const void *, size_t, off_t) override { return reject_mutation(); }
    ssize_t pwritev(const struct iovec *, int, off_t) override { return reject_mutation(); }
    int ftruncate(off_t) override { return (int)reject_mutation(); }
    int fallocate(int, off_t, off_t) override { return (int)reject_mutation(); }

    off_t lseek(off_t offset, int whence) override {
        if (offset == 0 && (whence == SEEK_CUR || whence == SEEK_END))
            return m_file->lseek(offset, whence);
        errno = EINVAL;
        return -1;
    }

    int close() override { return m_own_file ? m_file->close() : 0; }

    std::string sha256_checksum() override {
        if (m_failed || !m_ctx) return "";
        if (m_finalized) return m_digest;
        unsigned char sha[SHA256_DIGEST_LENGTH];
        unsigned int sha_len = 0;
        if (EVP_DigestFinal_ex(m_ctx, sha, &sha_len) != 1 ||
            sha_len != (unsigned int)SHA256_DIGEST_LENGTH) {
            m_failed = true;
            return "";
        }
        m_digest = format_sha256(sha);
        m_finalized = true;
        return m_digest;
    }
};

SHA256WriteFile *new_sha256_write_file(IFile *file, bool ownership) {
    return new SHA256WriteFileImpl(file, ownership);
}

int write_digest_file(const std::string &path, const std::string &digest) {
    if (path.empty() || digest.empty()) { errno = EINVAL; return -1; }
    std::string content = digest.back() == '\n' ? digest : (digest + "\n");
    std::string tmpl = path + ".tmp.XXXXXX";
    std::vector<char> tmp(tmpl.begin(), tmpl.end());
    tmp.push_back('\0');
    int fd = mkstemp(tmp.data());
    if (fd < 0) return -1;
    int saved = 0;
    for (size_t off = 0; off < content.size();) {
        ssize_t rc = ::write(fd, content.data() + off, content.size() - off);
        if (rc < 0 && errno == EINTR) continue;
        if (rc <= 0) { saved = rc == 0 ? EIO : errno; break; }
        off += (size_t)rc;
    }
    if (saved == 0 && ::fchmod(fd, 0644) < 0) saved = errno;
    if (::close(fd) < 0 && saved == 0) saved = errno;
    if (saved == 0 && ::rename(tmp.data(), path.c_str()) < 0) saved = errno;
    if (saved != 0) { ::unlink(tmp.data()); errno = saved; return -1; }
    return 0;
}

string sha256sum(const char *fn) {
    constexpr size_t BUFFERSIZE = 65536;
    // auto file = open_localfile_adaptor(fn, O_RDONLY | O_DIRECT);
    // auto sha256file = new_sha256_file(file, true);
    // DEFER(delete sha256file);
    // return sha256file->sha256_checksum();
    int fd = open(fn, O_RDONLY | O_DIRECT);
    if (fd < 0) {
        LOG_ERROR("failed to open `", fn);
        return "";
    }
    DEFER(close(fd););

    struct stat stat;
    if (::fstat(fd, &stat) < 0) {
        LOG_ERROR("failed to stat `", fn);
        return "";
    }
    SHA256_CTX ctx = {0};
    SHA256_Init(&ctx);
    __attribute__((aligned(ALIGNMENT_4K))) char buffer[65536];
    unsigned char sha[32];
    ssize_t recv = 0;
    for (off_t offset = 0; offset < stat.st_size; offset += BUFFERSIZE) {
        recv = pread(fd, &buffer, BUFFERSIZE, offset);
        if (recv < 0) {
            LOG_ERROR("io error: `", fn);
            return "";
        }
        if (SHA256_Update(&ctx, buffer, recv) < 0) {
            LOG_ERROR("sha256 calculate error: `", fn);
            return "";
        }
    }
    SHA256_Final(sha, &ctx);
    return format_sha256(sha);
}
