/*
   Copyright The Overlaybd Authors

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

#include <fcntl.h>
#include <gtest/gtest.h>
#include <limits.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <photon/fs/localfs.h>
#include <photon/photon.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

#include "../overlaybd/lsmt/file.h"
#include "../overlaybd/zfile/zfile.h"
#include "../tools/sha256file.h"

using namespace photon::fs;

namespace {

std::string bin_dir() {
    char p[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", p, sizeof(p) - 1);
    if (n <= 0) return ".";
    std::string s(p, (size_t)n);
    auto slash = s.find_last_of('/');
    return slash == std::string::npos ? "." : s.substr(0, slash);
}

int run_cmd(const std::vector<std::string> &args) {
    pid_t pid = fork();
    if (pid == 0) {
        std::vector<char *> argv;
        for (const auto &a : args) argv.push_back(const_cast<char *>(a.c_str()));
        argv.push_back(nullptr);
        execv(argv[0], argv.data());
        _exit(127);
    }
    int st = 0;
    return (pid > 0 && waitpid(pid, &st, 0) > 0 && WIFEXITED(st)) ? WEXITSTATUS(st) : -1;
}

std::string read_line(const std::string &path) {
    std::ifstream ifs(path);
    std::string s;
    std::getline(ifs, s);
    return s;
}

std::string file_sha256(const std::string &path) {
    int fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0) return "";
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    bool ok = ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1;
    std::vector<unsigned char> buf(64 * 1024);
    for (ssize_t n = 0; ok && (n = ::read(fd, buf.data(), buf.size())) > 0;)
        ok = EVP_DigestUpdate(ctx, buf.data(), (size_t)n) == 1;
    ::close(fd);
    unsigned char sha[SHA256_DIGEST_LENGTH];
    unsigned int len = 0;
    ok = ok && EVP_DigestFinal_ex(ctx, sha, &len) == 1 && len == (unsigned int)SHA256_DIGEST_LENGTH;
    if (ctx) EVP_MD_CTX_free(ctx);
    if (!ok) return "";
    char hex[SHA256_DIGEST_LENGTH * 2 + 1];
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) snprintf(hex + i * 2, 3, "%02x", sha[i]);
    return "sha256:" + std::string(hex, SHA256_DIGEST_LENGTH * 2);
}

struct TempDir {
    std::string p;
    TempDir() { char t[] = "/tmp/obd-digest-XXXXXX"; if (char *d = mkdtemp(t)) p = d; }
    ~TempDir() { if (!p.empty()) { int rc = system(("rm -rf " + p).c_str()); (void)rc; } }
};

} // namespace

TEST(CommitDigestTest, StreamingDigestAndCLI) {
    TempDir tmp;
    ASSERT_FALSE(tmp.p.empty());

    // Direct SHA256WriteFile check: sequential match, pwrite & non-empty rejection.
    std::string raw_path = tmp.p + "/s.bin";
    std::unique_ptr<IFile> f(open_localfile_adaptor(raw_path.c_str(), O_CREAT | O_TRUNC | O_RDWR, 0600));
    std::unique_ptr<SHA256WriteFile> w(new_sha256_write_file(f.get(), false));
    ASSERT_EQ(w->write("hello-overlaybd", 15), 15);
    std::string d = w->sha256_checksum();
    ASSERT_EQ(f->close(), 0);
    EXPECT_EQ(d, file_sha256(raw_path));
    EXPECT_EQ(w->write("x", 1), -1);
    std::unique_ptr<IFile> ne(open_localfile_adaptor(raw_path.c_str(), O_RDWR, 0));
    EXPECT_EQ(std::unique_ptr<SHA256WriteFile>(new_sha256_write_file(ne.get(), false))->write("x", 1), -1);
    std::unique_ptr<IFile> bf(open_localfile_adaptor((tmp.p + "/b.bin").c_str(), O_CREAT | O_TRUNC | O_RDWR, 0600));
    std::unique_ptr<SHA256WriteFile> bw(new_sha256_write_file(bf.get(), false));
    EXPECT_EQ(bw->pwrite("x", 1, 0), -1);
    EXPECT_TRUE(bw->sha256_checksum().empty());

    // End-to-end overlaybd-commit --digest-file (-z 1/4 threads, plain, and rejections).
    std::string bdir = bin_dir(), data = tmp.p + "/u.data", idx = tmp.p + "/u.index";
    ASSERT_EQ(run_cmd({bdir + "/overlaybd-create", "-s", data, idx, "1"}), 0);
    {
        std::unique_ptr<LSMT::IFileRW> rw(LSMT::open_file_rw(
            open_localfile_adaptor(data.c_str(), O_RDWR, 0),
            open_localfile_adaptor(idx.c_str(), O_RDWR, 0), true));
        std::vector<unsigned char> blk(2 * 1024 * 1024, 0x5a);
        ASSERT_EQ(rw->pwrite(blk.data(), blk.size(), 0), (ssize_t)blk.size());
        ASSERT_EQ(rw->close(), 0);
    }
    std::string commit = bdir + "/overlaybd-commit";
    for (const std::string &thr : {"1", "4"}) {
        std::string out = tmp.p + "/z" + thr + ".zfile", dig = tmp.p + "/z" + thr + ".dig";
        ASSERT_EQ(run_cmd({commit, "-f", "-z", "--compress_threads", thr,
                           "--digest-file", dig, data, idx, out}), 0);
        EXPECT_EQ(read_line(dig), file_sha256(out));
        std::unique_ptr<IFile> zf(open_localfile_adaptor(out.c_str(), O_RDONLY, 0));
        EXPECT_EQ(ZFile::zfile_validation_check(zf.get()), 0);
    }
    std::string pout = tmp.p + "/p.lsmt", pdig = tmp.p + "/p.dig";
    ASSERT_EQ(run_cmd({commit, "-f", "--digest-file", pdig, data, idx, pout}), 0);
    EXPECT_EQ(read_line(pdig), file_sha256(pout));

    // Reject colliding digest paths and incompatible flags.
    EXPECT_NE(run_cmd({commit, "-f", "-z", "--digest-file", tmp.p + "/./c.zfile", data, idx, tmp.p + "/c.zfile"}), 0);
    EXPECT_NE(run_cmd({commit, "-f", "-z", "--digest-file", data, data, idx, tmp.p + "/c2.zfile"}), 0);
    EXPECT_NE(run_cmd({commit, "-f", "-z", "-t", "--digest-file", tmp.p + "/t.dig", data, idx, tmp.p + "/t.out"}), 0);
    EXPECT_NE(run_cmd({commit, "--seal", "--digest-file", tmp.p + "/s.dig", data, idx}), 0);
}

int main(int argc, char **argv) {
    photon::init(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_DEFAULT);
    ::testing::InitGoogleTest(&argc, argv);
    int rc = RUN_ALL_TESTS();
    photon::fini();
    return rc;
}
