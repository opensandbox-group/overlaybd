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

#include <photon/common/alog.h>
#include <photon/common/alog-stdstring.h>
#include <photon/fs/localfs.h>
#include <photon/photon.h>
#include "../overlaybd/lsmt/file.h"
#include "../overlaybd/zfile/zfile.h"
#include "../overlaybd/tar/tar_file.h"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <string>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include "CLI11.hpp"
#include "comm_func.h"
#include "sha256file.h"
#include "../overlaybd/registryfs/registryfs.h"


using namespace std;
using namespace LSMT;
using namespace photon::fs;

string commit_msg;
string uuid, parent_uuid;
std::string algorithm;
int block_size = -1;
std::string data_file_path, index_file_path, commit_file_path, remote_mapping_file;
bool compress_zfile = false;
bool build_turboOCI = false;
bool build_fastoci = false;
bool tar = false, rm_old = false, seal = false, commit_sealed = false;
bool verbose = false;
int compress_threads = 1;
std::string upload_url, cred_file_path, tls_key_path, tls_cert_path, digest_file_path;
ssize_t upload_bs = 262144;


IFile *open_file(IFileSystem *fs, const char *fn, int flags, mode_t mode = 0) {
    auto file = fs->open(fn, flags, mode);
    if (!file) {
        fprintf(stderr, "failed to open file '%s', %d: %s\n", fn, errno, strerror(errno));
        exit(-1);
    }
    return file;
}

static std::string canonical_path(std::string path) {
    while (path.size() > 1 && path.back() == '/') path.pop_back();
    char resolved[PATH_MAX];
    if (::realpath(path.c_str(), resolved)) return resolved;
    auto slash = path.find_last_of('/');
    std::string dir = slash == std::string::npos ? "." : (slash == 0 ? "/" : path.substr(0, slash));
    std::string base = slash == std::string::npos ? path : path.substr(slash + 1);
    if (!::realpath(dir.c_str(), resolved)) return path;
    std::string prefix(resolved);
    return (prefix.back() == '/' ? prefix : prefix + "/") + base;
}

static bool same_target_path(const std::string &a, const std::string &b) {
    if (a.empty() || b.empty()) return false;
    struct stat sa, sb;
    if ((::lstat(a.c_str(), &sa) == 0 && ::lstat(b.c_str(), &sb) == 0 &&
         sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino) ||
        (::stat(a.c_str(), &sa) == 0 && ::stat(b.c_str(), &sb) == 0 &&
         sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino))
        return true;
    return canonical_path(a) == canonical_path(b);
}

int main(int argc, char **argv) {

    CLI::App app{"this is overlaybd-commit"};
    app.add_option("-m", commit_msg, "add some custom message if needed");
    app.add_option("--uuid", uuid, "uuid");
    app.add_option("-p,--parent-uuid", parent_uuid, "parent uuid");
    app.add_flag("-z", compress_zfile, "compress to zfile")->default_val(false);
    app.add_flag("-t", tar, "wrapper with tar")->default_val(false);
    app.add_flag("-f", rm_old, "force compress. unlink exist")->default_val(false);
    app.add_option("--algorithm", algorithm, "compress algorithm, [lz4|zstd](default lz4)");
    app.add_option(
           "--bs", block_size,
           "The size of a data block in KB. Must be a power of two between 4K~64K [4/8/16/32/64](default 4)");
    app.add_flag("--turboOCI", build_turboOCI, "commit using turboOCIv1 format")->default_val(false);
    app.add_flag("--fastoci", build_fastoci, "commit using turboOCIv1 format (depracated)")->default_val(false);
    app.add_option("data_file", data_file_path, "data file path")->type_name("FILEPATH")->check(CLI::ExistingFile)->required();
    app.add_option("index_file", index_file_path, "index file path")->type_name("FILEPATH");
    app.add_option("commit_file", commit_file_path, "commit file path")->type_name("FILEPATH");
    app.add_flag("--seal", seal, "seal only, data_file is output itself")->default_val(false);
    app.add_flag("--commit_sealed", commit_sealed, "commit sealed, index_file is output")->default_val(false);
    app.add_option("--compress_threads", compress_threads, "compress threads")->default_val(1);
    app.add_flag("--verbose", verbose, "output debug info")->default_val(false);
    app.add_option("--upload", upload_url, "registry upload url");
    app.add_option("--upload_bs", upload_bs, "block size for upload, in KB");
    app.add_option("--cred_file_path", cred_file_path, "cred file path for registryfs")->type_name("FILEPATH")->check(CLI::ExistingFile);
    app.add_option("--tls_key_path", tls_key_path, "TLSKeyPairPath for private Registry")->type_name("FILEPATH")->check(CLI::ExistingFile);
    app.add_option("--tls_cert_path", tls_cert_path, "TLSCertPath for private Registry")->type_name("FILEPATH")->check(CLI::ExistingFile);
    app.add_option("--digest-file", digest_file_path, "write output sha256 digest to file")->type_name("FILEPATH");



    CLI11_PARSE(app, argc, argv);
    build_turboOCI = build_turboOCI || build_fastoci;
    set_log_output_level(verbose ? 0 : 1);
    if (compress_threads < 1) {
        fprintf(stderr, "invalid '--compress_threads' parameters.\n");
        exit(-1);
    }
    if (tar && (upload_url.empty() == false)){
        fprintf(stderr, "unsupport option with '-t' and '--upload' at the same time.");
        exit(-1);
    }
    if (tar && !digest_file_path.empty()) {
        fprintf(stderr, "unsupport option with '-t' and '--digest-file' at the same time.\n");
        exit(-1);
    }
    if (seal && !digest_file_path.empty()) {
        fprintf(stderr, "unsupport option with '--seal' and '--digest-file' at the same time.\n");
        exit(-1);
    }
    photon::init(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_DEFAULT);
    DEFER({photon::fini();});

    IFileSystem *lfs = new_localfs_adaptor();

    IFile* fdata = open_file(lfs, data_file_path.c_str(), O_RDWR, 0);
    IFileRW* fin = nullptr;
    if (build_turboOCI) {
        LOG_INFO("commit LSMTWarpFile with args: {index_file: `, fsmeta: `}",
            index_file_path, data_file_path);
        IFile* findex = open_file(lfs, index_file_path.c_str(), O_RDONLY, 0);
        fin = open_warpfile_rw(findex, fdata, nullptr, true);
    } else if (commit_sealed) {
        fin = (IFileRW*)open_file_ro(fdata, true);
        commit_file_path = index_file_path; // the second param is for commit path
    } else {
        IFile* findex = open_file(lfs, index_file_path.c_str(), O_RDONLY, 0);
        fin = open_file_rw(fdata, findex, true);
    }

    if (seal) {
        if (fin->close_seal() < 0) {
            fprintf(stderr, "failed to perform seal, %d: %s\n", errno, strerror(errno));
            return -1;
        }
        delete fin;
        return 0;
    }

    if (!digest_file_path.empty()) {
        if (same_target_path(digest_file_path, commit_file_path) ||
            same_target_path(digest_file_path, data_file_path) ||
            (!commit_sealed && same_target_path(digest_file_path, index_file_path))) {
            fprintf(stderr, "digest file path '%s' must not collide with input or output files\n",
                    digest_file_path.c_str());
            delete fin;
            return -1;
        }
    }

    if (rm_old) {
        lfs->unlink(commit_file_path.c_str());
    }
    IFile *fout = nullptr;
    IFile *out = nullptr;

    IFile *zfile_builder = nullptr;
    IFile *upload_builder = nullptr;
    SHA256WriteFile *digest_writer = nullptr;
    ZFile::CompressOptions opt;
    ZFile::CompressArgs *zfile_args = nullptr;
    opt.verify = 1;
    if (compress_zfile) {
        if (algorithm == "") {
            algorithm = "lz4";
        }
        if (algorithm == "lz4") {
            opt.algo = ZFile::CompressOptions::LZ4;
        } else if (algorithm == "zstd") {
            opt.algo = ZFile::CompressOptions::ZSTD;
        } else {
            fprintf(stderr, "invalid '--algorithm' parameters.\n");
            exit(-1);
        }
        if (block_size == -1) {
            block_size = 4;
        }
        opt.block_size = block_size * 1024;
        if ((opt.block_size & (opt.block_size - 1)) != 0 || (block_size > 64 || block_size < 4)) {
            fprintf(stderr, "invalid '--bs' parameters.\n");
            exit(-1);
        }
        IFileSystem *fs = lfs;
        if (tar) {
            fs = new_tar_fs_adaptor(fs);
        }
        fout = open_file(fs, commit_file_path.c_str(), O_RDWR | O_EXCL | O_CREAT,
                    S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
        out = fout;

        zfile_args = new ZFile::CompressArgs(opt);
        zfile_args->workers = compress_threads;
        // Streaming SHA-256 requires sequential writes; disable offset-0 header back-patch.
        zfile_args->overwrite_header = digest_file_path.empty();

        if (!upload_url.empty()) {
            LOG_INFO("enable upload. URL: `, upload_bs: `, tls_key_path: `, tls_cert_path: `", upload_url, upload_bs, tls_key_path, tls_cert_path);
            upload_builder = create_uploader(zfile_args, out, upload_url, cred_file_path, 2, upload_bs, tls_key_path, tls_cert_path);
            out = upload_builder;
        } else if (!digest_file_path.empty()) {
            digest_writer = new_sha256_write_file(out, false);
            out = digest_writer;
        }
        zfile_builder = ZFile::new_zfile_builder(out, zfile_args, false);
        if (zfile_builder == nullptr) {
            fprintf(stderr, "failed to create zfile builder\n");
            exit(-1);
        }
        out = zfile_builder;
    } else {
        if (algorithm != "" || block_size != 0) {
            fprintf(stderr, "WARNING option '--bs' and '--algorithm' will be ignored without '-z'\n");
        }
        fout = open_file(lfs, commit_file_path.c_str(),  O_RDWR | O_EXCL | O_CREAT,
                    S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
        out = fout;
        if (!digest_file_path.empty()) {
            digest_writer = new_sha256_write_file(out, false);
            out = digest_writer;
        }
    }

    CommitArgs args(out);
    if (!uuid.empty()) {
        memset(args.uuid.data, 0, UUID::String::LEN);
        memcpy(args.uuid.data, uuid.c_str(), uuid.length());
        LOG_INFO("uuid: `", args.uuid);
    }
    if (!parent_uuid.empty()) {
        memset(args.parent_uuid.data, 0, UUID::String::LEN);
        memcpy(args.parent_uuid.data, parent_uuid.c_str(), parent_uuid.length());
        LOG_INFO("parent uuid: `", args.parent_uuid);
    }
    if (commit_msg != "") {
        args.user_tag = const_cast<char *>(commit_msg.c_str());
    }
    auto ret = fin->commit(args);
    if (ret < 0) {
        fprintf(stderr, "failed to perform commit(), %d: %s\n", errno, strerror(errno));
    }
    if (out->close() < 0) {
        fprintf(stderr, "failed to close commit output, %d: %s\n", errno, strerror(errno));
        ret = -1;
    }
    delete zfile_builder;
    if (zfile_args) {
        delete zfile_args;
    }
    string digest = "";
    if (upload_builder != nullptr) {
        if (registry_uploader_fini(upload_builder, digest) != 0) {
            fprintf(stderr, "failed to commit or upload\n");
            ret = -1;
        }
    } else if (digest_writer != nullptr && ret == 0) {
        digest = digest_writer->sha256_checksum();
        if (digest.empty()) {
            fprintf(stderr, "failed to compute output sha256 digest\n");
            ret = -1;
        }
    }
    delete digest_writer;
    delete upload_builder;
    if (!tar && out != fout && fout->close() < 0) {
        fprintf(stderr, "failed to close output file, %d: %s\n", errno, strerror(errno));
        ret = -1;
    }
    delete fout;
    delete fin;
    if (ret != 0) {
        return -1;
    }
    if (!digest_file_path.empty()) {
        if (write_digest_file(digest_file_path, digest) != 0) {
            fprintf(stderr, "failed to write digest file '%s', %d: %s\n",
                    digest_file_path.c_str(), errno, strerror(errno));
            return -1;
        }
    }
    fprintf(stderr, "%s\n", digest.c_str());
    printf("overlaybd-commit has committed files SUCCESSFULLY\n");
    return 0;
}
