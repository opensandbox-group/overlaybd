#pragma once

#include <photon/fs/forwardfs.h>
#include <photon/fs/localfs.h>
#include <photon/fs/filesystem.h>
#include <photon/fs/virtual-file.h>
#include <string>

class SHA256File : public photon::fs::VirtualReadOnlyFile {
public:
    virtual std::string sha256_checksum() = 0;
};

SHA256File *new_sha256_file(photon::fs::IFile *file, bool ownership);

class SHA256WriteFile : public photon::fs::ForwardFile_Ownership {
public:
    SHA256WriteFile(photon::fs::IFile *file, bool ownership)
        : photon::fs::ForwardFile_Ownership(file, ownership) {}
    virtual std::string sha256_checksum() = 0;
};

SHA256WriteFile *new_sha256_write_file(photon::fs::IFile *file, bool ownership = false);
int write_digest_file(const std::string &path, const std::string &digest);

std::string sha256sum(const char *fn);
