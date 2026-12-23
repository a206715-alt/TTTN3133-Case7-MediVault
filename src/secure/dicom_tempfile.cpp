/*
 * TTTN3133 Case Study 7 - MediVault
 * Flaw 4 secure reference: race-free temporary DICOM processing.
 *
 * mkstemp() atomically reserves a unique path and returns a descriptor.  The
 * service writes through that descriptor and never reopens a predictable
 * pathname, so an attacker cannot pre-create a symlink at the target.
 */
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace medivault {

int write_temp_dicom(const void *data, size_t len, char *path_out, size_t path_cap)
{
    char tmpl[] = "/tmp/medivault-dicom-XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0) {
        return -1;
    }

    if (fchmod(fd, S_IRUSR | S_IWUSR) != 0) {
        close(fd);
        unlink(tmpl);
        return -1;
    }

    const char *cursor = static_cast<const char *>(data);
    size_t remaining = len;
    while (remaining > 0) {
        ssize_t written = write(fd, cursor, remaining);
        if (written <= 0) {
            close(fd);
            unlink(tmpl);
            return -1;
        }
        cursor += written;
        remaining -= static_cast<size_t>(written);
    }

    if (close(fd) != 0) {
        unlink(tmpl);
        return -1;
    }

    if (path_out != nullptr && path_cap > 0) {
        const size_t name_len = std::strlen(tmpl);
        if (name_len >= path_cap) {
            unlink(tmpl);
            return -1;
        }
        std::memcpy(path_out, tmpl, name_len + 1);
    }
    return 0;
}

}  // namespace medivault
