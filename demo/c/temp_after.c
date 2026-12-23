/* Flaw 4 fixed handler: unique, exclusive temporary file through a descriptor. */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void)
{
    char template_path[] = "/tmp/medivault-dicom-XXXXXX";
    int fd = mkstemp(template_path);
    if (fd < 0) {
        perror("mkstemp");
        return 1;
    }

    if (fchmod(fd, S_IRUSR | S_IWUSR) != 0) {
        close(fd);
        unlink(template_path);
        perror("fchmod");
        return 1;
    }

    const char payload[] = "SAFE TEMP FILE\n";
    ssize_t written = write(fd, payload, sizeof(payload) - 1);
    if (written != (ssize_t)(sizeof(payload) - 1)) {
        close(fd);
        unlink(template_path);
        return 1;
    }
    close(fd);

    printf("AFTER handler created unique file %s and never reopened the predictable path\n",
           template_path);
    return 0;
}
