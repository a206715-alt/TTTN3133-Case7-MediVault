/* Flaw 1 fixed parser: validate the field length before any copy. */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int copy_field(char *dst, size_t dst_cap, const char *src, size_t src_len)
{
    if (dst == NULL || src == NULL || dst_cap == 0 || src_len >= dst_cap) {
        return EMSGSIZE;
    }
    memcpy(dst, src, src_len);
    dst[src_len] = '\0';
    return 0;
}

int main(int argc, char **argv)
{
    const size_t field_len = (argc > 1 && strcmp(argv[1], "--boundary") == 0)
                                 ? 63u
                                 : 1000u;
    char *payload = (char *)malloc(field_len + 1);
    if (payload == NULL) return 1;
    memset(payload, 'A', field_len);
    payload[field_len] = '\0';

    char patient_name[64];
    memset(patient_name, 0, sizeof(patient_name));
    int rc = copy_field(patient_name, sizeof(patient_name), payload, field_len);

    if (rc != 0) {
        printf("AFTER parser: REJECTED oversize/invalid field (error code %d)\n", rc);
    } else {
        printf("AFTER parser: accepted %zu-byte boundary field\n", field_len);
    }

    free(payload);
    return 0;
}
