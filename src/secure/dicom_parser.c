/*
 * TTTN3133 Case Study 7 - MediVault
 * Flaw 1 secure reference: length-aware DICOM header parsing.
 *
 * The original parser copies an externally supplied DICOM field into a
 * fixed 64-byte stack buffer with strcpy()/sprintf().  This reference
 * validates the source length before copying and rejects oversize fields
 * instead of silently truncating identifiers.
 */
#include <errno.h>
#include <stddef.h>
#include <string.h>

#define MEDIVAULT_PATIENT_CAP 64
#define MEDIVAULT_UID_CAP 64

typedef struct {
    char patient_name[MEDIVAULT_PATIENT_CAP];
    char study_uid[MEDIVAULT_UID_CAP];
} DicomHeader;

/* Length of s bounded by cap; the source is not assumed to be NUL-terminated. */
static size_t bounded_length(const char *s, size_t cap)
{
    size_t n = 0;
    while (n < cap && s[n] != '\0') {
        ++n;
    }
    return n;
}

/*
 * Copies exactly src_len bytes after proving that the destination can hold
 * both the data and its terminating NUL.  Returns 0 on success and EMSGSIZE
 * (the lab's "error code 90" on Linux) for an invalid or oversize field.
 */
int medivault_copy_field(char *dst, size_t dst_cap,
                         const char *src, size_t src_len)
{
    if (dst == NULL || src == NULL || dst_cap == 0 || src_len >= dst_cap) {
        return EMSGSIZE;
    }

    memcpy(dst, src, src_len);
    dst[src_len] = '\0';
    return 0;
}

int dicom_parse_header(const char *buf, size_t buf_len, DicomHeader *out)
{
    if (buf == NULL || out == NULL) {
        return EINVAL;
    }
    if (buf_len < MEDIVAULT_PATIENT_CAP) {
        return EINVAL;
    }

    /* No trusted length field exists in the supplied case, so bound the
     * scan by both the incoming buffer and the destination capacity. */
    size_t name_len = bounded_length(buf, MEDIVAULT_PATIENT_CAP);
    if (name_len >= MEDIVAULT_PATIENT_CAP) {
        return EMSGSIZE;
    }

    size_t uid_offset = MEDIVAULT_PATIENT_CAP;
    if (buf_len <= uid_offset) {
        return EMSGSIZE;
    }
    size_t uid_len = bounded_length(buf + uid_offset,
                                    buf_len - uid_offset > MEDIVAULT_UID_CAP
                                        ? MEDIVAULT_UID_CAP
                                        : buf_len - uid_offset);
    if (uid_len >= MEDIVAULT_UID_CAP) {
        return EMSGSIZE;
    }

    int rc = medivault_copy_field(out->patient_name,
                                  sizeof(out->patient_name), buf, name_len);
    if (rc != 0) {
        return rc;
    }
    return medivault_copy_field(out->study_uid, sizeof(out->study_uid),
                                buf + uid_offset, uid_len);
}
