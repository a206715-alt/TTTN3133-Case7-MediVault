/* Intentionally vulnerable lab fixture: Flaw 1 (CWE-120/CWE-121). */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The unbounded copy of the 1,000-byte field is the lab trigger. */
typedef struct {
    char patient_name[64];
} DicomHeader;

int main(void)
{
    const size_t payload_len = 1000;
    char *payload = (char *)malloc(4096);
    if (payload == NULL) return 1;
    DicomHeader header;
    memset(payload, 'A', payload_len); payload[payload_len] = '\0';
    memset(&header, 0, sizeof(header));
    strcpy(header.patient_name, payload);

    printf("BEFORE parser accepted a %zu-byte field (patient_name=%zu)\n",
           payload_len, strlen(header.patient_name));
    free(payload);
    return 0;
}
