/* Intentionally vulnerable lab fixture: Flaw 4 (predictable temp path). */
#include <stdio.h>
#include <stdlib.h>

int main(void)
{
    const char *temp_path = getenv("MEDIVAULT_TEMP_PATH");
    const char *protected_path = getenv("MEDIVAULT_PROTECTED_CONF");

    if (temp_path == NULL) temp_path = "/tmp/temp.dcm";
    if (protected_path == NULL) protected_path = "/tmp/medivault-protected.conf";

    FILE *out = fopen(temp_path, "w");
    if (out == NULL) {
        perror("fopen");
        return 1;
    }
    fputs("OVERWRITTEN BY VULNERABLE HANDLER\n", out);
    fclose(out);

    FILE *victim = fopen(protected_path, "r");
    if (victim == NULL) {
        perror("fopen victim");
        return 1;
    }
    char line[128] = {0};
    if (fgets(line, sizeof(line), victim) == NULL) {
        fclose(victim);
        return 1;
    }
    fclose(victim);
    printf("BEFORE handler followed the attacker symlink and wrote: %s", line);
    return line[0] != '\0' ? 0 : 1;
}
