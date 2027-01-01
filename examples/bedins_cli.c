#include "bedins.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    const char *dir = (argc > 1) ? argv[1] : "bedins_lib";
    char errbuf[256];

    bedins_engine_t *eng = bedins_create();
    if (eng == NULL) {
        fprintf(stderr, "Out of memory\n");
        return 1;
    }

    int loaded = bedins_add_dir(eng, dir, errbuf, sizeof(errbuf));
    if (loaded < 0) {
        fprintf(stderr, "Error loading '%s': %s\n", dir, errbuf);
        bedins_destroy(eng);
        return 1;
    }

    printf("Loaded %d .bedins file(s), %zu index entry/entries:\n",
           loaded, bedins_index_count(eng));
    for (size_t i = 0; i < bedins_index_count(eng); i++) {
        char cond[64], proto[48], file[128];
        if (bedins_index_entry_info(eng, i, cond, sizeof(cond),
                                    proto, sizeof(proto),
                                    file, sizeof(file)) == 0) {
            printf("  %-22s -> %-10s (%s)\n", cond, proto, file);
        }
    }

    /* Demo: parse a sample Ethernet + IPv4 + TCP packet into nested JSON */
    uint8_t sample[14 + 20 + 20 + 5];
    memset(sample, 0, sizeof(sample));
    sample[0] = 0xaa; sample[5] = 0xff;
    sample[6] = 0x11; sample[11] = 0x66;
    sample[12] = 0x08; sample[13] = 0x00;
    sample[14] = 0x45; sample[17] = 45; sample[22] = 64; sample[23] = 6;
    sample[26] = 192; sample[27] = 168; sample[28] = 1; sample[29] = 10;
    sample[30] = 93;  sample[31] = 184; sample[32] = 216; sample[33] = 34;
    sample[34] = 0xd4; sample[35] = 0x31;
    sample[36] = 0x01; sample[37] = 0xbb;
    sample[46] = 0x50; sample[47] = 0x12;
    memcpy(sample + 54, "hello", 5);

    char *json = NULL;
    if (bedins_parse_to_json(eng, sample, sizeof(sample), "EN10MB",
                             &json, errbuf, sizeof(errbuf)) != 0) {
        fprintf(stderr, "Parse failed: %s\n", errbuf);
        bedins_destroy(eng);
        return 1;
    }

    printf("\nNested JSON output:\n%s\n", json);
    free(json);
    bedins_destroy(eng);
    return 0;
}
