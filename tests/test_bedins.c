#include "bedins.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_index_and_multi_scheme_files(bedins_engine_t *eng) {
    char errbuf[256];
    int loaded = bedins_add_dir(eng, "bedins_lib", errbuf, sizeof(errbuf));
    if (loaded < 0) {
        fprintf(stderr, "bedins_add_dir failed: %s\n", errbuf);
        assert(0);
    }
    assert(loaded >= 10);
    assert(bedins_file_count(eng) == (size_t)loaded);
    assert(bedins_index_count(eng) >= 14);

    printf("[PASS] recursively loaded %d .bedins files -> %zu index entries:\n",
           loaded, bedins_index_count(eng));
    for (size_t i = 0; i < bedins_index_count(eng); i++) {
        char cond[96], proto[48], file[256];
        assert(bedins_index_entry_info(eng, i, cond, sizeof(cond),
                                       proto, sizeof(proto),
                                       file, sizeof(file)) == 0);
        printf("  [%2zu] %-28s -> %-10s (%s)\n", i, cond, proto, file);
    }
}

static void test_byte_and_ascii_conditions(bedins_engine_t *eng) {
    char errbuf[256];
    char *json = NULL;

    /* 1. Ethernet + IPv4 + TCP + HTTP GET ("GET / HTTP/1.1\r\n") matched by ascii[0,4] == "GET " */
    const char *http = "GET / HTTP/1.1\r\n";
    size_t hlen = strlen(http);
    uint8_t frame[14 + 20 + 20 + 32];
    memset(frame, 0, sizeof(frame));
    frame[12] = 0x08;
    frame[14] = 0x45; frame[17] = (uint8_t)(40 + hlen); frame[22] = 64; frame[23] = 6;
    frame[26] = 10; frame[29] = 1;
    frame[30] = 10; frame[33] = 2;
    frame[34] = 0xd0; frame[37] = 80;
    frame[46] = 0x50; frame[47] = 0x18;
    memcpy(frame + 54, http, hlen);

    assert(bedins_parse_to_json(eng, frame, 54 + hlen, "EN10MB", &json, errbuf, sizeof(errbuf)) == 0);
    assert(strstr(json, "\"name\":\"HTTP\"") != NULL);
    assert(strstr(json, "GET / HTTP/1.1") != NULL);
    free(json);

    /* 2. Ethernet + IPv4 + TCP + SSH banner matched by ascii[0,4] == "SSH-" */
    const char *ssh = "SSH-2.0-OpenSSH_9.9\r\n";
    size_t slen = strlen(ssh);
    memset(frame, 0, sizeof(frame));
    frame[12] = 0x08;
    frame[14] = 0x45; frame[17] = (uint8_t)(40 + slen); frame[23] = 6;
    frame[37] = 22; frame[46] = 0x50;
    memcpy(frame + 54, ssh, slen);
    assert(bedins_parse_to_json(eng, frame, 54 + slen, "EN10MB", &json, errbuf, sizeof(errbuf)) == 0);
    assert(strstr(json, "\"name\":\"SSH\"") != NULL);
    assert(strstr(json, "SSH-2.0-OpenSSH_9.9") != NULL);
    free(json);

    /* 3. Ethernet + IPv4 + TCP + TLS Handshake matched by bytes[0,2] == 0x1603 */
    uint8_t tls[9] = {0x16, 0x03, 0x03, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00};
    memset(frame, 0, sizeof(frame));
    frame[12] = 0x08;
    frame[14] = 0x45; frame[17] = 40 + sizeof(tls); frame[23] = 6;
    frame[36] = 0x01; frame[37] = 0xbb; frame[46] = 0x50;
    memcpy(frame + 54, tls, sizeof(tls));
    assert(bedins_parse_to_json(eng, frame, 54 + sizeof(tls), "EN10MB", &json, errbuf, sizeof(errbuf)) == 0);
    assert(strstr(json, "\"name\":\"TLS\"") != NULL);
    assert(strstr(json, "Handshake (22)") != NULL);
    free(json);

    /* 4. Custom hex-string rule loaded from temp file */
    const char *custom_path = "build/custom_magic.bedins";
    FILE *fp = fopen(custom_path, "wb");
    assert(fp != NULL);
    fputs("protocol CustomMagic {\n"
          "  when bytes[0, 4] == \"de ad be ef\"\n"
          "  layer \"MAGIC\"\n"
          "  field sig bytes[4] label \"Signature\"\n"
          "  field code u16 label \"Code\" format hex\n"
          "  summary \"CustomMagic {code}\"\n"
          "}\n", fp);
    fclose(fp);
    assert(bedins_add_file(eng, custom_path, errbuf, sizeof(errbuf)) == 0);
    uint8_t raw[6] = {0xde, 0xad, 0xbe, 0xef, 0x12, 0x34};
    assert(bedins_parse_to_json(eng, raw, sizeof(raw), "UNKNOWN", &json, errbuf, sizeof(errbuf)) == 0);
    assert(strstr(json, "\"name\":\"CustomMagic\"") != NULL);
    assert(strstr(json, "\"value\":\"0x1234\"") != NULL);
    free(json);
    remove(custom_path);

    printf("[PASS] test_byte_and_ascii_conditions (HTTP, SSH, TLS, custom hex)\n");
}

static void test_eapol_and_arp_and_vlan(bedins_engine_t *eng) {
    char errbuf[256];
    char *json = NULL;

    uint8_t eapol_frame[14 + 4 + 95];
    memset(eapol_frame, 0, sizeof(eapol_frame));
    eapol_frame[12] = 0x88; eapol_frame[13] = 0x8e;
    eapol_frame[14] = 2; eapol_frame[15] = 3; eapol_frame[17] = 95;
    eapol_frame[18] = 2; eapol_frame[19] = 0x01; eapol_frame[20] = 0x0a;
    assert(bedins_parse_to_json(eng, eapol_frame, sizeof(eapol_frame), "EN10MB",
                                &json, errbuf, sizeof(errbuf)) == 0);
    assert(strstr(json, "\"name\":\"EAPOL-Key\"") != NULL);
    assert(strstr(json, "Pairwise, MIC") != NULL);
    free(json);

    uint8_t arp_frame[14 + 28];
    memset(arp_frame, 0, sizeof(arp_frame));
    arp_frame[12] = 0x08; arp_frame[13] = 0x06;
    arp_frame[15] = 1; arp_frame[16] = 0x08;
    arp_frame[18] = 6; arp_frame[19] = 4; arp_frame[21] = 1;
    arp_frame[28] = 10; arp_frame[31] = 5;
    arp_frame[38] = 10; arp_frame[41] = 1;
    assert(bedins_parse_to_json(eng, arp_frame, sizeof(arp_frame), "EN10MB",
                                &json, errbuf, sizeof(errbuf)) == 0);
    assert(strstr(json, "10.0.0.5 -> 10.0.0.1") != NULL);
    free(json);

    uint8_t vlan_frame[14 + 4 + 40 + 8];
    memset(vlan_frame, 0, sizeof(vlan_frame));
    vlan_frame[12] = 0x81; vlan_frame[13] = 0x00;
    vlan_frame[15] = 42;
    vlan_frame[16] = 0x86; vlan_frame[17] = 0xdd;
    vlan_frame[18] = 0x60; vlan_frame[23] = 8; vlan_frame[24] = 17;
    vlan_frame[41] = 1; vlan_frame[57] = 2; vlan_frame[61] = 53;
    assert(bedins_parse_to_json(eng, vlan_frame, sizeof(vlan_frame), "EN10MB",
                                &json, errbuf, sizeof(errbuf)) == 0);
    assert(strstr(json, "\"name\":\"802.1Q VLAN\"") != NULL);
    assert(strstr(json, "\"name\":\"IPv6\"") != NULL);
    assert(strstr(json, "\"name\":\"UDP\"") != NULL);
    free(json);

    printf("[PASS] test_eapol_and_arp_and_vlan\n");
}

static void test_syntax_error_reporting(void) {
    const char *bad_path = "build/bad_test.bedins";
    FILE *fp = fopen(bad_path, "wb");
    assert(fp != NULL);
    fputs("protocol Broken {\n  field x bogus_type\n}\n", fp);
    fclose(fp);

    bedins_engine_t *eng = bedins_create();
    char errbuf[256];
    assert(bedins_add_file(eng, bad_path, errbuf, sizeof(errbuf)) == -1);
    assert(strstr(errbuf, ":2:") != NULL);
    bedins_destroy(eng);
    remove(bad_path);
    printf("[PASS] test_syntax_error_reporting\n");
}

static void test_fetch_directive_validation(void) {
    char errbuf[256];
    const char *p = "build/test_fetch_val.bedins";

    /* 1. Reject path traversal */
    FILE *fp = fopen(p, "wb");
    assert(fp != NULL);
    fputs("download \"https://example.com/a.bedins\" save \"../evil.bedins\" sync\n", fp);
    fclose(fp);
    bedins_engine_t *eng = bedins_create();
    bedins_set_fetch_enabled(eng, 0);
    assert(bedins_add_file(eng, p, errbuf, sizeof(errbuf)) == -1);
    assert(strstr(errbuf, "invalid save path") != NULL);
    bedins_destroy(eng);

    /* 2. Reject non-HTTP(S) URL */
    fp = fopen(p, "wb");
    assert(fp != NULL);
    fputs("fetch \"file:///etc/passwd\" to \"IP/TCP/FTP/ftp.bedins\"\n", fp);
    fclose(fp);
    eng = bedins_create();
    bedins_set_fetch_enabled(eng, 0);
    assert(bedins_add_file(eng, p, errbuf, sizeof(errbuf)) == -1);
    assert(strstr(errbuf, "invalid download URL") != NULL);
    bedins_destroy(eng);

    /* 3. Reject absolute destination path */
    fp = fopen(p, "wb");
    assert(fp != NULL);
    fputs("download \"https://example.com/a.bedins\" save \"/tmp/a.bedins\"\n", fp);
    fclose(fp);
    eng = bedins_create();
    bedins_set_fetch_enabled(eng, 0);
    assert(bedins_add_file(eng, p, errbuf, sizeof(errbuf)) == -1);
    assert(strstr(errbuf, "invalid save path") != NULL);
    bedins_destroy(eng);

    /* 4. Accept valid download/fetch syntax when fetch execution is disabled */
    fp = fopen(p, "wb");
    assert(fp != NULL);
    fputs("download \"https://example.com/ftp.bedins\" save \"IP/TCP/FTP/ftp.bedins\" sync\n"
          "fetch \"http://127.0.0.1:8080/opt.bedins\" to \"IP/UDP/opt.bedins\" nosync\n", fp);
    fclose(fp);
    eng = bedins_create();
    bedins_set_fetch_enabled(eng, 0);
    assert(bedins_add_file(eng, p, errbuf, sizeof(errbuf)) == 0);
    assert(bedins_fetched_count(eng) == 0);
    bedins_destroy(eng);

    remove(p);
    printf("[PASS] test_fetch_directive_validation (URL/path guards + syntax)\n");
}

int main(void) {
    bedins_engine_t *eng = bedins_create();
    assert(eng != NULL);

    test_index_and_multi_scheme_files(eng);
    test_byte_and_ascii_conditions(eng);
    test_eapol_and_arp_and_vlan(eng);
    test_syntax_error_reporting();
    test_fetch_directive_validation();

    bedins_destroy(eng);
    printf("All .bedins engine tests passed!\n");
    return 0;
}
