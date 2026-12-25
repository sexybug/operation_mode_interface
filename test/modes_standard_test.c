#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include "../test/test.h"
#include "../aes/aes.h"
#include "../sm4/sm4.h"
#include "../aes_modes/aes_modes.h"
#include "../sm4_modes/sm4_modes.h"
#include "../modes/xts.h"
#include "../modes/xts_gb.h"
#include "../modes/xts_ieee.h"
#include "../modes/cfb.h"
#include "../modes/ofb.h"
#include "../modes/gcm.h"
#include "../modes/ccm/ccm.h"
#include "../modes/cfb128_update.h"
#include "../modes/ofb128_update.h"
#include "../modes/ccm/ctr_update.h"
#include "../modes/ccm/cbc_mac_update.h"
#include "../modes/ecb.h"
#include "../modes/cbc.h"
#include "../modes/ctr.h"
#include "../modes/bc.h"
#include "../modes/ofbnlf.h"
#include "../modes/hctr.h"
#include "../hash/hmac.h"
#include "../hash/kdf.h"
#include "../hash/sm3.h"

static int failures;
#define CHECK(x) do { if (!(x)) { printf("FAIL line %d: %s\n", __LINE__, #x); failures++; } } while (0)

static void aes_enc(const uint8_t *k, const uint8_t *in, uint8_t *out) { aes128_enc(k, in, out); }
static void aes_dec(const uint8_t *k, const uint8_t *in, uint8_t *out) { aes128_dec(k, in, out); }
static void sm4_enc_cb(const uint8_t *k, const uint8_t *in, uint8_t *out) { sm4_enc(k, in, out); }
static void sm4_dec_cb(const uint8_t *k, const uint8_t *in, uint8_t *out) { sm4_dec(k, in, out); }
static void stub_hash_init(void *p) { memset(p, 0, 64); }
static void stub_hash_update(void *p, const uint8_t *d, size_t n) { (void)p; (void)d; (void)n; }
static void stub_hash_final(void *p, uint8_t *out) { (void)p; memset(out, 0x5a, 32); }

static int test_xts_ieee(void)
{
    const uint8_t k1[16] = {0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f};
    const uint8_t k2[16] = {0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f};
    const uint8_t tw[16] = {0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f};
    uint8_t p[64], c[64], d[64];
    static const uint8_t expected[40] = {
        0xb6,0x24,0x12,0x37,0x1f,0x8d,0x7c,0xf1,0xe2,0x7c,0x05,0xaf,0x1a,0x83,0xd9,0xb9,
        0x24,0xf4,0x2a,0x9c,0x90,0xd5,0x7b,0xf0,0xa0,0x62,0x5c,0xcf,0xc7,0x7a,0x15,0x80,
        0x66,0xcb,0xdb,0xd1,0x31,0x53,0x5f,0x7a
    };
    static const uint8_t plain40[40] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07
    };
    memcpy(p, plain40, sizeof(plain40));
    CHECK(xts_ieee_enc(aes128_enc, k1, k2, tw, p, 40, c) == 1);
    CHECK(memcmp(c, expected, sizeof(expected)) == 0);
    CHECK(xts_ieee_dec(aes128_enc, aes128_dec, k1, k2, tw, c, 40, d) == 1);
    CHECK(memcmp(d, p, 40) == 0);
    return 0;
}


static int test_xts_gb_standard(void)
{
    uint8_t k1[16], k2[16], tw[16], p[56], c[56], d[56];
    const char *k1h = "2B7E151628AED2A6ABF7158809CF4F3C";
    const char *k2h = "000102030405060708090A0B0C0D0E0F";
    const char *twh = "F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF";
    const char *ph  = "6BC1BEE22E409F96E93D7E117393172AAE2D8A571E03AC9C9EB76FAC45AF8E5130C81C46A35CE411E5FBC1191A0A52EFF69F2445DF4F9B17";
    const char *ch  = "E9538251C71D7B80BBE4483FEF497BD12C5C581BD6242FC51E08964FB4F60FDB0BA42F63499279213D318D2C11F6886E903BE7F93A1B3479";
    HexString2Hex(k1h, 16, k1);
    HexString2Hex(k2h, 16, k2);
    HexString2Hex(twh, 16, tw);
    HexString2Hex(ph, 56, p);
    HexString2Hex(ch, 56, c);
    xts_gb_enc(sm4_enc_cb, k1, k2, tw, p, 56, d);
    CHECK(memcmp(d, c, 56) == 0);
    xts_gb_dec(sm4_enc_cb, sm4_dec_cb, k1, k2, tw, c, 56, d);
    CHECK(memcmp(d, p, 56) == 0);
    return 0;
}
static int test_xts_roundtrip(void)
{
    uint8_t k1[16] = {0}, k2[16], tw[16] = {0}, p[64], c[64], d[64];
    for (int i = 0; i < 16; i++) k2[i] = (uint8_t)(i + 1);
    for (int i = 0; i < 64; i++) p[i] = (uint8_t)i;
    const int lens[] = {16, 17, 31, 32, 33, 40, 56, 64};
    for (unsigned j = 0; j < sizeof(lens)/sizeof(lens[0]); j++) {
        int len = lens[j];
        memset(c, 0xa5, sizeof(c)); memset(d, 0x5a, sizeof(d));
        xts_enc(aes128_enc, 16, k1, k2, tw, p, len, c);
        xts_dec(aes128_enc, aes128_dec, 16, k1, k2, tw, c, len, d);
        CHECK(memcmp(d, p, len) == 0);
        memset(c, 0xa5, sizeof(c)); memset(d, 0x5a, sizeof(d));
        xts_gb_enc(sm4_enc_cb, k1, k2, tw, p, len, c);
        xts_gb_dec(sm4_enc_cb, sm4_dec_cb, k1, k2, tw, c, len, d);
        CHECK(memcmp(d, p, len) == 0);
        hctr_enc(aes128_enc, 16, k1, k2, tw, p, len, c);
        hctr_dec(aes128_enc, aes128_dec, 16, k1, k2, tw, c, len, d);
        CHECK(memcmp(d, p, len) == 0);
    }
    /* In-place CTS must not corrupt the input before it is consumed. */
    for (unsigned j = 0; j < sizeof(lens)/sizeof(lens[0]); j++) {
        int len = lens[j];
        memcpy(c, p, (size_t)len);
        CHECK(xts_ieee_enc(aes128_enc, k1, k2, tw, c, (size_t)len, c) == 1);
        CHECK(xts_ieee_dec(aes128_enc, aes128_dec, k1, k2, tw, c, (size_t)len, c) == 1);
        CHECK(memcmp(c, p, (size_t)len) == 0);
    }
    return 0;
}

static int test_cfb_ofb(void)
{
    uint8_t k[16] = {0}, iv[16] = {0}, p[64], c[64], d[64];
    const int fb[] = {1, 8, 16, 24, 128};
    for (int i = 0; i < 64; i++) p[i] = (uint8_t)i;
    for (unsigned j = 0; j < sizeof(fb)/sizeof(fb[0]); j++) {
        int bits = (fb[j] == 1) ? 1 : 64;
        cfb_enc(aes_enc, 16, fb[j], k, iv, p, bits, c);
        cfb_dec(aes_enc, 16, fb[j], k, iv, c, bits, d);
        CHECK(memcmp(d, p, (size_t)((bits + 7) / 8)) == 0);
        ofb_enc(aes_enc, 16, fb[j], k, iv, p, bits, c);
        ofb_dec(aes_enc, 16, fb[j], k, iv, c, bits, d);
        CHECK(memcmp(d, p, (size_t)((bits + 7) / 8)) == 0);
    }
    return 0;
}

static int test_gcm_ccm_standard(void)
{
    uint8_t k[16] = {0xfe,0xff,0xe9,0x92,0x86,0x65,0x73,0x1c,0x6d,0x6a,0x8f,0x94,0x67,0x30,0x83,0x08};
    uint8_t iv[12] = {0xca,0xfe,0xba,0xbe,0xfa,0xce,0xdb,0xad,0xde,0xca,0xf8,0x88};
    uint8_t aad[20] = {0xfe,0xed,0xfa,0xce,0xde,0xad,0xbe,0xef,0xfe,0xed,0xfa,0xce,0xde,0xad,0xbe,0xef,0xab,0xad,0xda,0xd2};
    uint8_t p[60] = {0xd9,0x31,0x32,0x25,0xf8,0x84,0x06,0xe5,0xa5,0x59,0x09,0xc5,0xaf,0xf5,0x26,0x9a,0x86,0xa7,0xa9,0x53,0x15,0x34,0xf7,0xda,0x2e,0x4c,0x30,0x3d,0x8a,0x31,0x8a,0x72,0x1c,0x3c,0x0c,0x95,0x95,0x68,0x09,0x53,0x2f,0xcf,0x0e,0x24,0x49,0xa6,0xb5,0x25,0xb1,0x6a,0xed,0xf5,0xaa,0x0d,0xe6,0x57,0xba,0x63,0x7b,0x39};
    const uint8_t expc[60] = {0x42,0x83,0x1e,0xc2,0x21,0x77,0x74,0x24,0x4b,0x72,0x21,0xb7,0x84,0xd0,0xd4,0x9c,0xe3,0xaa,0x21,0x2f,0x2c,0x02,0xa4,0xe0,0x35,0xc1,0x7e,0x23,0x29,0xac,0xa1,0x2e,0x21,0xd5,0x14,0xb2,0x54,0x66,0x93,0x1c,0x7d,0x8f,0x6a,0x5a,0xac,0x84,0xaa,0x05,0x1b,0xa3,0x0b,0x39,0x6a,0x0a,0xac,0x97,0x3d,0x58,0xe0,0x91};
    const uint8_t expt[16] = {0x5b,0xc9,0x4f,0xbc,0x32,0x21,0xa5,0xdb,0x94,0xfa,0xe9,0x5a,0xe7,0x12,0x1a,0x47};
    uint8_t c[80], tag[16]; int o1=0, o2=0;
    GCM_CTX g; gcm_init(&g, aes_enc, GCM_ENCRYPT, k, 16, iv, 12, 16);
    gcm_updateAAD(&g, aad, 20, 1); gcm_update(&g, p, 60, c, &o1); gcm_final(&g, c + o1, &o2, tag);
    CHECK(o1 + o2 == 60); CHECK(memcmp(c, expc, 60) == 0); CHECK(memcmp(tag, expt, 16) == 0);

    /* NIST SP 800-38C Example 1: 8-byte AAD, 4-byte message, 4-byte tag. */
    uint8_t ck[16]={0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x48,0x49,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f};
    uint8_t cn[7]={0x10,0x11,0x12,0x13,0x14,0x15,0x16};
    uint8_t ca[8]={0,1,2,3,4,5,6,7}, cp[4]={0x20,0x21,0x22,0x23};
    uint8_t ec[4]={0x71,0x62,0x01,0x5b}, et[4]={0x4d,0xac,0x25,0x5d};
    CCM_CTX cc; CHECK(ccm_init(&cc, aes_enc, CCM_ENCRYPT, ck, 16, cn, 7, 8, 4, 4) == 1);
    ccm_updateAData(&cc, ca, 8, 1); ccm_update(&cc, cp, 4, c, &o1); ccm_final(&cc, c + o1, &o2, tag);
    CHECK(o1 + o2 == 4); CHECK(memcmp(c, ec, 4) == 0); CHECK(memcmp(tag, et, 4) == 0);

    CCM_CTX ce;
    CHECK(ccm_init(NULL, aes_enc, CCM_ENCRYPT, ck, 16, cn, 7, 0, 0, 4) == -1);
    CHECK(ccm_init(&ce, aes_enc, (CCM_ENC_DEC_MODE)9, ck, 16, cn, 7, 0, 0, 4) == -1);
    /* Empty message path. */ CHECK(ccm_init(&ce, aes_enc, CCM_ENCRYPT, ck, 16, cn, 7, 0, 0, 4) == 1);
    ccm_updateAData(&ce, NULL, 0, 1); ccm_update(&ce, NULL, 0, NULL, &o1); ccm_final(&ce, NULL, &o2, tag);
    CHECK(o1 == 0 && o2 == 0);
    return 0;
}

static int test_streaming_consistency(void)
{
    uint8_t k[16] = {0}, iv[12] = {0}, p[64], c1[96], c2[96], t1[16], t2[16];
    for (int i = 0; i < 64; i++) p[i] = (uint8_t)i;
    int o = 0;
    GCM_CTX ga, gb; gcm_init(&ga, aes_enc, GCM_ENCRYPT, k, 16, iv, 12, 16);
    gcm_updateAAD(&ga, p, 0, 1); gcm_update(&ga, p, 64, c1, &o);
    int n1 = o; gcm_final(&ga, c1 + o, &o, t1); n1 += o;
    gcm_init(&gb, aes_enc, GCM_ENCRYPT, k, 16, iv, 12, 16);
    gcm_updateAAD(&gb, p, 0, 1);
    int pos = 0, off = 0;
    const int chunks[] = {1, 7, 15, 16, 17, 8};
    for (unsigned i = 0; i < sizeof(chunks)/sizeof(chunks[0]); i++) {
        gcm_update(&gb, p + pos, chunks[i], c2 + off, &o); pos += chunks[i]; off += o;
    }
    gcm_final(&gb, c2 + off, &o, t2); off += o;
    CHECK(n1 == 64 && off == 64); CHECK(memcmp(c1, c2, 64) == 0); CHECK(memcmp(t1, t2, 16) == 0);

    CCM_CTX ca, cb; ccm_init(&ca, aes_enc, CCM_ENCRYPT, k, 16, iv, 12, 0, 63, 16);
    ccm_updateAData(&ca, NULL, 0, 1); ccm_update(&ca, p, 63, c1, &o);
    n1 = o; ccm_final(&ca, c1 + o, &o, t1); n1 += o;
    ccm_init(&cb, aes_enc, CCM_ENCRYPT, k, 16, iv, 12, 0, 63, 16);
    ccm_updateAData(&cb, NULL, 0, 1);
    pos = 0; off = 0;
    const int cchunks[] = {2, 5, 13, 16, 27};
    for (unsigned i = 0; i < sizeof(cchunks)/sizeof(cchunks[0]); i++) {
        ccm_update(&cb, p + pos, cchunks[i], c2 + off, &o); pos += cchunks[i]; off += o;
    }
    ccm_final(&cb, c2 + off, &o, t2); off += o;
    CHECK(n1 == 63 && off == 63); CHECK(memcmp(c1, c2, 63) == 0); CHECK(memcmp(t1, t2, 16) == 0);
    return 0;
}
static int test_null_and_length_guards(void)
{
    uint8_t k[16] = {0}, iv[16] = {0}, p[16] = {0}, c[16] = {0};
    CFB128_CTX cf; cfb128_init(&cf, aes_enc, ENCRYPT, k, 16, iv, 16);
    int n = 0;
    cfb128_update(NULL, p, 1, c, &n); cfb128_update(&cf, p, 1, c, NULL);
    cfb128_final(NULL, c, &n);
    OFB128_CTX of; ofb128_init(&of, aes_enc, k, 16, iv, 16);
    ofb128_update(NULL, p, 1, c, &n); ofb128_update(&of, p, 1, c, NULL);
    ofb128_final(NULL, c, &n);
    CTR_CTX ct; ctr_init(&ct, aes_enc, k, 16, iv, 16);
    ctr_update(NULL, p, 1, c, &n); ctr_update(&ct, p, 1, c, NULL);
    ctr_final(NULL, c, &n);
    CBC_MAC_CTX cm; cbc_mac_init(&cm, aes_enc, k, 16, 16);
    cbc_mac_update(NULL, p, 1); cbc_mac_update(&cm, NULL, 1); cbc_mac_final(&cm, NULL);
    GCM_CTX g; memset(&g, 0, sizeof(g));
    gcm_update(&g, NULL, 1, NULL, &n); gcm_final(&g, NULL, &n, NULL);
    CCM_CTX cc; memset(&cc, 0, sizeof(cc));
    ccm_update(&cc, NULL, 1, NULL, &n); ccm_final(&cc, NULL, &n, NULL);
    /* Failed update must not leave a stale output length. */
    n = 99; gcm_update(NULL, p, -1, c, &n); CHECK(n == 0);
    n = 99; ccm_update(NULL, p, -1, c, &n); CHECK(n == 0);
    n = 99; ctr_update(NULL, p, 1, c, &n); CHECK(n == 0);
    n = 99; cfb128_update(NULL, p, 1, c, &n); CHECK(n == 0);
    n = 99; ofb128_update(NULL, p, 1, c, &n); CHECK(n == 0);
    cfb_enc(NULL, 16, 8, k, iv, p, 128, c); ofb_enc(NULL, 16, 8, k, iv, p, 128, c);
    cbc_enc(NULL, 16, k, iv, p, 16, c); ctr_enc(NULL, 16, k, iv, p, 16, c);
    ecb_enc(NULL, 16, k, p, 16, c); bc_enc(NULL, 16, k, iv, p, 16, c);
    ofbnlf_enc(NULL, 16, k, iv, p, 16, c);
    xts_enc(NULL, 16, k, k, iv, p, 16, c);
    xts_gb_enc(NULL, k, k, iv, p, 16, c);
    xts_ieee_enc(NULL, k, k, iv, p, 16, c);
    hctr_enc(NULL, 16, k, k, iv, p, 16, c);
    CC_HMAC_CTX hm; memset(&hm, 0, sizeof(hm));
    hmac_init(NULL, c, k, 16, stub_hash_init, stub_hash_update, stub_hash_final, 64, 32);
    hmac_update(&hm, NULL, p, 1); hmac_final(&hm, NULL, c);
    KDF_CTX kd; memset(&kd, 0, sizeof(kd));
    kdf_init(NULL, stub_hash_init, stub_hash_update, stub_hash_final, 32);
    kdf_derive(&kd, NULL, p, 1, NULL, 0, c, 16);
    return 0;
}

int main(void)
{
    test_xts_ieee();
    test_xts_gb_standard();
    test_xts_roundtrip();
    test_cfb_ofb();
    test_gcm_ccm_standard();
    test_streaming_consistency();
    test_null_and_length_guards();
    if (failures != 0) {
        printf("%d tests failed\n", failures);
        return 1;
    }
    printf("standard/roundtrip/boundary tests passed\n");
    return 0;
}
