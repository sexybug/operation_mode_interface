#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "../GmSSL-3.2.0-win64/include/gmssl/zuc.h"

#include "../test/test.h"

int main(void)
{

    uint8_t key[32] = {0};
    uint8_t iv[23] = {0};

    uint8_t in[16] = {0};
    size_t in_len = 16;
    uint8_t out_expected[16] = {0x1b, 0x35, 0xee, 0x3b, 0xdb, 0xdc, 0xb4, 0x8d, 0xc1, 0x01, 0xde, 0xf1, 0x96, 0x7a, 0x2a, 0xae};
    uint8_t mac[16] = {0};

    ZUC256_MAC_CTX ctx;

    for (int i = 15; i < 23; i++)
    {
        printf("i=%d\n", i);

        memset(iv, 0, 23);
        memset(iv,0xFF, i+1);

        zuc256_mac_init(&ctx, key, iv, 128);
        // zuc_mac_update(&ctx, const uint8_t *data, size_t len);
        zuc256_mac_finish(&ctx, in, in_len * 8, mac);

        print_u8("mac", mac, 16);
    }

    return 0;
}