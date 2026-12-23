
#include <stdio.h>
#include <string.h>
#include "../../test/test.h"
#include "../../sm4_modes/sm4_modes.h"

int main(int argc, char **argv)
{
    uint8_t K_str[] = "000102030405060708090A0B0C0D0E0F";

    uint8_t P_str[] = "00000000000000000000000000000000"
                         "AE2D8A571E03AC9C9EB76FAC45AF8E51"
                         "30C81C46A35CE411E5FBC1191A0A52EF"
                         "F69F2445DF4F9B17AD2B417BE66C3710";

    uint8_t C_str[] = "39085B7004BFE2674C9ECB53F4B8CA22";

    uint8_t K[16], IV[16], P[64], C[64], enc_out[64], dec_out[64];
    HexString2Hex(K_str, 16, K);
    HexString2Hex(P_str, 64, P);
    HexString2Hex(C_str, 16, C);

    // 测试
    sm4_cbc_mac(K, P, 64, enc_out);

    printf("cbc_mac:\n");
    dump_mem(enc_out, 16);
    printf("memcmp result: %d\n", memcmp(enc_out, C, 16));

    return 0;
}