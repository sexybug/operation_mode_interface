#include "hctr.h"
#include <string.h>
#include <stddef.h>
#include "ctr.h"

/**
 * @brief GF(2^128)上的本原多项式
 *
 */
static const uint8_t G[16] = {0xE1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};

/**
 * @brief 异或 Z = X ^ Y
 *
 * @param X
 * @param Y
 * @param len (in bytes)
 * @param Z
 */
static void XOR(const uint8_t *X, const uint8_t *Y, int len, uint8_t *Z)
{
    for (int i = 0; i < len; i++)
    {
        Z[i] = X[i] ^ Y[i];
    }
}

/**
 * @brief 比特串S左边起第i个比特，以1为起始位置
 *
 * @param S
 * @param i
 * @return uint8_t 0x00 or 0x01
 */
static inline uint8_t bit(const uint8_t *S, int i)
{
    return (S[(i - 1) / 8] & (0x80 >> ((i - 1) % 8))) >> ((8 - i % 8) % 8);
}

/**
 * @brief 字节串X整体右移1比特，左侧补0
 *
 * @param X
 * @param len X length (in bytes)
 */
static void move_right(uint8_t *X, int len)
{
    for (int i = len - 1; i >= 1; i--)
    {
        X[i] = (X[i - 1] << 7) | (X[i] >> 1);
    }
    X[0] = X[0] >> 1;
}
/**
 * @brief GF(2^128)有限域乘法，W = U (X) V, 以G为本原多项式
 *
 * @param U
 * @param V
 * @param W
 */
static void GF2_128_Multiply(const uint8_t *U, const uint8_t *V, uint8_t *W)
{
    uint8_t Z[16], WT[16];

    memset(WT, 0, 16);
    memcpy(Z, U, 16);

    for (int i = 1; i <= 128; i++)
    {
        if (bit(V, i) == 0x01)
        {
            XOR(WT, Z, 16, WT);
        }
        if (bit(Z, 128) == 0x00)
        {
            move_right(Z, 16);
        }
        else
        {
            move_right(Z, 16);
            XOR(Z, G, 16, Z);
        }
    }
    memcpy(W, WT, 16);
}

/**
 * @brief 整数转字节数组，大端存储，最多处理 128 位
 */
static void u128_to_u8(uint64_t hi, uint64_t lo, uint8_t Y[16])
{
    for (int i = 15; i >= 8; i--)
    {
        Y[i] = (uint8_t)(lo & 0xFF);
        lo >>= 8;
    }
    for (int i = 7; i >= 0; i--)
    {
        Y[i] = (uint8_t)(hi & 0xFF);
        hi >>= 8;
    }
}

static void int_to_uint8(int X, int n, uint8_t *Y)
{
    u128_to_u8(0, (uint64_t)(uint32_t)X, Y);
    if (n < 16)
    {
        memmove(Y + 16 - n, Y, (size_t)n);
    }
}

/**
 * @brief 泛杂凑函数，直接按 16 字节块处理 M，不分配与消息等长缓冲区。
 *
 * M 的逻辑内容为 P[n..len-1] || TW。通过输入参数提供 M 由两段组成，
 * 以避免构造完整消息副本。
 */
static void hctr_hash(const uint8_t *K, const uint8_t *body, int body_len,
                      const uint8_t *tweak, int n, uint8_t h[16])
{
    uint8_t Ki[16], Mi[16], HT[16], H[16];
    uint64_t len = (uint64_t)body_len + (uint64_t)n;
    uint64_t bit_len = len * 8;

    u128_to_u8(0, bit_len, Mi);
    GF2_128_Multiply(Mi, K, H);

    int block_count = (int)((len + 15) / 16);
    int total = (int)len;

    GF2_128_Multiply(K, K, Ki);
    for (int i = block_count - 1; i >= 0; i--)
    {
        int offset = i * 16;
        int take = total - offset;
        if (take > 16)
        {
            take = 16;
        }
        memset(Mi, 0, 16);

        int body_take = 0;
        if (offset < body_len)
        {
            body_take = body_len - offset;
            if (body_take > take)
            {
                body_take = take;
            }
            memcpy(Mi, body + offset, body_take);
        }
        if (take > body_take)
        {
            int tweak_start = (offset + body_take) - body_len;
            memcpy(Mi + body_take, tweak + tweak_start, take - body_take);
        }

        GF2_128_Multiply(Mi, Ki, HT);
        XOR(H, HT, 16, H);
        GF2_128_Multiply(Ki, K, Ki);
    }
    memcpy(h, H, 16);
}

void hctr_enc(block_f_ptr enc, int n, const uint8_t *K1, const uint8_t *K2, const uint8_t *TW, const uint8_t *P, int len, uint8_t *C)
{
    uint8_t H[16], Z1[16], Z2[16], T[16];

    if (enc == NULL || K1 == NULL || K2 == NULL || TW == NULL || P == NULL || C == NULL || len < n || n <= 0 || n > 16)
    {
        return;
    }

    hctr_hash(K2, P + n, len - n, TW, n, H);

    XOR(P, H, n, Z1);
    enc(K1, Z1, Z2);

    int whole_block = len / n;
    for (int i = 1; i <= whole_block - 1; i++)
    {
        int_to_uint8(i, n, T);
        XOR(T, Z1, n, T);
        XOR(T, Z2, n, T);
        ctr_enc(enc, n, K1, T, P + i * n, n, C + i * n);
    }
    int rest = len % n;
    if (rest != 0)
    {
        int_to_uint8(whole_block, n, T);
        XOR(T, Z1, n, T);
        XOR(T, Z2, n, T);
        ctr_enc(enc, n, K1, T, P + whole_block * n, rest, C + whole_block * n);
    }
    hctr_hash(K2, C + n, len - n, TW, n, H);
    XOR(Z2, H, n, C);
}

void hctr_dec(block_f_ptr enc, block_f_ptr dec, int n, const uint8_t *K1, const uint8_t *K2, const uint8_t *TW, const uint8_t *C, int len, uint8_t *P)
{
    uint8_t H[16], Z1[16], Z2[16], T[16];

    if (enc == NULL || dec == NULL || K1 == NULL || K2 == NULL || TW == NULL || C == NULL || P == NULL || len < n || n <= 0 || n > 16)
    {
        return;
    }

    hctr_hash(K2, C + n, len - n, TW, n, H);

    XOR(C, H, n, Z2);
    dec(K1, Z2, Z1);

    int whole_block = len / n;
    for (int i = 1; i <= whole_block - 1; i++)
    {
        int_to_uint8(i, n, T);
        XOR(T, Z1, n, T);
        XOR(T, Z2, n, T);
        ctr_dec(enc, n, K1, T, C + i * n, n, P + i * n);
    }
    int rest = len % n;
    if (rest != 0)
    {
        int_to_uint8(whole_block, n, T);
        XOR(T, Z1, n, T);
        XOR(T, Z2, n, T);
        ctr_dec(enc, n, K1, T, C + whole_block * n, rest, P + whole_block * n);
    }
    hctr_hash(K2, P + n, len - n, TW, n, H);
    XOR(Z1, H, n, P);
}
