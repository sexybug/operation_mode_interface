
#include "ofb.h"
#include <string.h>

/**
 * @brief 字节数组异或 Z = X ^ Y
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

static void left_shift_bytes(uint8_t *X, int n, int shift)
{
    int keep = n - shift;
    if (keep > 0)
    {
        memmove(X, X + shift, (size_t)keep);
    }
    memset(X + keep, 0, (size_t)shift);
}

static void left_shift_1bit(uint8_t *X, int n)
{
    uint8_t carry = 0;
    for (int i = n - 1; i >= 0; i--)
    {
        uint8_t next = (uint8_t)(X[i] >> 7);
        X[i] = (uint8_t)((X[i] << 1) | carry);
        carry = next;
    }
}

// OFB反馈1bit加密
static void ofb_enc_fb1(block_f_ptr enc, int n, const uint8_t *K, const uint8_t *IV, const uint8_t *P, int bit_len, uint8_t *C)
{
    uint8_t X[16], Y[16];

    int i = 0, q = bit_len / 8;
    int rest_bit = bit_len % 8;
    memcpy(X, IV, n);
    while (i < q)
    {
        uint8_t stream = 0;
        for (int j = 0; j < 8; j++)
        {
            enc(K, X, Y);
            uint8_t out_bit = (Y[0] & 0x80) >> 7;
            stream = (uint8_t)((stream << 1) | out_bit);
            left_shift_1bit(X, n);
            X[n - 1] |= out_bit;
        }
        C[i] = P[i] ^ stream;
        i++;
    }
    if (rest_bit != 0)
    {
        uint8_t stream = 0;
        for (int j = 0; j < rest_bit; j++)
        {
            enc(K, X, Y);
            uint8_t out_bit = (Y[0] & 0x80) >> 7;
            stream = (uint8_t)((stream << 1) | out_bit);
            left_shift_1bit(X, n);
            X[n - 1] |= out_bit;
        }
        C[i] = (uint8_t)(((P[i] >> (8 - rest_bit)) ^ stream) << (8 - rest_bit));
    }
}

static int feedback_bit_num_valid(int n, int k)
{
    return (n > 0) && (n <= 16) && ((k == 1) || ((k >= 8) && (k % 8 == 0) && (k <= n * 8)));
}

void ofb_enc(block_f_ptr enc, int n, int k, const uint8_t *K, const uint8_t *IV, const uint8_t *P, int bit_len, uint8_t *C)
{
    if (enc == NULL || K == NULL || IV == NULL || P == NULL || C == NULL || !feedback_bit_num_valid(n, k) || bit_len <= 0 || (k != 1 && (bit_len % 8) != 0))
    {
        return;
    }
    if (k == 1)
    {
        ofb_enc_fb1(enc, n, K, IV, P, bit_len, C);
        return;
    }

    uint8_t X[16], Y[16];
    int q = bit_len / k;
    int fb_byte_num = k / 8;

    memcpy(X, IV, n);
    for (int i = 0; i < q; i++)
    {
        enc(K, X, Y);
        XOR(P, Y, fb_byte_num, C);
        left_shift_bytes(X, n, fb_byte_num);
        memcpy(X + n - fb_byte_num, Y, (size_t)fb_byte_num);
        P += fb_byte_num;
        C += fb_byte_num;
    }
    int rest_byte_len = (bit_len % k) / 8;
    if (rest_byte_len != 0)
    {
        enc(K, X, Y);
        XOR(P, Y, rest_byte_len, C);
    }
}

void ofb_dec(block_f_ptr enc, int n, int k, const uint8_t *K, const uint8_t *IV, const uint8_t *C, int bit_len, uint8_t *P)
{
    ofb_enc(enc, n, k, K, IV, C, bit_len, P);
}
