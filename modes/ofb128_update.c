
#include "ofb128_update.h"
#include <string.h>
#include <stddef.h>

/**
 * @brief Z = X XOR Y
 *
 * @param Z
 * @param X
 * @param Y
 * @param len
 */
static void XOR(uint8_t *Z, const uint8_t *X, const uint8_t *Y, int len)
{
    int i;
    for (i = 0; i < len; i++)
    {
        Z[i] = X[i] ^ Y[i];
    }
}

void ofb128_init(OFB128_CTX *ctx, cipher_f cipher, const uint8_t *key, int key_len, const uint8_t *ctr, int block_len)
{
    if (ctx == NULL || cipher == NULL || key == NULL || ctr == NULL || key_len <= 0 || key_len > 48 || block_len <= 0 || block_len > 16)
    {
        return;
    }
    ctx->cipher = cipher;
    memcpy(ctx->key, key, (size_t)key_len);
    memcpy(ctx->iv, ctr, (size_t)block_len);
    ctx->block_len = block_len;
    ctx->total_len = 0;
}

void ofb128_update(OFB128_CTX *ctx, const uint8_t *in, int in_len, uint8_t *out, int *out_len)
{
    if (out_len == NULL)
    {
        return;
    }
    *out_len = 0;
    if (ctx == NULL || in_len <= 0 || in == NULL || out == NULL ||
        ctx->cipher == NULL || ctx->block_len <= 0 || ctx->block_len > 16)
    {
        return;
    }

    int block_len = ctx->block_len;
    int buf_len = ctx->total_len % block_len;
    if (__builtin_add_overflow(ctx->total_len, in_len, &ctx->total_len))
    {
        return;
    }

    if (buf_len > 0)
    {
        int copy_len = block_len - buf_len;
        if (in_len < copy_len)
        {
            memcpy(ctx->in_buf + buf_len, in, (size_t)in_len);
            return;
        }
        memcpy(ctx->in_buf + buf_len, in, (size_t)copy_len);
        ctx->cipher(ctx->key, ctx->iv, ctx->iv);
        XOR(out, ctx->iv, ctx->in_buf, block_len);
        in += copy_len;
        in_len -= copy_len;
        out += block_len;
        *out_len += block_len;
    }

    while (in_len >= block_len)
    {
        ctx->cipher(ctx->key, ctx->iv, ctx->iv);
        XOR(out, ctx->iv, in, block_len);
        in += block_len;
        in_len -= block_len;
        out += block_len;
        *out_len += block_len;
    }

    if (in_len > 0)
    {
        memcpy(ctx->in_buf, in, (size_t)in_len);
    }
}

void ofb128_final(OFB128_CTX *ctx, uint8_t *out, int *out_len)
{
    if (out_len == NULL || ctx == NULL || ctx->cipher == NULL ||
        ctx->block_len <= 0 || ctx->block_len > 16)
    {
        return;
    }
    *out_len = 0;
    int block_len = ctx->block_len;
    int rest_len = ctx->total_len % block_len;
    if (rest_len > 0)
    {
        if (out == NULL)
        {
            return;
        }
        __align4 uint8_t T[16];
        ctx->cipher(ctx->key, ctx->iv, T);
        XOR(out, T, ctx->in_buf, rest_len);
        *out_len += rest_len;
    }
}
