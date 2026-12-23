
#include <stdint.h>
#include <string.h>
#include "sha0.h"

#define ROL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

void sha0_transform(uint32_t state[5], const uint8_t buffer[64])
{
    uint32_t a, b, c, d, e, w[80];
    int i;

    for (i = 0; i < 16; i++)
    {
        w[i] = ((uint32_t)buffer[i * 4] << 24) | ((uint32_t)buffer[i * 4 + 1] << 16) | ((uint32_t)buffer[i * 4 + 2] << 8) | ((uint32_t)buffer[i * 4 + 3]);
    }
    for (i = 16; i < 80; i++)
    {
        w[i] = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
    }

    a = state[0];
    b = state[1];
    c = state[2];
    d = state[3];
    e = state[4];

    for (i = 0; i < 80; i++)
    {
        uint32_t f, k;
        if (i < 20)
        {
            f = (b & c) | (~b & d);
            k = 0x5A827999;
        }
        else if (i < 40)
        {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1;
        }
        else if (i < 60)
        {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDC;
        }
        else
        {
            f = b ^ c ^ d;
            k = 0xCA62C1D6;
        }

        uint32_t temp = ROL(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = ROL(b, 30);
        b = a;
        a = temp;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
}

void sha0_init(SHA0_CTX *ctx)
{
    ctx->state[0] = 0x67452301;
    ctx->state[1] = 0xEFCDAB89;
    ctx->state[2] = 0x98BADCFE;
    ctx->state[3] = 0x10325476;
    ctx->state[4] = 0xC3D2E1F0;
    ctx->count[0] = ctx->count[1] = 0;
}

void sha0_update(SHA0_CTX *ctx, const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; i++)
    {
        ctx->buffer[ctx->count[0] & 63] = data[i];
        if (++ctx->count[0] == 0)
            ctx->count[1]++;
        if ((ctx->count[0] & 63) == 0)
            sha0_transform(ctx->state, ctx->buffer);
    }
}

void sha0_final(SHA0_CTX *ctx, uint8_t hash[20])
{
    uint32_t low = ctx->count[0] << 3;
    uint32_t high = (ctx->count[1] << 3) | (ctx->count[0] >> 29);
    uint8_t pad = 0x80;
    sha0_update(ctx, &pad, 1);
    while ((ctx->count[0] & 63) != 56)
    {
        pad = 0x00;
        sha0_update(ctx, &pad, 1);
    }
    for (int i = 0; i < 8; i++)
    {
        pad = (i < 4 ? high : low) >> (24 - (i % 4) * 8);
        sha0_update(ctx, &pad, 1);
    }
    for (int i = 0; i < 20; i++)
        hash[i] = (ctx->state[i / 4] >> (24 - (i % 4) * 8)) & 255;
}

void sha0(const uint8_t *data, size_t len, uint8_t hash[20])
{
    SHA0_CTX ctx;
    sha0_init(&ctx);
    sha0_update(&ctx, data, len);
    sha0_final(&ctx, hash);
}