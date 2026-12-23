#include "sm4_gcm.h"
#include <stddef.h>
#include "../sm4/sm4.h"

void sm4_gcm_init(SM4_GCM_CTX *ctx, GCM_ENC_DEC_MODE enc_dec, const uint8_t *key, const uint8_t *IV, int IV_len, int TAG_len)
{
    if (ctx == NULL || key == NULL || IV == NULL || IV_len <= 0 || TAG_len < 4 || TAG_len > 16)
    {
        return;
    }
    gcm_init(&(ctx->gcm), sm4_enc, enc_dec, key, 16, IV, IV_len, TAG_len);
}

void sm4_gcm_updateAAD(SM4_GCM_CTX *ctx, const uint8_t *AAD, int AAD_len, bool is_last)
{
    if (ctx == NULL || AAD_len < 0)
    {
        return;
    }
    gcm_updateAAD(&(ctx->gcm), AAD, AAD_len, is_last);
}

void sm4_gcm_update(SM4_GCM_CTX *ctx, const uint8_t *in, int in_len, uint8_t *out, int *out_len)
{
    if (ctx == NULL || out_len == NULL || in_len < 0)
    {
        return;
    }
    gcm_update(&(ctx->gcm), in, in_len, out, out_len);
}

void sm4_gcm_final(SM4_GCM_CTX *ctx, uint8_t *out, int *out_len, uint8_t *Tag)
{
    if (ctx == NULL || out_len == NULL || Tag == NULL)
    {
        return;
    }
    gcm_final(&(ctx->gcm), out, out_len, Tag);
}
