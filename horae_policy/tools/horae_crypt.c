/*
 * horae_crypt.c - OPPO / OnePlus / Realme horae config AES-128-CBC tool
 *
 * Implements FIPS-197 AES-128-CBC encryption/decryption for horae.conf
 * and horae_target.conf:
 *   - Cipher : AES-128-CBC (zero IV)
 *   - Key    : 00 01 0a ae 69 ca 90 b7 4e 9f fa 45 e3 16 d7 52
 *   - Payload: [uint32_le plaintext_len] + [plaintext JSON] + [0x00 padding to 16B]
 *
 * Build (Android ARM64 static):
 *   aarch64-linux-musl-gcc -O2 -static -o horae_crypt horae_crypt.c
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t HORAE_KEY[16] = {
    0x00, 0x01, 0x0a, 0xae, 0x69, 0xca, 0x90, 0xb7,
    0x4e, 0x9f, 0xfa, 0x45, 0xe3, 0x16, 0xd7, 0x52
};

static const uint8_t SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t RSBOX[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};

static const uint8_t RCON[11] = {
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

static uint8_t xtime(uint8_t x) {
    return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0x00));
}

static uint8_t gmul(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1) p ^= a;
        a = xtime(a);
        b >>= 1;
    }
    return p;
}

static void aes128_key_expansion(const uint8_t key[16], uint8_t rk[176]) {
    memcpy(rk, key, 16);
    for (int i = 4; i < 44; i++) {
        uint8_t tmp[4];
        memcpy(tmp, rk + (i - 1) * 4, 4);
        if (i % 4 == 0) {
            uint8_t t = tmp[0];
            tmp[0] = SBOX[tmp[1]] ^ RCON[i / 4];
            tmp[1] = SBOX[tmp[2]];
            tmp[2] = SBOX[tmp[3]];
            tmp[3] = SBOX[t];
        }
        for (int j = 0; j < 4; j++) {
            rk[i * 4 + j] = rk[(i - 4) * 4 + j] ^ tmp[j];
        }
    }
}

static void add_round_key(uint8_t s[16], const uint8_t *rk) {
    for (int i = 0; i < 16; i++) s[i] ^= rk[i];
}

static void aes128_encrypt_block(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16];
    memcpy(s, in, 16);
    add_round_key(s, rk);

    for (int round = 1; round <= 10; round++) {
        for (int i = 0; i < 16; i++) s[i] = SBOX[s[i]];

        uint8_t t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
        t = s[2]; s[2] = s[10]; s[10] = t;
        t = s[6]; s[6] = s[14]; s[14] = t;
        t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;

        if (round < 10) {
            for (int c = 0; c < 4; c++) {
                int idx = c * 4;
                uint8_t a0 = s[idx], a1 = s[idx + 1], a2 = s[idx + 2], a3 = s[idx + 3];
                uint8_t xr = a0 ^ a1 ^ a2 ^ a3;
                s[idx]     ^= xr ^ xtime(a0 ^ a1);
                s[idx + 1] ^= xr ^ xtime(a1 ^ a2);
                s[idx + 2] ^= xr ^ xtime(a2 ^ a3);
                s[idx + 3] ^= xr ^ xtime(a3 ^ a0);
            }
        }
        add_round_key(s, rk + round * 16);
    }
    memcpy(out, s, 16);
}

static void aes128_decrypt_block(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16];
    memcpy(s, in, 16);
    add_round_key(s, rk + 10 * 16);

    for (int round = 9; round >= 0; round--) {
        uint8_t t = s[13]; s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = t;
        t = s[2]; s[2] = s[10]; s[10] = t;
        t = s[6]; s[6] = s[14]; s[14] = t;
        t = s[3]; s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = t;

        for (int i = 0; i < 16; i++) s[i] = RSBOX[s[i]];
        add_round_key(s, rk + round * 16);

        if (round > 0) {
            for (int c = 0; c < 4; c++) {
                int idx = c * 4;
                uint8_t a0 = s[idx], a1 = s[idx + 1], a2 = s[idx + 2], a3 = s[idx + 3];
                s[idx]     = gmul(a0, 0x0e) ^ gmul(a1, 0x0b) ^ gmul(a2, 0x0d) ^ gmul(a3, 0x09);
                s[idx + 1] = gmul(a0, 0x09) ^ gmul(a1, 0x0e) ^ gmul(a2, 0x0b) ^ gmul(a3, 0x0d);
                s[idx + 2] = gmul(a0, 0x0d) ^ gmul(a1, 0x09) ^ gmul(a2, 0x0e) ^ gmul(a3, 0x0b);
                s[idx + 3] = gmul(a0, 0x0b) ^ gmul(a1, 0x0d) ^ gmul(a2, 0x09) ^ gmul(a3, 0x0e);
            }
        }
    }
    memcpy(out, s, 16);
}

static void aes128_cbc_encrypt(const uint8_t key[16], const uint8_t iv[16],
                               const uint8_t *in, uint8_t *out, size_t len) {
    uint8_t rk[176], prev[16], block[16];
    aes128_key_expansion(key, rk);
    memcpy(prev, iv, 16);
    for (size_t off = 0; off < len; off += 16) {
        for (int i = 0; i < 16; i++) block[i] = in[off + i] ^ prev[i];
        aes128_encrypt_block(rk, block, out + off);
        memcpy(prev, out + off, 16);
    }
}

static void aes128_cbc_decrypt(const uint8_t key[16], const uint8_t iv[16],
                               const uint8_t *in, uint8_t *out, size_t len) {
    uint8_t rk[176], prev[16], block[16];
    aes128_key_expansion(key, rk);
    memcpy(prev, iv, 16);
    for (size_t off = 0; off < len; off += 16) {
        aes128_decrypt_block(rk, in + off, block);
        for (int i = 0; i < 16; i++) out[off + i] = block[i] ^ prev[i];
        memcpy(prev, in + off, 16);
    }
}

static uint8_t *read_all(const char *path, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return NULL; }
    long sz = ftell(fp);
    if (sz < 0) { fclose(fp); return NULL; }
    rewind(fp);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz + 16);
    if (!buf) { fclose(fp); return NULL; }
    size_t n = fread(buf, 1, (size_t)sz, fp);
    fclose(fp);
    *out_len = n;
    return buf;
}

static int write_all(const char *path, const uint8_t *buf, size_t len) {
    FILE *fp = fopen(path, "wb");
    if (!fp) return -1;
    size_t n = fwrite(buf, 1, len, fp);
    fclose(fp);
    return (n == len) ? 0 : -1;
}

static int cmd_selftest(void) {
    static const uint8_t key[16] = {
        0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,
        0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
    };
    static const uint8_t pt[16] = {
        0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,
        0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34
    };
    static const uint8_t ct[16] = {
        0x39,0x25,0x84,0x1d,0x02,0xdc,0x09,0xfb,
        0xdc,0x11,0x85,0x97,0x19,0x6a,0x0b,0x32
    };
    uint8_t rk[176], out[16], dec[16];
    aes128_key_expansion(key, rk);
    aes128_encrypt_block(rk, pt, out);
    int enc_ok = (memcmp(out, ct, 16) == 0);
    aes128_decrypt_block(rk, out, dec);
    int dec_ok = (memcmp(dec, pt, 16) == 0);
    printf("encrypt(FIPS-197): %s\n", enc_ok ? "PASS" : "FAIL");
    printf("decrypt(FIPS-197): %s\n", dec_ok ? "PASS" : "FAIL");
    return (enc_ok && dec_ok) ? 0 : 1;
}

static int cmd_dec(const char *in_path, const char *out_path) {
    size_t len = 0;
    uint8_t *in = read_all(in_path, &len);
    if (!in) {
        fprintf(stderr, "ERR: cannot read %s\n", in_path);
        return 2;
    }
    if (len < 16 || (len % 16) != 0) {
        fprintf(stderr, "ERR: invalid ciphertext length %zu\n", len);
        free(in);
        return 3;
    }
    uint8_t *plain = (uint8_t *)calloc(1, len);
    if (!plain) { free(in); return 4; }

    uint8_t iv[16] = {0};
    aes128_cbc_decrypt(HORAE_KEY, iv, in, plain, len);
    free(in);

    uint32_t msg_len = (uint32_t)plain[0]
                     | ((uint32_t)plain[1] << 8)
                     | ((uint32_t)plain[2] << 16)
                     | ((uint32_t)plain[3] << 24);
    if (msg_len == 0 || (size_t)msg_len + 4 > len) {
        fprintf(stderr, "ERR: invalid decrypted length header %u (buf %zu)\n", msg_len, len);
        free(plain);
        return 5;
    }
    if (out_path) {
        if (write_all(out_path, plain + 4, msg_len) != 0) {
            fprintf(stderr, "ERR: cannot write %s\n", out_path);
            free(plain);
            return 6;
        }
    } else {
        fwrite(plain + 4, 1, msg_len, stdout);
    }
    free(plain);
    return 0;
}

static int cmd_enc(const char *in_path, const char *out_path) {
    size_t len = 0;
    uint8_t *in = read_all(in_path, &len);
    if (!in) {
        fprintf(stderr, "ERR: cannot read %s\n", in_path);
        return 2;
    }
    size_t total = 4 + len;
    size_t aligned = (total + 15) & ~(size_t)15;
    uint8_t *buf = (uint8_t *)calloc(1, aligned);
    uint8_t *out = (uint8_t *)calloc(1, aligned);
    if (!buf || !out) {
        free(in); free(buf); free(out);
        return 4;
    }
    uint32_t msg_len = (uint32_t)len;
    buf[0] = (uint8_t)(msg_len & 0xff);
    buf[1] = (uint8_t)((msg_len >> 8) & 0xff);
    buf[2] = (uint8_t)((msg_len >> 16) & 0xff);
    buf[3] = (uint8_t)((msg_len >> 24) & 0xff);
    memcpy(buf + 4, in, len);
    free(in);

    uint8_t iv[16] = {0};
    aes128_cbc_encrypt(HORAE_KEY, iv, buf, out, aligned);
    free(buf);

    if (write_all(out_path, out, aligned) != 0) {
        fprintf(stderr, "ERR: cannot write %s\n", out_path);
        free(out);
        return 7;
    }
    free(out);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr,
                "horae_crypt - OPPO horae config AES-128-CBC tool\n"
                "usage:\n"
                "  horae_crypt dec <in> [out]    decrypt config -> JSON\n"
                "  horae_crypt enc <in> <out>    encrypt JSON -> config\n"
                "  horae_crypt selftest          FIPS-197 vector check\n");
        return 1;
    }
    if (strcmp(argv[1], "selftest") == 0) {
        return cmd_selftest();
    } else if (strcmp(argv[1], "dec") == 0 && argc >= 3) {
        return cmd_dec(argv[2], argc >= 4 ? argv[3] : NULL);
    } else if (strcmp(argv[1], "enc") == 0 && argc >= 4) {
        return cmd_enc(argv[2], argv[3]);
    }
    fprintf(stderr, "ERR: invalid arguments\n");
    return 1;
}
