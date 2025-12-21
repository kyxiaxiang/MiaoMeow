#ifndef RC4_H
#define RC4_H

#include <stdint.h>
#include <string.h>

// RC4加密/解密
inline void rc4_crypt(const uint8_t* key, size_t key_len, const uint8_t* data, uint8_t* output, size_t data_len) {
    uint8_t S[256];
    uint8_t K[256];
    
    // 初始化
    for (int i = 0; i < 256; i++) {
        S[i] = i;
        K[i] = key[i % key_len];
    }
    
    // KSA
    int j = 0;
    for (int i = 0; i < 256; i++) {
        j = (j + S[i] + K[i]) % 256;
        uint8_t tmp = S[i];
        S[i] = S[j];
        S[j] = tmp;
    }
    
    // PRGA
    int i = 0;
    j = 0;
    for (size_t k = 0; k < data_len; k++) {
        i = (i + 1) % 256;
        j = (j + S[i]) % 256;
        uint8_t tmp = S[i];
        S[i] = S[j];
        S[j] = tmp;
        output[k] = data[k] ^ S[(S[i] + S[j]) % 256];
    }
}

#endif // RC4_H

