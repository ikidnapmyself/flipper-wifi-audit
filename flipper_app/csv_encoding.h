#ifndef WIFI_SURVEY_CSV_ENCODING_H
#define WIFI_SURVEY_CSV_ENCODING_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define WIFI_CSV_ENCODED_CAP(input_capacity) (3U * (input_capacity))

static inline bool wifi_csv_unreserved(uint8_t c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '~';
}

static inline bool wifi_csv_encode_text(const char* input, char* output, size_t capacity)
{
    static const char hex[] = "0123456789ABCDEF";
    if(!input || !output || capacity == 0) return false;
    output[0] = '\0';
    size_t written = 0;
    for(size_t i = 0; input[i]; i++) {
        uint8_t c = (uint8_t)input[i];
        bool literal = wifi_csv_unreserved(c);
        size_t needed = literal ? 1 : 3;
        if(needed >= capacity - written) {
            output[0] = '\0';
            return false;
        }
        if(literal) {
            output[written++] = (char)c;
        } else {
            output[written++] = '%';
            output[written++] = hex[c >> 4];
            output[written++] = hex[c & 0x0f];
        }
    }
    output[written] = '\0';
    return true;
}

static inline int wifi_csv_hex_value(char c)
{
    if(c >= '0' && c <= '9') return c - '0';
    if(c >= 'A' && c <= 'F') return c - 'A' + 10;
    if(c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

static inline bool wifi_csv_valid_utf8(const unsigned char* text, size_t length)
{
    for(size_t i = 0; i < length;) {
        unsigned char c = text[i++];
        if(c < 0x80) continue;
        size_t continuation_count;
        if(c >= 0xc2 && c <= 0xdf) {
            continuation_count = 1;
        } else if(c >= 0xe0 && c <= 0xef) {
            continuation_count = 2;
        } else if(c >= 0xf0 && c <= 0xf4) {
            continuation_count = 3;
        } else {
            return false;
        }
        if(continuation_count > length - i) return false;
        unsigned char first = text[i];
        if((first & 0xc0) != 0x80) return false;
        if((c == 0xe0 && first < 0xa0) || (c == 0xed && first >= 0xa0) ||
           (c == 0xf0 && first < 0x90) || (c == 0xf4 && first >= 0x90)) {
            return false;
        }
        for(size_t j = 0; j < continuation_count; j++) {
            if((text[i++] & 0xc0) != 0x80) return false;
        }
    }
    return true;
}

static inline bool wifi_csv_decode_text(const char* input, char* output, size_t capacity)
{
    if(!input || !output || capacity == 0) return false;
    output[0] = '\0';
    size_t written = 0;
    for(size_t i = 0; input[i]; i++) {
        uint8_t c = (uint8_t)input[i];
        if(c == '%') {
            int hi = wifi_csv_hex_value(input[i + 1]);
            int lo = input[i + 1] ? wifi_csv_hex_value(input[i + 2]) : -1;
            if(hi < 0 || lo < 0) {
                output[0] = '\0';
                return false;
            }
            c = (uint8_t)((hi << 4) | lo);
            i += 2;
        }
        if(c == 0 || written + 1 >= capacity) {
            output[0] = '\0';
            return false;
        }
        output[written++] = (char)c;
    }
    if(!wifi_csv_valid_utf8((const unsigned char*)output, written)) {
        output[0] = '\0';
        return false;
    }
    output[written] = '\0';
    return true;
}

#endif
