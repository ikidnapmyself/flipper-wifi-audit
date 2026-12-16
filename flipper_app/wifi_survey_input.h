#ifndef WIFI_SURVEY_INPUT_H
#define WIFI_SURVEY_INPUT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define WIFI_SURVEY_UART_LINE_CAPACITY 200

typedef enum {
    WifiSurveyLinePending,
    WifiSurveyLineComplete,
    WifiSurveyLineDropped,
} WifiSurveyLineResult;

typedef struct {
    char text[WIFI_SURVEY_UART_LINE_CAPACITY];
    size_t length;
    bool dropping;
} WifiSurveyLineBuffer;

static inline void wifi_survey_line_discard(WifiSurveyLineBuffer* line)
{
    line->length = 0;
    line->dropping = true;
}

#define WIFI_SURVEY_RX_POISON 0x18

typedef struct {
    bool resync;
} WifiSurveyRxGuard;

/*
 * Bytes lost to a full RX stream corrupt exactly one line: the one whose head
 * is already queued. After a loss, skip input up to the next newline, then
 * queue POISON + '\n' together so the reader drops that line and nothing else.
 */
static inline size_t wifi_survey_rx_guard(
    WifiSurveyRxGuard* guard, uint8_t byte, size_t space, uint8_t out[2])
{
    if(!guard->resync) {
        if(space >= 1) {
            out[0] = byte;
            return 1;
        }
        guard->resync = true;
        return 0;
    }
    if(byte != '\n' || space < 2) return 0;
    out[0] = WIFI_SURVEY_RX_POISON;
    out[1] = '\n';
    guard->resync = false;
    return 2;
}

static inline WifiSurveyLineResult wifi_survey_line_feed(WifiSurveyLineBuffer* line, uint8_t byte)
{
    if(byte == '\n') {
        WifiSurveyLineResult result = line->dropping ? WifiSurveyLineDropped : WifiSurveyLinePending;
        if(!line->dropping && line->length) {
            line->text[line->length] = '\0';
            result = WifiSurveyLineComplete;
        }
        line->length = 0;
        line->dropping = false;
        return result;
    }
    if(line->dropping) return WifiSurveyLinePending;
    if(byte < 0x20 || byte > 0x7e || line->length >= sizeof(line->text) - 1) {
        wifi_survey_line_discard(line);
        return WifiSurveyLinePending;
    }
    line->text[line->length++] = (char)byte;
    return WifiSurveyLinePending;
}

static inline bool wifi_survey_is_valid_bssid(const char* bssid)
{
    if(!bssid || strlen(bssid) != 17) return false;
    for(size_t i = 0; i < 17; i++) {
        if(i % 3 == 2) {
            if(bssid[i] != ':') return false;
        } else {
            char c = bssid[i];
            if(!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                 (c >= 'A' && c <= 'F'))) {
                return false;
            }
        }
    }
    return true;
}

static inline bool wifi_survey_parse_int_field(const char* text, int min, int max, int* value)
{
    if(!text || !text[0] || !value) return false;
    bool negative = text[0] == '-';
    size_t i = negative ? 1 : 0;
    if(!text[i] || (negative && min >= 0) || (!negative && max < 0)) return false;
    uint32_t limit = negative ? (uint32_t)(-min) : (uint32_t)max;
    uint32_t parsed = 0;
    for(; text[i]; i++) {
        if(text[i] < '0' || text[i] > '9') return false;
        uint32_t digit = (uint32_t)(text[i] - '0');
        if(digit > limit || parsed > (limit - digit) / 10) return false;
        parsed = parsed * 10 + digit;
    }
    int result = negative ? -(int)parsed : (int)parsed;
    if(result < min || result > max) return false;
    *value = result;
    return true;
}

static inline bool wifi_survey_is_printable_text(const char* text, size_t max_len)
{
    if(!text) return false;
    size_t len = 0;
    while(text[len]) {
        unsigned char c = (unsigned char)text[len];
        if(c < 0x20 || c > 0x7e || len == max_len) return false;
        len++;
    }
    return true;
}

static inline bool wifi_survey_is_safe_text(const char* text, size_t max_len)
{
    if(!text) return false;
    size_t len = 0;
    while(text[len]) {
        unsigned char c = (unsigned char)text[len];
        if(c < 0x20 || c == 0x7f || len == max_len) return false;
        len++;
    }
    return true;
}

#endif
