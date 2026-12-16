#ifndef WIFI_SURVEY_PROTOCOL_H
#define WIFI_SURVEY_PROTOCOL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef enum {
    WIFI_SURVEY_CMD_INVALID,
    WIFI_SURVEY_CMD_PING,
    WIFI_SURVEY_CMD_SCAN,
    WIFI_SURVEY_CMD_STOP,
    WIFI_SURVEY_CMD_TRACK,
    WIFI_SURVEY_CMD_INSPECT,
    WIFI_SURVEY_CMD_GUARD
} wifi_survey_command_type_t;

typedef struct {
    wifi_survey_command_type_t type;
    uint8_t bssid[6];
    int channel;
} wifi_survey_command_t;

static inline int wifi_survey_hex_value(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static inline bool wifi_survey_parse_mac(const char *text, uint8_t mac[6])
{
    if (strlen(text) != 17) return false;
    for (size_t i = 0; i < 6; i++) {
        size_t pos = i * 3;
        int hi = wifi_survey_hex_value(text[pos]);
        int lo = wifi_survey_hex_value(text[pos + 1]);
        if (hi < 0 || lo < 0 || (i < 5 && text[pos + 2] != ':')) return false;
        mac[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static inline bool wifi_survey_parse_command(const char *line, wifi_survey_command_t *command)
{
    if (!line || !command) return false;
    command->type = WIFI_SURVEY_CMD_INVALID;
    command->channel = 0;
    if (strcmp(line, "PING") == 0) {
        command->type = WIFI_SURVEY_CMD_PING;
        return true;
    }
    if (strcmp(line, "SCAN") == 0) {
        command->type = WIFI_SURVEY_CMD_SCAN;
        return true;
    }
    if (strcmp(line, "STOP") == 0) {
        command->type = WIFI_SURVEY_CMD_STOP;
        return true;
    }

    static const struct {
        const char *name;
        wifi_survey_command_type_t type;
    } commands[] = {
        { "TRACK", WIFI_SURVEY_CMD_TRACK },
        { "INSPECT", WIFI_SURVEY_CMD_INSPECT },
        { "GUARD", WIFI_SURVEY_CMD_GUARD },
    };

    for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++) {
        size_t name_len = strlen(commands[i].name);
        if (strncmp(line, commands[i].name, name_len) != 0 || line[name_len] != ' ') continue;

        const char *mac_text = line + name_len + 1;
        if (strlen(mac_text) < 19 || mac_text[17] != ' ') return false;
        char mac[18];
        memcpy(mac, mac_text, 17);
        mac[17] = '\0';
        if (!wifi_survey_parse_mac(mac, command->bssid)) return false;

        const char *channel_text = mac_text + 18;
        size_t channel_len = strlen(channel_text);
        if (channel_len == 0 || channel_len > 2 ||
            (channel_len > 1 && channel_text[0] == '0')) return false;

        int channel = 0;
        for (size_t j = 0; j < channel_len; j++) {
            if (channel_text[j] < '0' || channel_text[j] > '9') return false;
            channel = channel * 10 + channel_text[j] - '0';
        }
        if (channel < 1 || channel > 14) return false;

        command->type = commands[i].type;
        command->channel = channel;
        return true;
    }
    return false;
}

/* Keep #AP compatible with the Flipper parser: printable ASCII only, pipe/control
 * and non-ASCII bytes become '?', and output is NUL-terminated within capacity. */
static inline void wifi_survey_clean_ssid(const uint8_t *input, size_t length,
                                         char *output, size_t capacity)
{
    if (capacity == 0) return;
    size_t written = 0;
    for (size_t i = 0; input && i < length && i < 32 && written + 1 < capacity; i++) {
        uint8_t c = input[i];
        output[written++] = (c >= 0x20 && c < 0x7f && c != '|') ? (char)c : '?';
    }
    output[written] = '\0';
}

static inline bool wifi_survey_next_ie(const uint8_t *data, size_t length, size_t *offset,
                                       uint8_t *id, const uint8_t **value, size_t *value_length)
{
    if (!data || !offset || !id || !value || !value_length || *offset > length) return false;
    size_t remaining = length - *offset;
    if (remaining < 2) return false;
    size_t ie_length = data[*offset + 1];
    if (ie_length > remaining - 2) return false;

    *id = data[*offset];
    *value = data + *offset + 2;
    *value_length = ie_length;
    *offset += ie_length + 2;
    return true;
}

static inline bool wifi_survey_mgmt_frame_valid(const uint8_t *frame, size_t length)
{
    if (!frame || length < 24 || (frame[0] & 0x03) != 0 || (frame[0] & 0x0c) != 0) return false;
    uint8_t subtype = (frame[0] >> 4) & 0x0f;
    if ((subtype == 8 || subtype == 5) && length < 36) return false;
    if ((subtype == 10 || subtype == 12) && length < 26) return false;
    return true;
}

#endif
