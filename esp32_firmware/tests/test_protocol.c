#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "protocol.h"

static void test_commands(void)
{
    wifi_survey_command_t command;
    assert(wifi_survey_parse_command("PING", &command));
    assert(command.type == WIFI_SURVEY_CMD_PING);
    assert(wifi_survey_parse_command("SCAN", &command));
    assert(command.type == WIFI_SURVEY_CMD_SCAN);
    assert(wifi_survey_parse_command("STOP", &command));
    assert(command.type == WIFI_SURVEY_CMD_STOP);

    assert(wifi_survey_parse_command("TRACK 01:23:45:67:89:ab 14", &command));
    assert(command.type == WIFI_SURVEY_CMD_TRACK && command.channel == 14);
    assert(command.bssid[0] == 0x01 && command.bssid[5] == 0xab);
    assert(wifi_survey_parse_command("INSPECT FF:FF:FF:FF:FF:FF 1", &command));
    assert(command.type == WIFI_SURVEY_CMD_INSPECT && command.channel == 1);
    assert(wifi_survey_parse_command("GUARD 00:00:00:00:00:00 6", &command));
    assert(command.type == WIFI_SURVEY_CMD_GUARD && command.channel == 6);

    assert(!wifi_survey_parse_command("TRACK 100:23:45:67:89:ab 6", &command));
    assert(!wifi_survey_parse_command("TRACK 01:23:45:67:89:ab:cd 6", &command));
    assert(!wifi_survey_parse_command("TRACK 01:23:45:67:89:ab 0", &command));
    assert(!wifi_survey_parse_command("TRACK 01:23:45:67:89:ab 15", &command));
    assert(!wifi_survey_parse_command("TRACK 01:23:45:67:89:ab +6", &command));
    assert(!wifi_survey_parse_command("TRACK 01:23:45:67:89:ab 6 extra", &command));
    assert(!wifi_survey_parse_command("TRACK\t01:23:45:67:89:ab 6", &command));
    assert(!wifi_survey_parse_command("PING extra", &command));
}

static void test_ssid_encoding(void)
{
    const uint8_t input[] = { 'o', 'k', '|', '\r', '\n', 0x01, 0x7f, 0 };
    char output[33];
    wifi_survey_clean_ssid(input, sizeof(input), output, sizeof(output));
    assert(strcmp(output, "ok??????") == 0);

    char short_output[4];
    wifi_survey_clean_ssid((const uint8_t *)"abcdef", 6, short_output, sizeof(short_output));
    assert(strcmp(short_output, "abc") == 0);
    wifi_survey_clean_ssid((const uint8_t *)"abc", 3, short_output, 0);
}

static void test_information_elements(void)
{
    const uint8_t ies[] = { 0, 3, 'a', 'b', 'c', 48, 0 };
    size_t offset = 0, value_length = 0;
    uint8_t id;
    const uint8_t *value;

    assert(wifi_survey_next_ie(ies, sizeof(ies), &offset, &id, &value, &value_length));
    assert(id == 0 && value_length == 3 && memcmp(value, "abc", 3) == 0);
    assert(wifi_survey_next_ie(ies, sizeof(ies), &offset, &id, &value, &value_length));
    assert(id == 48 && value_length == 0);
    assert(!wifi_survey_next_ie(ies, sizeof(ies), &offset, &id, &value, &value_length));

    const uint8_t truncated[] = { 48, 4, 1, 2 };
    offset = 0;
    assert(!wifi_survey_next_ie(truncated, sizeof(truncated), &offset, &id, &value, &value_length));
    assert(offset == 0);
    offset = sizeof(ies) + 1;
    assert(!wifi_survey_next_ie(ies, sizeof(ies), &offset, &id, &value, &value_length));
}

static void test_management_frame_bounds(void)
{
    uint8_t frame[36] = { 0 };
    frame[0] = 0x80; /* beacon */
    assert(!wifi_survey_mgmt_frame_valid(frame, 35));
    assert(wifi_survey_mgmt_frame_valid(frame, sizeof(frame)));

    frame[0] = 0x50; /* probe response */
    assert(wifi_survey_mgmt_frame_valid(frame, sizeof(frame)));
    frame[0] = 0xc0; /* deauthentication */
    assert(!wifi_survey_mgmt_frame_valid(frame, 25));
    assert(wifi_survey_mgmt_frame_valid(frame, 26));
    frame[0] = 0x04; /* control frame, not management */
    assert(!wifi_survey_mgmt_frame_valid(frame, sizeof(frame)));
    frame[0] = 0x81; /* unsupported protocol version */
    assert(!wifi_survey_mgmt_frame_valid(frame, sizeof(frame)));
}

int main(void)
{
    test_commands();
    test_ssid_encoding();
    test_information_elements();
    test_management_frame_bounds();
    puts("protocol host tests passed");
    return 0;
}
