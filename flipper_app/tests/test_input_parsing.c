#include <assert.h>
#include <string.h>

#include "../wifi_survey_input.h"

static void test_bssid_validation(void)
{
    assert(wifi_survey_is_valid_bssid("00:11:22:aa:bb:CC"));
    assert(!wifi_survey_is_valid_bssid("00:11:22:aa:bb"));
    assert(!wifi_survey_is_valid_bssid("00:11:22:aa:bb:cg"));
    assert(!wifi_survey_is_valid_bssid("00:11:22:aa:bb:cc\n"));
}

static void test_integer_validation(void)
{
    int value;
    assert(wifi_survey_parse_int_field("14", 1, 14, &value) && value == 14);
    assert(wifi_survey_parse_int_field("-127", -127, 0, &value) && value == -127);
    assert(wifi_survey_parse_int_field("0", -127, 0, &value) && value == 0);
    assert(!wifi_survey_parse_int_field("15", 1, 14, &value));
    assert(!wifi_survey_parse_int_field("-128", -127, 0, &value));
    assert(!wifi_survey_parse_int_field("999999999999999999999", 0, 65535, &value));
    assert(!wifi_survey_parse_int_field("+1", 0, 1, &value));
    assert(!wifi_survey_parse_int_field("1x", 0, 1, &value));
    assert(!wifi_survey_parse_int_field(" 1", 0, 1, &value));
    assert(!wifi_survey_parse_int_field("", 0, 1, &value));
}

static void test_printable_text_bounds(void)
{
    assert(wifi_survey_is_printable_text("WPA/WPA2", 11));
    assert(wifi_survey_is_printable_text("", 0));
    assert(!wifi_survey_is_printable_text("bad\nline", 20));
    assert(!wifi_survey_is_printable_text("too-long", 3));
    const char high_byte[] = {(char)0x80, '\0'};
    assert(!wifi_survey_is_printable_text(high_byte, 1));
    assert(wifi_survey_is_safe_text(high_byte, 1));
    assert(!wifi_survey_is_safe_text("bad\nline", 20));
}

static void test_uart_line_bounds(void)
{
    WifiSurveyLineBuffer line = {0};
    const char ready[] = "#READY|1\n";
    for(size_t i = 0; i < sizeof(ready) - 1; i++) {
        WifiSurveyLineResult result = wifi_survey_line_feed(&line, (uint8_t)ready[i]);
        if(i + 1 == sizeof(ready) - 1) {
            assert(result == WifiSurveyLineComplete);
            assert(strcmp(line.text, "#READY|1") == 0);
        } else {
            assert(result == WifiSurveyLinePending);
        }
    }

    for(size_t i = 0; i < WIFI_SURVEY_UART_LINE_CAPACITY - 1; i++)
        assert(wifi_survey_line_feed(&line, 'A') == WifiSurveyLinePending);
    assert(wifi_survey_line_feed(&line, 'B') == WifiSurveyLinePending);
    assert(line.dropping);
    assert(wifi_survey_line_feed(&line, '\n') == WifiSurveyLineDropped);
    for(size_t i = 0; i < sizeof(ready) - 1; i++)
        wifi_survey_line_feed(&line, (uint8_t)ready[i]);
    assert(strcmp(line.text, "#READY|1") == 0);

    wifi_survey_line_discard(&line);
    assert(wifi_survey_line_feed(&line, '\n') == WifiSurveyLineDropped);
    for(size_t i = 0; i < sizeof(ready) - 1; i++)
        wifi_survey_line_feed(&line, (uint8_t)ready[i]);
    assert(strcmp(line.text, "#READY|1") == 0);
}

typedef struct {
    uint8_t bytes[16];
    size_t length;
} FakeStream;

static void rx_push(FakeStream* stream, WifiSurveyRxGuard* guard, const char* text)
{
    for(; *text; text++) {
        uint8_t out[2];
        size_t space = sizeof(stream->bytes) - stream->length;
        size_t len = wifi_survey_rx_guard(guard, (uint8_t)*text, space, out);
        for(size_t i = 0; i < len; i++)
            stream->bytes[stream->length++] = out[i];
    }
}

static int rx_drain(FakeStream* stream, WifiSurveyLineBuffer* line, char lines[][32], int count)
{
    for(size_t i = 0; i < stream->length; i++) {
        if(wifi_survey_line_feed(line, stream->bytes[i]) == WifiSurveyLineComplete)
            strcpy(lines[count++], line->text);
    }
    stream->length = 0;
    return count;
}

static void test_rx_overflow_drops_one_line(void)
{
    FakeStream stream = {0};
    WifiSurveyRxGuard guard = {0};
    WifiSurveyLineBuffer line = {0};
    char lines[4][32];
    int count = 0;

    rx_push(&stream, &guard, "#L1|x\n#L2|yyyyyyyyyyyyyyy");
    assert(guard.resync);
    count = rx_drain(&stream, &line, lines, count);
    rx_push(&stream, &guard, "yyy\n#SCANEND|3\n");
    assert(!guard.resync);
    count = rx_drain(&stream, &line, lines, count);

    assert(count == 2);
    assert(strcmp(lines[0], "#L1|x") == 0);
    assert(strcmp(lines[1], "#SCANEND|3") == 0);
}

static void test_rx_resync_waits_for_room(void)
{
    WifiSurveyRxGuard guard = {.resync = true};
    uint8_t out[2];
    assert(wifi_survey_rx_guard(&guard, 'a', 8, out) == 0);
    assert(wifi_survey_rx_guard(&guard, '\n', 1, out) == 0);
    assert(guard.resync);
    assert(wifi_survey_rx_guard(&guard, '\n', 2, out) == 2);
    assert(out[0] == WIFI_SURVEY_RX_POISON && out[1] == '\n');
    assert(wifi_survey_rx_guard(&guard, '#', 1, out) == 1 && out[0] == '#');
}

int main(void)
{
    test_bssid_validation();
    test_integer_validation();
    test_printable_text_bounds();
    test_uart_line_bounds();
    test_rx_overflow_drops_one_line();
    test_rx_resync_waits_for_room();
    return 0;
}
