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

int main(void)
{
    test_bssid_validation();
    test_integer_validation();
    test_printable_text_bounds();
    test_uart_line_bounds();
    return 0;
}
