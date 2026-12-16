#include <assert.h>
#include <string.h>

#include "../csv_encoding.h"

static void test_encoding_round_trip(void)
{
    const char input[] = "Room, \"A\"\n=1+1";
    char encoded[WIFI_CSV_ENCODED_CAP(sizeof(input))];
    char decoded[sizeof(input)];
    assert(wifi_csv_encode_text(input, encoded, sizeof(encoded)));
    assert(strchr(encoded, ',') == NULL);
    assert(strchr(encoded, '"') == NULL);
    assert(strchr(encoded, '\n') == NULL);
    assert(strstr(encoded, "%3D1%2B1") != NULL);
    assert(wifi_csv_decode_text(encoded, decoded, sizeof(decoded)));
    assert(strcmp(decoded, input) == 0);
}

static void test_leading_hyphen_and_unicode(void)
{
    const char input[] = "-caf\xc3\xa9";
    char encoded[WIFI_CSV_ENCODED_CAP(sizeof(input))];
    char decoded[sizeof(input)];
    assert(wifi_csv_encode_text(input, encoded, sizeof(encoded)));
    assert(strncmp(encoded, "%2D", 3) == 0);
    assert(wifi_csv_decode_text(encoded, decoded, sizeof(decoded)));
    assert(strcmp(decoded, input) == 0);
}

static void test_capacity_and_malformed_input(void)
{
    char output[4];
    assert(!wifi_csv_encode_text("comma,", output, sizeof(output)));
    assert(output[0] == '\0');
    assert(!wifi_csv_decode_text("%2", output, sizeof(output)));
    assert(output[0] == '\0');
    assert(!wifi_csv_decode_text("%00", output, sizeof(output)));
    assert(!wifi_csv_decode_text("%FF", output, sizeof(output)));
}

int main(void)
{
    test_encoding_round_trip();
    test_leading_hyphen_and_unicode();
    test_capacity_and_malformed_input();
    return 0;
}
