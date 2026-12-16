/*
 * Wi-Fi Survey - ESP32-S2 side (Flipper Zero Wi-Fi Devboard)
 *
 * Passive only: this firmware scans, listens to beacons and reports
 * what it hears. It never transmits deauth, beacon or attack frames.
 *
 * Talks to the Flipper over UART0 (GPIO43 TX / GPIO44 RX, 115200 8N1).
 *
 * Commands from the Flipper (one per line):
 *   PING
 *   SCAN
 *   TRACK <bssid> <channel>      live signal meter for one access point
 *   INSPECT <bssid> <channel>    read the AP's beacon and decode its security
 *   GUARD <bssid> <channel>      count deauth/disassoc frames that name this AP
 *   STOP
 *
 * Replies (one per line, every line starts with '#', fields split by '|'):
 *   #READY|1
 *   #AP|bssid|ch|rssi|auth|pairwise|group|wps|phy|ssid
 *   #SCANEND|count
 *   #RSSI|bssid|avg|min|max|samples          (4 times a second while tracking)
 *   #IE|bssid|ok|rsn|wpa1|mfpc|mfpr|akms|pairwise|group|wps|wps_locked|beacons
 *   #IE|bssid|nf                             (no beacon heard)
 *   #GUARD|bssid|deauth|disassoc|bcast|unprot|beacons|rssi|reason   (once a second)
 *       counts are for the last second; unprot = frames without the Protected
 *       bit, rssi/reason = last such frame (0 if none)
 *   #ERR|text
 */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_log.h"
#include "nvs_flash.h"
#include "driver/uart.h"

#define LINK_UART      UART_NUM_0
#define LINK_TX_PIN    43
#define LINK_RX_PIN    44
#define LINK_BAUD      115200
#define MAX_APS        48
#define TRACK_PERIOD_MS 250
#define INSPECT_TIMEOUT_MS 3000

/* ---------- output ---------- */

static SemaphoreHandle_t tx_lock;

static void out(const char *fmt, ...)
{
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if (n >= (int)sizeof(buf)) {
        n = sizeof(buf) - 1;
        buf[n - 1] = '\n';
    }
    xSemaphoreTake(tx_lock, portMAX_DELAY);
    uart_write_bytes(LINK_UART, buf, n);
    xSemaphoreGive(tx_lock);
}

static void mac_to_str(const uint8_t *m, char *s)
{
    sprintf(s, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
}

static bool str_to_mac(const char *s, uint8_t *m)
{
    unsigned v[6];
    if (sscanf(s, "%x:%x:%x:%x:%x:%x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6) return false;
    for (int i = 0; i < 6; i++) m[i] = (uint8_t)v[i];
    return true;
}

/* SSIDs are raw bytes: keep printable ASCII, swap the rest for '?' */
static void clean_ssid(const uint8_t *in, char *outbuf, size_t cap)
{
    size_t j = 0;
    for (size_t i = 0; in[i] && i < 32 && j + 1 < cap; i++) {
        char c = (char)in[i];
        outbuf[j++] = (c >= 0x20 && c < 0x7f && c != '|') ? c : '?';
    }
    outbuf[j] = 0;
}

static const char *auth_name(wifi_auth_mode_t a)
{
    switch (a) {
    case WIFI_AUTH_OPEN: return "OPEN";
    case WIFI_AUTH_WEP: return "WEP";
    case WIFI_AUTH_WPA_PSK: return "WPA";
    case WIFI_AUTH_WPA2_PSK: return "WPA2";
    case WIFI_AUTH_WPA_WPA2_PSK: return "WPA/WPA2";
    case WIFI_AUTH_WPA2_ENTERPRISE: return "WPA2-ENT";
    case WIFI_AUTH_WPA3_PSK: return "WPA3";
    case WIFI_AUTH_WPA2_WPA3_PSK: return "WPA2/WPA3";
    case WIFI_AUTH_WAPI_PSK: return "WAPI";
    case WIFI_AUTH_OWE: return "OWE";
    case WIFI_AUTH_WPA3_ENT_192: return "WPA3-ENT192";
    default: return "OTHER";
    }
}

static const char *cipher_name(wifi_cipher_type_t c)
{
    switch (c) {
    case WIFI_CIPHER_TYPE_NONE: return "NONE";
    case WIFI_CIPHER_TYPE_WEP40: return "WEP40";
    case WIFI_CIPHER_TYPE_WEP104: return "WEP104";
    case WIFI_CIPHER_TYPE_TKIP: return "TKIP";
    case WIFI_CIPHER_TYPE_CCMP: return "CCMP";
    case WIFI_CIPHER_TYPE_TKIP_CCMP: return "TKIP+CCMP";
    case WIFI_CIPHER_TYPE_GCMP: return "GCMP";
    case WIFI_CIPHER_TYPE_GCMP256: return "GCMP256";
    default: return "OTHER";
    }
}

/* ---------- promiscuous listener (track + inspect) ---------- */

typedef enum { MODE_IDLE, MODE_TRACK, MODE_INSPECT, MODE_GUARD } listen_mode_t;

static volatile listen_mode_t mode = MODE_IDLE;
static uint8_t target[6];
static portMUX_TYPE stats_mux = portMUX_INITIALIZER_UNLOCKED;
static int32_t rssi_sum;
static int rssi_n, rssi_min, rssi_max;

typedef struct {
    int deauth, disassoc, bcast, unprot, beacons, rssi, reason;
} guard_t;
static guard_t guard;

typedef struct {
    volatile bool done;
    bool rsn, wpa1, mfpc, mfpr, wps, wps_locked;
    char akms[64], pairwise[40], group[16];
    int beacons;
} inspect_t;
static inspect_t insp;

static void list_add(char *list, size_t cap, const char *item)
{
    if (strstr(list, item)) return;
    size_t len = strlen(list);
    if (len + strlen(item) + 2 >= cap) return;
    if (len) strcat(list, ",");
    strcat(list, item);
}

static const char *rsn_cipher(uint8_t t)
{
    switch (t) {
    case 1: return "WEP40";
    case 2: return "TKIP";
    case 4: return "CCMP";
    case 5: return "WEP104";
    case 6: return "BIP";
    case 8: return "GCMP";
    case 9: return "GCMP256";
    case 10: return "CCMP256";
    default: return "?";
    }
}

static const char *rsn_akm(uint8_t t)
{
    switch (t) {
    case 1: return "8021X";
    case 2: return "PSK";
    case 3: return "FT-8021X";
    case 4: return "FT-PSK";
    case 5: return "8021X-256";
    case 6: return "PSK-256";
    case 8: return "SAE";
    case 9: return "FT-SAE";
    case 11: return "SUITEB";
    case 12: return "SUITEB192";
    case 18: return "OWE";
    case 24: return "SAE-EXT";
    case 25: return "FT-SAE-EXT";
    default: return "?";
    }
}

static void parse_rsn(const uint8_t *p, int len)
{
    insp.rsn = true;
    int i = 2; /* skip version */
    if (i + 4 > len) return;
    list_add(insp.group, sizeof(insp.group), rsn_cipher(p[i + 3]));
    i += 4;
    if (i + 2 > len) return;
    int n = p[i] | (p[i + 1] << 8);
    i += 2;
    for (int k = 0; k < n && i + 4 <= len; k++, i += 4)
        list_add(insp.pairwise, sizeof(insp.pairwise), rsn_cipher(p[i + 3]));
    if (i + 2 > len) return;
    n = p[i] | (p[i + 1] << 8);
    i += 2;
    for (int k = 0; k < n && i + 4 <= len; k++, i += 4)
        list_add(insp.akms, sizeof(insp.akms), rsn_akm(p[i + 3]));
    if (i + 2 > len) return;
    uint16_t caps = p[i] | (p[i + 1] << 8);
    insp.mfpr = (caps >> 6) & 1;
    insp.mfpc = (caps >> 7) & 1;
}

static void parse_wps(const uint8_t *p, int len)
{
    /* p points past the 4 byte OUI+type. TLV: type(2) len(2) value */
    insp.wps = true;
    int i = 0;
    while (i + 4 <= len) {
        int t = (p[i] << 8) | p[i + 1];
        int l = (p[i + 2] << 8) | p[i + 3];
        i += 4;
        if (i + l > len) break;
        if (t == 0x1057 && l >= 1 && p[i]) insp.wps_locked = true; /* AP Setup Locked */
        i += l;
    }
}

static void parse_ies(const uint8_t *p, int len)
{
    int i = 0;
    while (i + 2 <= len) {
        int id = p[i], l = p[i + 1];
        const uint8_t *v = p + i + 2;
        if (i + 2 + l > len) break;
        if (id == 48) {
            parse_rsn(v, l);
        } else if (id == 221 && l >= 4 && v[0] == 0x00 && v[1] == 0x50 && v[2] == 0xF2) {
            if (v[3] == 1) insp.wpa1 = true;
            else if (v[3] == 4) parse_wps(v + 4, l - 4);
        }
        i += 2 + l;
    }
}

static void promisc_cb(void *buf, wifi_promiscuous_pkt_type_t type)
{
    if (type != WIFI_PKT_MGMT || mode == MODE_IDLE) return;
    const wifi_promiscuous_pkt_t *pkt = (const wifi_promiscuous_pkt_t *)buf;
    const uint8_t *f = pkt->payload;
    int len = pkt->rx_ctrl.sig_len - 4; /* drop FCS */
    if (len < 24) return;
    uint8_t subtype = (f[0] >> 4) & 0x0F;

    if (mode == MODE_GUARD) {
        /* addr1 = receiver, addr2 = sender, addr3 = BSSID */
        bool ours = !memcmp(f + 4, target, 6) || !memcmp(f + 10, target, 6) || !memcmp(f + 16, target, 6);
        if (!ours) return;
        portENTER_CRITICAL(&stats_mux);
        if (subtype == 8) {
            guard.beacons++;
        } else if (subtype == 12 || subtype == 10) {
            if (subtype == 12) guard.deauth++;
            else guard.disassoc++;
            static const uint8_t bc[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
            if (!memcmp(f + 4, bc, 6)) guard.bcast++;
            if (!(f[1] & 0x40)) guard.unprot++;
            guard.rssi = pkt->rx_ctrl.rssi;
            guard.reason = len >= 26 ? (f[24] | (f[25] << 8)) : 0;
        }
        portEXIT_CRITICAL(&stats_mux);
        return;
    }

    if (len < 36) return;
    if (subtype != 8 && subtype != 5) return; /* beacon / probe response */
    if (memcmp(f + 16, target, 6) != 0) return; /* addr3 = BSSID */

    int rssi = pkt->rx_ctrl.rssi;
    if (mode == MODE_TRACK) {
        portENTER_CRITICAL(&stats_mux);
        rssi_sum += rssi;
        if (rssi_n == 0 || rssi < rssi_min) rssi_min = rssi;
        if (rssi_n == 0 || rssi > rssi_max) rssi_max = rssi;
        rssi_n++;
        portEXIT_CRITICAL(&stats_mux);
    } else if (mode == MODE_INSPECT) {
        insp.beacons++;
        if (!insp.done && subtype == 8) {
            parse_ies(f + 36, len - 36);
            insp.done = true;
        }
    }
}

static void listen_stop(void)
{
    mode = MODE_IDLE;
    esp_wifi_set_promiscuous(false);
}

static bool listen_start(listen_mode_t m, const uint8_t *bssid, int ch)
{
    listen_stop();
    if (ch < 1 || ch > 14) return false;
    memcpy(target, bssid, 6);
    portENTER_CRITICAL(&stats_mux);
    rssi_sum = 0;
    rssi_n = 0;
    memset(&guard, 0, sizeof(guard));
    portEXIT_CRITICAL(&stats_mux);
    memset(&insp, 0, sizeof(insp));

    wifi_promiscuous_filter_t filt = { .filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT };
    esp_wifi_set_promiscuous_filter(&filt);
    esp_wifi_set_promiscuous_rx_cb(promisc_cb);
    esp_wifi_set_promiscuous(true);
    if (esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE) != ESP_OK) {
        listen_stop();
        return false;
    }
    mode = m;
    return true;
}

static void track_task(void *arg)
{
    char mac[18];
    int tick = 0;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(TRACK_PERIOD_MS));
        if (mode == MODE_GUARD) {
            if (++tick < 1000 / TRACK_PERIOD_MS) continue;
            tick = 0;
            portENTER_CRITICAL(&stats_mux);
            guard_t g = guard;
            memset(&guard, 0, sizeof(guard));
            portEXIT_CRITICAL(&stats_mux);
            mac_to_str(target, mac);
            out("#GUARD|%s|%d|%d|%d|%d|%d|%d|%d\n", mac, g.deauth, g.disassoc, g.bcast, g.unprot,
                g.beacons, g.rssi, g.reason);
            continue;
        }
        tick = 0;
        if (mode != MODE_TRACK) continue;
        portENTER_CRITICAL(&stats_mux);
        int n = rssi_n, mn = rssi_min, mx = rssi_max;
        int32_t sum = rssi_sum;
        rssi_n = 0;
        rssi_sum = 0;
        portEXIT_CRITICAL(&stats_mux);
        mac_to_str(target, mac);
        if (n) out("#RSSI|%s|%d|%d|%d|%d\n", mac, (int)(sum / n), mn, mx, n);
        else out("#RSSI|%s|0|0|0|0\n", mac);
    }
}

/* ---------- commands ---------- */

static void cmd_scan(void)
{
    listen_stop();
    wifi_scan_config_t cfg = {
        .show_hidden = true,
        .scan_type = WIFI_SCAN_TYPE_ACTIVE,
        .scan_time.active = { .min = 80, .max = 200 },
    };
    esp_err_t err = esp_wifi_scan_start(&cfg, true);
    if (err != ESP_OK) {
        out("#ERR|scan %s\n", esp_err_to_name(err));
        out("#SCANEND|0\n");
        return;
    }
    uint16_t n = MAX_APS;
    wifi_ap_record_t *recs = calloc(MAX_APS, sizeof(wifi_ap_record_t));
    if (!recs) {
        out("#ERR|no memory\n");
        out("#SCANEND|0\n");
        return;
    }
    esp_wifi_scan_get_ap_records(&n, recs);
    esp_wifi_clear_ap_list();
    char mac[18], ssid[33], phy[8];
    for (int i = 0; i < n; i++) {
        wifi_ap_record_t *r = &recs[i];
        mac_to_str(r->bssid, mac);
        clean_ssid(r->ssid, ssid, sizeof(ssid));
        int p = 0;
        if (r->phy_11b) phy[p++] = 'b';
        if (r->phy_11g) phy[p++] = 'g';
        if (r->phy_11n) phy[p++] = 'n';
        if (r->phy_11ax) phy[p++] = 'x';
        phy[p] = 0;
        out("#AP|%s|%d|%d|%s|%s|%s|%d|%s|%s\n", mac, r->primary, r->rssi, auth_name(r->authmode),
            cipher_name(r->pairwise_cipher), cipher_name(r->group_cipher), r->wps, phy, ssid);
    }
    free(recs);
    out("#SCANEND|%d\n", n);
}

static void cmd_inspect(const uint8_t *bssid, int ch)
{
    char mac[18];
    mac_to_str(bssid, mac);
    if (!listen_start(MODE_INSPECT, bssid, ch)) {
        out("#ERR|bad channel\n");
        return;
    }
    /* grab the first beacon, then keep counting for a moment to see the beacon rate */
    int waited = 0;
    while (!insp.done && waited < INSPECT_TIMEOUT_MS) {
        vTaskDelay(pdMS_TO_TICKS(50));
        waited += 50;
    }
    if (insp.done) vTaskDelay(pdMS_TO_TICKS(500));
    listen_stop();
    if (!insp.done) {
        out("#IE|%s|nf\n", mac);
        return;
    }
    out("#IE|%s|ok|%d|%d|%d|%d|%s|%s|%s|%d|%d|%d\n", mac, insp.rsn, insp.wpa1, insp.mfpc, insp.mfpr,
        insp.akms[0] ? insp.akms : "-", insp.pairwise[0] ? insp.pairwise : "-",
        insp.group[0] ? insp.group : "-", insp.wps, insp.wps_locked, insp.beacons);
}

static void handle_line(char *line)
{
    char arg1[24] = { 0 };
    int ch = 0;
    uint8_t bssid[6];

    if (strcmp(line, "PING") == 0) {
        out("#READY|1\n");
    } else if (strcmp(line, "SCAN") == 0) {
        cmd_scan();
    } else if (strcmp(line, "STOP") == 0) {
        listen_stop();
    } else if (sscanf(line, "TRACK %23s %d", arg1, &ch) == 2 && str_to_mac(arg1, bssid)) {
        if (!listen_start(MODE_TRACK, bssid, ch)) out("#ERR|bad channel\n");
    } else if (sscanf(line, "INSPECT %23s %d", arg1, &ch) == 2 && str_to_mac(arg1, bssid)) {
        cmd_inspect(bssid, ch);
    } else if (sscanf(line, "GUARD %23s %d", arg1, &ch) == 2 && str_to_mac(arg1, bssid)) {
        if (!listen_start(MODE_GUARD, bssid, ch)) out("#ERR|bad channel\n");
    } else if (line[0]) {
        out("#ERR|unknown command\n");
    }
}

void app_main(void)
{
    esp_log_level_set("*", ESP_LOG_NONE);
    tx_lock = xSemaphoreCreateMutex();

    uart_config_t uc = {
        .baud_rate = LINK_BAUD,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_DEFAULT,
    };
    uart_driver_install(LINK_UART, 1024, 2048, 0, NULL, 0);
    uart_param_config(LINK_UART, &uc);
    uart_set_pin(LINK_UART, LINK_TX_PIN, LINK_RX_PIN, UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE);

    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        nvs_flash_erase();
        nvs_flash_init();
    }
    esp_netif_init();
    esp_event_loop_create_default();
    esp_netif_create_default_wifi_sta();
    wifi_init_config_t wc = WIFI_INIT_CONFIG_DEFAULT();
    esp_wifi_init(&wc);
    esp_wifi_set_storage(WIFI_STORAGE_RAM);
    esp_wifi_set_mode(WIFI_MODE_STA);
    esp_wifi_start();

    xTaskCreate(track_task, "track", 3072, NULL, 5, NULL);
    out("#READY|1\n");

    char line[64];
    int len = 0;
    uint8_t c;
    for (;;) {
        if (uart_read_bytes(LINK_UART, &c, 1, pdMS_TO_TICKS(100)) != 1) continue;
        if (c == '\r') continue;
        if (c == '\n') {
            line[len] = 0;
            handle_line(line);
            len = 0;
        } else if (len < (int)sizeof(line) - 1) {
            line[len++] = (char)c;
        }
    }
}
