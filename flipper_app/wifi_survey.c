/*
 * Wi-Fi Survey for Flipper Zero + official Wi-Fi Devboard (ESP32-S2)
 *
 *  1. Scan networks and mark which ones are yours
 *  2. Signal meter: walk around, press OK to save a reading for each spot
 *  3. Placement report: which spots are good, weak or dead
 *  4. Security check: reads your router's beacon and grades its settings
 *
 * Wi-Fi scans are active; monitoring and beacon analysis are passive. The app
 * does not transmit attack frames. Reports are saved to SD:
 *   /ext/apps_data/wifi_survey/report.txt and spots.csv
 */
#include <furi.h>
#include <furi_hal.h>
#include <gui/gui.h>
#include <gui/view.h>
#include <gui/view_dispatcher.h>
#include <gui/modules/submenu.h>
#include <gui/elements.h>
#include <gui/modules/text_input.h>
#include <expansion/expansion.h>
#include <notification/notification_messages.h>
#include <storage/storage.h>
#include <stdlib.h>
#include <string.h>

#include "csv_encoding.h"
#include "wifi_survey_input.h"

#define TAG "WifiSurvey"

#define MAX_APS 48
#define MAX_SPOTS 24
#define HIST_LEN 100
#define LINE_MAX WIFI_SURVEY_UART_LINE_CAPACITY

#define MINE_PATH APP_DATA_PATH("mine.txt")
#define REPORT_PATH APP_DATA_PATH("report.txt")
#define SPOTS_PATH APP_DATA_PATH("spots.csv")
#define SPOTS_BEFORE_PATH APP_DATA_PATH("spots_before.csv")
#define DEAUTH_PATH APP_DATA_PATH("deauth_log_v2.csv")
#define TWIN_LOG_PATH APP_DATA_PATH("twin_log_v2.csv")
#define TWIN_TRUST_PATH APP_DATA_PATH("twin_trust.txt")
#define SCAN_PATH APP_DATA_PATH("scan.csv")
#define CSV_FORMAT_MARKER "#wifi-survey-csv=percent-v1"
#define MAX_WATCH 16
#define MAX_TWINS 16

/* A few deauths are normal (a phone leaving, the router kicking an idle
 * client). A flood is not: alert on 10+ in one second or 30+ in ten. */
#define ATTACK_PER_SEC 10
#define ATTACK_PER_10S 30

typedef enum {
    ViewMain,
    ViewList,
    ViewPick,
    ViewMeter,
    ViewText,
    ViewGuard,
    ViewName,
    ViewTwin,
    ViewChart,
} ViewId;

typedef enum {
    EvScanDone = 1,
    EvInspectDone,
    EvReady,
    EvTwinScan,
} CustomEvent;

typedef enum {
    WorkerEvtStop = (1 << 0),
    WorkerEvtRx = (1 << 1),
    WorkerEvtRxOverflow = (1 << 2),
} WorkerEvt;

typedef enum {
    MenuScan,
    MenuMeter,
    MenuPlacement,
    MenuSecurity,
    MenuGuard,
    MenuNewRun,
    MenuTwin,
    MenuChart,
} MenuItem;

typedef struct {
    char bssid[18];
    char ssid[33];
    uint8_t ch;
    int8_t rssi;
    char auth[12];
    char pairwise[12];
    char group[12];
    char phy[6];
    bool wps;
    bool mine;
    /* from INSPECT */
    bool inspected;
    bool ie_found;
    bool rsn, wpa1, mfpc, mfpr, ie_wps, wps_locked;
    char akms[48];
    char ie_pairwise[32];
    char ie_group[12];
} ApInfo;

typedef struct {
    char ssid[33];
    char auth[12];
    char bssid[18];
    uint8_t ch, prev_ch; /* channel now and before its last change */
} Watched;

typedef enum {
    TwinNone,
    TwinSameName, /* same name, same security: often a mesh node or a neighbour */
    TwinOtherSec, /* same name, different security */
    TwinCloned, /* your router's own address heard on two channels */
    TwinOpen, /* open copy of a protected network: the classic evil twin */
} TwinKind;

typedef struct {
    uint16_t scans;
    uint8_t watching;
    uint8_t seen; /* distinct suspects since start */
    TwinKind kind;
    char ssid[33];
    char bssid[18];
    char auth[12];
    uint8_t ch;
    int8_t rssi;
    char msg[26];
} TwinModel;

typedef struct {
    uint16_t load[15]; /* index = channel */
    uint8_t count[15];
    uint16_t mine_mask;
    uint8_t mine_ch;
    uint8_t best;
    uint8_t nets;
    bool scanning;
} ChartModel;

typedef struct {
    char name[17];
    char ssid[33];
    int8_t avg, min, max;
} Spot;

typedef struct {
    char ssid[33];
    char bssid[18];
    uint8_t ch;
    int8_t hist[HIST_LEN]; /* 0 = no beacon heard */
    uint8_t hist_len;
    int8_t mn, mx;
    uint8_t spots;
    char msg[28];
} MeterModel;

typedef struct {
    char* text;
    int16_t scroll; /* px from the top */
    int16_t total; /* px, measured by the last draw */
} ReportModel;

typedef struct {
    char ssid[33];
    char bssid[18];
    uint8_t ch;
    uint8_t hist[HIST_LEN]; /* frames per second, newest last */
    uint8_t hist_len;
    uint16_t now, peak;
    uint32_t total, seconds, alerts;
    uint8_t beacons;
    int8_t rssi; /* of the last deauth/disassoc frame */
    uint8_t attack_left; /* seconds the alert banner stays up */
} GuardModel;

typedef struct {
    Gui* gui;
    ViewDispatcher* vd;
    Submenu* main_menu;
    Submenu* list;
    Submenu* pick;
    View* report;
    View* meter;
    View* guard;
    bool pick_guard;

    View* twin;
    bool twin_on;
    View* chart;
    bool chart_rescan;
    bool twin_pending; /* a SCAN sent by twin watch is still running */
    Watched watch[MAX_WATCH];
    uint8_t watch_count;
    char twin_trust[MAX_TWINS][18];
    uint8_t trust_count;
    char twin_seen[MAX_TWINS][18];
    uint8_t seen_count;
    NotificationApp* notif;
    Storage* storage;
    Expansion* expansion;
    bool otg_enabled_by_us;

    FuriHalSerialHandle* serial;
    FuriStreamBuffer* rx_stream;
    FuriThread* worker;
    FuriMutex* lock;

    ApInfo aps[MAX_APS];
    uint8_t ap_count;
    ApInfo scan_tmp[MAX_APS];
    uint8_t scan_tmp_count;
    bool scanned;
    bool board_seen;
    bool bg_scan; /* quiet scan at startup; its result does not open the list */
    uint8_t pending_menu; /* menu index + 1 waiting for that scan */
    bool list_scan; /* the user asked for the list: open it when the scan ends */

    uint8_t pick_map[MAX_APS];
    int8_t tracking; /* index into aps or -1 */

    int8_t inspect_queue[MAX_APS];
    uint8_t inspect_len, inspect_pos;
    bool inspecting;

    Spot spots[MAX_SPOTS];
    uint8_t spot_count;
    Spot prev[MAX_SPOTS]; /* the "before" run */
    uint8_t prev_count;
    Spot pending; /* reading waiting for its name */
    char name_buf[17];
    TextInput* name_input;

    FuriString* text_buf;
} App;

/* ===================== helpers ===================== */

static void send_cmd(App* app, const char* cmd) {
    furi_hal_serial_tx(app->serial, (const uint8_t*)cmd, strlen(cmd));
    furi_hal_serial_tx(app->serial, (const uint8_t*)"\n", 1);
}

static void send_ap_cmd(App* app, const char* verb, const ApInfo* ap) {
    char buf[48];
    snprintf(buf, sizeof(buf), "%s %s %d", verb, ap->bssid, ap->ch);
    send_cmd(app, buf);
}

static void copy_str(char* dst, const char* src, size_t cap) {
    strncpy(dst, src, cap - 1);
    dst[cap - 1] = 0;
}

static int split_fields(char* s, char** f, int max) {
    int n = 0;
    f[n++] = s;
    while(*s && n < max) {
        if(*s == '|') {
            *s = 0;
            f[n++] = s + 1;
        }
        s++;
    }
    return n;
}

static const char* quality(int rssi) {
    if(rssi == 0) return "No signal";
    if(rssi >= -50) return "Excellent";
    if(rssi >= -60) return "Good";
    if(rssi >= -67) return "Fair";
    if(rssi >= -75) return "Weak";
    return "Very weak";
}

static const char* ssid_label(const ApInfo* ap) {
    return ap->ssid[0] ? ap->ssid : "<hidden>";
}

static int find_ap(App* app, const char* bssid) {
    for(int i = 0; i < app->ap_count; i++)
        if(strcmp(app->aps[i].bssid, bssid) == 0) return i;
    return -1;
}

/* ===================== "my networks" storage ===================== */

static bool is_saved_mine(App* app, const char* bssid) {
    if(!wifi_survey_is_valid_bssid(bssid)) return false;
    bool found = false;
    File* f = storage_file_alloc(app->storage);
    if(storage_file_open(f, MINE_PATH, FSAM_READ, FSOM_OPEN_EXISTING)) {
        size_t bytes = storage_file_size(f);
        if(bytes > MAX_APS * 18) bytes = MAX_APS * 18;
        char chunk[18];
        char record[18];
        size_t len = 0;
        while(bytes && !found) {
            size_t chunk_len = bytes < sizeof(chunk) ? bytes : sizeof(chunk);
            size_t got = storage_file_read(f, chunk, chunk_len);
            if(!got) break;
            bytes -= got;
            for(size_t i = 0; i < got; i++) {
                char c = chunk[i];
                if(c == '\n') {
                    if(len == 17) {
                        record[17] = '\0';
                        if(wifi_survey_is_valid_bssid(record) && strcmp(record, bssid) == 0) {
                            found = true;
                            break;
                        }
                    }
                    len = 0;
                } else if(len < 17) {
                    record[len++] = c;
                } else {
                    len = 18;
                }
            }
            if(got < chunk_len) break;
        }
    }
    storage_file_close(f);
    storage_file_free(f);
    return found;
}

static void save_mine(App* app) {
    File* f = storage_file_alloc(app->storage);
    if(storage_file_open(f, MINE_PATH, FSAM_WRITE, FSOM_CREATE_ALWAYS)) {
        for(int i = 0; i < app->ap_count; i++) {
            if(!app->aps[i].mine || !wifi_survey_is_valid_bssid(app->aps[i].bssid)) continue;
            storage_file_write(f, app->aps[i].bssid, 17);
            storage_file_write(f, "\n", 1);
        }
    }
    storage_file_close(f);
    storage_file_free(f);
}

static void save_text(App* app, const char* path, const char* text) {
    File* f = storage_file_alloc(app->storage);
    if(storage_file_open(f, path, FSAM_WRITE, FSOM_CREATE_ALWAYS)) {
        storage_file_write(f, text, strlen(text));
    }
    storage_file_close(f);
    storage_file_free(f);
}

static bool csv_file_has_marker(App* app, const char* path) {
    File* f = storage_file_alloc(app->storage);
    bool marked = false;
    if(storage_file_open(f, path, FSAM_READ, FSOM_OPEN_EXISTING)) {
        char marker[sizeof(CSV_FORMAT_MARKER) - 1];
        char newline;
        size_t marker_len = sizeof(marker);
        marked = storage_file_read(f, marker, marker_len) == marker_len &&
                 memcmp(marker, CSV_FORMAT_MARKER, marker_len) == 0 &&
                 storage_file_read(f, &newline, 1) == 1 && newline == '\n';
    }
    storage_file_close(f);
    storage_file_free(f);
    return marked;
}

/* ===================== UART receive ===================== */

static void rx_callback(FuriHalSerialHandle* handle, FuriHalSerialRxEvent event, void* ctx) {
    App* app = ctx;
    if(event & FuriHalSerialRxEventData) {
        uint8_t b = furi_hal_serial_async_rx(handle);
        uint32_t evt = furi_stream_buffer_send(app->rx_stream, &b, 1, 0) == 1 ?
                           WorkerEvtRx :
                           WorkerEvtRxOverflow;
        furi_thread_flags_set(furi_thread_get_id(app->worker), evt);
    }
}

static void discard_rx_stream(App* app) {
    uint8_t discarded[64];
    size_t total = 0;
    while(total < 2048) {
        size_t remaining = 2048 - total;
        size_t capacity = remaining < sizeof(discarded) ? remaining : sizeof(discarded);
        size_t got = furi_stream_buffer_receive(app->rx_stream, discarded, capacity, 0);
        if(!got) break;
        total += got;
    }
}

static void handle_ap_line(App* app, char** f, int n) {
    /* #AP|bssid|ch|rssi|auth|pairwise|group|wps|phy|ssid */
    int channel, rssi, wps;
    if(n != 10 || app->scan_tmp_count >= MAX_APS || !wifi_survey_is_valid_bssid(f[1]) ||
       !wifi_survey_parse_int_field(f[2], 1, 14, &channel) ||
       !wifi_survey_parse_int_field(f[3], -127, 0, &rssi) ||
       !wifi_survey_parse_int_field(f[7], 0, 1, &wps)) {
        return;
    }
    if(!wifi_survey_is_printable_text(f[4], sizeof(((ApInfo*)0)->auth) - 1) ||
       !wifi_survey_is_printable_text(f[5], sizeof(((ApInfo*)0)->pairwise) - 1) ||
       !wifi_survey_is_printable_text(f[6], sizeof(((ApInfo*)0)->group) - 1) ||
       !wifi_survey_is_printable_text(f[8], 4) ||
       !wifi_survey_is_printable_text(f[9], sizeof(((ApInfo*)0)->ssid) - 1)) {
        return;
    }
    for(size_t i = 0; f[8][i]; i++)
        if(f[8][i] != 'b' && f[8][i] != 'g' && f[8][i] != 'n' && f[8][i] != 'x') return;
    ApInfo* ap = &app->scan_tmp[app->scan_tmp_count++];
    memset(ap, 0, sizeof(*ap));
    copy_str(ap->bssid, f[1], sizeof(ap->bssid));
    ap->ch = (uint8_t)channel;
    ap->rssi = (int8_t)rssi;
    copy_str(ap->auth, f[4], sizeof(ap->auth));
    copy_str(ap->pairwise, f[5], sizeof(ap->pairwise));
    copy_str(ap->group, f[6], sizeof(ap->group));
    ap->wps = wps != 0;
    copy_str(ap->phy, f[8], sizeof(ap->phy));
    copy_str(ap->ssid, f[9], sizeof(ap->ssid));
}

/* Marked percent-v1: text cells stay safe for the web pages' comma-split parser. */
static void save_scan_csv(App* app) {
    FuriString* csv =
        furi_string_alloc_set_str(CSV_FORMAT_MARKER "\nbssid,ch,rssi,auth,wps,mine,ssid\n");
    for(int i = 0; i < app->ap_count; i++) {
        const ApInfo* ap = &app->aps[i];
        char bssid[WIFI_CSV_ENCODED_CAP(sizeof(ap->bssid))];
        char auth[WIFI_CSV_ENCODED_CAP(sizeof(ap->auth))];
        char ssid[WIFI_CSV_ENCODED_CAP(sizeof(ap->ssid))];
        if(!wifi_csv_encode_text(ap->bssid, bssid, sizeof(bssid)) ||
           !wifi_csv_encode_text(ap->auth, auth, sizeof(auth)) ||
           !wifi_csv_encode_text(ap->ssid, ssid, sizeof(ssid))) {
            continue;
        }
        furi_string_cat_printf(
            csv, "%s,%d,%d,%s,%d,%d,%s\n", bssid, ap->ch, ap->rssi, auth, ap->wps, ap->mine, ssid);
    }
    save_text(app, SCAN_PATH, furi_string_get_cstr(csv));
    furi_string_free(csv);
}

static void handle_scan_end(App* app) {
    /* merge: keep "mine" marks and inspection results for known BSSIDs */
    for(int i = 0; i < app->scan_tmp_count; i++) {
        ApInfo* nw = &app->scan_tmp[i];
        int old = find_ap(app, nw->bssid);
        if(old >= 0) {
            ApInfo* o = &app->aps[old];
            nw->mine = o->mine;
            if(o->inspected) {
                nw->inspected = true;
                nw->ie_found = o->ie_found;
                nw->rsn = o->rsn;
                nw->wpa1 = o->wpa1;
                nw->mfpc = o->mfpc;
                nw->mfpr = o->mfpr;
                nw->ie_wps = o->ie_wps;
                nw->wps_locked = o->wps_locked;
                copy_str(nw->akms, o->akms, sizeof(nw->akms));
                copy_str(nw->ie_pairwise, o->ie_pairwise, sizeof(nw->ie_pairwise));
                copy_str(nw->ie_group, o->ie_group, sizeof(nw->ie_group));
            }
        } else {
            nw->mine = is_saved_mine(app, nw->bssid);
        }
    }
    memcpy(app->aps, app->scan_tmp, sizeof(ApInfo) * app->scan_tmp_count);
    app->ap_count = app->scan_tmp_count;
    app->scan_tmp_count = 0;
    app->scanned = true;
    save_scan_csv(app);
}

static bool handle_ie_line(App* app, char** f, int n) {
    /* #IE|bssid|ok|rsn|wpa1|mfpc|mfpr|akms|pairwise|group|wps|wps_locked|beacons */
    if((n != 3 && n != 13) || !wifi_survey_is_valid_bssid(f[1])) return false;
    int i = find_ap(app, f[1]);
    if(i < 0) return false;
    ApInfo* ap = &app->aps[i];
    if(strcmp(f[2], "nf") == 0 && n == 3) {
        ap->inspected = true;
        ap->ie_found = false;
        return true;
    }
    int rsn, wpa1, mfpc, mfpr, wps, wps_locked, beacons;
    if(strcmp(f[2], "ok") != 0 || n != 13 ||
       !wifi_survey_parse_int_field(f[3], 0, 1, &rsn) ||
       !wifi_survey_parse_int_field(f[4], 0, 1, &wpa1) ||
       !wifi_survey_parse_int_field(f[5], 0, 1, &mfpc) ||
       !wifi_survey_parse_int_field(f[6], 0, 1, &mfpr) ||
       !wifi_survey_parse_int_field(f[10], 0, 1, &wps) ||
       !wifi_survey_parse_int_field(f[11], 0, 1, &wps_locked) ||
       !wifi_survey_parse_int_field(f[12], 0, 65535, &beacons) ||
       !wifi_survey_is_printable_text(f[7], sizeof(ap->akms) - 1) ||
       !wifi_survey_is_printable_text(f[8], sizeof(ap->ie_pairwise) - 1) ||
       !wifi_survey_is_printable_text(f[9], sizeof(ap->ie_group) - 1)) {
        return false;
    }
    UNUSED(beacons);
    ap->inspected = true;
    ap->ie_found = true;
    ap->rsn = rsn;
    ap->wpa1 = wpa1;
    ap->mfpc = mfpc;
    ap->mfpr = mfpr;
    copy_str(ap->akms, f[7], sizeof(ap->akms));
    copy_str(ap->ie_pairwise, f[8], sizeof(ap->ie_pairwise));
    copy_str(ap->ie_group, f[9], sizeof(ap->ie_group));
    ap->ie_wps = wps;
    ap->wps_locked = wps_locked;
    return true;
}

static void handle_rssi_line(App* app, char** f, int n) {
    /* #RSSI|bssid|avg|min|max|samples */
    int avg, min, max, samples;
    if(n != 6 || !wifi_survey_is_valid_bssid(f[1]) ||
       !wifi_survey_parse_int_field(f[2], -127, 0, &avg) ||
       !wifi_survey_parse_int_field(f[3], -127, 0, &min) ||
       !wifi_survey_parse_int_field(f[4], -127, 0, &max) ||
       !wifi_survey_parse_int_field(f[5], 0, 65535, &samples)) {
        return;
    }
    if((samples == 0 && (avg != 0 || min != 0 || max != 0)) ||
       (samples > 0 && (min > avg || avg > max))) {
        return;
    }
    with_view_model(
        app->meter,
        MeterModel * m,
        {
            if(strcmp(m->bssid, f[1]) == 0) {
                if(m->hist_len < HIST_LEN) {
                    m->hist[m->hist_len++] = avg;
                } else {
                    memmove(m->hist, m->hist + 1, HIST_LEN - 1);
                    m->hist[HIST_LEN - 1] = avg;
                }
                if(avg) {
                    if(m->mn == 0 || avg < m->mn) m->mn = avg;
                    if(m->mx == 0 || avg > m->mx) m->mx = avg;
                }
            }
        },
        true);
}

static void log_attack(App* app, const GuardModel* g, int unprot, int reason) {
    char ssid[WIFI_CSV_ENCODED_CAP(sizeof(g->ssid))];
    char bssid[WIFI_CSV_ENCODED_CAP(sizeof(g->bssid))];
    if(!wifi_csv_encode_text(g->ssid, ssid, sizeof(ssid)) ||
       !wifi_csv_encode_text(g->bssid, bssid, sizeof(bssid))) {
        return;
    }
    bool marked = csv_file_has_marker(app, DEAUTH_PATH);
    File* f = storage_file_alloc(app->storage);
    if(storage_file_open(f, DEAUTH_PATH, FSAM_WRITE, FSOM_OPEN_APPEND)) {
        size_t size = storage_file_size(f);
        if(size && !marked) {
            storage_file_close(f);
            storage_file_free(f);
            return;
        }
        char line[256];
        if(size == 0) {
            const char* marker = CSV_FORMAT_MARKER "\n";
            const char* head = "time,ssid,bssid,ch,frames_per_s,unprotected,src_rssi,reason\n";
            storage_file_write(f, marker, strlen(marker));
            storage_file_write(f, head, strlen(head));
        }
        DateTime dt;
        furi_hal_rtc_get_datetime(&dt);
        int n = snprintf(
            line,
            sizeof(line),
            "%04d-%02d-%02d %02d:%02d:%02d,%s,%s,%d,%d,%d,%d,%d\n",
            dt.year,
            dt.month,
            dt.day,
            dt.hour,
            dt.minute,
            dt.second,
            ssid,
            bssid,
            g->ch,
            g->now,
            unprot,
            g->rssi,
            reason);
        if(n > 0 && (size_t)n < sizeof(line)) storage_file_write(f, line, (size_t)n);
    }
    storage_file_close(f);
    storage_file_free(f);
}

static void handle_guard_line(App* app, char** f, int n) {
    /* #GUARD|bssid|deauth|disassoc|bcast|unprot|beacons|rssi|reason */
    int deauth, disassoc, bcast, unprot, beacons, rssi, reason;
    if(n != 9 || !wifi_survey_is_valid_bssid(f[1]) ||
       !wifi_survey_parse_int_field(f[2], 0, 32767, &deauth) ||
       !wifi_survey_parse_int_field(f[3], 0, 32767, &disassoc) ||
       !wifi_survey_parse_int_field(f[4], 0, 65534, &bcast) ||
       !wifi_survey_parse_int_field(f[5], 0, 65534, &unprot) ||
       !wifi_survey_parse_int_field(f[6], 0, 65535, &beacons) ||
       !wifi_survey_parse_int_field(f[7], -127, 0, &rssi) ||
       !wifi_survey_parse_int_field(f[8], 0, 65535, &reason)) {
        return;
    }
    int frames = deauth + disassoc;
    if(bcast > frames || unprot > frames) return;
    bool onset = false;
    GuardModel snap = {0};
    with_view_model(
        app->guard,
        GuardModel * m,
        {
            if(strcmp(m->bssid, f[1]) == 0) {
                uint8_t v = frames > 255 ? 255 : frames;
                if(m->hist_len < HIST_LEN) {
                    m->hist[m->hist_len++] = v;
                } else {
                    memmove(m->hist, m->hist + 1, HIST_LEN - 1);
                    m->hist[HIST_LEN - 1] = v;
                }
                int last10 = 0;
                for(int i = m->hist_len - 1; i >= 0 && i >= m->hist_len - 10; i--)
                    last10 += m->hist[i];
                m->now = frames;
                if(frames > m->peak) m->peak = frames;
                m->total += frames;
                m->seconds++;
                m->beacons = beacons;
                if(frames) m->rssi = rssi;
                if(frames >= ATTACK_PER_SEC || last10 >= ATTACK_PER_10S) {
                    onset = m->attack_left == 0;
                    if(onset) m->alerts++;
                    m->attack_left = 5;
                } else if(m->attack_left) {
                    m->attack_left--;
                }
                snap = *m;
            }
        },
        true);
    if(onset) {
        notification_message(app->notif, &sequence_error);
        log_attack(app, &snap, unprot, reason);
    }
}

static void handle_line(App* app, char* line) {
    char* hash = strchr(line, '#'); /* skip any boot noise before the marker */
    if(!hash) return;
    char* f[14];
    int n = split_fields(hash, f, 14);
    CustomEvent ev = 0;
    int scan_count = 0;
    int ready = 0;

    furi_mutex_acquire(app->lock, FuriWaitForever);
    if(strcmp(f[0], "#AP") == 0) {
        handle_ap_line(app, f, n);
    } else if(strcmp(f[0], "#SCANEND") == 0 && n == 2 &&
              wifi_survey_parse_int_field(f[1], 0, MAX_APS, &scan_count)) {
        UNUSED(scan_count);
        if(app->twin_pending) {
            app->twin_pending = false;
            ev = EvTwinScan; /* results stay in scan_tmp for twin_check */
        } else {
            handle_scan_end(app);
            ev = EvScanDone;
        }
    } else if(strcmp(f[0], "#IE") == 0) {
        if(handle_ie_line(app, f, n)) ev = EvInspectDone;
    } else if(strcmp(f[0], "#READY") == 0 && n == 2 &&
              wifi_survey_parse_int_field(f[1], 1, 1, &ready)) {
        UNUSED(ready);
        app->board_seen = true;
        ev = EvReady;
    }
    furi_mutex_release(app->lock);

    if(strcmp(f[0], "#RSSI") == 0) handle_rssi_line(app, f, n);
    if(strcmp(f[0], "#GUARD") == 0) handle_guard_line(app, f, n);
    if(ev) view_dispatcher_send_custom_event(app->vd, ev);
}

static int32_t worker_thread(void* ctx) {
    App* app = ctx;
    WifiSurveyLineBuffer line = {0};
    for(;;) {
        uint32_t evt = furi_thread_flags_wait(
            WorkerEvtStop | WorkerEvtRx | WorkerEvtRxOverflow, FuriFlagWaitAny, FuriWaitForever);
        if(evt & FuriFlagError) continue;
        if(evt & WorkerEvtStop) break;
        if(evt & WorkerEvtRxOverflow) {
            wifi_survey_line_discard(&line);
            discard_rx_stream(app);
        }
        uint8_t buf[64];
        size_t got;
        while((got = furi_stream_buffer_receive(app->rx_stream, buf, sizeof(buf), 0)) > 0) {
            for(size_t i = 0; i < got; i++) {
                char c = buf[i];
                if(c == '\n') {
                    uint32_t overflow =
                        furi_thread_flags_wait(WorkerEvtRxOverflow, FuriFlagWaitAny, 0);
                    if(!(overflow & FuriFlagError) && (overflow & WorkerEvtRxOverflow)) {
                        wifi_survey_line_discard(&line);
                        discard_rx_stream(app);
                        break;
                    }
                }
                if(wifi_survey_line_feed(&line, (uint8_t)c) == WifiSurveyLineComplete)
                    handle_line(app, line.text);
            }
        }
    }
    return 0;
}

/* ===================== reports ===================== */

/*
 * Report text is plain text with a few line prefixes, read by report_draw
 * and kept as-is in report.txt:
 *   "= "  bold line          "# "  inverted section header
 *   "[X] " badge + text      "- "  bullet
 *   "a\tb" two columns       ""    small gap
 */
static int finding(FuriString* s, const char* level, const char* text, int penalty) {
    furi_string_cat_printf(s, "[%s] %s\n", level, text);
    return penalty;
}

static void security_report(App* app, FuriString* out) {
    furi_string_reset(out);
    furi_string_cat_str(out, "= Wi-Fi security report\n2.4 GHz only. The board can't see 5 GHz.\n\n");

    int mine = 0;
    for(int i = 0; i < app->ap_count; i++)
        if(app->aps[i].mine) mine++;
    if(!mine) {
        furi_string_cat_str(out, "No networks marked as yours. Run 'Scan & pick my networks' first.\n");
        return;
    }

    FuriString* s = furi_string_alloc();
    for(int i = 0; i < app->ap_count; i++) {
        ApInfo* ap = &app->aps[i];
        if(!ap->mine) continue;
        int score = 100;
        furi_string_reset(s);

        /* encryption mode */
        const char* a = ap->auth;
        if(!strcmp(a, "OPEN"))
            score -= finding(s, "CRIT", "No password. Anyone nearby can join and read unencrypted traffic.", 60);
        else if(!strcmp(a, "WEP"))
            score -= finding(s, "CRIT", "WEP can be cracked in minutes. Switch to WPA2 or WPA3.", 60);
        else if(!strcmp(a, "WPA"))
            score -= finding(s, "HIGH", "WPA1 (TKIP) is obsolete. Switch to WPA2-AES or WPA3.", 40);
        else if(!strcmp(a, "WPA/WPA2"))
            score -= finding(s, "MED", "Mixed WPA/WPA2 keeps old WPA1 on. Use WPA2-only (AES) or WPA2/WPA3.", 15);
        else if(!strcmp(a, "WPA2"))
            score -= finding(s, "INFO", "WPA2 is OK. If the router offers WPA3 or WPA2/WPA3, use it.", 5);
        else if(!strcmp(a, "WPA2/WPA3"))
            finding(s, "OK", "WPA2/WPA3 transition mode.", 0);
        else if(!strcmp(a, "WPA3"))
            finding(s, "OK", "WPA3 only. Best available for home use.", 0);
        else if(!strncmp(a, "WPA2-ENT", 8) || !strncmp(a, "WPA3-ENT", 8))
            finding(s, "OK", "Enterprise (802.1X) login.", 0);
        else if(!strcmp(a, "OWE"))
            score -= finding(s, "INFO", "Enhanced Open: encrypted, but anyone can join.", 10);

        /* ciphers */
        if(strstr(ap->pairwise, "TKIP") || strstr(ap->ie_pairwise, "TKIP"))
            score -= finding(s, "MED", "TKIP cipher enabled. Set encryption to AES (CCMP) only.", 15);
        else if(strstr(ap->group, "TKIP") || strstr(ap->ie_group, "TKIP"))
            score -= finding(s, "LOW", "Group cipher is TKIP, so old devices are allowed.", 5);

        /* WPS */
        bool wps = ap->wps || ap->ie_wps;
        if(wps && ap->wps_locked)
            score -= finding(s, "MED", "WPS is on but locked right now. Turn WPS off in the router.", 10);
        else if(wps)
            score -= finding(s, "HIGH", "WPS is on. Its PIN can be brute-forced. Turn WPS off.", 25);
        else
            finding(s, "OK", "WPS is off.", 0);

        /* beacon details */
        if(!ap->inspected) {
            finding(s, "?", "Beacon not inspected yet.", 0);
        } else if(!ap->ie_found) {
            finding(s, "?", "Couldn't catch a beacon. Move closer and re-run.", 0);
        } else if(strcmp(a, "OPEN") && strcmp(a, "WEP")) {
            if(ap->mfpr)
                finding(s, "OK", "PMF required. Deauth (kick-off) attacks won't work.", 0);
            else if(ap->mfpc)
                score -= finding(s, "LOW", "PMF optional. Only newer devices are safe from deauth attacks.", 5);
            else
                score -= finding(s, "MED", "No PMF. Anyone can kick your devices off. Turn on PMF (802.11w).", 10);
            bool sae = strstr(ap->akms, "SAE") != NULL;
            bool psk = strstr(ap->akms, "PSK") != NULL;
            if(sae && psk)
                finding(s, "INFO", "WPA3 transition lets old WPA2 clients in, so a downgrade is possible. Go WPA3-only once every device supports it.", 0);
            if(ap->wpa1 && strcmp(a, "WPA"))
                score -= finding(s, "MED", "Beacon still advertises legacy WPA1.", 5);
        }

        if(!ap->ssid[0])
            finding(s, "INFO", "Hidden SSID doesn't add security: your devices shout the name when they look for it.", 0);

        /* look-alikes (possible evil twin) */
        if(ap->ssid[0]) {
            for(int j = 0; j < app->ap_count; j++) {
                ApInfo* o = &app->aps[j];
                if(j == i || o->mine || strcmp(o->ssid, ap->ssid)) continue;
                char t[96];
                if(strcmp(o->auth, ap->auth)) {
                    snprintf(t, sizeof(t), "Same name, different security (%s) on ch%d, %s. Possible evil twin.", o->auth, o->ch, o->bssid);
                    score -= finding(s, "HIGH", t, 20);
                } else {
                    snprintf(t, sizeof(t), "Same name on %s ch%d. Your extender or mesh? Mark it as yours.", o->bssid, o->ch);
                    finding(s, "CHK", t, 0);
                }
            }
        }

        /* channel */
        int busy = 0;
        for(int j = 0; j < app->ap_count; j++) {
            if(j == i) continue;
            int d = (int)app->aps[j].ch - (int)ap->ch;
            if(d < 0) d = -d;
            if(d < 5 && app->aps[j].rssi > -80) busy++;
        }
        if(ap->ch != 1 && ap->ch != 6 && ap->ch != 11 && ap->ch <= 13)
            finding(s, "LOW", "This channel overlaps two others. Use 1, 6 or 11 on 2.4 GHz.", 0);
        int best_ch = 1, best_load = 1 << 30;
        static const uint8_t chans[3] = {1, 6, 11};
        for(int c = 0; c < 3; c++) {
            int load = 0;
            for(int j = 0; j < app->ap_count; j++) {
                if(app->aps[j].mine) continue;
                int d = (int)app->aps[j].ch - chans[c];
                if(d < 0) d = -d;
                if(d < 5) load += 100 + app->aps[j].rssi; /* louder neighbours weigh more */
            }
            if(load < best_load) {
                best_load = load;
                best_ch = chans[c];
            }
        }
        if(best_ch == ap->ch)
            furi_string_cat_printf(s, "[INFO] %d networks share ch%d, but it's the least busy.\n", busy, ap->ch);
        else
            furi_string_cat_printf(s, "[INFO] %d networks share ch%d. Least busy: ch%d.\n", busy, ap->ch, best_ch);

        if(score < 0) score = 0;
        const char* grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
        furi_string_cat_printf(out, "# %s\n", ssid_label(ap));
        furi_string_cat_printf(out, "= Grade %s\t%d/100\n", grade, score);
        furi_string_cat_printf(out, "%s\tch%d %d dBm\n", ap->auth, ap->ch, ap->rssi);
        if(ap->inspected && ap->ie_found && ap->akms[0])
            furi_string_cat_printf(out, "%s\t%s/%s\n", ap->akms, ap->ie_pairwise, ap->ie_group);
        furi_string_cat_printf(out, "%s\n", ap->bssid);
        furi_string_cat(out, s);
        furi_string_cat_str(out, "\n");
    }
    furi_string_free(s);

    furi_string_cat_str(
        out,
        "# Check by hand\n"
        "The radio can't see these.\n"
        "- Wi-Fi password: 12+ characters, not a word or date\n"
        "- Router admin password changed from the default\n"
        "- Router firmware up to date\n"
        "- Remote admin and UPnP off unless needed\n"
        "- Guest network for smart-home gadgets\n"
        "- 5 GHz network uses the same settings\n");
}

static void placement_report(App* app, FuriString* s) {
    furi_string_reset(s);
    furi_string_cat_str(s, "= Router placement\n\n");
    if(!app->spot_count) {
        furi_string_cat_str(
            s,
            "No spots saved yet.\n\n"
            "Open 'Signal meter', pick your network, walk to each room and press OK. "
            "Hold the Flipper still at chest height for 2-3 s first.\n");
        return;
    }
    int best = 0, worst = 0, weak = 0;
    furi_string_cat_str(s, "# Spots (dBm)\n");
    for(int i = 0; i < app->spot_count; i++) {
        Spot* sp = &app->spots[i];
        if(sp->avg > app->spots[best].avg) best = i;
        if(sp->avg < app->spots[worst].avg) worst = i;
        if(sp->avg < -67) weak++;
        furi_string_cat_printf(
            s, "%s\t%d %s\n", sp->name, sp->avg, sp->avg ? quality(sp->avg) : "none");
    }

    if(app->prev_count) {
        int matched = 0, better = 0, worse = 0, sum = 0;
        furi_string_cat_str(s, "\n# Before and after\n");
        for(int i = 0; i < app->spot_count; i++) {
            const Spot* now = &app->spots[i];
            for(int j = 0; j < app->prev_count; j++) {
                const Spot* was = &app->prev[j];
                if(strcmp(now->name, was->name)) continue;
                int d = now->avg - was->avg;
                furi_string_cat_printf(s, "%s\t%d -> %d  %+d\n", now->name, was->avg, now->avg, d);
                matched++;
                sum += d;
                if(d >= 3) better++;
                else if(d <= -3) worse++;
                break;
            }
        }
        if(!matched) {
            furi_string_cat_str(
                s, "[INFO] No room names match the last run. Use the same names to compare.\n");
        } else {
            int avg = sum / matched;
            furi_string_cat_printf(
                s,
                "[%s] Better in %d, worse in %d, about the same in %d. Average %+d dB.\n",
                avg > 0 ? "OK" : avg < 0 ? "LOW" : "INFO",
                better,
                worse,
                matched - better - worse,
                avg);
            int unmatched = app->spot_count - matched;
            if(unmatched)
                furi_string_cat_printf(s, "[INFO] %d spot(s) have no match in the last run.\n", unmatched);
        }
    }
    furi_string_cat_printf(
        s,
        "\nBest\t%s, %d dBm\nWorst\t%s, %d dBm\n\n# Advice\n",
        app->spots[best].name,
        app->spots[best].avg,
        app->spots[worst].name,
        app->spots[worst].avg);
    if(!weak) {
        furi_string_cat_str(s, "[OK] All spots are fair or better. Placement is fine.\n");
    } else {
        furi_string_cat_printf(
            s,
            "[LOW] %d spot(s) below -67 dBm. Video calls may stutter there.\n"
            "- Move the router toward %s\n"
            "- Up high, out of cabinets\n"
            "- Away from microwaves, mirrors, fish tanks and thick walls\n"
            "- Re-measure after each move\n"
            "- Still weak? Add a mesh node halfway to %s\n",
            weak,
            app->spots[worst].name,
            app->spots[worst].name);
    }
    furi_string_cat_str(
        s,
        "\n# dBm guide\n"
        "-30 to -50\tExcellent\n"
        "-50 to -60\tGood\n"
        "-60 to -67\tFair\n"
        "-67 to -75\tWeak\n"
        "below -75\tVery weak\n");
}

static void save_spots(App* app, const char* path, const Spot* spots, int count) {
    FuriString* csv =
        furi_string_alloc_set_str(CSV_FORMAT_MARKER "\nspot,ssid,avg_dbm,min_dbm,max_dbm\n");
    for(int i = 0; i < count; i++) {
        const Spot* sp = &spots[i];
        char name[WIFI_CSV_ENCODED_CAP(sizeof(sp->name))];
        char ssid[WIFI_CSV_ENCODED_CAP(sizeof(sp->ssid))];
        if(!wifi_csv_encode_text(sp->name, name, sizeof(name)) ||
           !wifi_csv_encode_text(sp->ssid, ssid, sizeof(ssid))) {
            continue;
        }
        furi_string_cat_printf(csv, "%s,%s,%d,%d,%d\n", name, ssid, sp->avg, sp->min, sp->max);
    }
    save_text(app, path, furi_string_get_cstr(csv));
    furi_string_free(csv);
}

static bool parse_spot_number(const char* text, int* value) {
    if(!text || !text[0] || !value) return false;
    bool negative = text[0] == '-';
    size_t i = negative ? 1 : 0;
    if(!text[i]) return false;
    int number = 0;
    for(; text[i]; i++) {
        if(text[i] < '0' || text[i] > '9') return false;
        int digit = text[i] - '0';
        if(number > 127 / 10 || number * 10 + digit > 127) return false;
        number = number * 10 + digit;
    }
    if(negative) number = -number;
    if(number < -127 || number > 0) return false;
    *value = number;
    return true;
}

/* name,ssid,avg,min,max; decode only files explicitly marked percent-v1. */
static bool parse_spot(char* line, Spot* sp, bool encoded) {
    char* c1 = strchr(line, ',');
    if(!c1) return false;
    char* c[3];
    for(int k = 2; k >= 0; k--) {
        c[k] = strrchr(line, ',');
        if(!c[k] || c[k] <= c1) return false;
        *c[k] = '\0';
    }
    *c1 = '\0';
    int avg, min, max;
    if(!parse_spot_number(c[0] + 1, &avg) || !parse_spot_number(c[1] + 1, &min) ||
       !parse_spot_number(c[2] + 1, &max) || avg == 0 || min > avg || avg > max) {
        return false;
    }
    char name[sizeof(sp->name)];
    char ssid[sizeof(sp->ssid)];
    if(encoded) {
        if(!wifi_csv_decode_text(line, name, sizeof(name)) ||
           !wifi_csv_decode_text(c1 + 1, ssid, sizeof(ssid)) ||
           !wifi_survey_is_safe_text(name, sizeof(name) - 1) ||
           !wifi_survey_is_safe_text(ssid, sizeof(ssid) - 1)) {
            return false;
        }
    } else {
        if(!wifi_survey_is_safe_text(line, sizeof(name) - 1) ||
           !wifi_survey_is_safe_text(c1 + 1, sizeof(ssid) - 1)) {
            return false;
        }
        copy_str(name, line, sizeof(name));
        copy_str(ssid, c1 + 1, sizeof(ssid));
    }
    memset(sp, 0, sizeof(*sp));
    copy_str(sp->name, name, sizeof(sp->name));
    copy_str(sp->ssid, ssid, sizeof(sp->ssid));
    sp->avg = (int8_t)avg;
    sp->min = (int8_t)min;
    sp->max = (int8_t)max;
    return true;
}

static uint8_t load_spots(App* app, const char* path, Spot* out) {
    uint8_t n = 0;
    File* f = storage_file_alloc(app->storage);
    if(storage_file_open(f, path, FSAM_READ, FSOM_OPEN_EXISTING)) {
        char line[192];
        size_t len = 0;
        char ch;
        bool more = true;
        bool first_line = true;
        bool encoded = false;
        bool dropping = false;
        size_t bytes_left = storage_file_size(f);
        bool file_exceeds_limit = bytes_left > MAX_SPOTS * sizeof(line);
        if(file_exceeds_limit) bytes_left = MAX_SPOTS * sizeof(line);
        while(more && bytes_left && n < MAX_SPOTS) {
            if(storage_file_read(f, &ch, 1) != 1) {
                more = false;
                dropping = true;
                len = 0;
                break;
            }
            bytes_left--;
            if(ch == '\n') {
                if(!dropping) {
                    line[len] = '\0';
                    if(first_line) {
                        first_line = false;
                        if(strcmp(line, CSV_FORMAT_MARKER) == 0) {
                            encoded = true;
                            len = 0;
                            continue;
                        }
                    }
                    if(len && parse_spot(line, &out[n], encoded)) n++;
                }
                len = 0;
                dropping = false;
            } else if(ch != '\r' && len < sizeof(line) - 1) {
                if(!dropping) line[len++] = ch;
            } else if(ch != '\r') {
                dropping = true;
                len = 0;
            }
        }
        if(!file_exceeds_limit && !dropping && len && n < MAX_SPOTS) {
            line[len] = '\0';
            if(first_line) {
                first_line = false;
                if(strcmp(line, CSV_FORMAT_MARKER) == 0) {
                    encoded = true;
                    len = 0;
                }
            }
            if(len && parse_spot(line, &out[n], encoded)) n++;
        }
    }
    storage_file_close(f);
    storage_file_free(f);
    return n;
}

/* ===================== report view ===================== */

#define RV_W     124 /* text area; the scrollbar takes the last 4 px */
#define RV_LINE  10
#define RV_HEAD  12
#define RV_BADGE 26 /* hanging indent after a [TAG] badge */

/* How many bytes of s fit in w px, breaking after a word where possible. */
static size_t rv_fit(Canvas* c, const char* s, size_t n, int w, size_t* next) {
    int x = 0;
    size_t i = 0, brk = 0;
    for(; i < n; i++) {
        if(s[i] == ' ') brk = i;
        x += canvas_glyph_width(c, (uint8_t)s[i]);
        if(x > w) break;
    }
    if(i >= n) {
        *next = n;
        return n;
    }
    size_t cut = brk ? brk : (i ? i : 1);
    size_t nx = cut;
    while(nx < n && s[nx] == ' ')
        nx++;
    *next = nx;
    return cut;
}

static int rv_wrap(Canvas* c, const char* s, size_t n, int x, int y, int lh, int base, bool inv) {
    char buf[64];
    int h = 0;
    do {
        size_t next;
        size_t k = rv_fit(c, s, n, RV_W - x - (inv ? 2 : 0), &next);
        if(y + h + lh > 0 && y + h < 64) {
            size_t m = k < sizeof(buf) - 1 ? k : sizeof(buf) - 1;
            memcpy(buf, s, m);
            buf[m] = '\0';
            if(inv) {
                canvas_draw_box(c, 0, y + h, RV_W, lh);
                canvas_set_color(c, ColorWhite);
            }
            canvas_draw_str(c, x, y + h + base, buf);
            canvas_set_color(c, ColorBlack);
        }
        h += lh;
        s += next;
        n -= next;
    } while(n);
    return h;
}

static void report_draw(Canvas* c, void* model) {
    ReportModel* m = model;
    canvas_clear(c);
    if(!m->text) return;
    int y = -m->scroll;
    const char* p = m->text;
    while(*p) {
        const char* e = strchr(p, '\n');
        size_t n = e ? (size_t)(e - p) : strlen(p);
        const char* tab = memchr(p, '\t', n);
        const char* close = (n > 2 && p[0] == '[') ? memchr(p, ']', n < 7 ? n : 7) : NULL;
        canvas_set_font(c, FontSecondary);

        if(!n) {
            y += 4;
        } else if(n > 2 && p[0] == '#' && p[1] == ' ') {
            canvas_set_font(c, FontPrimary);
            y += 2 + rv_wrap(c, p + 2, n - 2, 2, y + 2, RV_HEAD, 10, true) + 2;
        } else if(n > 2 && p[0] == '=' && p[1] == ' ' && !tab) {
            canvas_set_font(c, FontPrimary);
            y += rv_wrap(c, p + 2, n - 2, 0, y, RV_HEAD, 10, false);
        } else if(close) {
            char tag[8];
            size_t tl = close - p - 1;
            memcpy(tag, p + 1, tl);
            tag[tl] = '\0';
            if(y + RV_LINE > 0 && y < 64) {
                int tw = canvas_string_width(c, tag);
                canvas_draw_rbox(c, 0, y + 1, tw + 4, 9, 1);
                canvas_set_color(c, ColorWhite);
                canvas_draw_str(c, 2, y + 8, tag);
                canvas_set_color(c, ColorBlack);
            }
            const char* t = close + 1;
            while(*t == ' ')
                t++;
            size_t tn = n - (t - p);
            if(tn) y += rv_wrap(c, t, tn, RV_BADGE, y, RV_LINE, 8, false);
            else y += RV_LINE;
            y += 2;
        } else if(n > 2 && p[0] == '-' && p[1] == ' ') {
            if(y + RV_LINE > 0 && y < 64) canvas_draw_box(c, 1, y + 4, 2, 2);
            y += rv_wrap(c, p + 2, n - 2, 6, y, RV_LINE, 8, false);
        } else if(tab) {
            bool bold = n > 2 && p[0] == '=' && p[1] == ' ';
            const char* l = bold ? p + 2 : p;
            int lh = bold ? RV_HEAD : RV_LINE;
            if(bold) canvas_set_font(c, FontPrimary);
            if(y + lh > 0 && y < 64) {
                char a[40], b[40];
                size_t al = tab - l, bl = n - (tab - p) - 1;
                if(al > sizeof(a) - 1) al = sizeof(a) - 1;
                if(bl > sizeof(b) - 1) bl = sizeof(b) - 1;
                memcpy(a, l, al);
                a[al] = '\0';
                memcpy(b, tab + 1, bl);
                b[bl] = '\0';
                canvas_draw_str(c, 0, y + lh - 2, a);
                canvas_draw_str_aligned(c, RV_W - 1, y + lh - 2, AlignRight, AlignBottom, b);
            }
            y += lh;
        } else {
            y += rv_wrap(c, p, n, 0, y, RV_LINE, 8, false);
        }
        p = e ? e + 1 : p + n;
    }
    m->total = y + m->scroll;
    if(m->total > 64) {
        int max = m->total - 64;
        elements_scrollbar_pos(c, 128, 0, 64, m->scroll / RV_LINE, max / RV_LINE + 1);
    }
}

static bool report_input(InputEvent* event, void* ctx) {
    App* app = ctx;
    if(event->type != InputTypeShort && event->type != InputTypeRepeat) return false;
    int d;
    switch(event->key) {
    case InputKeyUp:
        d = -RV_LINE;
        break;
    case InputKeyDown:
        d = RV_LINE;
        break;
    case InputKeyLeft:
        d = -54;
        break;
    case InputKeyRight:
        d = 54;
        break;
    default:
        return false;
    }
    with_view_model(
        app->report,
        ReportModel * m,
        {
            int max = m->total - 64;
            if(max < 0) max = 0;
            int s = m->scroll + d;
            if(s > max) s = max;
            if(s < 0) s = 0;
            m->scroll = s;
        },
        true);
    return true;
}

static void show_text(App* app, const char* text) {
    with_view_model(
        app->report,
        ReportModel * m,
        {
            free(m->text);
            m->text = strdup(text);
            m->scroll = 0;
            m->total = 0;
        },
        true);
    view_dispatcher_switch_to_view(app->vd, ViewText);
}

/* ===================== meter view ===================== */

static void meter_draw(Canvas* canvas, void* model) {
    MeterModel* m = model;
    canvas_clear(canvas);
    canvas_set_font(canvas, FontSecondary);
    canvas_draw_str(canvas, 0, 8, m->ssid[0] ? m->ssid : "<hidden>");
    char t[32];
    snprintf(t, sizeof(t), "ch%d", m->ch);
    canvas_draw_str_aligned(canvas, 127, 0, AlignRight, AlignTop, t);

    int cur = m->hist_len ? m->hist[m->hist_len - 1] : 0;
    canvas_set_font(canvas, FontBigNumbers);
    if(cur) {
        snprintf(t, sizeof(t), "%d", cur);
        canvas_draw_str(canvas, 0, 28, t);
    } else {
        canvas_draw_str(canvas, 0, 28, "--");
    }
    canvas_set_font(canvas, FontPrimary);
    canvas_draw_str(canvas, 52, 19, quality(cur));
    canvas_set_font(canvas, FontSecondary);
    snprintf(t, sizeof(t), "min %d  max %d", m->mn, m->mx);
    canvas_draw_str(canvas, 52, 28, t);

    /* signal bar: -90 dBm .. -30 dBm */
    canvas_draw_frame(canvas, 0, 31, 128, 6);
    if(cur) {
        int w = (cur + 90) * 126 / 60;
        if(w < 0) w = 0;
        if(w > 126) w = 126;
        canvas_draw_box(canvas, 1, 32, w, 4);
    }

    /* history graph, newest on the right */
    const int top = 39, h = 15;
    for(int i = 0; i < m->hist_len; i++) {
        int v = m->hist[i];
        if(!v) continue;
        int y = top + h - (v + 90) * h / 60;
        if(y < top) y = top;
        if(y > top + h) y = top + h;
        int x = 127 - (m->hist_len - 1 - i);
        canvas_draw_line(canvas, x, top + h, x, y);
    }

    canvas_draw_str(canvas, 0, 63, m->msg[0] ? m->msg : "OK=save spot");
    snprintf(t, sizeof(t), "%d saved", m->spots);
    canvas_draw_str_aligned(canvas, 127, 63, AlignRight, AlignBottom, t);
}

/* ===================== deauth guard view ===================== */

static void guard_draw(Canvas* canvas, void* model) {
    GuardModel* m = model;
    char t[32];
    canvas_clear(canvas);
    canvas_set_font(canvas, FontSecondary);
    canvas_draw_str(canvas, 0, 8, m->ssid[0] ? m->ssid : "<hidden>");
    snprintf(t, sizeof(t), "ch%d", m->ch);
    canvas_draw_str_aligned(canvas, 127, 0, AlignRight, AlignTop, t);

    if(m->attack_left) {
        canvas_draw_rbox(canvas, 0, 11, 128, 15, 2);
        canvas_set_color(canvas, ColorWhite);
        canvas_set_font(canvas, FontPrimary);
        canvas_draw_str_aligned(canvas, 64, 19, AlignCenter, AlignCenter, "Deauth attack!");
        canvas_set_color(canvas, ColorBlack);
    } else {
        canvas_set_font(canvas, FontPrimary);
        canvas_draw_str(canvas, 0, 23, m->seconds ? "All quiet" : "Listening...");
        canvas_set_font(canvas, FontSecondary);
        if(m->seconds && !m->beacons)
            snprintf(t, sizeof(t), "no beacons, move closer");
        else
            snprintf(t, sizeof(t), "%d beacons/s", m->beacons);
        canvas_draw_str_aligned(canvas, 127, 23, AlignRight, AlignBottom, t);
    }

    canvas_set_font(canvas, FontSecondary);
    snprintf(t, sizeof(t), "Now %u/s", m->now);
    canvas_draw_str(canvas, 0, 36, t);
    snprintf(t, sizeof(t), "Total %lu", (unsigned long)m->total);
    canvas_draw_str_aligned(canvas, 127, 36, AlignRight, AlignBottom, t);

    /* frames per second, newest on the right; 14 px tall, clipped */
    const int base = 53, h = 14;
    canvas_draw_line(canvas, 0, base, 127, base);
    for(int i = 0; i < m->hist_len; i++) {
        int v = m->hist[i];
        if(!v) continue;
        if(v > h) v = h;
        int x = 127 - (m->hist_len - 1 - i);
        canvas_draw_line(canvas, x, base, x, base - v);
    }

    snprintf(t, sizeof(t), "Peak %u/s", m->peak);
    canvas_draw_str(canvas, 0, 63, t);
    if(m->total)
        snprintf(t, sizeof(t), "src %d dBm", m->rssi);
    else
        snprintf(t, sizeof(t), "Back=stop");
    canvas_draw_str_aligned(canvas, 127, 63, AlignRight, AlignBottom, t);
}

static bool guard_input(InputEvent* event, void* ctx) {
    App* app = ctx;
    if(event->type == InputTypeShort && event->key == InputKeyBack) send_cmd(app, "STOP");
    return false;
}

/* ===================== channel chart ===================== */

/*
 * A 2.4 GHz channel is 20 MHz wide but channels are 5 MHz apart, so a network
 * also loads the four channels on each side, less with distance. Stronger
 * neighbours count more. Only 1, 6 and 11 avoid each other, so advice picks
 * from those.
 */
static void chart_fill(App* app) {
    ChartModel c = {0};
    furi_mutex_acquire(app->lock, FuriWaitForever);
    for(int i = 0; i < app->ap_count; i++) {
        const ApInfo* ap = &app->aps[i];
        if(ap->ch < 1 || ap->ch > 13) continue;
        if(ap->mine) {
            c.mine_mask |= 1 << ap->ch;
            if(!c.mine_ch) c.mine_ch = ap->ch;
            continue;
        }
        c.nets++;
        c.count[ap->ch]++;
        int w = ap->rssi + 95;
        if(w < 5) w = 5;
        if(w > 60) w = 60;
        for(int ch = 1; ch <= 13; ch++) {
            int d = ch > ap->ch ? ch - ap->ch : ap->ch - ch;
            if(d < 5) c.load[ch] += w * (5 - d) / 5;
        }
    }
    furi_mutex_release(app->lock);
    const uint8_t clean[3] = {1, 6, 11};
    c.best = 1;
    for(int i = 1; i < 3; i++)
        if(c.load[clean[i]] < c.load[c.best]) c.best = clean[i];
    with_view_model(app->chart, ChartModel * m, { *m = c; }, true);
}

static void chart_draw(Canvas* canvas, void* model) {
    ChartModel* m = model;
    char t[32];
    canvas_clear(canvas);
    canvas_set_font(canvas, FontSecondary);
    canvas_draw_str(canvas, 0, 8, "Channels 2.4 GHz");
    snprintf(t, sizeof(t), "%u nets", m->nets);
    canvas_draw_str_aligned(canvas, 127, 0, AlignRight, AlignTop, t);
    if(m->scanning) {
        canvas_draw_str_aligned(canvas, 64, 32, AlignCenter, AlignCenter, "Scanning...");
        return;
    }

    const int top = 12, base = 44, x0 = 7, step = 9;
    uint16_t peak = 1;
    for(int ch = 1; ch <= 13; ch++)
        if(m->load[ch] > peak) peak = m->load[ch];
    for(int ch = 1; ch <= 13; ch++) {
        int x = x0 + (ch - 1) * step;
        int h = m->load[ch] * (base - top) / peak;
        if(m->load[ch] && h < 1) h = 1;
        if(m->mine_mask & (1 << ch)) {
            canvas_draw_frame(canvas, x - 1, top, step, base - top);
            canvas_draw_box(canvas, x + 2, top + 2, 3, 3);
        }
        if(h) canvas_draw_box(canvas, x, base - h, step - 2, h);
    }
    canvas_draw_line(canvas, 0, base, 127, base);
    const uint8_t marks[3] = {1, 6, 11};
    for(int i = 0; i < 3; i++) {
        int x = x0 + (marks[i] - 1) * step + (step - 2) / 2;
        snprintf(t, sizeof(t), "%d", marks[i]);
        canvas_draw_str_aligned(canvas, x, 46, AlignCenter, AlignTop, t);
    }

    if(!m->nets)
        snprintf(t, sizeof(t), "No neighbours heard");
    else if(!m->mine_ch)
        snprintf(t, sizeof(t), "Quietest: ch%d", m->best);
    else if(m->load[m->mine_ch] <= m->load[m->best] + 5)
        snprintf(t, sizeof(t), "ch%d is fine. OK=rescan", m->mine_ch);
    else
        snprintf(t, sizeof(t), "Move ch%d -> ch%d", m->mine_ch, m->best);
    canvas_draw_str(canvas, 0, 63, t);
}

static bool chart_input(InputEvent* event, void* ctx) {
    App* app = ctx;
    if(event->type != InputTypeShort || event->key != InputKeyOk) return false;
    with_view_model(app->chart, ChartModel * m, { m->scanning = true; }, true);
    furi_mutex_acquire(app->lock, FuriWaitForever);
    app->twin_pending = false;
    app->scan_tmp_count = 0;
    app->chart_rescan = true;
    furi_mutex_release(app->lock);
    send_cmd(app, "SCAN");
    return true;
}

/* ===================== evil-twin watch ===================== */

static bool in_list(char (*list)[18], int n, const char* bssid) {
    for(int i = 0; i < n; i++)
        if(strcmp(list[i], bssid) == 0) return true;
    return false;
}

static void twin_load_trust(App* app) {
    app->trust_count = 0;
    File* f = storage_file_alloc(app->storage);
    if(storage_file_open(f, TWIN_TRUST_PATH, FSAM_READ, FSOM_OPEN_EXISTING)) {
        size_t bytes = storage_file_size(f);
        if(bytes > MAX_TWINS * 18) bytes = MAX_TWINS * 18;
        char chunk[18];
        char record[18];
        size_t len = 0;
        while(bytes && app->trust_count < MAX_TWINS) {
            size_t chunk_len = bytes < sizeof(chunk) ? bytes : sizeof(chunk);
            size_t got = storage_file_read(f, chunk, chunk_len);
            if(!got) break;
            bytes -= got;
            for(size_t i = 0; i < got; i++) {
                char c = chunk[i];
                if(c == '\n') {
                    if(len == 17) {
                        record[17] = '\0';
                        if(wifi_survey_is_valid_bssid(record) && app->trust_count < MAX_TWINS) {
                            copy_str(app->twin_trust[app->trust_count++], record, 18);
                        }
                    }
                    len = 0;
                } else if(len < 17) {
                    record[len++] = c;
                } else {
                    len = 18;
                }
            }
            if(got < chunk_len) break;
        }
    }
    storage_file_close(f);
    storage_file_free(f);
}

static void twin_trust_add(App* app, const char* bssid) {
    if(!wifi_survey_is_valid_bssid(bssid) || in_list(app->twin_trust, app->trust_count, bssid) ||
       app->trust_count >= MAX_TWINS) {
        return;
    }
    copy_str(app->twin_trust[app->trust_count++], bssid, 18);
    File* f = storage_file_alloc(app->storage);
    if(storage_file_open(f, TWIN_TRUST_PATH, FSAM_WRITE, FSOM_OPEN_APPEND)) {
        storage_file_write(f, bssid, 17);
        storage_file_write(f, "\n", 1);
    }
    storage_file_close(f);
    storage_file_free(f);
}

static const char* twin_kind_name(TwinKind k) {
    switch(k) {
    case TwinOpen:
        return "open copy";
    case TwinCloned:
        return "cloned address";
    case TwinOtherSec:
        return "other security";
    case TwinSameName:
        return "same name";
    default:
        return "";
    }
}

static void twin_log(App* app, const TwinModel* t) {
    char ssid[WIFI_CSV_ENCODED_CAP(sizeof(t->ssid))];
    char kind[WIFI_CSV_ENCODED_CAP(sizeof("other security"))];
    char bssid[WIFI_CSV_ENCODED_CAP(sizeof(t->bssid))];
    char auth[WIFI_CSV_ENCODED_CAP(sizeof(t->auth))];
    if(!wifi_csv_encode_text(t->ssid, ssid, sizeof(ssid)) ||
       !wifi_csv_encode_text(twin_kind_name(t->kind), kind, sizeof(kind)) ||
       !wifi_csv_encode_text(t->bssid, bssid, sizeof(bssid)) ||
       !wifi_csv_encode_text(t->auth, auth, sizeof(auth))) {
        return;
    }
    bool marked = csv_file_has_marker(app, TWIN_LOG_PATH);
    File* f = storage_file_alloc(app->storage);
    if(storage_file_open(f, TWIN_LOG_PATH, FSAM_WRITE, FSOM_OPEN_APPEND)) {
        size_t size = storage_file_size(f);
        if(size && !marked) {
            storage_file_close(f);
            storage_file_free(f);
            return;
        }
        if(size == 0) {
            const char* marker = CSV_FORMAT_MARKER "\n";
            const char* head = "time,ssid,kind,bssid,ch,rssi,auth\n";
            storage_file_write(f, marker, strlen(marker));
            storage_file_write(f, head, strlen(head));
        }
        DateTime dt;
        furi_hal_rtc_get_datetime(&dt);
        char line[320];
        int n = snprintf(
            line,
            sizeof(line),
            "%04d-%02d-%02d %02d:%02d:%02d,%s,%s,%s,%d,%d,%s\n",
            dt.year,
            dt.month,
            dt.day,
            dt.hour,
            dt.minute,
            dt.second,
            ssid,
            kind,
            bssid,
            t->ch,
            t->rssi,
            auth);
        if(n > 0 && (size_t)n < sizeof(line)) storage_file_write(f, line, (size_t)n);
    }
    storage_file_close(f);
    storage_file_free(f);
}

/* Called with app->lock held, on the scan results in scan_tmp. */
static void twin_check(App* app) {
    TwinModel worst = {0};
    for(int i = 0; i < app->scan_tmp_count; i++) {
        const ApInfo* e = &app->scan_tmp[i];
        for(int w = 0; w < app->watch_count; w++) {
            Watched* me = &app->watch[w];
            TwinKind k = TwinNone;
            if(strcmp(e->bssid, me->bssid) == 0) {
                for(int j = 0; j < app->scan_tmp_count; j++)
                    if(j != i && strcmp(app->scan_tmp[j].bssid, e->bssid) == 0 &&
                       app->scan_tmp[j].ch != e->ch)
                        k = TwinCloned;
                if(e->ch != me->ch) {
                    /* one channel change is a router re-tuning; going back again is two radios */
                    if(e->ch == me->prev_ch) k = TwinCloned;
                    me->prev_ch = me->ch;
                    me->ch = e->ch;
                }
            } else if(me->ssid[0] && strcmp(e->ssid, me->ssid) == 0) {
                bool known = false;
                for(int j = 0; j < app->watch_count && !known; j++)
                    known = strcmp(app->watch[j].bssid, e->bssid) == 0;
                if(known || in_list(app->twin_trust, app->trust_count, e->bssid)) continue;
                if(strcmp(e->auth, "OPEN") == 0 && strcmp(me->auth, "OPEN") != 0)
                    k = TwinOpen;
                else if(strcmp(e->auth, me->auth) != 0)
                    k = TwinOtherSec;
                else
                    k = TwinSameName;
            }
            if(k == TwinNone) continue;

            TwinModel t = {0};
            t.kind = k;
            copy_str(t.ssid, me->ssid, sizeof(t.ssid));
            copy_str(t.bssid, e->bssid, sizeof(t.bssid));
            copy_str(t.auth, e->auth, sizeof(t.auth));
            t.ch = e->ch;
            t.rssi = e->rssi;
            if(!in_list(app->twin_seen, app->seen_count, e->bssid) && app->seen_count < MAX_TWINS) {
                copy_str(app->twin_seen[app->seen_count++], e->bssid, 18);
                twin_log(app, &t);
                notification_message(app->notif, &sequence_error);
            }
            if(k > worst.kind || (k == worst.kind && e->rssi > worst.rssi)) worst = t;
            break;
        }
    }
    with_view_model(
        app->twin,
        TwinModel * m,
        {
            m->scans++;
            m->seen = app->seen_count;
            m->kind = worst.kind;
            copy_str(m->ssid, worst.ssid, sizeof(m->ssid));
            copy_str(m->bssid, worst.bssid, sizeof(m->bssid));
            copy_str(m->auth, worst.auth, sizeof(m->auth));
            m->ch = worst.ch;
            m->rssi = worst.rssi;
            if(worst.kind) m->msg[0] = 0;
        },
        true);
}

static void twin_start(App* app) {
    furi_mutex_acquire(app->lock, FuriWaitForever);
    app->watch_count = 0;
    for(int i = 0; i < app->ap_count && app->watch_count < MAX_WATCH; i++) {
        const ApInfo* ap = &app->aps[i];
        if(!ap->mine) continue;
        Watched* w = &app->watch[app->watch_count++];
        copy_str(w->ssid, ap->ssid, sizeof(w->ssid));
        copy_str(w->auth, ap->auth, sizeof(w->auth));
        copy_str(w->bssid, ap->bssid, sizeof(w->bssid));
        w->ch = ap->ch;
        w->prev_ch = 0;
    }
    app->seen_count = 0;
    app->scan_tmp_count = 0;
    app->twin_on = true;
    app->twin_pending = true;
    furi_mutex_release(app->lock);
    twin_load_trust(app);
    with_view_model(
        app->twin,
        TwinModel * m,
        {
            memset(m, 0, sizeof(*m));
            m->watching = app->watch_count;
            copy_str(m->ssid, app->watch[0].ssid, sizeof(m->ssid));
        },
        true);
    view_dispatcher_switch_to_view(app->vd, ViewTwin);
    send_cmd(app, "SCAN");
}

static void twin_draw(Canvas* canvas, void* model) {
    TwinModel* m = model;
    char t[40];
    canvas_clear(canvas);
    canvas_set_font(canvas, FontSecondary);
    canvas_draw_str(canvas, 0, 8, "Evil-twin watch");
    snprintf(t, sizeof(t), "scan %u", m->scans);
    canvas_draw_str_aligned(canvas, 127, 0, AlignRight, AlignTop, t);

    if(m->kind) {
        canvas_draw_rbox(canvas, 0, 11, 128, 15, 2);
        canvas_set_color(canvas, ColorWhite);
        canvas_set_font(canvas, FontPrimary);
        canvas_draw_str_aligned(
            canvas, 64, 19, AlignCenter, AlignCenter, m->kind >= TwinCloned ? "Evil twin!" : "Twin suspect");
        canvas_set_color(canvas, ColorBlack);
        canvas_set_font(canvas, FontSecondary);
        snprintf(t, sizeof(t), "%s: %s", twin_kind_name(m->kind), m->ssid[0] ? m->ssid : "<hidden>");
        canvas_draw_str(canvas, 0, 36, t);
        canvas_draw_str(canvas, 0, 45, m->bssid);
        snprintf(t, sizeof(t), "ch%d %d dBm %s", m->ch, m->rssi, m->auth);
        canvas_draw_str(canvas, 0, 54, t);
        canvas_draw_str(canvas, 0, 63, m->kind == TwinCloned ? "Back=stop" : "OK=it's mine");
    } else {
        canvas_set_font(canvas, FontPrimary);
        canvas_draw_str(canvas, 0, 23, m->scans ? "All clear" : "Scanning...");
        canvas_set_font(canvas, FontSecondary);
        if(m->watching > 1)
            snprintf(t, sizeof(t), "%s +%d", m->ssid[0] ? m->ssid : "<hidden>", m->watching - 1);
        else
            snprintf(t, sizeof(t), "%s", m->ssid[0] ? m->ssid : "<hidden>");
        canvas_draw_str(canvas, 0, 36, "Watching:");
        canvas_draw_str(canvas, 46, 36, t);
        canvas_draw_str(canvas, 0, 45, "Alerts on a copy of your");
        canvas_draw_str(canvas, 0, 54, "network's name or address.");
        canvas_draw_str(canvas, 0, 63, m->msg[0] ? m->msg : "Back=stop");
    }
    snprintf(t, sizeof(t), "seen %u", m->seen);
    canvas_draw_str_aligned(canvas, 127, 63, AlignRight, AlignBottom, t);
}

static bool twin_input(InputEvent* event, void* ctx) {
    App* app = ctx;
    if(event->type != InputTypeShort) return false;
    if(event->key == InputKeyBack) {
        app->twin_on = false;
        return false;
    }
    if(event->key != InputKeyOk) return false;
    char bssid[18] = {0};
    with_view_model(
        app->twin,
        TwinModel * m,
        {
            if(m->kind && m->kind != TwinCloned) {
                copy_str(bssid, m->bssid, sizeof(bssid));
                m->kind = TwinNone;
                copy_str(m->msg, "Trusted as yours", sizeof(m->msg));
            }
        },
        true);
    if(bssid[0]) twin_trust_add(app, bssid);
    return true;
}

/* Walking the same route as the last run? Suggest its next unused room name. */
static void default_spot_name(App* app, char* out, size_t cap) {
    for(int i = 0; i < app->prev_count; i++) {
        bool used = false;
        for(int j = 0; j < app->spot_count && !used; j++)
            used = strcmp(app->spots[j].name, app->prev[i].name) == 0;
        if(!used) {
            copy_str(out, app->prev[i].name, cap);
            return;
        }
    }
    snprintf(out, cap, "Spot %d", app->spot_count + 1);
}

static void name_done(void* ctx) {
    App* app = ctx;
    Spot sp = app->pending;
    copy_str(sp.name, app->name_buf, sizeof(sp.name));
    for(char* c = sp.name; *c; c++)
        if(*c == ',' || *c == '\t' || *c == '\n') *c = ' ';
    if(!sp.name[0]) snprintf(sp.name, sizeof(sp.name), "Spot %d", app->spot_count + 1);

    /* the same name again means the room was re-measured: replace it */
    int idx = -1;
    for(int i = 0; i < app->spot_count; i++)
        if(strcmp(app->spots[i].name, sp.name) == 0) idx = i;
    if(idx < 0 && app->spot_count < MAX_SPOTS) idx = app->spot_count++;
    if(idx >= 0) {
        app->spots[idx] = sp;
        save_spots(app, SPOTS_PATH, app->spots, app->spot_count);
        notification_message(app->notif, &sequence_single_vibro);
    }
    with_view_model(
        app->meter,
        MeterModel * m,
        {
            if(idx >= 0)
                snprintf(m->msg, sizeof(m->msg), "%s: %d", sp.name, sp.avg);
            else
                snprintf(m->msg, sizeof(m->msg), "Spot list full");
            m->spots = app->spot_count;
        },
        true);
    view_dispatcher_switch_to_view(app->vd, ViewMeter);
}

static bool meter_input(InputEvent* event, void* ctx) {
    App* app = ctx;
    if(event->type != InputTypeShort) return false;
    if(event->key == InputKeyBack) {
        send_cmd(app, "STOP");
        app->tracking = -1;
        return false; /* let the dispatcher go back */
    }
    if(event->key != InputKeyOk) return false;

    Spot sp = {0};
    bool ok = false;
    with_view_model(
        app->meter,
        MeterModel * m,
        {
            int sum = 0;
            int n = 0;
            int mn = 0;
            int mx = 0;
            for(int i = m->hist_len - 1; i >= 0 && i >= (int)m->hist_len - 8; i--) {
                int v = m->hist[i];
                if(!v) continue;
                sum += v;
                n++;
                if(!mn || v < mn) mn = v;
                if(!mx || v > mx) mx = v;
            }
            if(n && app->spot_count < MAX_SPOTS) {
                sp.avg = sum / n;
                sp.min = mn;
                sp.max = mx;
                copy_str(sp.ssid, m->ssid, sizeof(sp.ssid));
                ok = true;
            } else {
                snprintf(m->msg, sizeof(m->msg), n ? "Spot list full" : "No signal yet");
            }
        },
        true);
    if(ok) {
        /* the reading is taken now; naming it can take a while */
        app->pending = sp;
        default_spot_name(app, app->name_buf, sizeof(app->name_buf));
        text_input_reset(app->name_input);
        text_input_set_header_text(app->name_input, "Name this spot (room)");
        text_input_set_result_callback(
            app->name_input, name_done, app, app->name_buf, sizeof(app->name_buf), true);
        view_dispatcher_switch_to_view(app->vd, ViewName);
    }
    return true;
}

/* ===================== menus ===================== */

static void list_label(ApInfo* ap, char* out, size_t cap) {
    snprintf(out, cap, "%s %s %d %s", ap->mine ? "[*]" : "[ ]", ssid_label(ap), ap->rssi, ap->auth);
}

static void list_cb(void* ctx, uint32_t index) {
    App* app = ctx;
    char label[64];
    furi_mutex_acquire(app->lock, FuriWaitForever);
    if(index < app->ap_count) {
        app->aps[index].mine = !app->aps[index].mine;
        list_label(&app->aps[index], label, sizeof(label));
        submenu_change_item_label(app->list, index, label);
        save_mine(app);
        save_scan_csv(app);
    }
    furi_mutex_release(app->lock);
}

static void fill_list(App* app) {
    submenu_reset(app->list);
    char label[64];
    snprintf(label, sizeof(label), "%d networks - OK marks yours", app->ap_count);
    submenu_set_header(app->list, label);
    for(int i = 0; i < app->ap_count; i++) {
        list_label(&app->aps[i], label, sizeof(label));
        submenu_add_item(app->list, label, i, list_cb, app);
    }
    if(!app->ap_count) submenu_add_item(app->list, "Nothing found", 0, NULL, NULL);
}

static void pick_cb(void* ctx, uint32_t index) {
    App* app = ctx;
    int i = app->pick_map[index];
    ApInfo* ap = &app->aps[i];
    if(app->pick_guard) {
        with_view_model(
            app->guard,
            GuardModel * m,
            {
                memset(m, 0, sizeof(*m));
                copy_str(m->ssid, ap->ssid, sizeof(m->ssid));
                copy_str(m->bssid, ap->bssid, sizeof(m->bssid));
                m->ch = ap->ch;
            },
            true);
        send_ap_cmd(app, "GUARD", ap);
        view_dispatcher_switch_to_view(app->vd, ViewGuard);
        return;
    }
    app->tracking = i;
    with_view_model(
        app->meter,
        MeterModel * m,
        {
            memset(m, 0, sizeof(*m));
            copy_str(m->ssid, ap->ssid, sizeof(m->ssid));
            copy_str(m->bssid, ap->bssid, sizeof(m->bssid));
            m->ch = ap->ch;
            m->spots = app->spot_count;
        },
        true);
    send_ap_cmd(app, "TRACK", ap);
    view_dispatcher_switch_to_view(app->vd, ViewMeter);
}

static void fill_pick(App* app) {
    submenu_reset(app->pick);
    submenu_set_header(app->pick, app->pick_guard ? "Guard which network?" : "Measure which network?");
    int any_mine = 0;
    for(int i = 0; i < app->ap_count; i++)
        if(app->aps[i].mine) any_mine++;
    int n = 0;
    char label[64];
    for(int i = 0; i < app->ap_count; i++) {
        if(any_mine && !app->aps[i].mine) continue;
        app->pick_map[n] = i;
        snprintf(label, sizeof(label), "%s ch%d %d", ssid_label(&app->aps[i]), app->aps[i].ch, app->aps[i].rssi);
        submenu_add_item(app->pick, label, n, pick_cb, app);
        n++;
    }
}

static void start_inspections(App* app) {
    app->inspect_len = 0;
    app->inspect_pos = 0;
    for(int i = 0; i < app->ap_count; i++)
        if(app->aps[i].mine) app->inspect_queue[app->inspect_len++] = i;
    if(!app->inspect_len) {
        security_report(app, app->text_buf);
        show_text(app, furi_string_get_cstr(app->text_buf));
        return;
    }
    app->inspecting = true;
    furi_string_printf(app->text_buf, "Reading router beacons...\n1/%d", app->inspect_len);
    show_text(app, furi_string_get_cstr(app->text_buf));
    ApInfo* ap = &app->aps[app->inspect_queue[0]];
    send_ap_cmd(app, "INSPECT", ap);
}

static void start_bg_scan(App* app) {
    furi_mutex_acquire(app->lock, FuriWaitForever);
    bool busy = app->twin_pending || app->chart_rescan || app->inspecting;
    if(!busy) {
        app->bg_scan = true;
        app->scan_tmp_count = 0;
    }
    furi_mutex_release(app->lock);
    if(!busy) send_cmd(app, "SCAN");
}

/* Tools need scan results. Until the startup scan lands, park the choice and run it after. */
static bool wait_for_scan(App* app, uint32_t index) {
    if(app->scanned) return false;
    app->pending_menu = index + 1;
    if(!app->bg_scan) start_bg_scan(app);
    show_text(
        app,
        "Finding your networks...\n\nThis takes a few seconds after the app opens, then the tool starts by itself.\n\n"
        "If it stays here, check the Wi-Fi Devboard is plugged in and flashed with the Wi-Fi Survey firmware.");
    return true;
}

static void main_menu_cb(void* ctx, uint32_t index) {
    App* app = ctx;
    switch(index) {
    case MenuScan:
        app->pending_menu = 0;
        if(app->bg_scan) {
            /* the startup scan is already running: show its result as the list */
            app->bg_scan = false;
            app->list_scan = true;
            show_text(app, "Scanning 2.4 GHz...");
            break;
        }
        furi_string_set_str(
            app->text_buf,
            "Scanning 2.4 GHz...\n\nIf this stays here, check the Wi-Fi Devboard is plugged in "
            "and flashed with the Wi-Fi Survey firmware.");
        show_text(app, furi_string_get_cstr(app->text_buf));
        furi_mutex_acquire(app->lock, FuriWaitForever);
        app->twin_on = false;
        app->chart_rescan = false;
        app->twin_pending = false;
        app->scan_tmp_count = 0;
        app->list_scan = true;
        furi_mutex_release(app->lock);
        send_cmd(app, "SCAN");
        break;
    case MenuMeter:
    case MenuGuard:
        if(wait_for_scan(app, index)) break;
        app->pick_guard = index == MenuGuard;
        fill_pick(app);
        view_dispatcher_switch_to_view(app->vd, ViewPick);
        break;
    case MenuPlacement:
        placement_report(app, app->text_buf);
        save_text(app, REPORT_PATH, furi_string_get_cstr(app->text_buf));
        show_text(app, furi_string_get_cstr(app->text_buf));
        break;
    case MenuChart:
        if(wait_for_scan(app, index)) break;
        chart_fill(app);
        view_dispatcher_switch_to_view(app->vd, ViewChart);
        break;
    case MenuTwin: {
        if(wait_for_scan(app, index)) break;
        int mine = 0;
        for(int i = 0; i < app->ap_count; i++)
            if(app->aps[i].mine && app->aps[i].ssid[0]) mine++;
        if(!mine) {
            show_text(app, "= Evil-twin watch\n\n[CHK] Mark at least one named network as yours first, in 'Scan & pick my networks'.\n");
            break;
        }
        twin_start(app);
        break;
    }
    case MenuNewRun:
        if(!app->spot_count) {
            show_text(
                app,
                "= New placement run\n\nNo spots in this run yet. Measure with 'Signal meter' first.\n");
            break;
        }
        memcpy(app->prev, app->spots, sizeof(Spot) * app->spot_count);
        app->prev_count = app->spot_count;
        save_spots(app, SPOTS_BEFORE_PATH, app->prev, app->prev_count);
        app->spot_count = 0;
        save_spots(app, SPOTS_PATH, app->spots, 0);
        furi_string_printf(
            app->text_buf,
            "= New placement run\n\n"
            "[OK] Kept %d spots as 'before'.\n\n"
            "# Next\n"
            "- Move the router\n"
            "- Signal meter: measure the same rooms. Their names are suggested in the same order.\n"
            "- Placement report: see before and after per room\n",
            app->prev_count);
        show_text(app, furi_string_get_cstr(app->text_buf));
        break;
    case MenuSecurity:
        if(wait_for_scan(app, index)) break;
        start_inspections(app);
        break;
    }
}

static bool custom_event_cb(void* ctx, uint32_t event) {
    App* app = ctx;
    if(event == EvTwinScan) {
        furi_mutex_acquire(app->lock, FuriWaitForever);
        if(app->twin_on) twin_check(app);
        app->scan_tmp_count = 0;
        if(app->twin_on) app->twin_pending = true;
        furi_mutex_release(app->lock);
        if(app->twin_on) send_cmd(app, "SCAN");
        return true;
    }
    if(event == EvReady) {
        if(!app->scanned) start_bg_scan(app);
        return true;
    }
    if(event == EvScanDone && app->bg_scan) {
        app->bg_scan = false;
        uint8_t pending = app->pending_menu;
        app->pending_menu = 0;
        if(pending) main_menu_cb(app, pending - 1);
        return true;
    }
    if(event == EvScanDone && app->chart_rescan) {
        app->chart_rescan = false;
        chart_fill(app);
        view_dispatcher_switch_to_view(app->vd, ViewChart);
        return true;
    }
    if(event == EvScanDone && !app->list_scan) return true;
    if(event == EvScanDone) {
        app->list_scan = false;
        furi_mutex_acquire(app->lock, FuriWaitForever);
        fill_list(app);
        furi_mutex_release(app->lock);
        view_dispatcher_switch_to_view(app->vd, ViewList);
        return true;
    }
    if(event == EvInspectDone && app->inspecting) {
        app->inspect_pos++;
        if(app->inspect_pos < app->inspect_len) {
            furi_string_printf(
                app->text_buf, "Reading router beacons...\n%d/%d", app->inspect_pos + 1, app->inspect_len);
            show_text(app, furi_string_get_cstr(app->text_buf));
            ApInfo* ap = &app->aps[app->inspect_queue[app->inspect_pos]];
            send_ap_cmd(app, "INSPECT", ap);
        } else {
            app->inspecting = false;
            furi_mutex_acquire(app->lock, FuriWaitForever);
            security_report(app, app->text_buf);
            furi_mutex_release(app->lock);
            FuriString* full = furi_string_alloc_set(app->text_buf);
            FuriString* place = furi_string_alloc();
            placement_report(app, place);
            furi_string_cat_printf(full, "\n%s", furi_string_get_cstr(place));
            save_text(app, REPORT_PATH, furi_string_get_cstr(full));
            furi_string_free(place);
            furi_string_free(full);
            furi_string_cat_str(app->text_buf, "\nSaved: apps_data/wifi_survey/report.txt\n");
            show_text(app, furi_string_get_cstr(app->text_buf));
            notification_message(app->notif, &sequence_success);
        }
        return true;
    }
    return false;
}

static uint32_t prev_meter(void* ctx) {
    UNUSED(ctx);
    return ViewMeter;
}

static uint32_t prev_main(void* ctx) {
    UNUSED(ctx);
    return ViewMain;
}

static uint32_t prev_exit(void* ctx) {
    UNUSED(ctx);
    return VIEW_NONE;
}

/* ===================== app ===================== */

int32_t wifi_survey_app(void* p) {
    UNUSED(p);
    App* app = malloc(sizeof(App));
    memset(app, 0, sizeof(App));
    app->tracking = -1;
    app->lock = furi_mutex_alloc(FuriMutexTypeNormal);
    app->text_buf = furi_string_alloc();
    app->storage = furi_record_open(RECORD_STORAGE);
    app->notif = furi_record_open(RECORD_NOTIFICATION);
    app->spot_count = load_spots(app, SPOTS_PATH, app->spots);
    app->prev_count = load_spots(app, SPOTS_BEFORE_PATH, app->prev);

    /* free the GPIO UART from the expansion-module service, power the board */
    app->expansion = furi_record_open(RECORD_EXPANSION);
    expansion_disable(app->expansion);
    if(!furi_hal_power_is_otg_enabled()) {
        app->otg_enabled_by_us = furi_hal_power_enable_otg();
    }

    /* GUI */
    app->gui = furi_record_open(RECORD_GUI);
    app->vd = view_dispatcher_alloc();
    view_dispatcher_set_event_callback_context(app->vd, app);
    view_dispatcher_set_custom_event_callback(app->vd, custom_event_cb);
    view_dispatcher_attach_to_gui(app->vd, app->gui, ViewDispatcherTypeFullscreen);

    app->main_menu = submenu_alloc();
    submenu_set_header(app->main_menu, "Wi-Fi Survey");
    submenu_add_item(app->main_menu, "Scan & pick my networks", MenuScan, main_menu_cb, app);
    submenu_add_item(app->main_menu, "Signal meter", MenuMeter, main_menu_cb, app);
    submenu_add_item(app->main_menu, "Placement report", MenuPlacement, main_menu_cb, app);
    submenu_add_item(app->main_menu, "Security check", MenuSecurity, main_menu_cb, app);
    submenu_add_item(app->main_menu, "New placement run", MenuNewRun, main_menu_cb, app);
    submenu_add_item(app->main_menu, "Deauth guard", MenuGuard, main_menu_cb, app);
    submenu_add_item(app->main_menu, "Evil-twin watch", MenuTwin, main_menu_cb, app);
    submenu_add_item(app->main_menu, "Channel chart", MenuChart, main_menu_cb, app);
    view_set_previous_callback(submenu_get_view(app->main_menu), prev_exit);
    view_dispatcher_add_view(app->vd, ViewMain, submenu_get_view(app->main_menu));

    app->list = submenu_alloc();
    view_set_previous_callback(submenu_get_view(app->list), prev_main);
    view_dispatcher_add_view(app->vd, ViewList, submenu_get_view(app->list));

    app->pick = submenu_alloc();
    view_set_previous_callback(submenu_get_view(app->pick), prev_main);
    view_dispatcher_add_view(app->vd, ViewPick, submenu_get_view(app->pick));

    app->report = view_alloc();
    view_set_context(app->report, app);
    view_allocate_model(app->report, ViewModelTypeLocking, sizeof(ReportModel));
    view_set_draw_callback(app->report, report_draw);
    view_set_input_callback(app->report, report_input);
    view_set_previous_callback(app->report, prev_main);
    view_dispatcher_add_view(app->vd, ViewText, app->report);

    app->meter = view_alloc();
    view_set_context(app->meter, app);
    view_allocate_model(app->meter, ViewModelTypeLocking, sizeof(MeterModel));
    view_set_draw_callback(app->meter, meter_draw);
    view_set_input_callback(app->meter, meter_input);
    view_set_previous_callback(app->meter, prev_main);
    view_dispatcher_add_view(app->vd, ViewMeter, app->meter);

    app->name_input = text_input_alloc();
    view_set_previous_callback(text_input_get_view(app->name_input), prev_meter);
    view_dispatcher_add_view(app->vd, ViewName, text_input_get_view(app->name_input));

    app->guard = view_alloc();
    view_set_context(app->guard, app);
    view_allocate_model(app->guard, ViewModelTypeLocking, sizeof(GuardModel));
    view_set_draw_callback(app->guard, guard_draw);
    view_set_input_callback(app->guard, guard_input);
    view_set_previous_callback(app->guard, prev_main);
    view_dispatcher_add_view(app->vd, ViewGuard, app->guard);

    app->twin = view_alloc();
    view_set_context(app->twin, app);
    view_allocate_model(app->twin, ViewModelTypeLocking, sizeof(TwinModel));
    view_set_draw_callback(app->twin, twin_draw);
    view_set_input_callback(app->twin, twin_input);
    view_set_previous_callback(app->twin, prev_main);
    view_dispatcher_add_view(app->vd, ViewTwin, app->twin);

    app->chart = view_alloc();
    view_set_context(app->chart, app);
    view_allocate_model(app->chart, ViewModelTypeLocking, sizeof(ChartModel));
    view_set_draw_callback(app->chart, chart_draw);
    view_set_input_callback(app->chart, chart_input);
    view_set_previous_callback(app->chart, prev_main);
    view_dispatcher_add_view(app->vd, ViewChart, app->chart);

    app->rx_stream = furi_stream_buffer_alloc(2048, 1);
    app->worker = furi_thread_alloc_ex("WifiSurveyRx", 2048, worker_thread, app);
    furi_thread_start(app->worker);

    app->serial = furi_hal_serial_control_acquire(FuriHalSerialIdUsart);
    furi_check(app->serial);
    furi_hal_serial_init(app->serial, 115200);
    furi_hal_serial_async_rx_start(app->serial, rx_callback, app, false);

    send_cmd(app, "PING");
    view_dispatcher_switch_to_view(app->vd, ViewMain);
    view_dispatcher_run(app->vd);

    /* teardown */
    send_cmd(app, "STOP");
    furi_hal_serial_tx_wait_complete(app->serial);

    furi_hal_serial_async_rx_stop(app->serial);
    furi_hal_serial_deinit(app->serial);
    furi_hal_serial_control_release(app->serial);

    furi_thread_flags_set(furi_thread_get_id(app->worker), WorkerEvtStop);
    furi_thread_join(app->worker);
    furi_thread_free(app->worker);
    furi_stream_buffer_free(app->rx_stream);

    view_dispatcher_remove_view(app->vd, ViewMain);
    view_dispatcher_remove_view(app->vd, ViewList);
    view_dispatcher_remove_view(app->vd, ViewPick);
    view_dispatcher_remove_view(app->vd, ViewText);
    view_dispatcher_remove_view(app->vd, ViewMeter);
    view_dispatcher_remove_view(app->vd, ViewGuard);
    view_dispatcher_remove_view(app->vd, ViewTwin);
    view_dispatcher_remove_view(app->vd, ViewChart);
    view_dispatcher_remove_view(app->vd, ViewName);
    submenu_free(app->main_menu);
    submenu_free(app->list);
    submenu_free(app->pick);
    with_view_model(app->report, ReportModel * m, { free(m->text); }, false);
    view_free(app->report);
    view_free(app->meter);
    view_free(app->guard);
    view_free(app->twin);
    view_free(app->chart);
    text_input_free(app->name_input);
    view_dispatcher_free(app->vd);
    furi_record_close(RECORD_GUI);

    if(app->otg_enabled_by_us) furi_hal_power_disable_otg();
    expansion_enable(app->expansion);
    furi_record_close(RECORD_EXPANSION);
    furi_record_close(RECORD_NOTIFICATION);
    furi_record_close(RECORD_STORAGE);
    furi_string_free(app->text_buf);
    furi_mutex_free(app->lock);
    free(app);
    return 0;
}
