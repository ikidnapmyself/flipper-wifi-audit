# Flipper Wi-Fi Audit

**[Website](https://ikidnapmyself.github.io/flipper-wifi-audit/)** · [Setup and browser flasher](https://ikidnapmyself.github.io/flipper-wifi-audit/setup.html) · [Checkup](https://ikidnapmyself.github.io/flipper-wifi-audit/checkup.html) · [Heatmap](https://ikidnapmyself.github.io/flipper-wifi-audit/heatmap.html) · [Download the latest release](https://github.com/ikidnapmyself/flipper-wifi-audit/releases/latest)

A small Wi-Fi survey toolkit for your own home network:

- **Scan & pick my networks**: list nearby 2.4 GHz networks and mark the ones that are yours. The Flipper remembers them.
- **Signal meter**: live signal strength (dBm) of one access point, with a quality word, a bar and a history graph. Press **OK** in each room to save a reading.
- **Placement report**: rooms ranked by signal, with advice on where to move the router or add a mesh node.
- **Security check**: reads your router's beacon and grades its settings (encryption mode, TKIP, WPS, PMF/802.11w, WPA3 transition, hidden SSID, look-alike "evil twin" networks, channel overlap). Gives a score out of 100 and a letter grade.
- **Deauth guard**: watches one of your networks for deauthentication and disassociation floods, the frames used to kick devices off Wi-Fi. Vibrates and flashes red on an attack, shows the attacker's signal strength so you can walk toward it, and logs each attack to `deauth_log_v2.csv`.
- **Evil-twin watch**: keeps rescanning and alerts when a copy of one of your networks appears: an open network with your name, your router's address on two channels, or your name from an address you don't own.
- **Channel chart**: bars for how crowded channels 1 to 13 are, with your channel marked and a suggestion among 1, 6 and 11.

Reports are saved to the SD card at `apps_data/wifi_survey/report.txt`, `spots.csv` and `spots_before.csv`, deauth attacks to `deauth_log_v2.csv`, evil twins to `twin_log_v2.csv`. Existing `deauth_log.csv` and `twin_log.csv` files are left untouched. New CSV files marked `#wifi-survey-csv=percent-v1` percent-encode text fields to prevent column and spreadsheet-formula injection; the web pages decode these fields.

Scans are active: the devboard sends standard Wi-Fi probe requests to discover networks. Monitoring received frames is passive; the firmware does not send deauth, beacon or attack frames.

## Requirements

- Flipper Zero on official firmware 1.5 or newer
- Flipper Wi-Fi Devboard (ESP32-S2)
- Chrome or Edge, only for the browser flasher and the checkup and heatmap pages

## What's in the folder

| Path | What it is |
|---|---|
| `esp32_firmware/` | ESP-IDF project for the Wi-Fi Devboard (ESP32-S2) |
| `esp32_firmware/wifi_survey_esp32s2_merged.bin` | Ready-built firmware, one file, flash at offset `0x0` |
| `flipper_app/` | Flipper app source (`wifi_survey.c`, `application.fam`) |

> 📋 Step-by-step diagrams for flashing, installing and publishing: [DEPLOY.md](DEPLOY.md)

## 1. Flash the Wi-Fi Devboard

This replaces the board's current firmware (by default the Black Magic debugger). You can put Black Magic back later with Flipper's official instructions.

1. Unplug the devboard from the Flipper.
2. Hold the **BOOT** button, press and release **RESET**, then release **BOOT**. The board is now in download mode.
3. Connect the devboard to your computer with USB-C.
4. Flash the ready-built file:
   ```
   uv tool install esptool
   esptool --chip esp32s2 write_flash 0x0 wifi_survey_esp32s2_merged.bin
   ```
   (Without Python, a browser-based esptool such as Espressif's ESP Launchpad does the same: pick the file and offset `0x0`.)
5. Press **RESET** and plug the board back into the Flipper.

To build it yourself instead, see the ESP-IDF 5.3.2 build instructions in [DEPLOY.md](DEPLOY.md).

## 2. Build and install the Flipper app

```
uv tool install ufbt
cd flipper_app
ufbt update          # downloads the SDK that matches release firmware
ufbt launch          # builds wifi_survey.fap and starts it on a USB-connected Flipper
```

Or copy `flipper_app/dist/wifi_survey.fap` to `SD/apps/GPIO/` with qFlipper. It shows up under **Apps → GPIO → Wi-Fi Survey**.

Written for official Flipper firmware 1.5.x. It should work on Momentum and Unleashed too, since it only uses the public API.

## 3. Use it

### Find the best place for your router
1. First time only: **Scan & pick my networks** → press **OK** on each of your networks so it shows `[*]`. Press **Back**. The app remembers them and rescans by itself each time it opens.
2. **Signal meter** → pick your network.
3. Walk to each room. Hold the Flipper still at chest height for 2 to 3 seconds, then press **OK** and type the room name. On a later run the previous names are suggested in order, and saving an existing name replaces it.
4. **Placement report** shows each spot and what to do about weak ones.
5. **New placement run** keeps the current rooms as "before". Move the router, measure the same rooms by name, and the placement report shows each room's change, like `Kitchen -71 -> -58 +13`.
6. For a picture, open `docs/heatmap.html` (or the Pages site's Heatmap link), drop `spots.csv` and optionally `spots_before.csv` and a floor plan, and click to place each room. The signal is painted between rooms, and the Change view shows what moving the router did. Files stay in the browser.

How to read the numbers:

| dBm | Means |
|---|---|
| -30 to -50 | Excellent |
| -50 to -60 | Good |
| -60 to -67 | Fair. Fine for video calls |
| -67 to -75 | Weak. Streaming may stutter |
| below -75 | Very weak. Expect dropouts |

Tips for placement: put the router high and central, out of cabinets, and away from microwaves, mirrors, aquariums and thick or concrete walls. If one router can't cover the home, add a mesh node halfway to the weakest spot instead of an old-style repeater.

### Check your Wi-Fi security
1. Mark your networks (step 1 above).
2. **Security check**. The board tunes to each of your networks and reads a beacon, which takes about 1 to 4 seconds each.
3. Read the report. Each network gets a header with its grade, then one line per finding, tagged `CRIT`, `HIGH`, `MED`, `LOW`, `INFO`, `CHK` (check this yourself) or `OK`. Scroll with Up and Down, page with Left and Right.

What each check means:

| Check | Why it matters | Fix in router settings |
|---|---|---|
| Open / WEP | No or breakable encryption | WPA2-AES or WPA3 |
| WPA1 / TKIP / mixed mode | Old, weak cipher kept on for ancient devices | "WPA2 (AES)" only, or "WPA2/WPA3" |
| WPS on | The 8-digit PIN can be brute-forced | Turn WPS off |
| No PMF (802.11w) | Anyone can kick devices off with deauth frames | PMF "optional" or "required" (WPA3 forces it) |
| WPA3 transition | Old clients still use WPA2, so a downgrade is possible | WPA3-only once all devices support it |
| Hidden SSID | Gives no protection and makes phones broadcast the name | Not a fix by itself |
| Same name, different security | Someone may be imitating your network (evil twin) | Investigate. Mark your own extenders as yours |
| Channel overlap | Slower Wi-Fi from neighbours | Use the "least busy" channel the report suggests (1, 6 or 11) |

What radio can't check, and you should check by hand: Wi-Fi password strength (12+ characters, not a word or date), router admin password changed from default, router firmware updates, UPnP and remote admin off, and a guest network for smart-home gadgets.

### Watch for deauth attacks
1. Mark your networks, then open **Deauth guard** and pick one.
2. Leave the Flipper near the router. "All quiet" with a beacon count means it is listening.
3. A few deauths now and then are normal: a phone leaving, the router dropping an idle client. The alert fires on 10 or more in one second, or 30 or more in ten.
4. On an alert, watch `src dBm` while you walk. It rises as you get closer to the sender.

With PMF required (see the security check), your devices ignore forged deauths, so an alert means someone is trying, not succeeding.

### Watch for evil twins
1. Mark every router and mesh node you own in **Scan & pick my networks**.
2. Open **Evil-twin watch**. It rescans every few seconds and shows "All clear" while nothing is wrong.
3. It alerts once per address, logs to `twin_log_v2.csv`, and names the kind:
   - **open copy**: your network's name with no password. The classic evil twin.
   - **cloned address**: your router's own address heard on two channels.
   - **other security**: your name with different security.
   - **same name**: your name and security from an address you didn't mark. Often a neighbour with the same default name, or your own unmarked mesh node.
4. Press **OK** on a find that is yours. It goes to `twin_trust.txt` and won't alert again.

Hidden networks can't be watched by name.

### Pick a quieter channel
1. Scan where you use Wi-Fi most, then open **Channel chart**. Press **OK** to rescan from another room.
2. Each bar is how busy that channel is. A neighbour counts on its own channel and, less and less, on the four each side, since 2.4 GHz channels overlap. Stronger neighbours count more. Your own networks aren't counted.
3. Your channel is the boxed column with a dot. The bottom line suggests a move only to 1, 6 or 11, the three channels that don't overlap, and only when yours is clearly busier.

### See everything on one page
Open `docs/checkup.html` (the Pages site's Checkup link), plug the Flipper in by USB, close qFlipper and press **Read from Flipper** (Chrome or Edge, Web Serial). Or copy `apps_data/wifi_survey/` off with qFlipper and drop the files on it. It shows each network's grade, one to-do list across all of them, room coverage with before and after, deauth attacks per day, evil-twin finds, and channel crowding with your strongest neighbours. The channel part reads `scan.csv`, which the app writes after every scan. Files stay in the browser.

## Limits

- **2.4 GHz only.** The ESP32-S2 can't see 5 GHz or 6 GHz networks. If your router has a 5 GHz band, give it the same security settings.
- MAC addresses of phones are often randomized, but access points are not, so marking "mine" by BSSID works.
- Only test networks you own or have permission to test.

## How the two halves talk

UART at 115200 baud on GPIO pins 13/14. The Flipper sends `PING`, `SCAN`, `TRACK <bssid> <ch>`, `INSPECT <bssid> <ch>`, `GUARD <bssid> <ch>` and `STOP`. The board answers with lines that start with `#` (`#AP`, `#SCANEND`, `#RSSI`, `#IE`, `#GUARD`). The full format is in the comment at the top of `esp32_firmware/main/main.c`. The same lines are a good log for training the tiny AI models from the earlier plan.

## License

MIT. See [LICENSE](LICENSE).
