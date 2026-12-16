# Deploy, install and publish

How the code gets from this repo onto your Flipper, and later out to other people.

```mermaid
flowchart LR
    subgraph REPO["📁 This repo"]
        FW["esp32_firmware/<br/>main.c"]
        APP["flipper_app/<br/>wifi_survey.c"]
    end
    subgraph BUILD["🔨 Build on your Mac"]
        BIN["wifi_survey_esp32s2_merged.bin"]
        FAP["dist/wifi_survey.fap"]
    end
    subgraph DEVICE["📟 Your hardware"]
        DB["Wi-Fi Devboard<br/>(ESP32-S2)"]
        FZ["Flipper Zero<br/>SD: apps/GPIO/"]
    end
    subgraph PUBLISH["🌍 Other people"]
        REL["GitHub Release<br/>.bin + .fap"]
        CAT["Flipper Apps Catalog"]
    end

    FW -- "idf.py build" --> BIN
    APP -- "ufbt" --> FAP
    BIN -- "esptool, USB-C" --> DB
    FAP -- "ufbt launch, USB" --> FZ
    DB <-- "UART 115200<br/>pins 13/14" --> FZ
    BIN --> REL
    FAP --> REL
    APP -. "manifest PR" .-> CAT
```

| Stage | You need | Time |
|---|---|---|
| [0. Tools](#0-install-the-tools-once) | Python 3, USB-C cable | 5 min, once |
| [1. Flash the devboard](#1-flash-the-wi-fi-devboard) | Devboard, ready-built `.bin` | 2 min |
| [2. Install the app](#2-install-the-flipper-app) | Flipper on USB | 2 min |
| [3. Smoke test](#3-smoke-test) | Both plugged together | 1 min |
| [4. Publish](#4-publish) | GitHub, a release tag | when ready |

---

## 0. Install the tools once

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh   # skip if you already have uv
uv tool install esptool                             # flashes the ESP32-S2
uv tool install ufbt                                # builds Flipper apps
```

ESP-IDF is only needed if you change `main.c`. The ready-built `.bin` covers everything else.

| Tool | Used for | Needed when |
|---|---|---|
| `esptool` | Writing firmware to the devboard | Always |
| `ufbt` | Building and installing the `.fap` | Always |
| ESP-IDF 5.3.2 | Rebuilding the firmware | Only after editing `esp32_firmware/` |
| qFlipper | Copying files by hand, updating Flipper firmware | Optional |

---

## 1. Flash the Wi-Fi Devboard

```mermaid
flowchart LR
    A["🔌 Unplug board<br/>from Flipper"] --> B["⬇️ Hold BOOT"]
    B --> C["🔁 Tap RESET"]
    C --> D["⬆️ Release BOOT"]
    D --> E["💻 USB-C to Mac"]
    E --> F["⚡ esptool write_flash"]
    F --> G["🔁 Tap RESET"]
    G --> H["📟 Back on Flipper"]
```

```bash
cd esp32_firmware
esptool --chip esp32s2 write_flash 0x0 wifi_survey_esp32s2_merged.bin
```

On esptool 4.x the command is `esptool.py`. If more than one USB device is plugged in, add `--port /dev/cu.usbmodemXXXX`. Run `ls /dev/cu.usb*` before and after plugging in the board to see which one it is.

> ⚠️ This replaces the board's stock Black Magic debugger firmware. Flipper's docs explain how to put it back.

**Rebuilding from source** with the ESP-IDF 5.3.2 Docker image, from the repository root:

```bash
docker run --rm -v "$PWD:/project" -w /project/esp32_firmware espressif/idf@sha256:5b8f58d9d9caa45b689a31a0b6a0cc53b84594e0ba5fdd8d28eeef7d6123242a \
  bash -c 'idf.py set-target esp32s2 && idf.py build && cd build && esptool.py --chip esp32s2 merge_bin -o ../wifi_survey_esp32s2_merged.bin @flash_args'
```

---

## 2. Install the Flipper app

```mermaid
flowchart LR
    A["🔒 Close qFlipper<br/>(it holds the port)"] --> B["🔌 Flipper USB to Mac"]
    B --> C["ufbt update<br/>(first time only)"]
    C --> D["ufbt launch"]
    D --> E["✅ App opens on Flipper"]
```

```bash
cd flipper_app
ufbt update     # first time: downloads the SDK for release firmware
ufbt launch     # builds, copies to SD, starts the app
```

After this it lives under **Apps → GPIO → Wi-Fi Survey**.

| Your Flipper firmware | Do this |
|---|---|
| Official release 1.5.x | `ufbt update` (default) |
| Official dev branch | `ufbt update --channel=dev` |
| Momentum / Unleashed | Use that firmware's SDK, or copy the `.fap` by hand |

**By hand:** run `ufbt` alone, then copy `flipper_app/dist/wifi_survey.fap` to `SD/apps/GPIO/` with qFlipper.

> ⚠️ An "API mismatch" error on the Flipper means the app was built for a different firmware version. Update the Flipper or run `ufbt update` again for the matching channel.

---

## 3. Smoke test

```mermaid
sequenceDiagram
    participant F as 📟 Flipper app
    participant B as 📡 Devboard
    F->>B: PING
    B-->>F: #READY|1
    F->>B: SCAN
    B-->>F: #AP|...  (one per network)
    B-->>F: #SCANEND|n
```

- [ ] Devboard plugged into the Flipper GPIO header, Flipper on
- [ ] Open **Wi-Fi Survey → Scan & pick my networks**
- [ ] Your own network shows up within a few seconds
- [ ] **Signal meter** shows a dBm value that changes as you move

| Symptom | Likely cause | Fix |
|---|---|---|
| "No board" or no reply to PING | Old firmware still on the board | Repeat step 1 |
| Scan finds nothing | Board not fully seated | Reseat it on the header, restart the app |
| Only some networks show | They're on 5 GHz | Expected. The ESP32-S2 only sees 2.4 GHz |
| esptool can't connect | Board not in download mode | Redo the BOOT + RESET sequence |

---

## 4. Publish

```mermaid
flowchart TD
    T["🏷️ git tag v0.1.0"] --> R["📦 GitHub Release"]
    R --> R1["attach wifi_survey_esp32s2_merged.bin"]
    R --> R2["attach wifi_survey.fap<br/>(note the firmware version)"]
    T --> C{"Submit to the<br/>Flipper Apps Catalog?"}
    C -- yes --> C1["Add icon, author, URL<br/>to application.fam"]
    C1 --> C2["Add screenshots<br/>and a changelog"]
    C2 --> C3["PR a manifest to<br/>flipper-application-catalog"]
    C -- no --> D["Done: people<br/>download from Releases"]
```

### GitHub Release

1. Check out the exact source to be tagged. Bump both `fap_version` and the web flasher manifest version to match.
2. Build both files (steps 1 and 2). Record the ESP-IDF image digest, `ufbt` version, exact Flipper SDK version and build environment in the release notes; `ufbt update` alone follows a moving release channel and is not a reproducible SDK pin.
3. Copy the merged firmware to `docs/firmware/wifi_survey_esp32s2_merged.bin` and verify it matches the release asset. Publish SHA-256 checksums for both assets in the release notes:

```bash
cp esp32_firmware/wifi_survey_esp32s2_merged.bin docs/firmware/
cmp esp32_firmware/wifi_survey_esp32s2_merged.bin docs/firmware/wifi_survey_esp32s2_merged.bin
sha256sum esp32_firmware/wifi_survey_esp32s2_merged.bin flipper_app/dist/wifi_survey.fap
```

4. Commit the matching web firmware and tag that commit. Attach both assets and the checksums to the GitHub Release. Independently rebuild from the tag and compare the hashes before claiming byte-for-byte reproducibility; it has not yet been established for the existing releases.

The firmware files checked in at v0.2 matched that release asset's SHA-256 (`d578c806f16bca22feedcabab6b2704fb17238b77068666b12bf22c9dbdbb255`). This verifies equality, not provenance or reproducibility.

### Flipper Apps Catalog

The catalog builds the app from your source at a pinned commit, so users install it from the Flipper mobile app or lab.flipper.net. Before submitting:

- [ ] `application.fam` has `fap_icon` (10×10 PNG), `fap_author` and `fap_weburl`
- [ ] Screenshots taken with qFlipper
- [ ] A short app README and changelog in the repo
- [ ] The README says the app needs the Wi-Fi Devboard with this firmware
- [ ] It builds cleanly with `ufbt` against the current release SDK

Then open a PR to [flipperdevices/flipper-application-catalog](https://github.com/flipperdevices/flipper-application-catalog) with a manifest pointing at your repo and commit. Their contributing guide lists the exact fields and checks.

> ℹ️ The catalog ships only the `.fap`. Users still flash the devboard themselves, so link the GitHub Release from the app's description.

---

## Legal and safety

- Active scans send standard probe requests; monitoring is passive. The firmware does not send attack frames.
- Only survey networks you own or have permission to test.
- Not affiliated with Flipper Devices. "Flipper Zero" is their trademark.
