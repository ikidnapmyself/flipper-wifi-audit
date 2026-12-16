# Changelog

## 0.3

- Harden Wi-Fi, UART, saved-file and browser handling against untrusted input.
- Clarify active scanning and document security reporting and release verification.

## 0.2

- Deauth guard: alarm for deauthentication and disassociation floods against one of your networks, with the sender's signal strength and a log in `deauth_log.csv`. Needs the 0.2 devboard firmware.
- Evil-twin watch: alarm when an open copy of your network, your router's address on two channels, or your network's name from an unknown address appears. Logs to `twin_log.csv`.
- Channel chart: how crowded channels 1 to 13 are, with a suggestion among 1, 6 and 11.
- Heatmap page: drop `spots.csv` on a floor plan to see signal across the home, with a before, now and change view. Runs in the browser.
- Checkup page: drop every file the app writes for grades, a combined to-do list, coverage, deauth attacks, evil twins and channels on one page. The app now saves its last scan as `scan.csv` for it.
- Room names for saved spots, kept between launches.
- New placement run with a before and after comparison per room.
- Reports wrap on words, with badges, headers and two-column rows. Scroll with Up and Down, page with Left and Right.
- App icon.

## 0.1

- Scan and mark your networks, signal meter, placement report and security check.
