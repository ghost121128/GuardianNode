<p align="center"><img src="frontend/public/quellhawk.png" alt="QuellHawk hawk-eye lock" width="156" /></p>

# QuellHawk

A local intrusion detection prototype built with React, TypeScript, Recharts, Node.js, Express and a Python sensor. The dashboard opens with a simulated hour of activity and adds a batch every five seconds. Demo mode never accesses a network interface.

## Run on this Mac

Double-click **Start QuellHawk.command** in the project folder or run `npm start` from that folder. Open [the dashboard](http://127.0.0.1:4317). Stop the server with Control-C in its terminal. The launcher reopens a running QuellHawk instance on the same port.

### VS Code

Open the QuellHawk folder and select **Run and Debug → QuellHawk Enterprise (local demo)**. Press **F5** to build the dashboard and start the server with synthetic traffic. If the browser stays closed, use the URL printed in the integrated terminal. A fresh checkout requires the dependency installation below.

Sign in with the latest **one-time sign-in code** from that terminal. The service prints a new code after each successful login. A code stays valid until it is used or the server restarts. Keep the terminal private. Sign out in the sidebar. Sessions expire after eight hours or when the server stops.

### Command chat

Select **Command chat** in the sidebar or use the terminal button in the header. The full page has a bookmarkable `#command-chat` address. Press **⌘ /** on macOS or **Ctrl /** on Windows and Linux to switch between chat and your previous page. Enter runs the request. Up and Down recall recent requests. Escape closes an open dialog or returns you to your previous page.

| Ask in plain language | Command |
| --- | --- |
| Show critical alerts from the last 15 minutes | `/alerts critical 15m` |
| Which IPs triggered the most alerts? | `/top sources` |
| Explain GN-101 | `/rule GN-101` |
| Mark the latest critical alert as reviewed | `/review latest critical` |
| Show reviewed alerts | `/alerts reviewed` |
| Reopen the latest alert | `/reopen latest` |
| Switch to light mode | `/theme light` |
| Open reports | `/open reports` |
| What can I do? | `/help` |

Read results follow the rolling 5, 15, 30 or 60 minute window. Select a result to open the corresponding view. Review proposals hold the exact alert ID and revision even if new events arrive. Check the target, enter a reason and confirm before saving. A new request or leaving the chat page cancels a pending change. The most recent 40 commands stay in memory. Use `/clear` to clear them. The parser supports defined app requests and has no shell or external model connection.


For the separate **QuellHawk Preview.html**, open the file in a browser. It includes a fixed sample dataset. Filters, charts, review actions and downloads work locally. Refreshing the preview resets review changes.

## Fresh checkout

Use Node.js 22.14 or newer with npm and Python 3.10 or newer. The demo uses only the Python standard library. Run these commands from the project root.

```sh
npm ci
npm --prefix frontend ci
npm run build
npm start
```

Rebuild after editing frontend or shared code. Restart the server after backend changes. Set `PORT` to use another port. To generate a single HTML preview after building, run `npm run preview:build`.

## Appearance and screen sizes

Use the sun or moon beside the notification bell to switch themes from any page. In **Settings → Display preferences → Appearance**, choose **Light**, **Dark** or **System**. System follows your device, including changes made while the dashboard is open. A manual switch overrides System until you choose System again. New profiles start in Dark.

The browser remembers the choice locally when storage is available. A different browser, the offline file and the local server may each have their own preference.

On phones and tablets, use the menu button to open navigation. Narrow screens use stacked panels, a vertical event timeline and labeled traffic and asset records. On wider screens, use the double arrow next to the logo to collapse the sidebar. No separate mobile build is required.

## Explore the overview

1. In **Overview**, choose a time range. Select a trend point, distribution category, map marker or affected asset to see its alerts. Each timeline event opens its evidence. The dots show severity. Chart colors stay with the same alert type as its rank changes.
2. Under **Alerts**, review the rule, source, destination and suggested follow-up. Mark an alert reviewed or reopen it. The bell and sidebar count show open critical alerts.
3. **Assets** lists local addresses found in the retained traffic and alert records. Sample host names appear only in demo mode. **Detection Rules** lists each rule and the matching alert count.
4. **Threats** provides line and bar charts, rule-based insights and an interactive globe. Locations are simulated exclusively for the demo. The app never submits IPs to a location service.
5. On **Live Monitor**, filter records by IP, protocol, port or direction. Pausing freezes the view while the sensor continues.
6. **Reports** exports all detections in the selected time window as CSV or JSON. Filters in Alerts do not limit exports. Treat reports as private.
7. **Settings** lists the input and display preferences. The display name is local personalization only.

### Interpreting the cards

The dashboard measures local observations. Total assets counts distinct local addresses from retained flows and alerts. Critical alerts includes only those still open. Source IPs counts distinct alert sources. Rules triggered counts the different matching rules. Trend arrows compare the second half of the selected interval with the first.

The Security posture ring reports the percentage of alerts rated below critical severity. It describes the mix of detections and cannot establish whether a network is secure. Select **Review actions** to see open matches in priority order.

## Sensor options

The saved-capture and interface modes require Scapy. The server automatically uses the project virtual environment on macOS and Linux if it exists. Set `QUELLHAWK_PYTHON` to select another Python executable.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r sensor/requirements.txt
npm start -- --pcap /path/to/authorized-capture.pcap
```

The capture stays on this computer. The dashboard shows the last hour of **capture time**, skipping empty gaps. For an authorized local interface, use `npm start -- --interface <interface-name>` with the appropriate name in place of the placeholder. Existing OS permissions must allow passive capture. Keep the web application unprivileged. The Python sensor runs with promiscuous mode disabled. No in-browser control can start capture.

The defaults classify private IPv4 ranges, loopback, IPv6 unique-local and IPv6 link-local addresses as local. Supply one or more `--local` CIDRs after the input option to replace those ranges. A wrong boundary changes which rules match.

## Storage

The default SQLite database lives under `data/`. Set `QUELLHAWK_DATA` to select another directory. For MongoDB start an authorized database, then run the following with its connection URI.

```sh
QUELLHAWK_MONGO_URI=mongodb://127.0.0.1:27017 npm start
```

The `QUELLHAWK_` settings take precedence over the previous `GUARDIANNODE_` settings. Existing installations keep the same default SQLite file (`data/guardian.sqlite`), review history, display preferences and `GN-` rule IDs.

MongoDB keeps the `guardiannode` database name and creates `logs` and `reviews` collections with expiry indexes. Connection errors stop startup. Keep secrets out of source control. The app saves five-second totals and alerts, including IP metadata, plus review decisions. It does not store packet contents. The retention target is 24 hours from writes, with periodic cleanup in SQLite during operation and MongoDB TTL cleanup. Data may remain while a service is stopped. The dashboard uses the current sensor session. Replaying identical demo intervals or the same unchanged capture restores retained review decisions. A live session starts with an empty view.

## Checks

```sh
npm test
.venv/bin/python -m unittest discover -s tests -v
npm --prefix frontend run check
```

To include the MongoDB persistence test, set `TEST_MONGO_URI` to a disposable local test database server before running `npm test`. Tests use synthetic metadata and an ephemeral generated capture. They never start live monitoring.

## Scope

Single-user, loopback-only development build. One local analyst signs in through a terminal code. Organization accounts, SSO, role administration, external intelligence feeds and automated remediation remain future work. A detection is a review prompt. Rule scores express priority, not confidence. This prototype has not been evaluated for production accuracy, throughput or coverage. See [architecture and API](docs/architecture.md) for limits and extension points.
