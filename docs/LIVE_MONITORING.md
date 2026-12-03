# Live network monitoring

An enrolled agent opens a passive Npcap/Scapy capture on the selected laptop interface. The agent initiates every connection. It never listens for commands on a network port. The browser can close while the sensor and NetSentry API continue running. Home Wi-Fi normally exposes traffic to and from the laptop plus some broadcasts and multicasts. A router flow export, mirror port or appropriately placed sensor is needed for wider coverage.

## Set up the Windows laptop

1. Use the Windows native installation in the README. Install Npcap from its official installer (https://npcap.com/). Check `Get-Service npcap` and run the following from the project root. If Npcap restricts capture to administrators, arrange a suitably authorized capture account. Keep the API and browser under ordinary user accounts.
2. Install the pinned Python dependencies in the existing virtual environment. This adds WebSocket transport. Back up SQLite using its online backup API, rehearse Alembic on a separate copy, then apply the additive migration and restart the loopback-only API. Build the frontend before restarting.
3. Sign in, select the destination workspace, open **Network assets**, and register the authorized subnet. Open **Sensors**, enroll a named sensor against that asset, then copy its one-use enrollment code. The code expires after ten minutes. Keep the old optional script-based interface setting off when using session control.
4. Run the enrollment command below. The prompt hides the code. Windows DPAPI encrypts the agent credential for the current Windows account in its LocalAppData directory. Never share that file, an enrollment code, or a bearer credential. Run the scheduled task under this same account. For a one-off foreground run, use `-Action Run` instead of installing the task. A scheduled task starts at sign-in and remains independent of the dashboard. The API and worker must also be running.
5. Open **Network monitoring**, select the sensor and the dynamically discovered adapter, check its addresses and choose **Start monitoring**. The interface must be reported up. Wait for the agent to confirm Running. Use Pause, Resume or Stop as needed. Closing a tab leaves the current session running until it is stopped, reaches its duration, or fills the storage budget.

```powershell
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
.\.venv\Scripts\python.exe -c "from scapy.all import conf; print(conf.use_pcap); print(conf.ifaces)"
.\deployment\windows-sensor.ps1 -Action Enroll
.\deployment\windows-sensor.ps1 -Action InstallTask
```

For credential rotation, choose Rotate on the Sensors page, stop the scheduled task, enroll with the replacement code, then start the task again. Revocation invalidates the bearer and ends admission of reports. The remote agent stops capturing when it next contacts the API or encounters a transport error. The server rejects data for a closed session. Never run two agent instances with the same credential.

## Reading the console

Recorded packets and bytes count in-scope packets represented by accepted flow aggregates. Sampling does not extrapolate totals. Buffer drops count eligible packets discarded when a new flow key would exceed the window capacity. Kernel and Wi-Fi driver drops are unknown. Each capture window holds up to 40 directional flow keys; a sequence checkpoint deduplicates retried batches. The browser shows bidirectional pairs and observed endpoints from at most 400 recent records, with a 60-second activity threshold. First and last refer to this displayed window. Five-second bins use the observation times of aggregates. Rates are approximate; absent or incomplete measurements display as unavailable. Historical traffic is not evidence that an endpoint is online.

DNS question length, recognized DHCP, TLS record and HTTP method/status signatures can be summarized. No domain names, HTTP paths, credentials, TLS contents or packet payloads are transmitted. Local link-layer addresses are evidence about a frame on that link; remote host identity and vendor may be unavailable. The agent performs no subnet scanning, reverse DNS probes, TLS decryption or phone-side packet capture. Telemetry goes through the existing evaluator and minute-window signal correlation. Investigate under **Telemetry**, inspect the actual evidence, and link an incident when warranted.

The agent polls roughly every two seconds. A session loses its lease after 20 seconds without confirmation. A lost connection stops the local sniffer and triggers a retry. The application sends bounded snapshots approximately every three seconds, with one send in flight per socket and a 32-stream ceiling per API process. Each snapshot checks the session cookie and workspace role again. The browser reconnects with backoff and can fall back to ordinary authorized HTTP reads.

Each session stops at its configured row limit (default 5,000, maximum 20,000). There is no raw-PCAP spool or raw-file rotation. Stop-on-full preserves the existing history. The workspace retention CLI previews eligible live telemetry as well as captures; explicit confirmation is required to purge. Rows referenced by signals are held for investigation. Session counters remain historical after retention. These are row budgets, not a guarantee of disk usage. Run retention as part of operator maintenance.

## Phone on the same Wi-Fi

Open the host’s private HTTPS URL after configuring the [trusted LAN listener, certificate and client firewall rule](NETWORK_ACCESS.md#trusted-lan-and-same-wi-fi-phone). The phone signs in through that URL. The laptop sensor continues sending its own requests to loopback.

## Private phone access away from home

Install the official Tailscale clients on Windows and the phone, sign both into the intended private tailnet, restrict access to the intended users/devices, and enable MagicDNS and HTTPS certificates in that tailnet. Keep NetSentry bound to 127.0.0.1:8765. Use **Serve**, which is private to the tailnet. Do not enable Funnel or add router port forwarding.

```powershell
tailscale status
tailscale serve --bg http://127.0.0.1:8765
tailscale serve status
```

Use the HTTPS hostname printed by Serve on both the laptop and phone. Set `COOKIE_SECURE=true` in the API environment and restart it for HTTPS use. Sign in afresh over HTTPS. Keep the reverse proxy and backend on the same machine and preserve the external Host, Upgrade and scheme. Only trust forwarding from loopback. The production console uses the same origin for HTTP requests and derives WSS from HTTPS. There are no tokens in dashboard URLs and no cross-origin API permissions to configure. Secure cookies must reach the HTTPS origin for remote viewing.

With phone Wi-Fi off, connect Tailscale, sign in, select the workspace and open Network monitoring. Check for Live stream, matching session ID, and advancing real counts while the laptop is capturing. Verify sign-out and denied access from an account outside the workspace. The laptop must stay powered, awake, online, and signed into Tailscale. To remove the private proxy use `tailscale serve reset` only if this device has no other Serve configuration you need.

## Troubleshooting and verification

- No sensor or interfaces: check workspace selection, enrollment, task account, recent heartbeat, Npcap and adapter state. Disabled/revoked sensors cannot start. Local GUIDs may change after driver reinstallation.
- Running with no packets: verify the scope matches an address on observed traffic, remove restrictive filters and use a busy authorized interface. A disconnected sensor needs a fresh session when its lease expires.
- Polling fallback: check the pinned WebSocket transport, HTTPS cookie settings, exact page origin, and proxy support for Upgrade. Do not relax origin checks.
- Capture failed: check Npcap permissions and capture driver status locally. Use the agent foreground command to diagnose. Raw packet data never appears in the console.
- Reproduce hardware acceptance against a temporary database using `python scripts/live_browser_check.py --interface "<reported adapter description>" --network "<authorized CIDR>"`. Supply `--pcap` for optional local replay. Configure CHROMIUM_EXECUTABLE for Edge if Playwright Chromium is absent. This explicitly opens a real passive capture, exports a bounded view to the test browser, and cleans up the disposable database.

Other sensors may reuse the HTTPS agent protocol and the same observation schema. Linux requires a capture-capable interface and suitable libpcap permissions. Future providers should use their own source capabilities and the existing telemetry evaluator. A sensor credential belongs to one asset and one workspace.

## Automatic laptop enrollment for private labs

This Windows installation opts in for all its workspaces. The host operator binds the Intel Wi-Fi interface and the authorized IPv4 subnet in the local configuration. The laptop coordinator enrolls each workspace with a distinct credential and registered asset. Revoking or rotating a sensor invalidates its managed identity. Pausing or stopping releases its adapter. Concurrent requests for a busy adapter report an error, and can be retried after the first capture stops.

A self-registration creates a private workspace for the new account when this option is enabled. An account created in workspace administration inherits its explicitly granted role there. The coordinator discovers new workspaces within roughly eight seconds on an idle laptop. Readers can view only workspaces they belong to. In this installation **everyone allowed to self-register can create a lab and start a new capture of the approved laptop interface**. Keep registration reachable only by people you authorize to monitor that interface. Existing sessions and stored telemetry are private to the workspace that started the capture.

Windows protects the host enrollment key under the scheduled task user's DPAPI identity. The host-only coordinator uses the local database to provision sensor credentials. The browser never receives those credentials. To disable automatic provisioning, stop the NetSentry laptop labs scheduled task and rename var/laptop-labs.enabled. This stops new automatic enrollments and private-lab creation at signup. Use the Sensors page to revoke existing identities. All three scheduled tasks run under the ordinary Windows account at sign-in. Actual capture starts only when an authorized workspace administrator clicks Start monitoring.

For a fresh installation, run deployment/laptop-labs.ps1 with -Action Install, -InterfaceId set to the discovered interface identifier, and -Network set to the authorized CIDR. Run deployment/windows-app-logon.ps1 to register the API and PCAP worker at Windows sign-in. Single-sensor deployments may use the separate manual enrollment procedure above instead.
