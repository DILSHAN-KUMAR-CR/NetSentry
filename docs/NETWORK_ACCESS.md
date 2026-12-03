# Choosing how to reach NetSentry

A browser connects to an address **from the device running that browser**. On the laptop, `http://127.0.0.1:8765` reaches the laptop’s API and built console. On a phone it points back to the phone. In a Kali VM it points to the guest. Joining the same Wi-Fi does not change where loopback points.

| Who needs access? | Address in the browser | Listening interface |
| --- | --- | --- |
| Operator on the NetSentry machine | `http://127.0.0.1:8765` by default | Host loopback |
| Authorized phone on trusted Wi-Fi | `https://<host-private-IPv4>:8443` after LAN setup | HTTPS entry point on that private IP |
| Browser inside an isolated Kali guest running NetSentry | `http://127.0.0.1:8765` in the guest | Guest loopback |
| Authorized device away from home | Private HTTPS hostname assigned by Tailscale Serve | Tailnet, after separate configuration |

## Local only (default)

- **Native Windows:** Start the API and worker as described in the [README](../README.md#native-installation), or use the installed Windows sign-in tasks. The API serves the built frontend. Both the scheduled API and the managed laptop sensor expect loopback port 8765. Check `Get-NetTCPConnection -State Listen -LocalPort 8765` and `Invoke-RestMethod http://127.0.0.1:8765/api/health` on the laptop. Expect local address `127.0.0.1`.
- **Native Kali/Linux:** Run the Linux commands in the README from the project root. Use `ss -ltn 'sport = :8765'` and `curl -fsS http://127.0.0.1:8765/api/health` on the server.
- **Docker:** The project uses [compose.yaml](../compose.yaml). Run `docker compose port api 8765` on the Docker host. The default result is `127.0.0.1:8765`. The supported `NETSENTRY_PORT` setting changes the published **port**, while the host address stays on loopback. The all-interface Uvicorn bind inside the container allows Docker to reach it. PostgreSQL and the worker have no published port.
- **Vite development:** [vite.config.ts](../frontend/vite.config.ts) binds the dev server to loopback and proxies `/api`, including WebSocket upgrades, to `http://127.0.0.1:8765`. Use the built console for phone access. No frontend API, CORS, or Vite host change is required.

## Trusted LAN and same-Wi-Fi phone

Keep the existing loopback API for local clients and the sensor. Add a separately configured HTTPS reverse proxy on the selected LAN address. The example uses **Caddy 2**, an optional operator-installed component. No proxy, certificate, firewall rule, or LAN listener is installed by the default project.

1. Confirm permission to serve the dashboard on this trusted network. On Windows, run `Get-NetIPConfiguration` and `Get-NetConnectionProfile`. Find the active Wi-Fi adapter’s IPv4 address and verify its profile is **Private**. On Linux, use `ip -br -4 address show up` and `ip route` to identify the intended interface. Get the phone’s current Wi-Fi IPv4 from its network settings.
2. The examples use **192.168.31.45** for the server and **192.168.31.60** for an example authorized phone. Replace **both** with the current values everywhere. DHCP can change either. The capture subnet and default gateway are not dashboard addresses.
3. Obtain a server certificate with the **server IP as an IP subject alternative name**, a matching private key, and an issuer trusted by the phone. Use the approved lab CA and install only its public trust certificate on the phone if needed. Keep the server key on the host with restricted permissions. Resolve certificate warnings before entering credentials.
4. Set the existing `COOKIE_SECURE=true` for the API in the project’s private `.env` and restart the native API or recreate the Compose API so it reads the value. Use the HTTPS URL for browser sign-in in this mode. The local sensor uses its own credential. Workspace membership and role checks still apply. With automatic laptop enrollment enabled, a person who can self-register can start a new capture in their own lab. Limit network access to people you authorize to do that.
5. Apply the device-scoped firewall policy below **before** starting the proxy. Do not forward a router port, enable Funnel, publish the database, or expose the development server.

### Native Windows or Linux proxy

Create a private directory **outside the repository** containing `Caddyfile`, `server.crt` (including any required certificate chain) and `server.key`. Use the following Caddyfile after substituting the addresses. Run Caddy from this directory so the relative certificate paths resolve.

```caddyfile
{
    admin off
    auto_https disable_redirects
    servers {
        protocols h1 h2
    }
}

https://192.168.31.45:8443 {
    bind 192.168.31.45
    tls server.crt server.key
    @denied not remote_ip 192.168.31.60 192.168.31.45
    respond @denied 403
    respond /api/sensor/* 403
    reverse_proxy 127.0.0.1:8765
}
```

The allowed addresses are the phone and the server itself. The proxy keeps the request Host and supports WebSocket upgrade. Uvicorn receives forwarded HTTPS information from its loopback peer. Dashboard controls use the signed-in user’s API routes. The agent’s own enrollment, polling and ingestion routes continue through loopback. Leave client-supplied forwarding headers untrusted.

**Windows firewall:** In an elevated PowerShell, after checking the addresses, add one inbound TCP rule on the Private profile. Check existing rules for broader port or proxy-program exceptions. A narrow allow rule cannot cancel a broader one. Keep the default inbound block in place.

```powershell
New-NetFirewallRule -Name 'NetSentry-Phone-HTTPS' -DisplayName 'NetSentry phone HTTPS' -Direction Inbound -Action Allow -Protocol TCP -LocalAddress 192.168.31.45 -LocalPort 8443 -RemoteAddress 192.168.31.60 -Profile Private
```

**Kali/Linux firewall:** Use the host’s active firewall. For example, on an existing default-deny UFW installation, check `sudo ufw status verbose`, substitute the real interface for `wlan0`, and run:

```sh
sudo ufw allow in on wlan0 from 192.168.31.60 to 192.168.31.45 port 8443 proto tcp
```

If another firewall manages the interface, apply the equivalent source, destination and TCP port restrictions there. Run the native proxy as an ordinary user with permission to read the TLS key. These commands work in PowerShell and a Linux shell with Caddy installed on the command path:

```sh
caddy validate --adapter caddyfile --config Caddyfile
caddy run --adapter caddyfile --config Caddyfile
```

### Docker alternative

Use this **instead of** the native proxy when NetSentry runs in Compose. Keep the original loopback mapping and internal health check. An optional proxy container shares the API’s network namespace so its upstream is loopback and forwarded HTTPS is trusted there. Docker publishes only the additional HTTPS port on the specified private **host** address. If native NetSentry already uses port 8765, choose one deployment or give Compose a different free loopback host port.

Create a private TLS directory as above. In its Caddyfile, **omit the single `bind 192.168.31.45` line**: the host’s Wi-Fi IP belongs to the host, and Docker applies that binding when publishing the port. Keep the IP site address, client restrictions, certificate and loopback upstream. Save this optional override as `compose.lan.yaml` beside `compose.yaml` on your deployment machine. Replace the mount source with the absolute path to your private TLS directory (for example `C:/NetSentryTLS` on Docker Desktop).

```yaml
services:
  api:
    ports:
      - "192.168.31.45:8443:8443/tcp"
  lan_proxy:
    image: caddy:2-alpine
    network_mode: "service:api"
    working_dir: /srv
    volumes:
      - type: bind
        source: /absolute/path/to/netsentry-tls
        target: /srv
        read_only: true
    command: ["caddy", "run", "--adapter", "caddyfile", "--config", "/srv/Caddyfile"]
```

Docker port publishing can bypass a host’s ordinary UFW input rules. Apply an ingress policy that covers Docker-published traffic on your platform (for example, Docker’s forwarding firewall on a Linux Engine host) and keep the proxy client allowlist. Verify that the proxy actually sees the device’s source IP. If Docker Desktop or another NAT hides it, the example should deny the phone; keep the allowlist narrow and use a native deployment with the native proxy if source restrictions cannot be verified.

From the project root, validate the combined file before opting in. The quiet config check avoids printing interpolated credentials.

```sh
docker compose -f compose.yaml -f compose.lan.yaml config --quiet
docker compose -f compose.yaml -f compose.lan.yaml up -d
docker compose -f compose.yaml -f compose.lan.yaml port api 8443
docker compose -f compose.yaml -f compose.lan.yaml port api 8765
```

Expect the chosen LAN IP for 8443 and loopback for the ordinary API port. The Windows laptop coordinator is paired to its native database and sensor endpoint. Running a separate Compose stack does not move its enrollment or data.

### Verify from the phone and return to local mode

Join the **same trusted Wi-Fi**, then open `https://192.168.31.45:8443/` using the **current host IP**. Verify certificate trust, sign in, choose an authorized workspace and open **Network monitoring**. Check for a fresh sensor heartbeat and **Live stream** during an authorized capture. The sensor observes traffic visible on its own adapter. Verify that a device outside the allowlist cannot reach the dashboard. A working local health check alone does not test LAN access.

If the phone times out, check the two current IPs, proxy binding, firewall, Windows network profile and Wi-Fi client isolation. Guest Wi-Fi commonly blocks peer access. Use an approved network with peer access. A 403 from the proxy calls for checking the observed source address. If login or streaming fails, check the certificate, secure cookie, same-origin Host, forwarded HTTPS scheme and WebSocket upgrade.

For native rollback, stop the foreground proxy with Ctrl+C. Remove the Windows rule with `Remove-NetFirewallRule -Name 'NetSentry-Phone-HTTPS'` or remove the matching Linux rule with `sudo ufw delete allow in on wlan0 from 192.168.31.60 to 192.168.31.45 port 8443 proto tcp` using your actual values. For Docker, stop and remove just the optional proxy with `docker compose -f compose.yaml -f compose.lan.yaml rm -s -f lan_proxy`, then run `docker compose -f compose.yaml up -d` to restore the base port mapping. Remove the corresponding Docker firewall exception. For local HTTP use, restore the previous local cookie setting and restart or recreate the API. Verify that 8443 is closed and the loopback health check succeeds.

## Isolated Kali or VM lab

For a browser **inside** the guest, keep native Uvicorn or Compose on the guest’s loopback and open the loopback URL there. For access **from the hypervisor host**, attach a host-only virtual adapter with no public route. Use the HTTPS procedure above with the guest’s host-only IPv4 as the listener and certificate address, and the host’s host-only IPv4 as the single authorized client. An internal-only virtual switch can similarly connect approved lab VMs. Keep the listener off bridged, public and NAT-uplink interfaces. A physical phone on Wi-Fi does not automatically have a route into a host-only lab.

For phone access **away from home**, follow the separate [private Tailscale Serve procedure](LIVE_MONITORING.md#private-phone-access-away-from-home). It uses the loopback upstream and a private tailnet HTTPS name.
