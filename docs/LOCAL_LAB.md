# Local lab workflows
## Windows development machine
Use the [native installation commands](../README.md#native-installation) and open the loopback URL on Windows. Use an ordinary PowerShell session. The native worker reads the private spool from the same directory as the API. Docker Desktop publishes the API on host loopback by default. For authorized phone access, follow the [private HTTPS and firewall procedure](NETWORK_ACCESS.md#trusted-lan-and-same-wi-fi-phone). A Windows account's Desktop is separate from a cloud workspace.

## Kali VM
Start with the bundled offline PCAP. When using your own VM traffic, use only an isolated lab adapter you own or are authorized to observe. Record that approval and scope before collection. Supply an already approved, locally collected classic PCAP. Offline imports need no capture driver. The live monitoring page shows traffic reported by the selected enrolled sensor. Open the local dashboard inside the Kali guest. For a host browser or an approved VM peer, use the [isolated-lab network procedure](NETWORK_ACCESS.md#isolated-kali-or-vm-lab).

## Packet inspection
Open a completed import and choose **Inspect packet headers**. NetSentry retains an ordered sample of at most 256 decoded headers per new import. Select a protocol to narrow that sample. Columns include original frame number, UTC time, IP endpoints, transport ports where available, decoded protocol, TCP flags, captured/original lengths and selected application metadata. No request URL, domain name, payload or credentials are displayed. Header inspection uses the same decoder as the aggregate traffic metrics. A zero-traffic capture has a valid empty sample. Captures finalized before the header-sample migration retain their existing evidence and analyst history.

## Local deployment boundaries
A fresh installation creates no users or imported traffic. Choose a local administrator password interactively. Keep the optional model and reputation credentials unset unless you want the integration and have an approved account. Building and running the cloud copy does not install NetSentry on Windows or Kali.
