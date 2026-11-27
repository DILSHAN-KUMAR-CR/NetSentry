# Local lab workflows
## Windows development machine
Use the Windows commands in README.md and open the app on loopback. Use an ordinary PowerShell session. The native worker reads the private spool from the same directory as the API. With Docker Desktop, leave the port mapped to 127.0.0.1. A Windows account's Desktop is separate from a cloud workspace.

## Kali VM
Start with the bundled offline PCAP. When using your own VM traffic, use only an isolated lab adapter you own or are authorized to observe. Record that approval and scope before collection. Supply an already approved, locally collected classic PCAP. NetSentry does not change adapter settings or launch a privileged capture tool. The **Network monitoring** live readings describe the API host or its container namespace.

## Packet inspection
Open a completed import and choose **Inspect packet headers**. NetSentry retains an ordered sample of at most 256 decoded headers per new import. Select a protocol to narrow that sample. Columns include original frame number, UTC time, IP endpoints, transport ports where available, decoded protocol, TCP flags, captured/original lengths and selected application metadata. No request URL, domain name, payload or credentials are displayed. Header inspection uses the same decoder as the aggregate traffic metrics. A zero-traffic capture has a valid empty sample. Captures finalized before the header-sample migration retain their existing evidence and analyst history.

## Local deployment boundaries
A fresh installation creates no users or imported traffic. Choose a local administrator password interactively. Keep the optional model and reputation credentials unset unless you want the integration and have an approved account. Building and running the cloud copy does not install NetSentry on Windows or Kali.
