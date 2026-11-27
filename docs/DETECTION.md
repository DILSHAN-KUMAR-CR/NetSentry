# Detection semantics
Every rule observes one imported capture at a time. UTC fixed-minute windows use the packet clock, including out-of-order records. A threshold is inclusive. One alert represents one rule, subject, minute and optional peer. Counts describe observed packets and can include retransmissions. A threshold-crossing alert is an investigation lead.

| Rule | Default gate | Evidence and interpretation |
|---|---:|---|
| Destination port fan-out | 12 | Unique destination ports in initial TCP SYNs to one peer. The evidence includes up to 32 sorted ports. Health checks and authorized service discovery can qualify. |
| Connection attempt burst | 40 | Initial SYN count from one source. A retransmitted SYN still counts. |
| Connection frequency shift | 4× | At least 10 current SYNs and three preceding observed minutes with mean at least one SYN. The ratio and baseline are recorded. Missing preceding windows suppress this rule. |
| Elevated traffic volume | 1,048,576 bytes | Captured frame bytes for decoded IP traffic per source. Truncation and capture loss influence this count. |
| ICMP-heavy mix | 70% | Source has at least 20 decoded packets, with ICMP/ICMPv6 reaching the configured percentage. Planned diagnostics can qualify. |
| Repeated resets | 8 | TCP RST packets from a source to a peer. The evidence supports a reset pattern and cannot independently identify authentication failure. |
| Long DNS question labels | 6 | Questions whose first question name includes a label at least 45 bytes long. Domain strings are discarded. DNS responses and short labels are excluded. |

Severity is a triage priority. Confidence is a qualitative judgment about attribution from limited metadata. The rules do not assign calibrated attack probabilities. Fixed windows can split bursts. Traffic outside the capture and encrypted application content are invisible. Labels, thresholds and real-world false-positive rates require validation on the operator's own normal workload.
