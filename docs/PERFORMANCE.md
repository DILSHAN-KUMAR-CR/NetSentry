# Measured performance and capacity plan
Measured on the shared Linux cloud executor with Python 3.12.14. Other builds used the executor during these trials. The tables report observed latency and memory on that machine. They do not establish a throughput guarantee for Windows or Kali.

## Parser and rules
Three fresh Python processes per size read a classic PCAP with fixed documentation-address traffic. The script shifts timestamps between repetitions to exercise growing window state. Timing starts immediately before parsing and includes rule evaluation. Peak RSS is sampled every 20 ms and includes the interpreter and Scapy. Generation, interpreter startup, HTTP transfer and database writes are outside this timing.

| Frames | File bytes | Median seconds | Range in seconds | Maximum observed RSS |
|---:|---:|---:|---:|---:|
| 252 | 17,988 | 0.084 | 0.073–0.085 | 39.21 MiB |
| 2,520 | 179,664 | 0.968 | 0.696–2.151 | 39.46 MiB |
| 25,200 | 1,796,424 | 10.759 | 6.739–12.596 | 42.94 MiB |
| 100,000 | 7,128,625 | 35.611 | 30.947–37.314 | 54.71 MiB |

All input frames were accounted for at every size. At 100,000 frames this particular mix generated 2,380 rule observations. The progressively larger fixtures reuse endpoint identities. This limits what these memory measurements establish for more diverse networks.

## Full pipeline under load
A separate run launched real API and worker processes against a fresh SQLite database. A signed-in client uploaded a 100,000-frame file and repeatedly queried the overview until the capture committed. Completion took 37.576 seconds. Across 263 successful overview requests, median latency was 18.52 ms, p95 was 65.03 ms and maximum latency was 282.35 ms. This measures one observer and one import.

A separate boundary run accepted a valid **16,777,216-byte** capture of 280 unsupported-EtherType frames with all 280 accounted for. A 20,001-flow sample stopped at the cardinality guard. The automated suite also rejects input above the size budget and tests the frame-limit branch at a reduced threshold. A single heavy parser record can delay a cooperative time-budget check.

## Reproduce
From the project root with the test dependencies installed:

```sh
python scripts/benchmark.py --sizes 252 2520 25200 100000 --trials 3
python scripts/load_check.py --frames 100000
PYTHONPATH=backend python scripts/capacity_check.py
```

On PowerShell set `$env:PYTHONPATH="backend"` before the capacity check. The scripts generate offline traffic in a temporary directory. The load check starts an isolated database, API and worker and cleans them up afterward. Raw results are preserved in verification/.

## Further evaluation
Repeat ten trials at each size on each deployment host. Separate cold and warm disk caches and record CPU, RAM, database version and background workload. Exercise IPv6 extensions, fragmented traffic, high-cardinality addresses, concurrent uploads up to queue capacity, corrupted final records, full spool storage and forced restarts. Monitor correctness first, then end-to-end latency, p95 API response, peak worker RSS, database growth and cleanup. Collect an independently labeled normal-traffic corpus before evaluating detection specificity.

## Platform regression run

The expanded platform processed 100,000 synthetic frames through a real loopback API, SQLite database and separate worker in 16.26 seconds on the Linux development executor. All frames were accounted for. Across 146 simultaneous overview polls, median response latency was 6.55 ms, p95 was 9.47 ms and maximum was 18.46 ms. This is one run with one polling client. The capacity of a cloud feed, concurrent document indexing and multiple tenants needs separate measurement on the deployment host.
