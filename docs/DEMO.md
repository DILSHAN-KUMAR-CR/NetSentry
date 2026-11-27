# Reproduce the investigation
1. Start an empty workspace, create an administrator and sign in.
2. On **PCAP analysis**, choose `datasets/observatory.pcap`, acknowledge authorization and queue it. The generator only writes local synthetic frames. It sends no traffic.
3. Open the completed import. Expect 252 frames, 72 directional five-tuple/application flow groups, five IP endpoints and zero malformed records.
4. On **Security overview**, compare 216 TCP frames, 12 plaintext HTTP frames, 12 DNS frames and 12 ICMP frames. Protocol buckets are exclusive. The peaks at 12:06 and 12:10 UTC correspond to labeled bursts in the fixture.
5. Filter **Alert management** to High. Two port fan-out alerts match. Open one and inspect 45 distinct destination ports against a threshold of 12. The fixture also yields two SYN-burst and two reset-pattern alerts.
6. Acknowledge the alert, write an investigation note and open an incident. Use **Explain evidence** with the external option unchecked. Read the verified facts and the separately labeled hypothesis. Export the PDF or CSV and compare its rule, timestamps and analyst history with the UI.
7. Import the same file again. The original capture ID and six original alerts persist. Check the live interface counters separately under **Network monitoring**.

The images in screenshots/ are browser captures of this workflow against the actual API. This demonstration validates deterministic behavior on deliberately constructed traffic.
