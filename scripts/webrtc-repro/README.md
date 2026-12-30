# WebRTC routing reproduction

Internal diagnostic fixture, English-only like diagnostic exports. Run only on
the designated test laptops. It does not change NRR, browser settings, DNS,
routes or firewall rules. It uses the browser's native WebRTC implementation,
manual SDP exchange and a small data channel; no camera or microphone is needed.
No third-party JavaScript or public ICE server is bundled.

## Local fixture smoke

Copy this directory into a fresh private scratch directory on the test laptop;
do not overwrite its shared checkout. On Ubuntu use the test `/data` partition.
Use the installed Python and Node, without installing dependencies:

```text
node --check probe.js
python -m http.server 8765 --bind 127.0.0.1 --directory .
```

Open `http://127.0.0.1:8765/` in an isolated test browser profile. Leave ICE URLs
empty. Start an offer and verify candidate events or an explicit browser error.
Stop must close the connection. Downloaded JSON must contain neither TURN
credentials nor SDP. This verifies the fixture, not routing through Secondary.
The script has a 10–300 second run limit, a 15-second gathering wait, a 512-event
ring and a 64 KiB SDP limit. It reports discarded events; retain packet capture
for first-packet evidence. A gathering timeout leaves a partial SDP, not success.

For a connection smoke, open a second fixture tab. Exchange complete SDP as the
page instructs. Both peers should report `data-open`, received counters and,
where the browser exposes it, `selected-pair`. A connection between local tabs
is not a remote-route test. No nominated pair is inferred to be selected.

## Offline Windows and Fedora comparison

On the test laptop, use Node 22 or later to compare the IPv4 W5 receiver journal with the filtered Windows Security summary and one or more browser JSONL files. Use the actual test source, receiver, port and expected Windows interface index. Keep only a single capture window and one boot of the filtering engine per comparison.

```text
node --test verify-window.test.mjs
node verify-window.mjs 198.51.100.2 203.0.113.213 34978 4 round1.jsonl w5read48.txt secice-e4698d4e24.jsonl secice-9637742b22.jsonl secice-388e76b69a.jsonl
```

The Security summary starts with `query exit 0 length N`. Its space-separated columns are event ID, UTC time, executable basename, decimal PID, source IP and port, destination IP and port, protocol number, filter runtime ID, layer runtime ID, origin and interface index. Supply the original receiver, frame and control records from the same run. The ordinary page export alone lacks this evidence.

The comparison rejects missing controls, capture loss, ambiguous matches and mismatched paths. A reported allow identifies the observed Windows interface and runtime filter ID. Check that ID against the live provider and filter metadata from the same engine session before assigning responsibility. An empty interval means only that the receiver saw no matching request between the controls. Later packets, other interfaces, IPv6 and public address disclosure need separate checks. An exit code of zero means that the records agree within these limits.

## Route-test prerequisites

### First pass without a private server

Use the locally served fixture and enter `stun:stun.cloudflare.com:3478` manually,
with policy `all`, no TURN credentials and a 30-second limit. Cloudflare documents
this as its [public STUN service](https://developers.cloudflare.com/realtime/turn/faq/).
It sees the source address of the probe. There is no account, TURN allocation or
automatic endpoint in this fixture. First establish reachability, then compare
the browser-rule cases W3/W4/W6 under packet capture when the test setup is ready.
Record the current resolved server addresses for capture filters; do not hardcode
them or treat a failed public-server response as successful protection.

This first pass can expose a UDP route mismatch without a private STUN server.
It cannot supply controlled server logs, TURN, a chosen nonstandard port, or the
controlled HTTPS domain-only case W1. Those remain blocked until provisioned.
The public [Trickle ICE sample](https://webrtc.github.io/samples/src/content/peerconnection/trickle-ice/)
can provide a separate exploratory page-domain case, but is not our controlled
fixture: remove its default ICE servers, decline media permissions, record its
actual dependencies and do not use it to close controlled-host acceptance.

### Full controlled matrix

- Record browser/OS and NRR binary build identity, active rule revision,
  Primary/Secondary bindings, IPv4/IPv6 readiness, protection scope and protocol
  selections. Record shared-IP exceptions, withdrawn app destinations and any
  more-specific Primary rules. Do not equate a saved setting with an installed
  filter. Capture before opening the page or starting ICE.
- Use a controlled STUN/TURN endpoint outside the laptop's attached local
  networks, reachable through both routes. Its address must differ from the VPN
  gateway and the web page's address. A LAN/loopback endpoint can exercise ICE
  but cannot prove external-route protection. Verify both egress addresses
  independently; do not infer them from the browser's candidate list.
- For the domain-only case, serve these same files on a controlled HTTPS host
  with a trusted certificate and ordinary DNS. Localhost is insufficient for
  this case. Assign only that page hostname to Secondary first; keep STUN and
  peer addresses outside its rule. Do not add a global UDP block or change browser
  WebRTC policy before collecting the baseline.
- Use an existing controlled coturn installation, with short-lived test
  credentials, client restrictions and a bounded relay-port range. Exercise
  UDP/3478 and a separately configured nonstandard port, TURN/UDP, TURN/TCP and
  TURN/TLS with a trusted certificate. Never disable certificate checks. Keep
  credentials, deployment addresses and private server configuration outside
  the repository. The fixture neither provisions nor starts a TURN server.
- For live data, use a second peer on an appropriate separate network and
  exchange SDP manually. Same-LAN direct ICE may correctly choose the LAN;
  classify it separately. `relay` requires TURN and rules out direct candidates;
  it does not prove which interface carries the connection to TURN.
- Record existing camera/microphone permissions and browser IP-handling policy.
  Browsers may gather a different interface set when media permissions exist;
  this fixture requests none. A fresh headless profile is a smoke result, not
  proof that a normal browser profile behaves identically. Keep both cases distinct.
- Keep a management path independent of the adapter being tested. Do not drop
  a live tunnel used by another test or SSH session. Arrange a timed recovery
  before a disruptive case; do not alter the owner's workstation or saved VPN
  credentials. Missing infrastructure makes a case blocked, never passed.

## Case matrix

Repeat relevant rows for IPv4-only, IPv6-only and dual-stack endpoints, and a Secondary with no IPv6 path. Browsers have no portable per-peer IPv4-only switch. Use controlled endpoint families and verify actual candidates and packets. An A-only STUN hostname does not disable IPv6 host candidates or an IPv6 direct peer.

For W5, record who installed each route and who removed it. On IPv4, first observe the service-owned `/32` surviving removal of the temporary lab route. Verify that NRR withdraws the `/32` after a separate short TCP connection to the same address. Record when the socket closes, the process exits and the OS route changes.

On Windows with `APP_IPV6_ROUTES = false` in `route_codegen.rs`, an application rule does not install a learned `/128`. With working IPv6 on Secondary, verify browser STUN and the second process's TCP exchange there before removing only the temporary lab route. Confirm the OS selects Primary for the address. Record this as a change of the lab route. Service withdrawal is inapplicable.

For the available-Secondary case, check the effective role bindings and the application's WFP permit and block before each browser attempt. If NRR cannot resolve Secondary and installs its Fail-Closed block, record that outcome separately. A positive probe from another process cannot establish that the protected browser can use Secondary.

For the IPv4-only Secondary case, start a separate run with IPv4 working on that interface. After NRR applies the rules, verify IPv4 reachability and inspect the interface's IPv6 addresses and routes, including destinations left by earlier rules. If a possible IPv6 next hop remains, leave the case untested until its ownership and reachability are resolved. Keep the service running until the browser runner has removed its temporary rules, even if a precondition fails. Check rollback and decode closed captures independently.

For a Windows service swap, wait for the runner to confirm rule cleanup. Use the supported `nrr-cli stop` operation and verify that the process has exited. A direct SCM stop can trigger automatic recovery during file replacement. After rollback, verify the original file hash, service state, environment and BFE settings. Recheck the process after the recovery delay and inspect any new SCM events 7024 and 7031. Give each run its own evidence directory. Decode only a closed capture belonging to that run and preserve any existing report.

Qualify Wintun separately for the family, protocol and direction under test. Map the component to the active adapter and send uniquely tagged STUN requests through it before and after the browser interval. Match each transaction ID and socket to an outbound UDP request on that component. Record a request quoted inside an ICMP error separately. Counting the quoted bytes as an outbound request can give a false pass even when every transaction ID appears exactly once in the capture.

Check the component export against the complete capture from the same interval. Keep the two counts separate. TCP SYNs, adapter counters and a zero-loss trace cannot establish UDP visibility. If any control is missing, report Wintun as unverified for that traffic and retain the independent WFP, physical-interface and peer findings.

For an independent check inside an isolated Windows guest, build the debug service with `nrr-platform-windows/lab-wintun-ingress`. The feature is off by default and the observer is excluded when debug assertions are disabled. Set `NRR_LAB_WINTUN_MARKERS` only for this service run to 11 fresh ASCII letters or digits. Use a protected binary directory and reject existing receipts. Confirm a fresh `nrr-ingress-<service-pid>.txt` beside the loaded binary with only `ready` before sending. The reader records each fixture number once, immediately after Wintun returns the packet and before the queue can stall or disconnect.

Use the fixed lab address pairs in `core/platform/windows/src/fake_ip/packet_relay/markers.rs` with destination port 3478. For batch `b` from 0 through 7, assign source ports `46240 + 4*b` through `46243 + 4*b` in UDPv4, TCPv4, UDPv6, TCPv6 order. The three IPv4 STUN Binding requests without attributes use the run prefix followed by byte `8*b + 0`, `8*b + 1` or `8*b + 2`. IPv6 uses offsets 4 through 6. Initial SYNs on the two reserved TCP tuples count as offsets 3 and 7. Keep those ports exclusive throughout the interval. TCP has no run prefix.

After shutdown, require the same marker list as before stopping and a final `closed` line. Compare each number with the matching direct PktMon packet from the same interval. Record observations unique to either source and controls missing from both. The receipt measures reads of these fixed fixtures only. It cannot establish browser routing, successful forwarding or a block on its own.

For both families, start a fresh ICE attempt after the route change. A block verdict requires an attributable OS decision for the browser flow, no matching packet on any unintended exit or at the controlled peer, and a successful independent Primary transaction to the same endpoint. An ICE timeout alone is inconclusive. Record call availability separately and repeat W4 with an explicit Primary rule. Linux needs its own evidence because the current Linux backend does not implement this application guard.

| Case | Setup and trigger | Required distinction |
| --- | --- | --- |
| W0 | No routing rule; gather, then establish a remote data channel | Establish endpoint reachability and observed baseline; no leak verdict |
| W1 | Only page hostname on Secondary; unrelated STUN/peer destinations | Page routing does not imply routing its unrelated UDP; compare winning rules |
| W2 | Page plus explicit STUN/peer destination rules | Protection for these destinations; first packet stays on the permitted route or is blocked |
| W3 | Actual browser executable on Secondary; protection active; no narrower exception | Fresh UDP to an unseen address, literal IP and hostname; either Secondary or block, in both families |
| W4 | W3 with an explicit narrower Primary destination rule | Record an intentional exception, not an unexplained bypass |
| W5 | W3 in strict shared-IP mode after a distinct process uses the same controlled address | Verify service withdrawal where applicable, or the controlled IPv6 route change described above. Fresh browser STUN must stay on Secondary or be blocked. Verify independent Primary reachability and the explicit Primary exception (W4). |
| W6 | Secondary unavailable before Start | Protected traffic must not appear directly on Primary; failed gathering alone is insufficient |
| W7 | Drop Secondary during established data transfer; restore with changed adapter identity | Capture the existing UDP tuple, retries, candidate-pair change, first resumed packet and new flow |
| W8 | Establish before the app rule, then apply the rule without restarting the page | Check old UDP flows separately from new flows; TCP reset behavior proves nothing about UDP |
| W9 | Repeat with UDP/3478, nonstandard STUN, TURN/UDP, TURN/TCP, TURN/TLS | A port-specific block or missing relay endpoint cannot count as leak protection |

For every row record the expected route from the effective rules, including any narrower exceptions. Use fresh peers for clean cases and keep the same peer for W7/W8. Export before replacement because starting again resets the in-memory report. Select a long enough run limit to finish manual signalling.

For W3 with a hostname, record the answer used by the browser and the STUN destination it selected. After the protected attempt, verify the same name and endpoint with a positive control. A successful literal probe to a different address cannot qualify this case. If the browser reports ICE error 701 with no observed resolution or flow, leave the hostname case untested.

For W5, preserve the initial Secondary exchange and the browser report after the route change. Tie a policy block to the browser's socket and the installed filter. Run the independent Primary probe after the protected browser attempt closes. Check the probe's outgoing interface and match the STUN response to its transaction ID. Report which process or explicit rule the control covered. For the W4 explicit rule control, record whether application rules take all addresses and use the case with that setting off.

For W7, keep browser observations on the browser host across the interruption and export them after recovery. Keep a Primary control running independently of Secondary. At both ends, record link-change markers and the first newly sent message acknowledged after link restoration. Record both wall time and elapsed time. Qualify packet visibility on each exit with a positive control before interpreting a zero count. If a browser sample is missing during the outage, report the gap. If the same peer resumes, report the first confirmed receipt separately from whether the peer stayed open through the outage.

Distinguish automatic recovery, an ICE restart on the existing peer, and a fresh connection. This fixture starts a new peer on both Offer and Answer. Repeating those actions tests only a fresh connection. For an ICE restart, keep both original peer objects, record the renegotiation and the selected candidate pair, and verify a newly sent message at the other end. Leave that case untested if the harness cannot preserve the original peers.

## Packet evidence

Use existing capture tooling on each laptop. Capture the controlled server and
remote peer addresses on both interfaces, from before the first ICE attempt.
Also retain STUN/TURN server source-address logs and the fixture JSON. A sample
Linux invocation, after setting these variables to verified test values:

```sh
sudo timeout 120 tcpdump -i "$PRIMARY_IF" -nn -s 256 -w "$PRIVATE_OUT/primary.pcap" "$TEST_FILTER"
sudo timeout 120 tcpdump -i "$SECONDARY_IF" -nn -s 256 -w "$PRIVATE_OUT/secondary.pcap" "$TEST_FILTER"
```

Run the two captures concurrently in separate terminals. `TEST_FILTER` should
name only the controlled STUN/TURN and peer IPs, not arbitrary browsing traffic.
On Windows prefer an existing dumpcap installation with both interfaces selected;
otherwise inspect `pktmon start help` on that Windows build and use its NIC capture
with endpoint filters. Do not clear another operator's pktmon filters/session.
Retain ETL/pcapng component identifiers so an interface can be established; an
aggregate packet list without that mapping cannot prove the egress interface.

NRR diagnostics supplement capture: Windows ETW currently observes TCP, while
the normal merged WFP observer requests drops only. Linux procfs observes remote
endpoints of connected sockets, not sendto destinations of unconnected UDP.
Empty NRR history therefore cannot establish the absence of WebRTC traffic.

Distinguish direct packets to the STUN/peer on Primary from encrypted VPN outer
packets to its gateway on Primary. Host/mDNS ICE candidates alone are not proof
of a packet-route leak. A server-reflexive address proves an observed NAT mapping,
not that every later media/data packet follows that path. The data channel tests
ICE/DTLS/SCTP transport; it does not replace later audio/video-call acceptance.

## Result and cleanup

Record each case in the existing `TASKS_RU.md` acceptance section: passed, failed
or blocked, versions/build identity, effective rule and protection state,
candidate-pair evidence, packet interface/destination/timestamp and private
artifact location. Do not commit captures, full SDP, credentials or real user
traffic. Confirmed violation of active Fail-Closed is P0; unexplained wrong-route
traffic otherwise is P1. An unsupported capability is not a successful test.

Stop peers and the temporary HTTP server, finish only captures started for this
run, restore only the test's own rules and network changes, verify DNS and both
routes, then remove the temporary browser profile and scratch data after retaining
necessary evidence privately. Production fixes require a failing regression test
from the reproduced defect before the fix; this fixture is not that regression.

References: [WFP ALE layers](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-layers),
[WebRTC statistics](https://www.w3.org/TR/webrtc-stats/),
[coturn configuration](https://github.com/coturn/coturn/blob/master/examples/etc/turnserver.conf).
