# Network Intelligence Report

## Network Overview
| Metric | Value |
|---|---:|
| Packets | 77 |
| Captured bytes | 5738 |
| Original bytes | 5738 |
| TCP packets | 73 |
| UDP packets | 4 |
| DNS packets | 4 |
| TLS packets | 16 |
| QUIC-ish (UDP/443) | 0 |
| Unique IPs | 22 |
| Bidirectional flows | 27 |
| Unknown packets | 57 |
| Unknown bytes | 3230 |

## Top IPs
| IP | Packets |
|---|---:|
| 192.168.1.100 | 72 |
| 192.168.1.50 | 5 |
| 172.217.0.100 | 5 |
| 192.0.78.24 | 4 |
| 99.86.0.100 | 4 |
| 35.186.227.140 | 4 |
| 104.244.42.65 | 4 |
| 35.186.224.25 | 4 |
| 23.52.167.61 | 4 |
| 13.107.42.14 | 4 |
| 52.94.236.248 | 4 |
| 35.186.224.47 | 4 |
| 157.240.1.174 | 4 |
| 140.82.114.4 | 4 |
| 8.8.8.8 | 4 |
| 157.240.1.35 | 4 |
| 142.250.185.110 | 4 |
| 104.16.85.20 | 4 |
| 142.250.185.206 | 4 |
| 17.253.144.10 | 4 |

## Application Intelligence (by SNI)
| Application | Count |
|---|---:|
| DNS | 4 |
| Meta | 2 |
| TLS Service | 2 |
| Google | 1 |
| X/Twitter | 1 |
| YouTube | 1 |
| Amazon | 1 |
| Telegram | 1 |
| Spotify | 1 |
| Netflix | 1 |
| Discord | 1 |
| GitHub | 1 |
| Microsoft | 1 |
| Apple | 1 |
| TikTok | 1 |

## SNI Hostnames (top)
| Hostname | Count |
|---|---:|
| www.youtube.com | 1 |
| www.facebook.com | 1 |
| www.microsoft.com | 1 |
| github.com | 1 |
| www.instagram.com | 1 |
| discord.com | 1 |
| web.telegram.org | 1 |
| www.apple.com | 1 |
| twitter.com | 1 |
| open.spotify.com | 1 |
| www.google.com | 1 |
| www.amazon.com | 1 |
| zoom.us | 1 |
| www.cloudflare.com | 1 |
| www.netflix.com | 1 |
| www.tiktok.com | 1 |

## DNS Queries (top)
| Domain | Count |
|---|---:|
| api.twitter.com | 1 |
| www.facebook.com | 1 |
| www.youtube.com | 1 |
| www.google.com | 1 |

## DNS Response Codes
| RCode | Count |
|---|---:|
| NOERROR | 4 |

## DNS Query Types
| Type | Count |
|---|---:|
| A | 4 |

## Unknown Traffic by Reason
| Reason | Packets |
|---|---:|
| NO_CLASSIFICATION_RULE | 2 |
| INSUFFICIENT_PACKET_DATA | 55 |

## QUIC Versions
| Version | Count |
|---|---:|

## QUIC Packet Types
| Type | Count |
|---|---:|

## Local Discovery — ARP
| Entry | Count |
|---|---:|

## Local Discovery — mDNS
| Service/Query | Count |
|---|---:|

## Local Discovery — SSDP
| Method | Count |
|---|---:|

## Device Inventory
| ID | MACs | IPs | Hostnames | Services | FirstTS | LastTS | Confidence |
|---|---|---|---|---|---:|---:|---:|
| 192.168.1.100 | - | 192.168.1.100 | - | - | 1700000000 | 1700000071 | low |
| 192.168.1.50 | - | 192.168.1.50 | - | - | 1700000072 | 1700000076 | low |

## Traffic Over Time (top buckets by packets)
| Timestamp | Packets | Bytes | TCP | UDP | DNS | Known | Unknown | NewFlows |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1700000048 | 1 | 54 | 1 | 0 | 0 | 0 | 1 | 1 |
| 1700000057 | 1 | 54 | 1 | 0 | 0 | 0 | 1 | 0 |
| 1700000056 | 1 | 54 | 1 | 0 | 0 | 0 | 1 | 1 |
| 1700000055 | 1 | 142 | 1 | 0 | 0 | 1 | 0 | 0 |
| 1700000054 | 1 | 54 | 1 | 0 | 0 | 0 | 1 | 0 |
| 1700000053 | 1 | 54 | 1 | 0 | 0 | 0 | 1 | 0 |
| 1700000052 | 1 | 54 | 1 | 0 | 0 | 0 | 1 | 1 |
| 1700000051 | 1 | 140 | 1 | 0 | 0 | 1 | 0 | 0 |
| 1700000050 | 1 | 54 | 1 | 0 | 0 | 0 | 1 | 0 |
| 1700000049 | 1 | 54 | 1 | 0 | 0 | 0 | 1 | 0 |
| 1700000058 | 1 | 54 | 1 | 0 | 0 | 0 | 1 | 0 |
| 1700000047 | 1 | 138 | 1 | 0 | 0 | 1 | 0 | 0 |
| 1700000046 | 1 | 54 | 1 | 0 | 0 | 0 | 1 | 0 |
| 1700000045 | 1 | 54 | 1 | 0 | 0 | 0 | 1 | 0 |
| 1700000044 | 1 | 54 | 1 | 0 | 0 | 0 | 1 | 1 |

## Security Observations
- High-traffic devices (>50% of packets):
  - 192.168.1.100 (72 packets)
- Unknown traffic: 57 packets (74%)
- High fan-out IPs (>100 distinct flows as src):

## Top Flows
| Src | Sport | Dst | Dport | Proto | Fwd | Rev | FwdBytes | RevBytes | App |
|---|---:|---|---:|---:|---:|---:|---:|---:|---|
| 192.0.78.24 | 443 | 192.168.1.100 | 52439 | 6 | 1 | 3 | 54 | 250 | Unknown |
| 157.240.1.174 | 443 | 192.168.1.100 | 58747 | 6 | 1 | 3 | 54 | 249 | Unknown |
| 13.107.42.14 | 443 | 192.168.1.100 | 57103 | 6 | 1 | 3 | 54 | 249 | Unknown |
| 192.168.1.100 | 51883 | 35.186.224.47 | 443 | 6 | 3 | 1 | 248 | 54 | Unknown |
| 192.168.1.100 | 52879 | 35.186.227.140 | 443 | 6 | 3 | 1 | 248 | 54 | Unknown |
| 157.240.1.35 | 443 | 192.168.1.100 | 64044 | 6 | 1 | 3 | 54 | 248 | Unknown |
| 192.168.1.100 | 50684 | 23.52.167.61 | 443 | 6 | 3 | 1 | 247 | 54 | Unknown |
| 142.250.185.110 | 443 | 192.168.1.100 | 58867 | 6 | 1 | 3 | 54 | 247 | Unknown |
| 192.168.1.100 | 63093 | 52.94.236.248 | 443 | 6 | 3 | 1 | 246 | 54 | Unknown |
| 192.168.1.100 | 63971 | 99.86.0.100 | 443 | 6 | 3 | 1 | 246 | 54 | Unknown |
| 142.250.185.206 | 443 | 192.168.1.100 | 54552 | 6 | 1 | 3 | 54 | 246 | Unknown |
| 17.253.144.10 | 443 | 192.168.1.100 | 56170 | 6 | 1 | 3 | 54 | 245 | Unknown |
| 104.244.42.65 | 443 | 192.168.1.100 | 59993 | 6 | 1 | 3 | 54 | 243 | Unknown |
| 104.16.85.20 | 443 | 192.168.1.100 | 54566 | 6 | 1 | 3 | 54 | 243 | Unknown |
| 140.82.114.4 | 443 | 192.168.1.100 | 55490 | 6 | 1 | 3 | 54 | 242 | Unknown |
| 192.168.1.100 | 49582 | 35.186.224.25 | 443 | 6 | 3 | 1 | 239 | 54 | Unknown |
| 192.168.1.100 | 58936 | 93.184.216.34 | 80 | 6 | 2 | 0 | 184 | 0 | Unknown |
| 185.199.108.153 | 80 | 192.168.1.100 | 64312 | 6 | 0 | 2 | 0 | 184 | Unknown |
| 192.168.1.100 | 61888 | 8.8.8.8 | 53 | 17 | 1 | 0 | 76 | 0 | DNS |
| 192.168.1.100 | 51251 | 8.8.8.8 | 53 | 17 | 1 | 0 | 75 | 0 | DNS |
