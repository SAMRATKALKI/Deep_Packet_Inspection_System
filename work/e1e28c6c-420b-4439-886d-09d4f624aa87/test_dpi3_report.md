# Network Intelligence Report

## Network Overview
| Metric | Value |
|---|---:|
| Packets | 18977 |
| Captured bytes | 19400012 |
| Original bytes | 19400012 |
| TCP packets | 3009 |
| UDP packets | 15716 |
| DNS packets | 178 |
| TLS packets | 1 |
| QUIC-ish (UDP/443) | 15453 |
| Unique IPs | 82 |
| Bidirectional flows | 222 |
| Unknown packets | 18798 |
| Unknown bytes | 19378574 |

## Top IPs
| IP | Packets |
|---|---:|
| 192.168.1.53 | 18627 |
| 142.251.156.4 | 8308 |
| 108.158.245.21 | 3643 |
| 103.212.157.140 | 3241 |
| 142.250.182.195 | 325 |
| 18.161.111.100 | 314 |
| 52.89.205.219 | 281 |
| 99.86.30.66 | 277 |
| 18.164.188.46 | 276 |
| 142.251.145.6 | 269 |
| 23.210.213.204 | 160 |
| 103.212.157.12 | 142 |
| 142.251.156.120 | 131 |
| 34.211.73.15 | 123 |
| 18.164.188.95 | 102 |
| 224.0.0.251 | 102 |
| 150.171.109.130 | 88 |
| 142.250.193.138 | 84 |
| 192.178.158.84 | 80 |
| 192.168.1.102 | 47 |

## Application Intelligence (by SNI)
| Application | Count |
|---|---:|
| DNS | 178 |
| TLS Service | 1 |

## SNI Hostnames (top)
| Hostname | Count |
|---|---:|
| substrate.office.com | 1 |

## DNS Queries (top)
| Domain | Count |
|---|---:|
| go-updater.brave.com | 12 |
| yt3.ggpht.com | 10 |
| youtube.com | 8 |
| rr1---sn-xmjpuxa-qxa6.googlevideo.com | 8 |
| wpad.hgu_lan | 6 |
| www.gstatic.com | 6 |
| accounts.google.com | 6 |
| fonts.gstatic.com | 6 |
| fonts.googleapis.com | 6 |
| i.ytimg.com | 6 |
| brave-core-ext.s3.brave.com | 4 |
| variations.brave.com | 4 |
| collector.bsg.brave.com | 4 |
| ohttp.ads.brave.com | 4 |
| www.bing.com | 4 |
| 09a28c047942801ba912b2e14e605eff.afd.footprintdns.com | 4 |
| extensionupdater.brave.com | 4 |
| www.youtube.com | 4 |
| imgs.search.brave.com | 4 |
| l-ring.msedge.net | 4 |
| cdn.search.brave.com | 4 |
| search.brave.com | 4 |
| update.googleapis.com | 4 |
| fp.msedge.net | 4 |
| rr5---sn-u1qxac-ca.c.youtube.com | 4 |
| main.vscode-cdn.net | 4 |
| www.google.com | 4 |
| star-randsrv.bsg.brave.com | 4 |
| componentupdater.brave.com | 4 |

## DNS Response Codes
| RCode | Count |
|---|---:|
| NXDOMAIN | 3 |
| NOERROR | 149 |

## DNS Query Types
| Type | Count |
|---|---:|
| A | 87 |
| TYPE65 | 65 |

## Unknown Traffic by Reason
| Reason | Packets |
|---|---:|
| INSUFFICIENT_PACKET_DATA | 1179 |
| ENCRYPTED_METADATA_LIMITED | 15453 |
| NO_CLASSIFICATION_RULE | 2166 |

## QUIC Versions
| Version | Count |
|---|---:|
| v1 (RFC9000) | 276 |
| Short header (no version) | 15177 |

## QUIC Packet Types
| Type | Count |
|---|---:|
| 0-RTT | 10 |
| Handshake | 118 |
| Initial | 148 |
| Short/Protected | 15177 |

## Local Discovery — ARP
| Entry | Count |
|---|---:|
| 192.168.1.53 -> 192.168.1.66 | 1 |
| 192.168.1.66 -> 192.168.1.40 | 3 |
| 192.168.1.66 -> 192.168.1.53 | 1 |
| 192.168.1.66 -> 192.168.1.1 | 1 |
| 192.168.1.66 -> 192.168.1.52 | 3 |
| 192.168.1.68 -> 192.168.1.1 | 2 |

## Local Discovery — mDNS
| Service/Query | Count |
|---|---:|
| _googlecast._tcp.local | 4 |
| aceb9f8b-815e-43e5-880a-ebf4584f3fbb.local | 3 |
| LAPTOP-UDLJML4P.local | 8 |
| 3cc5bea5-63f0-4aea-b5cb-91a49d01eb73.local | 4 |
| _adb._tcp.local | 2 |
| _adb-tls-connect._tcp.local | 2 |
| Android.local | 11 |
| _adb-tls-pairing._tcp.local | 2 |
| fdc0521b-91ca-4db2-b1b7-e80691cd31cb.local | 4 |
| Android-3.local | 4 |
| Android-2.local | 24 |

## Local Discovery — SSDP
| Method | Count |
|---|---:|
| M-SEARCH | 8 |

## Device Inventory
| ID | MACs | IPs | Hostnames | Services | FirstTS | LastTS | Confidence |
|---|---|---|---|---|---:|---:|---:|
| 00:00:00:00:00:00 | 00:00:00:00:00:00 | 192.168.1.1,192.168.1.40,192.168.1.52,192.168.1.53 | - | ARP | 1796726323 | 1796726384 | medium |
| 172.64.148.235 | - | 172.64.148.235 | - | - | 1796726327 | 1796726389 | low |
| 172.67.164.47 | - | 172.67.164.47 | - | - | 1796726320 | 1796726381 | low |
| 192.168.1.1 | - | 192.168.1.1 | - | - | 1796726319 | 1796726380 | low |
| 192.168.1.102 | - | 192.168.1.102 | Android-2.local | mDNS | 1796726323 | 1796726390 | high |
| 192.168.1.103 | - | 192.168.1.103 | - | - | 1796726319 | 1796726359 | low |
| 192.168.1.113 | - | 192.168.1.113 | - | urn:dial-multiscreen-org:service:dial:1 | 1796726325 | 1796726386 | high |
| 192.168.1.116 | - | 192.168.1.116 | - | urn:dial-multiscreen-org:service:dial:1 | 1796726357 | 1796726360 | high |
| 192.168.1.138 | - | 192.168.1.138 | - | - | 1796726322 | 1796726382 | low |
| 192.168.1.162 | - | 192.168.1.162 | Android.local | mDNS | 1796726327 | 1796726390 | high |
| 192.168.1.44 | - | 192.168.1.44 | - | - | 1796726316 | 1796726387 | low |
| 192.168.1.53 | - | 192.168.1.53 | - | - | 1796726316 | 1796726390 | low |
| 192.168.1.58 | - | 192.168.1.58 | - | mDNS | 1796726363 | 1796726363 | medium |
| 192.168.1.66 | - | 192.168.1.66 | - | - | 1796726344 | 1796726346 | low |
| 192.168.1.67 | - | 192.168.1.67 | 3cc5bea5-63f0-4aea-b5cb-91a49d01eb73.local,Android-3.local,LAPTOP-UDLJML4P.local,_adb-tls-pairing._tcp.local,aceb9f8b-815e-43e5-880a-ebf4584f3fbb.local,fdc0521b-91ca-4db2-b1b7-e80691cd31cb.local | mDNS | 1796726347 | 1796726367 | high |
| 192.168.1.68 | - | 192.168.1.68 | - | urn:dial-multiscreen-org:service:dial:1 | 1796726320 | 1796726387 | high |
| 192.168.1.70 | - | 192.168.1.70 | - | - | 1796726322 | 1796726381 | low |
| 192.168.1.72 | - | 192.168.1.72 | - | - | 1796726355 | 1796726355 | low |
| 192.168.1.87 | - | 192.168.1.87 | _googlecast._tcp.local | mDNS,urn:dial-multiscreen-org:service:dial:1 | 1796726317 | 1796726384 | high |
| 3c:55:76:c1:e7:fb | 3c:55:76:c1:e7:fb | 192.168.1.53 | - | ARP | 1796726344 | 1796726344 | high |
| 86:ea:bc:bc:55:59 | 86:ea:bc:bc:55:59 | 192.168.1.68 | - | ARP | 1796726323 | 1796726384 | high |
| dc:4b:a1:22:a4:74 | dc:4b:a1:22:a4:74 | 192.168.1.66 | - | ARP | 1796726336 | 1796726346 | high |

## Traffic Over Time (top buckets by packets)
| Timestamp | Packets | Bytes | TCP | UDP | DNS | Known | Unknown | NewFlows |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1796726352 | 2963 | 3433707 | 2 | 2960 | 5 | 5 | 2958 | 5 |
| 1796726342 | 2720 | 3161690 | 1 | 2718 | 0 | 0 | 2720 | 1 |
| 1796726338 | 1816 | 2029813 | 91 | 1724 | 12 | 12 | 1804 | 8 |
| 1796726381 | 1513 | 1353304 | 13 | 1497 | 0 | 0 | 1513 | 2 |
| 1796726337 | 1385 | 2206857 | 725 | 660 | 17 | 17 | 1368 | 12 |
| 1796726351 | 1250 | 1305153 | 34 | 1215 | 2 | 2 | 1248 | 4 |
| 1796726334 | 933 | 875867 | 94 | 838 | 0 | 0 | 933 | 2 |
| 1796726333 | 889 | 887858 | 309 | 580 | 4 | 4 | 885 | 18 |
| 1796726341 | 771 | 827680 | 8 | 762 | 0 | 0 | 771 | 2 |
| 1796726339 | 627 | 717845 | 1 | 625 | 0 | 0 | 627 | 1 |
| 1796726382 | 375 | 281931 | 8 | 366 | 0 | 0 | 375 | 0 |
| 1796726366 | 259 | 254708 | 133 | 126 | 0 | 0 | 259 | 4 |
| 1796726336 | 255 | 308086 | 183 | 72 | 16 | 16 | 239 | 11 |
| 1796726354 | 250 | 72439 | 0 | 249 | 0 | 0 | 250 | 1 |
| 1796726335 | 231 | 164999 | 26 | 204 | 0 | 0 | 231 | 3 |

## Security Observations
- High-traffic devices (>50% of packets):
  - 192.168.1.53 (18627 packets)
- Unknown traffic: 18798 packets (99%)
- High fan-out IPs (>100 distinct flows as src):

## Top Flows
| Src | Sport | Dst | Dport | Proto | Fwd | Rev | FwdBytes | RevBytes | App |
|---|---:|---|---:|---:|---:|---:|---:|---:|---|
| 142.251.156.4 | 443 | 192.168.1.53 | 58146 | 17 | 6771 | 832 | 8462568 | 87244 | Unknown |
| 103.212.157.140 | 443 | 192.168.1.53 | 51744 | 17 | 2824 | 377 | 3600563 | 55636 | Unknown |
| 142.251.156.4 | 443 | 192.168.1.53 | 64208 | 6 | 439 | 266 | 1665387 | 18988 | Unknown |
| 108.158.245.21 | 443 | 192.168.1.53 | 57802 | 17 | 1094 | 454 | 1216958 | 147738 | Unknown |
| 108.158.245.21 | 443 | 192.168.1.53 | 53073 | 17 | 1046 | 442 | 1146302 | 146545 | Unknown |
| 18.161.111.100 | 443 | 192.168.1.53 | 61378 | 6 | 113 | 74 | 257800 | 6729 | Unknown |
| 108.158.245.21 | 443 | 192.168.1.53 | 58290 | 17 | 162 | 73 | 222254 | 13590 | Unknown |
| 108.158.245.21 | 443 | 192.168.1.53 | 54827 | 6 | 69 | 40 | 227385 | 5201 | Unknown |
| 108.158.245.21 | 443 | 192.168.1.53 | 58311 | 6 | 66 | 37 | 163951 | 4913 | Unknown |
| 142.251.145.6 | 443 | 192.168.1.53 | 49174 | 17 | 122 | 63 | 142184 | 10051 | Unknown |
| 192.168.1.53 | 49407 | 99.86.30.66 | 443 | 6 | 26 | 58 | 4593 | 123146 | Unknown |
| 150.171.109.130 | 443 | 192.168.1.53 | 65273 | 6 | 50 | 38 | 99252 | 4732 | Unknown |
| 18.164.188.95 | 443 | 192.168.1.53 | 54523 | 6 | 47 | 37 | 96033 | 7228 | Unknown |
| 142.250.182.195 | 443 | 192.168.1.53 | 58117 | 17 | 128 | 137 | 60702 | 23292 | Unknown |
| 192.168.1.53 | 59762 | 23.210.213.204 | 443 | 17 | 73 | 64 | 57325 | 25746 | Unknown |
| 192.168.1.53 | 49316 | 99.86.30.66 | 443 | 17 | 34 | 60 | 7942 | 72880 | Unknown |
| 18.161.111.100 | 443 | 192.168.1.53 | 65485 | 17 | 55 | 34 | 64325 | 8682 | Unknown |
| 108.158.245.21 | 443 | 192.168.1.53 | 51651 | 17 | 55 | 35 | 61941 | 8576 | Unknown |
| 142.251.145.6 | 443 | 192.168.1.53 | 56640 | 6 | 35 | 31 | 62176 | 4605 | Unknown |
| 142.250.182.195 | 443 | 192.168.1.53 | 49204 | 6 | 36 | 24 | 51985 | 4266 | Unknown |
