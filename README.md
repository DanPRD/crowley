# Crowley - Stress Testing Tool

This is a research project with the aim of gaining a fine-grained understanding of networking in C, aswell as the intracies of TCP, UDP and ICMP and various L7 protocols.

Once most features are implemented, the goal is to leverage this tool during SOC alert engineering and IDS training, aswell as possible intrusion/anomaly detection dataset creation
## Current Features
### Methods
 - UDP Flood (`udp_flood`)
 - SYN Flood (`syn_flood`)
 - Custom packet rate per second (pps)
 - Source IP spoofing

### Flags
```-t --target [ip (string)] -m --method [string] -p --port [u32] -P --pacing [string] -r --rate [u64 (packets/s)] -R --reflect [ip (string)] -d --duration [u64 (secs)]```


## Future Features
 - HTTP Flood, possibly with custom headers and body
 - Multithreading
 - Client/Server Control
 - Progress bar with live pps instead of summary at end of duration
 - Different pacing options for the packets sent in a specific time window
 - PF_RING integration instead of AF_PACKET


## Building
Requirements: POSIX System

Build using the C99 standard, for example:
```
gcc crowley.c -o crowley -std=gnu99 -Wall -Wextra
```

## Usage
Users will need root privilege before executing due to needing  the `CAP_NET_RAW` privilege to create raw sockets. To prevent the need to prefix every launch with sudo, users can run `sudo setcap cap_net_raw+ep ./crowley` to permenantly enable this privilege, although if you re-build from source then it will have to be ran again.

An example of running a UDP stress test again a local machine with IP 192.68.57.3 on port 5054, running for 10 seconds at 1000pps, whilst spoofing the source IP as 192.168.57.10:
```
./crowley --method udp_flood --target 192.168.57.3 --rate 1000 -d 10 --port 5054 --reflect 192.168.57.10
```



## Disclaimer
- This tool is not meant to be used in the wild without permission from all participating parties. It should only be used on machines you control and/or have permission from the machine owner.
- The user assumes all responsible for any damage/impact that occurs from the use of this tool; no liability lies with the creator.
