# ScaleScan

pings the whole internet for you

---

## what

pings a whole ip range and logs which hosts answer back. takes a file with cidr ranges and just blasts icmp echo requests until something replies. writes json lines to `up.jsonl`

---

## quick start

```
gcc scanner.c -o scanner -pthread
sudo ./scanner ranges.txt 2000 5000
```

output goes to `up.jsonl`

---

## files

- `scanner.c` - the icmp scanner, needs root
- `ranges.txt` - cidr ranges to scan
- `up.jsonl` - scan results go here

---

## how it works

1. scanner sends icmp echo to every ip in ranges.txt
2. anything that answers gets logged with ttl + rtt + timestamp
3. output is json lines in up.jsonl

---

## deps

c compiler, standard posix libs