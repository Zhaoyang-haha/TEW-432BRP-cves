# Hard-coded Password in `/bin/mpserver` Test Daemon (TCP 1501)

> **Status:** CVE: Not assigned (identifier requested). Vendor notified. Repository published for coordinated disclosure.

## Summary

A hard-coded credential vulnerability was discovered in TRENDnet TEW-432BRP
D1.2R firmware FW3.10B20. The firmware ships a production-test daemon,
`/bin/mpserver` (internally the "Cameo mp daemon"), which `/etc/profile` starts
at boot and which listens on TCP 1501 on all addresses. Its command protocol is
`<password> <command>`, and the password is the fixed 8-byte string `12345678`,
identical for all 14 commands, with no per-device secret and no way for an owner
to change it. The accepted commands include `SetNIC0Mac`, `SetNIC1Mac`,
`SetWLANMac`, `SetPIN` and `SetRegion`, which rewrite the LAN/WAN/WLAN MAC
addresses, the WPS PIN and the region code. The daemon runs for only about 90
seconds after start-up (the `select()` timeval is initialised once outside the
service loop and is decremented in place), after which it exits and is not
respawned, so the issue is reachable within that window rather than continuously.

## Affected Product

- Vendor: TRENDnet
- Product: TEW-432BRP (hardware revision D1.2R)
- Firmware: FW3.10B20
- SHA-256 of the tested image:
  `95d874ce56e2c4257f9006670237618f5036973ba27c11ad0b6e06a152028a78`
- Platform: MIPS32 big-endian, uClibc, BusyBox v1.00-pre8

## Vulnerability Details

- Type: Use of Hard-coded Credentials (CWE-798)
- Component: `/bin/mpserver` — started from `/etc/profile` line 47 (`mpserver&`,
  comment at line 46: `# start Cameo mp daemon`)
- Authentication: none required to connect; fixed 8-byte password `12345678`

### 1. Network listener (`MP_Process` @ `0x00401010`)

```
main @ 0x00401834:  addiu a0, zero, 0x5a   ; 90 seconds
                    call MP_Process
MP_Process:
0x00401028  socket(AF_INET, SOCK_STREAM, 0)
0x004010d8  addiu v1, zero, 0x5dd          ; port 1501
0x004010e4  sh    v0 (2)                   ; AF_INET
0x004010e8  sh    v1 (0x5dd)               ; sin_port = 1501
0x004010f4  sw    zero                     ; sin_addr = 0.0.0.0 (all addresses)
0x004010f8  bind()
0x00401124  listen(fd, 5)
```

### 2. Command table — 14 entries, all with inline password `12345678`

Table at `0x10000148`, 0x24-byte entries
(`u32 min_args; u32 max_args; char password[8]; char *name; u32 name_len;
void *handler; char *desc; char *usage;`):

| # | Command | Handler | Command | Handler |
|---|---|---|---|---|
| 1 | `GetRegion` | `0x401ef4` | 8 | `GetFirmVer` | `0x4027dc` |
| 2 | `SetRegion` | `0x401fec` | 9 | `GetFirmDate` | `0x402860` |
| 3 | `GetMac1` | `0x402280` | 10 | `QQuit` | `0x4028e4` |
| 4 | `GetMac` | `0x40215c` | 11 | `GetPIN` | `0x402938` |
| 5 | `SetNIC0Mac` | `0x4023a4` | 12 | `SetPIN` | `0x402a50` |
| 6 | `SetNIC1Mac` | `0x40250c` | 13 | `GetWPSButton` | `0x402bb8` |
| 7 | `SetWLANMac` | `0x402674` | 14 | `GetWPSLed` | `0x402dc4` |

The string `12345678` occurs 14 times in `.data` (file offsets `0x4150` … `0x4324`),
once per entry.

### 3. Password check (`MPCliProcess` @ `0x00401a84`)

```
0x00401bf4  strtok(buf, " \t\n\r")          ; argv[0] = password
0x00401d98..0x00401da0  strncmp(arg0, entry->password, 8)
0x00401da8  bnez  -> 0x00401e84             ; "Password error!\r"
0x00401ebc  lui   v0, 2                      ; err = 0x00020000
0x00401e34  printf("Exec : %s!\n", entry->name) ; dispatch
```

Write commands reach `apmib_set` (e.g. `CmdSetRegion`: `apmib_set` @ `0x40203c`,
reply `"HW_REG_DOMAIN: %d \n"` @ `0x403574`; `CmdSetNIC0Mac`: `apmib_set` @
`0x4024a0`).

### 4. ~90-second lifetime

```
0x004018b0  addiu a0, zero, 0x5a            ; main passes 90 to MP_Process
0x004010c0  sltiu a1, s4, 0x79              ; clamp to 0x78 (120)
0x004010ec  sw    s4, 0xa0(sp)              ; timeval.tv_sec = 90, set ONCE
0x004010f0  sw    zero, 0xa4(sp)            ; tv_usec = 0
0x00401164  sw    s6 (sp+0xa0)              ; passed to select() every iteration
0x00401178  beqz  v0, 0x00401468            ; select timeout -> exit path
0x00401468  printf("MP_Process:no connection in %d seconds")
0x00401490  system("echo 0 > /proc/gpio")
```

Because Linux `select(2)` decrements the `struct timeval` in place and the same
pointer is reused on the next loop iteration, the daemon exits after about 90
seconds without a connection and is not respawned by `/etc/profile`.

## Proof of Concept (researcher's rehost test record)

```
printf '12345678 GetRegion\r\n' | nc <router> 1501
=> HW_REG_DOMAIN: 0
```

A wrong password returns `err: 0x00020000`.

## CVSS 3.1

```
CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H  (7.5)
```

`AC:H` reflects the ~90 second reachability window after boot.

## Discovery

Discovered by Zimo-666 via firmware reverse engineering and dynamic verification.

---

## Repository files

| File | Content |
|---|---|
| `README.md` | This advisory |
| `evidence/FW_static_mpserver.txt` | Annotated disassembly of `main`/`MP_Process`/`MPCliProcess`, the 14-entry command table dump, and `/etc/profile` excerpt |
