# Heap-based Out-of-bounds Write in `hnapd` `GetConnectedDevices` (`strcat` into 8192-byte Buffers)

> **Status:** CVE: Not assigned (identifier requested). Vendor notified. Repository published for coordinated disclosure.

## Summary

A heap-based buffer overflow was discovered in TRENDnet TEW-432BRP D1.2R
firmware FW3.10B20. In `/bin/hnapd` the HNAP action `GetConnectedDevices` builds
its response by repeatedly appending rendered client entries with `strcat` into
one of four fixed buffers allocated at start-up (two of 8192 bytes, referenced at
`0x4040ac` and `0x4040c0`), and no code compares the accumulated length against
the buffer size. The appended content comes from the wireless station table and
from the DHCP lease file, both of which can be influenced from the LAN/WLAN side.

## Affected Product

- Vendor: TRENDnet
- Product: TEW-432BRP (hardware revision D1.2R)
- Firmware: FW3.10B20
- SHA-256 of the tested image:
  `95d874ce56e2c4257f9006670237618f5036973ba27c11ad0b6e06a152028a78`
- Platform: MIPS32 big-endian, uClibc, BusyBox v1.00-pre8

## Vulnerability Details

- Type: Heap-based Buffer Overflow / Out-of-bounds Write (CWE-787)
- Component: `/bin/hnapd` — HNAP `GetConnectedDevices` handler at `0x0040d77c`
- Authentication: HNAP HTTP Basic authentication (administrator credentials)
- Entry point: `POST /HNAP` with SOAPAction
  `http://purenetworks.com/HNAP1/GetConnectedDevices`

### 1. Buffer allocation (`0x00404038`)

```
0x004040ac  addiu a0, zero, 0x2000     ; 8192
0x004040b0  lw    t9, malloc
...
0x004040c0  addiu a0, zero, 0x2000     ; 8192
0x004040d4  lw    t9, malloc
...
0x004040e8  addiu a0, zero, 0x800      ; 2048
0x00404100  addiu a0, zero, 0x800      ; 2048
```

The four pointers are stored in the global state object `obj.priv`
(`0x100006a0`): `priv[0]` = 8192-byte response buffer, `priv[4]` = 8192-byte
accumulation buffer, `priv[8]`/`priv[0xc]` = 2048-byte scratch buffers.

### 2. Appending with `strcat` (`0x0040d77c`)

`GetConnectedDevices` handler (`0x40d77c`):

```
0x0040d8c4  sprintf(priv[0], "<%sResult>OK</%sResult>", "GetConnectedDevices")
0x0040d8ec  strcpy (priv[4], priv[0])                       ; jalr 0x40d8f0
0x0040d914  strcat (priv[4], "<ConnectedClients>")          ; jalr 0x40d918
0x0040d928..0x40d934  call 0x4032a4                         ; build attached-device list
0x0040d958..  loop over devices:
0x0040d970  strcat (priv[4], "<ConnectedClient>")           ; jalr 0x40d974
            call 0x403e04 for tags ConnectTime, MacAddress, DeviceName, PortName,
            Wireless, Active
0x0040db40  strcat (priv[4], "</ConnectedClient>")          ; jalr 0x40db44
0x0040db9c  strcat (priv[4], "</ConnectedClients>")         ; jalr 0x40dba0
```

Field formatter `0x403e04` (per field):

```
0x00403e58  sprintf(priv[8], "<%s>%s</%s>", tag, value, tag)   ; template 0x40fdc4
0x00403e70  strcat (priv[4], priv[8])                           ; no length check
```

(Related template strings: `0x40fdd0` `<%s></%s>`, `0x40fddc` `<%s>%d</%s>`.)

### 3. Attacker-influenced data source (`0x004032a4`)

The device list is built by `0x4032a4` from:

- `getWlStaInfo()` (wireless station table; `"wlan0"` @ `0x40fce0`, call @ `0x403328`)
- `/var/lib/misc/udhcpd.leases` (DHCP leases; string @ `0x40fd08`, `fopen` @
  `0x4033f8`/`0x403428`, `fread` @ `0x403450`; host names become `DeviceName`)

Neither the number of entries nor the length of the host names is limited before
the concatenation. Every device appends ten tag blocks to the 8192-byte `priv[4]`
buffer; when the accumulated length exceeds 8192 the `strcat` writes past the heap
chunk and the `hnapd` process crashes with SIGSEGV.

## Proof of Concept (researcher's rehost test record)

With 40 DHCP leases carrying 60-character host names, a POST to `/HNAP` with
SOAPAction `http://purenetworks.com/HNAP1/GetConnectedDevices` and HTTP Basic
credentials produced:

- response body of 8700 bytes,
- an instrumented `strcat` recorder reported a running total of 8279,
- the `hnapd` process exited with status 139 (SIGSEGV).

With 20 leases the body is 7235 bytes and no crash occurs.

## CVSS 3.1

```
CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H  (5.7)
```

## Discovery

Discovered by Zimo-666 via firmware reverse engineering and dynamic verification.

---

## Repository files

| File | Content |
|---|---|
| `README.md` | This advisory |
| `evidence/FW_static_hnapd_connecteddevices.txt` | Annotated disassembly of the buffer allocation, `GetConnectedDevices` handler, formatter, and data-source builder |
