# TEW-432BRP-cves — Security Advisories

Security vulnerabilities discovered in the **TRENDnet TEW-432BRP** (hardware revision D1.2R)
wireless router, firmware **FW3.10B20** (build timestamp `Fri Jan 18 07:29:46 UTC 2013`).

> **Status:** CVE: Not assigned (identifiers requested). Vendor notified.
> Repository published for coordinated disclosure.

## Affected product

| | |
|---|---|
| Vendor | TRENDnet |
| Product | TEW-432BRP (hardware revision D1.2R) |
| Firmware | FW3.10B20 |
| Tested image SHA-256 | `95d874ce56e2c4257f9006670237618f5036973ba27c11ad0b6e06a152028a78` |
| Tested image MD5 | `a3483452d84486022336a54103575486` |
| Platform | MIPS32 big-endian, uClibc (`/lib/ld-uClibc.so.0`), BusyBox v1.00-pre8 |
| Root filesystem | squashfs 2.0 big-endian (`sqsh`) at image offset `0x75422` (480290), 312 inodes |

## Advisory index

| ID | Advisory | Auth | CWE | CVSS 3.1 |
|---|---|---|---|---|
| [TEW432BRP-F3](TEW432BRP-F3/) | Authenticated OS command injection via unvalidated PPPoE `service_name` / L2TP `user_name` stored in MIB 261/334/419/449 and written unescaped into `/etc/ppp/options` (`pppd pty`) | admin | `CWE-78` | 8.0 |
| [TEW432BRP-F8](TEW432BRP-F8/) | Hard-coded password `12345678` in `/bin/mpserver` test daemon listening on TCP 1501 (14 commands, ~90 s lifetime after boot) | **none** | `CWE-798` | 7.5 |
| [TEW432BRP-F1](TEW432BRP-F1/) | Cross-site request forgery: `/goform/` handlers gated only by a 3-slot form-name table populated as a side effect of loading a `.asp` page; no Origin/Referer check | admin (victim) | `CWE-352` | 6.5 |
| [TEW432BRP-F5](TEW432BRP-F5/) | Heap-based out-of-bounds write in `hnapd` `GetConnectedDevices`: unbounded `strcat` into 8192-byte buffers | admin (HNAP Basic auth) | `CWE-787` | 5.7 |

## Summary of each advisory

- **TEW432BRP-F3** — `SetWANPPPoE_Handler` (`/bin/boa`, `0x43a3cc`) stores the caller-supplied
  `service_name` into MIB 261 (`PPP_SERVICE_NAME`) / 419 (`PPPOE_RU_SERVICE_NAME`) with
  `apmib_set` and no character or length filtering; `SetWANL2TP_Handler` (`0x43d7c8`) does the
  same for `user_name` into MIB 334 (`L2TP_USER_NAME`) / 449 (`L2TP_RU_USER_NAME`). The
  root-owned scripts `/bin/pppoe.sh`, `/bin/pppoe_ru.sh`, `/bin/l2tp.sh` and `/bin/l2tp_ru.sh`
  read the value back and write it unescaped into `/etc/ppp/options`; a quote or whitespace in
  the value lets an attacker append a `pty "<command>"` token, which `pppd` executes through
  `/bin/sh -c` as root.
- **TEW432BRP-F8** — `/etc/profile` line 47 starts `mpserver&` (`# start Cameo mp daemon`).
  `MP_Process` binds TCP 1501 on `0.0.0.0`; `MPCliProcess` authenticates each command with
  `strncmp(arg, entry->password, 8)` against an inline 8-byte password that is `12345678` in all
  14 command-table entries (`GetRegion`, `SetRegion`, `GetMac`, `GetMac1`, `SetNIC0Mac`,
  `SetNIC1Mac`, `SetWLANMac`, `GetFirmVer`, `GetFirmDate`, `QQuit`, `GetPIN`, `SetPIN`,
  `GetWPSButton`, `GetWPSLed`). The `select()` timeval is initialised once from `main`'s
  argument (90 s) and decremented in place, so the daemon exits after ~90 s.
- **TEW432BRP-F1** — `/bin/boa` keeps a 3-slot `security_tbl` of form names. `init_get2`
  (`0x408d74`) scans each served `.asp` page for the literal `goform/` and registers the names
  it finds (`log_boaform`, `0x4153bc`). `handleForm` (`0x416d58`) accepts a `/goform/<name>`
  request if the table is non-empty and the name is present (recently registered, < 301 s) —
  no Origin or Referer check exists. A cross-site page can therefore load
  `status_logsetting.asp` in an `<img>` tag and then auto-submit `/goform/formSetLog`.
- **TEW432BRP-F5** — `/bin/hnapd` allocates two 8192-byte buffers at start-up (malloc size
  `0x2000` at `0x4040ac` and `0x4040c0`, pointers stored in `obj.priv` at `0x100006a0`).
  The `GetConnectedDevices` handler (`0x40d77c`) appends `<ConnectedClients>`, per-device
  `<ConnectedClient>` blocks (fields `ConnectTime`, `MacAddress`, `DeviceName`, `PortName`,
  `Wireless`, `Active`) and the closing tags with `strcat` at `0x40d914`, `0x40d970`,
  `0x40db40`, `0x40db9c` (and the formatter `0x403e04` at `0x403e70`), never comparing the
  accumulated length with the 8192-byte capacity. The data comes from `getWlStaInfo()` and the
  DHCP lease file `/var/lib/misc/udhcpd.leases` (`0x4032a4`).

## Method

All findings were verified statically on the vendor firmware image: the squashfs 2.0
big-endian root filesystem (`sqsh` at `0x75422`) was extracted with `sasquatch`, and the MIPS
binaries (`/bin/boa`, `/bin/hnapd`, `/bin/mpserver`, `/bin/pppd`, `/lib/apmib.so`) were
disassembled with capstone/radare2; `apmib.so`'s MIB descriptor table and the mpserver command
table were decoded directly. The dynamic reproduction results quoted in the descriptions are
the researcher's test records from the same firmware image.

## Honest limitations (about the evidence in this repository)

- The evidence files in this repository are the **static** firmware evidence (annotated
  disassembly, tables, script excerpts) extracted from the vendor image.
- Dynamic test records (rehost) are quoted in each advisory's "Proof of Concept" section as
  the researcher's results; they were not re-run when this repository's evidence was assembled.
- TEW432BRP-F8 is reachable only during the ~90 s window after boot; its CVSS is deliberately
  scored `AV:A/AC:H` for that reason.
- TEW432BRP-F5 is scored on availability impact only; no code-execution claim is made.

## Disclosure timeline

- 2026-12-19 — static firmware evidence re-verified against the vendor image and published
- Vendor notified (security@trendnet.com, support@trendnet.com)
- CVE identifiers requested via VulDB — pending

## Researcher

**Zimo-666** — independent security researcher.

All testing was performed in an isolated, authorized environment. The proof-of-concept material is
intended for authorized testing against devices you own or are explicitly permitted to test.
