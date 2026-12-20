# VulDB Submission Sheet — TRENDnet TEW-432BRP D1.2R FW3.10B20

Four entries. Submit **one at a time** (fill, click Add, start a new form).
Description is plain text — the form disables markup, so paste the block verbatim without the fence.

**Suggested order:** F3 → F8 → F1 → F5 (highest impact first; F5 last because its scored impact is smallest).

---

## Shared fields (identical for all four)

| Field | Value |
|---|---|
| Vendor | `TRENDnet` |
| Product | `TEW-432BRP` |
| Version or Commit | `D1.2R / FW3.10B20` |
| Request a CVE | ☑ checked |
| Vendor contacted beforehand | ☑ checked — vendor notified (security@trendnet.com, support@trendnet.com) |

---

## Entry 1 — TEW432BRP-F3

| Field | Value |
|---|---|
| Vulnerability Class | `OS Command Injection (CWE-78)` |
| Advisory / Exploit / Proof-of-Concept | https://github.com/Zhaoyang-haha/TEW-432BRP-cves/tree/main/TEW432BRP-F3 |

**Description (paste as plain text):**

```
A second-order command injection vulnerability was discovered in TRENDnet TEW-432BRP firmware v3.10B20. The web handler SetWANPPPoE_Handler in /bin/boa stores the caller-supplied PPPoE service_name into MIB id 261 without any character or length filtering, and the root-owned script /bin/pppoe.sh later reads that value back and writes it unescaped into /etc/ppp/options; pppd, which the same script starts as root, interprets an injected pty option by executing its argument through /bin/sh -c. An attacker who can authenticate to the web interface (the device ships with a well-known default administrator credential) can therefore execute arbitrary commands as root. Reproduction: POST service_name = x" pty "/bin/echo RCE-AS-ROOT > /tmp/f3_rce_root" # to /goform/formSetWanPPPoE, then POST connect=1 to /goform/formSetWanStatus; the file /tmp/f3_rce_root is created owned by root. The same pattern exists on four configuration paths (MIB 261, 334, 419 and 449) and all four were reproduced end-to-end. Proposed CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H (8.0). Discovered by Zimo-666 via firmware reverse engineering and dynamic verification.
```

---

## Entry 2 — TEW432BRP-F8

| Field | Value |
|---|---|
| Vulnerability Class | `Use of Hard-coded Credentials (CWE-798)` |
| Advisory / Exploit / Proof-of-Concept | https://github.com/Zhaoyang-haha/TEW-432BRP-cves/tree/main/TEW432BRP-F8 |

**Description (paste as plain text):**

```
A hard-coded credential vulnerability was discovered in TRENDnet TEW-432BRP firmware v3.10B20. The firmware ships a production-test daemon, /bin/mpserver (internally the "Cameo mp daemon"), which /etc/profile starts at boot and which listens on TCP 1501 on all addresses. Its command protocol is <password> <command>, and the password is the fixed 8-byte string 12345678, identical for all 14 commands, with no per-device secret and no way for an owner to change it. The accepted commands include SetNIC0Mac, SetNIC1Mac, SetWLANMac, SetPIN and SetRegion, which rewrite the LAN/WAN/WLAN MAC addresses, the WPS PIN and the region code; the write calls were confirmed at the apmib_set boundary with a debugger. Measured lifecycle: the daemon runs for only about 90 seconds after start-up (the select() timeval is initialised once outside the service loop and is decremented in place), after which it exits and is not respawned, so the issue is reachable within that window rather than continuously. Reproduction: printf '12345678 GetRegion\r\n' | nc <router> 1501 returns HW_REG_DOMAIN: 0; a wrong password returns err: 0x00020000. Proposed CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H (7.5). Discovered by Zimo-666 via firmware reverse engineering and dynamic verification.
```

---

## Entry 3 — TEW432BRP-F1

| Field | Value |
|---|---|
| Vulnerability Class | `Cross-Site Request Forgery (CWE-352)` |
| Advisory / Exploit / Proof-of-Concept | https://github.com/Zhaoyang-haha/TEW-432BRP-cves/tree/main/TEW432BRP-F1 |

**Description (paste as plain text):**

```
A cross-site request forgery weakness was discovered in TRENDnet TEW-432BRP firmware v3.10B20. The anti-CSRF mechanism in /bin/boa is not a per-request token bound to the session: it is a three-slot server-side allowlist of form names that is populated as a side effect of the administrator loading a page, because init_get2 scans every served .asp page for the literal "goform/" and registers the names it finds. handleForm then only checks that this table is non-empty and that the requested form name is present; neither the Origin nor the Referer header takes part in the decision. A cross-site page can therefore first make the victim's browser fetch a page that registers the required form names, and then submit the matching /goform/ POST, driving authenticated configuration changes without knowing the password. Reproduction: load status_logsetting.asp through an img tag, then auto-submit a form to /goform/formSetLog; the request is accepted with a 302 redirect even from a foreign origin. A 14-case test matrix confirmed that the 403 seen for a POST without a prior page load is caused by the empty-table check and not by any referrer validation. Proposed CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N (6.5). Discovered by Zimo-666 via firmware reverse engineering and dynamic verification.
```

---

## Entry 4 — TEW432BRP-F5

| Field | Value |
|---|---|
| Vulnerability Class | `Out-of-bounds Write (CWE-787)` |
| Advisory / Exploit / Proof-of-Concept | https://github.com/Zhaoyang-haha/TEW-432BRP-cves/tree/main/TEW432BRP-F5 |

**Description (paste as plain text):**

```
A heap-based buffer overflow was discovered in TRENDnet TEW-432BRP firmware v3.10B20. In /bin/hnapd the HNAP action GetConnectedDevices builds its response by repeatedly appending rendered client entries with strcat into one of four fixed buffers allocated at start-up (two of 8192 bytes, referenced at 0x4040ac and 0x4040c0), and no code compares the accumulated length against the buffer size. The appended content comes from the wireless station table and from the DHCP lease file, both of which can be influenced from the LAN/WLAN side. Reproduction: with 40 DHCP leases carrying 60-character host names, a POST to /HNAP with SOAPAction "http://purenetworks.com/HNAP1/GetConnectedDevices" and HTTP Basic credentials produced a response body of 8700 bytes, an instrumented strcat recorder reported a running total of 8279, and the hnapd process exited with status 139 (SIGSEGV); with 20 leases the body is 7235 bytes and no crash occurs. Proposed CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H (5.7). Discovered by Zimo-666 via firmware reverse engineering and dynamic verification.
```

---

## Notes

- All four descriptions end with `Discovered by Zimo-666 via firmware reverse engineering and dynamic verification.` — keep that closing sentence (same convention as the previous TRENDnet submissions).
- **TEW432BRP-F3** covers all four configuration paths (MIB 261, 334, 419, 449) in one entry; do not split.
- **TEW432BRP-F8** is reachable only in the ~90 second window after boot; the CVSS uses `AC:H` for that reason. Do not raise `AC` to `L` in the form.
- **TEW432BRP-F1** is scored `UI:R` (victim must load a page and submit); the description explains the empty-table 403 anti-analysis result.
- **TEW432BRP-F5** is scored on availability impact only (`A:H`); the rehost crash (SIGSEGV, exit 139) is the demonstrated effect.
- Static firmware evidence for every entry is in each `TEW432BRP-*/evidence/` directory of the repository.
