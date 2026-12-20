# Cross-Site Request Forgery Protection Bypass via Page-Load-Populated Form-Name Allowlist in `/bin/boa`

> **Status:** CVE: Not assigned (identifier requested). Vendor notified. Repository published for coordinated disclosure.

## Summary

A cross-site request forgery weakness was discovered in TRENDnet TEW-432BRP
D1.2R firmware FW3.10B20. The anti-CSRF mechanism in `/bin/boa` is not a
per-request token bound to the session: it is a three-slot server-side allowlist
of form names that is populated as a side effect of the administrator loading a
page, because `init_get2` scans every served `.asp` page for the literal
`"goform/"` and registers the names it finds. `handleForm` then only checks that
this table is non-empty and that the requested form name is present; neither the
`Origin` nor the `Referer` header takes part in the decision. A cross-site page
can therefore first make the victim's browser fetch a page that registers the
required form names, and then submit the matching `/goform/` POST, driving
authenticated configuration changes without knowing the password.

## Affected Product

- Vendor: TRENDnet
- Product: TEW-432BRP (hardware revision D1.2R)
- Firmware: FW3.10B20
- SHA-256 of the tested image:
  `95d874ce56e2c4257f9006670237618f5036973ba27c11ad0b6e06a152028a78`
- Platform: MIPS32 big-endian, uClibc, BusyBox v1.00-pre8

## Vulnerability Details

- Type: Cross-Site Request Forgery (CWE-352)
- Component: `/bin/boa` — `init_get2` @ `0x00408d74`, `log_boaform` @ `0x004153bc`,
  `handleForm` @ `0x00416d58`, `websFormDefine` @ `0x00414f4c`
- Trigger page: `/web/status_logsetting.asp` line 219 —
  `<form id="form1" name="form1" method="post" action="/goform/formSetLog">`
  (handler `formSetLog` @ `0x00446198`, registered by `websAspInit` @ `0x00415fec`)

### Mechanism

1. `websFormDefine` (`0x414f4c`) builds the `root_form` linked list of allowed
   form names: node `{name, handler, next}`.
2. When an administrator requests any `.asp` page, `init_get2` (`0x408d74`) opens
   and mmaps the page and scans the body for the literal `"goform/"` (`strstr` @
   `0x4091f4`); for each occurrence it extracts the form name and calls
   `log_boaform(name)` (`0x409294`).
3. `log_boaform` (`0x4153bc`) maintains `security_tbl`, a 3-slot array (stride
   `0x58`: `u32 valid; char name[]; ...; time_t timestamp`). It stores the name and
   sets the slot valid (`0x4154f0..0x415560`).
4. `handleForm` (`0x416d58`) parses `/goform/<name>` from the request path and
   looks the name up in `root_form` (`0x416db4..0x416e04`; 404 if absent), then:
   - calls `sub_415788` (`0x416e54..0x416e68`): returns 1 if any `security_tbl`
     slot is valid ("table non-empty"), otherwise `send_r_forbidden` (403);
   - calls `sub_415638` (`0x416e70..0x416e88`): returns 1 if the name is
     `formSetWizard2`/`formAutoDetecWAN_wizard4`, or if the name is found in
     `security_tbl` with `now - timestamp < 0x12d` (301 s); otherwise
     `send_r_forbidden` (403);
   - then `sub_415580` clears the slot, `send_r_request_ok` is sent and the
     handler from `root_form` is invoked (`0x416ef8`).
5. There is no `Origin` handling string in `/bin/boa`; the only `REFERER` string
   (`0x461c98`) is referenced solely in the request header parser
   (`0x40f328`, `0x40f3d0`) to export a CGI environment variable, and is never
   read by `handleForm`.

## Proof of Concept (researcher's rehost test record)

1. A cross-site page loads `status_logsetting.asp` through an `<img>` tag (the
   page's form action is registered in `security_tbl` as a side effect).
2. The same page auto-submits a form to `/goform/formSetLog`.
3. The request is accepted with a 302 redirect even from a foreign origin.

A 14-case test matrix confirmed that the 403 seen for a POST without a prior page
load is caused by the empty-table check (`sub_415788`) and not by any referrer
validation.

## CVSS 3.1

```
CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N  (6.5)
```

## Discovery

Discovered by Zimo-666 via firmware reverse engineering and dynamic verification.

---

## Repository files

| File | Content |
|---|---|
| `README.md` | This advisory |
| `evidence/FW_static_boa_csrf.txt` | Trigger page excerpt, annotated disassembly of `websFormDefine`, `websAspInit` registration, `init_get2`, `log_boaform`/`security_tbl`, `handleForm`, and the REFERER-only header parsing |
