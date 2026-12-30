# TLS inventory for the new TLS library, 2026-12-22

Which old cryptography can the library drop? This is a read-only survey of a
small fleet: Linux machines, Windows servers, and Windows laptops. Machines,
private sites and small vendors carry made-up names; large public services
keep theirs.

Each answer says how it is known: **measured** (seen on the wire or on the
machine), **config** (read from configuration, source code or notes), or
**guess**.

## What can be dropped

The library can drop P-256 key exchange, but it needs both X25519 and P-384:
each has peers that accept nothing newer. X25519MLKEM768 is the post-quantum
choice; no peer requires it. Based on 127 external peers:

| Item | Verdict | Why |
|---|---|---|
| P-256 key exchange | Drop | Only `logs-01.loggly.com` needs it, and third-party software makes that connection |
| X25519 key exchange | Keep | GitHub and `directory.peppol.eu` accept neither ML-KEM nor P-384 |
| P-384 key exchange | Keep | Most Microsoft hosts accept neither X25519 nor ML-KEM in TLS 1.3 |
| X25519MLKEM768 | Keep | 81 of 127 peers accept it |
| TLS 1.2 | Keep | `directory.peppol.eu` and mail.ru have no TLS 1.3; Windows Server 2019 and Windows 10 have none in Schannel |
| P-256 certificate signatures | Keep | 40 peers have a P-256 leaf certificate |
| RSA-2048 certificates | Keep | 74 peers have an RSA-2048 leaf |
| SHA-1 signatures | Drop | None in any external chain |
| TLS 1.2 without Extended Master Secret | Drop | Six peers lack it; all but Loggly also offer TLS 1.3 |

## 1. Outbound: who connects where

| Machine | Program | Peers | Basis |
|---|---|---|---|
| Ferret (workstation) | Log collector | `graph.microsoft.com`, `login.microsoftonline.com`, `manage.office.com`, port 443 | config (source) |
| Ferret | Market data, business, mail client and dependency tools | Exchanges, Tripletex, Trello, Meta, Peppol, package registries (443); mail providers (993, 465, 587) | config (source) |
| Ferret, Raven | AI coding tools, GitHub CLI | Anthropic, OpenAI, GitHub, 443 | Connections measured, names partly guess |
| Ember (storage server) | Alert watcher | Walnut:443 | measured |
| Ember | Alert watcher | `smtp.gmail.com`, port not read | config |
| Plum (public web server) | Caddy, app deployment, package manager | Let's Encrypt, GitHub, npm, package hosts, 443 | mostly config |
| Anchor (Windows, database and IIS) | Cedar web service | Barley:443, Orchid:443 | measured |
| Anchor | Cedar client | Indigo.mail.protection.outlook.com:25 | measured; whether it uses STARTTLS is unknown |
| Clover (Windows, database and IIS) | Dolphin services and web apps | Dolphin cloud hosts :443, `smtp.office365.com:587` | measured |
| Clover | ACME client | `acme-v02.api.letsencrypt.org:443` | measured |
| Juniper (Windows, remote desktop) | Ivory integration service | Ivory-1, Ivory-2, 443 | config |
| All five Windows servers | Acronis, Windows, Defender, Tailscale | Vendor hosts, 443 | measured |

No LDAPS client and no database connection to an outside host was found.

## 2. Handshakes by group

Measured with OpenSSL 3.5 to 4.0: one handshake per option, one retry after a
failure. The full table and every certificate are at the end.

| Peers | 1.3 ML-KEM | 1.3 P-384 | 1.3 X25519 | 1.3 P-256 | TLS 1.2 |
|---|---|---|---|---|---|
| Cloudflare, Fastly and AWS sites, Anthropic, OpenAI, npm, PyPI, crates.io, Tripletex | yes | yes | yes | yes | All, or limited by a P-256 certificate |
| Google, Gmail, Meta, TikTok, Dropbox, iCloud web, Dolphin | yes | **no** | yes | yes | Varies |
| Microsoft Graph, Entra login, Outlook, Office 365 SMTP | **no** | yes | **no** | yes | P-384 and P-256; X25519 varies |
| `manage.office.com`, two Binance hosts, `packages.microsoft.com` | yes | yes | **no** | yes | P-384 and P-256 |
| Let's Encrypt, Domeneshop, Databento, Zoho, GMX, iCloud mail, Yahoo IMAP | **no** | yes | yes | yes | Mostly all |
| GitHub, ghcr.io, Ivory | **no** | **no** | yes | yes | See the failure list |
| Orchid, Loggly, Peppol directory, mail.ru | none | none | none | none | TLS 1.2 only |

- Accepted in TLS 1.3, of 127 peers: ML-KEM 81, P-384 87, X25519 102, P-256 122.
- Leaf keys: 74 RSA-2048, 40 P-256, 7 P-384, 5 RSA-4096, 1 RSA-3072.
- Chain signatures: RSA PKCS#1 or ECDSA, with SHA-256 or SHA-384.
- In TLS 1.2 the offered groups also limit an EC certificate's curve. A
  client that drops P-256 key exchange must still be able to accept a P-256
  certificate there.

## 3. Inbound: TLS services we run

| Service | Accepts | Certificate | Clients | Basis |
|---|---|---|---|---|
| Caddy 2.11.4 on Plum, five sites | TLS 1.3 and 1.2; ML-KEM, X25519, P-256, **not P-384** | P-384, Let's Encrypt, March 2027 | Ember, web visitors, a phone | measured; phone from notes |
| Tailscale Serve on Ember and Ferret | TLS 1.3 and 1.2; all four groups | **P-256**, Let's Encrypt, March 2027 | The owner's devices, Badger | measured; clients config |
| IIS on Clover (site Magnet) | TLS 1.2 only; P-384, X25519, P-256 | RSA-3072, Let's Encrypt, March 2027 | 64 addresses on the day | measured |
| RDP on Clover | TLS 1.2 only; P-384, X25519, P-256 | Self-signed RSA-2048, March 2027 | Admins, vendor | measured; clients config |
| RDP on Anchor | TLS 1.2 only; P-384, X25519, P-256. Picks **plain RSA key exchange** (`AES256-GCM-SHA384`) when the client also allows it | Self-signed RSA-2048, March 2027 | Admins, vendor | measured twice; clients config |
| RDP on Coral, Olive, Juniper | Schannel offers X25519, P-256, P-384 | Self-signed RSA-2048, March to June 2027 | Staff | config |
| SQL Server 2019 on Clover | TLS 1.2 only; P-384, X25519, P-256 | Self-generated RSA-2048 | Dolphin clients | measured |
| SQL Server on Anchor, Juniper | Encryption not forced | Self-generated | Business applications | config |
| Port 3392 on Olive | TLS 1.2 only; P-384, X25519, P-256 | Self-signed RSA-2048, **expired January 2022** | None known | measured |
| LDAPS on Coral, Olive | Resets every handshake | No valid certificate found | None can | measured |

Anchor runs Windows Server 2022, whose Schannel supports TLS 1.3, but its RDP
refused every TLS 1.3 handshake. A client without ECDHE preference would get
no forward secrecy there.

## 4. Private trust

| Item | Key | Trusted where | Who can reissue | Flag |
|---|---|---|---|---|
| Two client certificates for the log collector | RSA-3072 | Two Microsoft Entra tenants | The owner | |
| RDP certificates | RSA-2048 | No trust store found | Windows itself | RSA below 3072 |
| Anchor's own web certificate, expired 2024 | RSA-2048 | Anchor's root store | The owner | RSA below 3072 |
| Private CA Mitten | RSA-2048 | Quartz's system store | Unknown | RSA below 3072 |
| Acronis datacenter CA | RSA-2048 | Acronis agents (guess) | Acronis | RSA below 3072 |
| Logitech roots | RSA-4096 | Lantern, Nutmeg, Willow | Logitech | |
| Network gateway and a NAS | RSA-2048 | No trust store found | The devices | RSA below 3072 |
| Git commit signing key | Ed25519 | Ferret, Raven, Badger | The owner | Ed25519 |

No Windows machine checked runs a certificate authority. The mail library and
one business application can load extra root certificates (config). No pinned
certificate was found in the owner's code. The basis for this table is
measured, except where a cell says otherwise and for the signing key (config).

## 5. In the way

| Machines | Result | Basis |
|---|---|---|
| All 19 machines checked | No interception: the same public issuers everywhere, no proxy set | measured |
| The five Windows servers | Acronis and Defender run, but did not touch these connections. Browser traffic was not tested | measured |

## 6. Machines

"All" means AES-NI, PCLMULQDQ, AVX, AVX2 and BMI2. Measured unless noted.

| Machine | OS | CPU | Features |
|---|---|---|---|
| Anchor, Coral | Windows Server 2022, 20348.6019 | EPYC Genoa | All |
| Olive, Clover | Windows Server 2019, 17763.9625 | EPYC Genoa | All |
| **Juniper** | Windows Server 2022, 20348.6019 | QEMU virtual CPU | **No AES-NI, no PCLMULQDQ**; has AVX, AVX2, BMI2 |
| Plum | Ubuntu 26.04.1 | EPYC Genoa | All |
| Raven | Debian forky/sid | Ryzen 9 9950X3D2 | All |
| Ember | Debian forky/sid | Ryzen 5 5600G | All |
| Ferret | Ubuntu, development branch | Ryzen 9 5900X | All |
| Quartz | Ubuntu, development branch | Ryzen 5 5600G | All |
| Bucket | Ubuntu 22.04.5 | Core i7-7700 | All |
| Fennel | Windows 10, 19045.6456 | Core i5-6500 | All |
| Turnip | Windows 10, 19045.6456 | Ryzen 5 4500U | All |
| Kettle | Windows 11, 26300.10251 | Core i7-8650U | All |
| Button | Windows 11, 26300.10251 | Core i5-8265U | All |
| Mango | Windows 11, 26300.10251 | Core i5-1145G7 | All |
| Lantern, Willow | Windows 11, 26300.10253 | Core i5-1135G7 | All |
| Nutmeg | Windows 11, 26300.10253 | Core i5-1235U | All |
| Badger (offline) | Unknown | Xeon E5-1650 (config) | Probably no AVX2 or BMI2 (guess) |

- **Juniper matters for CPU dispatch:** AVX2 is present without AES-NI, so
  AVX2 must not be taken as proof of AES-NI. By the library's own CPU notes it
  uses software AES there.
- **Schannel:** no policy limits TLS versions, cipher suites or curves on any
  Windows machine checked. All offer X25519, P-256 and P-384, and no ML-KEM.
  Windows Server 2019 and Windows 10 have no TLS 1.3.

## 7. SSH

Every login from Ferret negotiated `mlkem768x25519-sha256` (measured).
The client there is OpenSSH 10.6.

| Hosts | Server | Host key used | User key |
|---|---|---|---|
| Five Windows servers | OpenSSH 10.4 | RSA-3072 | P-384 |
| Eight Windows laptops and PCs | OpenSSH 10.4 | **Ed25519** | P-384 |
| Ember | OpenSSH 10.6 | ML-DSA-44 with Ed25519 | ML-DSA-44 with Ed25519 |
| Plum, public address | OpenSSH 10.2 | RSA-3072 | P-384 |
| Plum, Raven, Quartz, Bucket | Tailscale SSH | **Ed25519** | None |

## Peers that fail with both X25519MLKEM768 and P-384

In TLS 1.3 and TLS 1.2:

- `github.com`, `api.github.com`, `codeload.github.com`
- `directory.peppol.eu`
- `logs-01.loggly.com`
- Ivory-1, Ivory-2

In TLS 1.3, though P-384 works in TLS 1.2:

- `ghcr.io`, `models.github.ai`
- `imap.mail.ru`, `smtp.mail.ru`
- Orchid
- Our own services: the Magnet site; RDP and SQL Server on Clover; RDP on
  Anchor; port 3392 on Olive

## Not checked

- 14 machines were offline, Badger among them. Bramble needs a
  password. Phones were not checked.
- RDP groups on Coral, Olive and Juniper: a tool there bans addresses
  after failed logins, and could have banned the testing machine.
- Clover and Juniper have no OpenSSL, so their peers were probed from
  Olive and Anchor.
- No answer: `api.nets.eu`, and Cactus on every port tried except 44445.
  `auth.nets.eu`, `api.visma.com`, `smp.elma.no` and Beetle have no IPv4
  address in DNS.
- Staff browsers and Office, some package mirrors, and most devices on one
  office network were not probed.
- Which TLS versions clients use against our services was not collected.

## Every peer

"From" is the machine that made the handshakes; "(inbound)" marks our own
services. `ok*` in TLS 1.2 means the group works for key exchange once the
certificate's own curve is also allowed. "Verify" is OpenSSL's result code: 0
is trusted; other codes are private or self-signed issuers, or a Microsoft
root missing from the bundle used. The first handshakes with RDP on Anchor used
plain RSA, so they prove nothing about groups; section 3 has the later result.

| From | Peer | 1.3 ML-KEM / P-384 / X25519 / P-256 | 1.2 P-384 / X25519 / P-256 | EMS | Server signs | Chain keys, leaf first | Chain signatures | Verify |
|---|---|---|---|---|---|---|---|---|
| Plum | acme-v02.api.letsencrypt.org:443 | - / ok / ok / ok | ok / ok* / ok* | yes | ecdsa_secp384r1_sha384 | P-384, P-384, P-384, P-384 | ECDSA/SHA384, ECDSA/SHA384, ECDSA/SHA384, RSA/SHA256 | 0 |
| Plum | deb.nodesource.com:443 | ok / ok / ok / ok | - / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-256, P-384 | ECDSA/SHA256, ECDSA/SHA384, RSA/SHA256 | 0 |
| Plum | dl.cloudsmith.io:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Plum | fonts.googleapis.com:443 | ok / - / ok / ok | ok / ok / ok | yes | ecdsa_secp256r1_sha256 | P-256, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Plum | fonts.gstatic.com:443 | ok / - / ok / ok | ok / ok / ok | yes | ecdsa_secp256r1_sha256 | P-256, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Plum | github.com:443 | - / - / ok / ok | - / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-256, P-384 | ECDSA/SHA256, ECDSA/SHA384, ECDSA/SHA384 | 0 |
| Plum | pkgs.tailscale.com:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Plum | registry.npmjs.org:443 | ok / ok / ok / ok | - / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-384, P-384 | ECDSA/SHA384, ECDSA/SHA384, RSA/SHA256 | 0 |
| Anchor | dl.acronis.com:443 | ok / - / ok / ok | - / ok / ok | no | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256 | 0 |
| Anchor | dl.managed-protection.com:443 | ok / - / ok / ok | - / ok / ok | no | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256 | 0 |
| Anchor | ecs.office.com:443 | - / ok / - / ok | ok / - / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-4096, RSA-4096 | RSA/SHA384, RSA/SHA384, RSA/SHA384 | 0 |
| Anchor | fe2cr.update.microsoft.com:443 | - / ok / - / ok | ok / - / - | yes | ecdsa_secp384r1_sha384 | P-384, P-384 | ECDSA/SHA384, ECDSA/SHA384 | 20 |
| Anchor | login.live.com:443 | - / ok / - / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256 | 0 |
| Anchor | logs-01.loggly.com:443 | - / - / - / - | - / - / ok | no | rsa_pkcs1_sha256 | RSA-2048, RSA-4096, RSA-4096, RSA-2048 | RSA/SHA256, RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Anchor | Barley:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Anchor | Indigo.mail.protection.outlook.com:25/smtp | - / ok / - / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-4096, RSA-4096 | RSA/SHA384, RSA/SHA384, RSA/SHA384 | 0 |
| Anchor | settings-win.data.microsoft.com:443 | - / ok / - / ok | ok / - / ok | yes | rsa_pss_rsae_sha256 | RSA-3072, RSA-4096 | RSA/SHA384, RSA/SHA384 | 20 |
| Anchor | telemetry.acronis.com:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Anchor | v20.events.data.microsoft.com:443 | - / ok / - / ok | ok / - / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256 | 20 |
| Anchor | wdcp.microsoft.com:443 | - / ok / - / ok | ok / - / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256 | 20 |
| Anchor | Orchid:443 | - / - / - / - | ok / ok / ok | yes | rsa_pkcs1_sha256 | RSA-2048, RSA-4096, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Anchor | Ivory-2:443 | - / - / ok / ok | - / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Anchor | Ivory-1:443 | - / - / ok / ok | - / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Olive | acme-v02.api.letsencrypt.org:443 | - / ok / ok / ok | ok / ok* / ok* | yes | ecdsa_secp384r1_sha384 | P-384, P-384, P-384, P-384 | ECDSA/SHA384, ECDSA/SHA384, ECDSA/SHA384, RSA/SHA256 | 0 |
| Olive | Cactus:44445 | - / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256, RSA/SHA256, RSA/SHA256 | 19 |
| Olive | dc.services.visualstudio.com:443 | - / ok / - / ok | ok / - / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-4096, RSA-4096 | RSA/SHA384, RSA/SHA384, RSA/SHA384 | 0 |
| Olive | Dolphin-3:443 | ok / - / ok / ok | - / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Olive | Dolphin-2:443 | ok / - / ok / ok | - / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Olive | Dolphin-4:443 | ok / - / ok / ok | - / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Olive | smtp.office365.com:587/smtp | - / ok / - / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256 | 0 |
| Olive | Dolphin-1:443 | ok / - / ok / ok | - / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Olive | telemetry.acronis.com:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Olive | Dolphin-5:443 | ok / - / ok / ok | - / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret (inbound) | Anchor RDP | - / - / - / - | ok / ok / ok | yes |  | RSA-2048 | RSA/SHA256 | 18 |
| Ferret (inbound) | Clover RDP | - / - / - / - | ok / ok / ok | yes | rsa_pkcs1_sha256 | RSA-2048 | RSA/SHA256 | 18 |
| Ferret (inbound) | Clover SQL Server | - / - / - / - | ok / ok / ok | yes | rsa_pkcs1_sha256 | RSA-2048 | RSA/SHA256 | 18 |
| Ferret (inbound) | Jasper:443 | ok / - / ok / ok | - / ok* / ok* | yes | ecdsa_secp384r1_sha384 | P-384, P-384, P-384, P-384 | ECDSA/SHA384, ECDSA/SHA384, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret (inbound) | Almond:443 | ok / - / ok / ok | - / ok* / ok* | yes | ecdsa_secp384r1_sha384 | P-384, P-384, P-384, P-384 | ECDSA/SHA384, ECDSA/SHA384, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret (inbound) | Garnet:443 | ok / - / ok / ok | - / ok* / ok* | yes | ecdsa_secp384r1_sha384 | P-384, P-384, P-384, P-384 | ECDSA/SHA384, ECDSA/SHA384, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret (inbound) | Olive:3392 | - / - / - / - | ok / ok / ok | yes | rsa_pkcs1_sha256 | RSA-2048 | RSA/SHA256 | 10 |
| Ferret (inbound) | Walnut:443 | ok / - / ok / ok | - / ok* / ok* | yes | ecdsa_secp384r1_sha384 | P-384, P-384, P-384, P-384 | ECDSA/SHA384, ECDSA/SHA384, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret (inbound) | Ferret:443 | ok / ok / ok / ok | ok* / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-384, P-384, P-384 | ECDSA/SHA384, ECDSA/SHA384, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret (inbound) | Ferret:8790 | ok / ok / ok / ok | ok* / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-384, P-384, P-384 | ECDSA/SHA384, ECDSA/SHA384, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret (inbound) | Magnet:443 | - / - / - / - | ok / ok / ok | yes | rsa_pkcs1_sha256 | RSA-3072, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret (inbound) | Ember:443 | ok / ok / ok / ok | ok* / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-384, P-384, P-384 | ECDSA/SHA384, ECDSA/SHA384, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret (inbound) | Ember:8443 | ok / ok / ok / ok | ok* / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-384, P-384, P-384 | ECDSA/SHA384, ECDSA/SHA384, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret (inbound) | Ember:8650 | ok / ok / ok / ok | ok* / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-384, P-384, P-384 | ECDSA/SHA384, ECDSA/SHA384, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret (inbound) | Radish:443 | ok / - / ok / ok | - / ok* / ok* | yes | ecdsa_secp384r1_sha384 | P-384, P-384, P-384, P-384 | ECDSA/SHA384, ECDSA/SHA384, ECDSA/SHA384, RSA/SHA256 | 0 |
| Coral | Indigo.mail.protection.outlook.com:25/smtp | - / ok / - / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-4096, RSA-4096 | RSA/SHA384, RSA/SHA384, RSA/SHA384 | 0 |
| Ferret | accounts.google.com:443 | ok / - / ok / ok | ok / ok / ok | yes | ecdsa_secp256r1_sha256 | P-256, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | api-test.tripletex.tech:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | api.anthropic.com:443 | ok / ok / ok / ok | - / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-256, P-384 | ECDSA/SHA256, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret | api.binance.com:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | api.bybit.com:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | api.exchange.coinbase.com:443 | ok / ok / ok / ok | - / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-256, P-384 | ECDSA/SHA256, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret | api.fastmail.com:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | api.github.com:443 | - / - / ok / ok | - / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-256, P-384 | ECDSA/SHA256, ECDSA/SHA384, ECDSA/SHA384 | 0 |
| Ferret | api.kraken.com:443 | ok / ok / ok / ok | - / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-256, P-384 | ECDSA/SHA256, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret | api.login.yahoo.com:443 | - / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | api.openai.com:443 | ok / ok / ok / ok | - / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-256, P-384 | ECDSA/SHA256, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret | api.telegram.org:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-4096, RSA-4096, RSA-2048 | RSA/SHA256, RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | api.trello.com:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | chatgpt.com:443 | ok / ok / ok / ok | - / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-256, P-384 | ECDSA/SHA256, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret | cli.github.com:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | codeberg.org:443 | ok / ok / ok / ok | ok / ok* / ok* | yes | ecdsa_secp384r1_sha384 | P-384, P-384, P-384, P-384 | ECDSA/SHA384, ECDSA/SHA384, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret | codeload.github.com:443 | - / - / ok / ok | - / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-256, P-384 | ECDSA/SHA256, ECDSA/SHA384, ECDSA/SHA384 | 0 |
| Ferret | controlplane.tailscale.com:443 | ok / ok / ok / ok | ok / ok / ok* | yes | ecdsa_secp384r1_sha384 | P-384, P-384, P-384, P-384 | ECDSA/SHA384, ECDSA/SHA384, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret | crates.io:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | cvws.icloud-content.com:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | data.binance.vision:443 | ok / ok / - / ok | ok / - / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | data.norges-bank.no:443 | ok / ok / ok / ok | - / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-256, P-384 | ECDSA/SHA256, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret | data.tradingview.com:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | datafeed.dukascopy.com:443 | - / ok / ok / ok | - / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-256, P-384 | ECDSA/SHA256, ECDSA/SHA384, ECDSA/SHA384 | 0 |
| Ferret | deb.nodesource.com:443 | ok / ok / ok / ok | - / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-256, P-384 | ECDSA/SHA256, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret | directory.peppol.eu:443 | - / - / - / - | - / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-384, P-384, P-384 | ECDSA/SHA384, ECDSA/SHA384, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret | dl.google.com:443 | ok / - / ok / ok | ok / ok / ok | yes | ecdsa_secp256r1_sha256 | P-256, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | download.docker.com:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | download.geofabrik.de:443 | - / ok / ok / ok | ok* / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-384, P-384, P-384 | ECDSA/SHA384, ECDSA/SHA384, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret | drive.google.com:443 | ok / - / ok / ok | ok / ok / ok | yes | ecdsa_secp256r1_sha256 | P-256, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | fapi.binance.com:443 | ok / ok / - / ok | ok / - / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | files.pythonhosted.org:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-4096, RSA-4096 | RSA/SHA256, RSA/SHA384, RSA/SHA384 | 0 |
| Ferret | futures.kraken.com:443 | ok / ok / ok / ok | - / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-256, P-384 | ECDSA/SHA256, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret | generativelanguage.googleapis.com:443 | ok / - / ok / ok | ok / ok / ok | yes | ecdsa_secp256r1_sha256 | P-256, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | git.sr.ht:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | github.com:443 | - / - / ok / ok | - / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-256, P-384 | ECDSA/SHA256, ECDSA/SHA384, ECDSA/SHA384 | 0 |
| Ferret | gitlab.com:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-3072, RSA-4096 | RSA/SHA256, RSA/SHA384, RSA/SHA384 | 0 |
| Ferret | gmail.googleapis.com:443 | ok / - / ok / ok | ok / ok / ok | yes | ecdsa_secp256r1_sha256 | P-256, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | graph-video.facebook.com:443 | ok / - / ok / ok | ok / ok / ok | yes | ecdsa_secp256r1_sha256 | P-256, RSA-2048 | RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | graph.facebook.com:443 | ok / - / ok / ok | ok / ok / ok | yes | ecdsa_secp256r1_sha256 | P-256, RSA-2048 | RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | graph.microsoft.com:443 | - / ok / - / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-4096, RSA-4096 | RSA/SHA384, RSA/SHA384, RSA/SHA384 | 0 |
| Ferret | hist.databento.com:443 | - / ok / ok / ok | ok* / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-384, P-384, P-384 | ECDSA/SHA384, ECDSA/SHA384, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret | imap-mail.outlook.com:993 | - / ok / - / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | imap.aol.com:993 | - / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | imap.domeneshop.no:993 | - / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-4096, RSA-4096, RSA-4096 | RSA/SHA256, RSA/SHA384, RSA/SHA384 | 0 |
| Ferret | imap.fastmail.com:993 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | imap.gmail.com:993 | ok / - / ok / ok | ok / ok / ok | yes | ecdsa_secp256r1_sha256 | P-256, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | imap.gmx.com:993 | - / ok / ok / ok | ok / ok / ok | no | rsa_pss_rsae_sha256 | RSA-2048, RSA-3072, RSA-4096 | RSA/SHA256, RSA/SHA384, RSA/SHA384 | 0 |
| Ferret | imap.mail.me.com:993 | - / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA384 | 0 |
| Ferret | imap.mail.ru:993 | - / - / - / - | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | imap.mail.yahoo.com:993 | - / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | imap.zoho.com:993 | - / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | index.crates.io:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-4096, RSA-4096 | RSA/SHA256, RSA/SHA384, RSA/SHA384 | 0 |
| Ferret | Walnut:443 | ok / - / ok / ok | - / ok* / ok* | yes | ecdsa_secp384r1_sha384 | P-384, P-384, P-384, P-384 | ECDSA/SHA384, ECDSA/SHA384, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret | live.tradovateapi.com:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-4096, RSA-4096, RSA-2048 | RSA/SHA256, RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | login.microsoftonline.com:443 | - / ok / - / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | login.tailscale.com:443 | ok / ok / ok / ok | ok / ok / ok* | yes | ecdsa_secp384r1_sha384 | P-384, P-384, P-384, P-384 | ECDSA/SHA384, ECDSA/SHA384, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret | mail.gmx.com:587/smtp | - / ok / ok / ok | ok / ok / ok | no | rsa_pss_rsae_sha256 | RSA-2048, RSA-3072, RSA-4096 | RSA/SHA256, RSA/SHA384, RSA/SHA384 | 0 |
| Ferret | mail.mailo.com:465 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | mail.mailo.com:993 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | manage.office.com:443 | ok / ok / - / ok | ok / - / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-4096, RSA-4096, RSA-2048 | RSA/SHA384, RSA/SHA384, RSA/SHA384, RSA/SHA256 | 0 |
| Ferret | mirrors.edge.kernel.org:443 | - / ok / ok / ok | - / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-384, P-384, P-384 | ECDSA/SHA384, ECDSA/SHA384, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret | models.github.ai:443 | - / - / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-4096, RSA-3072, RSA-4096 | RSA/SHA256, RSA/SHA384, RSA/SHA384 | 0 |
| Ferret | oauth2.googleapis.com:443 | ok / - / ok / ok | ok / ok / ok | yes | ecdsa_secp256r1_sha256 | P-256, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | objects.githubusercontent.com:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | open-upload.tiktokapis.com:443 | ok / - / ok / ok | - / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | open.tiktokapis.com:443 | ok / - / ok / ok | - / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | outlook.office.com:443 | - / ok / - / ok | ok / - / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | outlook.office365.com:443 | - / ok / - / ok | ok / - / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | outlook.office365.com:993 | - / ok / - / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | packages.microsoft.com:443 | ok / ok / - / ok | ok / - / ok | yes | rsa_pss_rsae_sha256 | RSA-4096, RSA-4096, RSA-4096, RSA-2048 | RSA/SHA384, RSA/SHA384, RSA/SHA384, RSA/SHA256 | 0 |
| Ferret | people.googleapis.com:443 | ok / - / ok / ok | ok / ok / ok | yes | ecdsa_secp256r1_sha256 | P-256, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | pine-facade.tradingview.com:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | pkgs.tailscale.com:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | planet.openstreetmap.org:443 | ok / ok / ok / ok | ok / ok* / ok* | yes | ecdsa_secp384r1_sha384 | P-384, P-384, P-384, P-384 | ECDSA/SHA384, ECDSA/SHA384, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret | ppa.launchpadcontent.net:443 | - / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | pypi.org:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-4096, RSA-4096 | RSA/SHA256, RSA/SHA384, RSA/SHA384 | 0 |
| Ferret | query1.finance.yahoo.com:443 | ok / ok / ok / ok | ok / ok / ok | yes | ecdsa_secp256r1_sha256 | P-256, RSA-2048 | RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | registry.npmjs.org:443 | ok / ok / ok / ok | - / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-384, P-384 | ECDSA/SHA384, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret | registry.yarnpkg.com:443 | ok / ok / ok / ok | - / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-256, P-384 | ECDSA/SHA256, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret | rupload.facebook.com:443 | ok / - / ok / ok | ok / ok / ok | yes | ecdsa_secp256r1_sha256 | P-256, RSA-2048 | RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | smtp-mail.outlook.com:587/smtp | - / ok / - / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | smtp.aol.com:465 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | smtp.domeneshop.no:465 | - / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-4096, RSA-4096, RSA-4096 | RSA/SHA256, RSA/SHA384, RSA/SHA384 | 0 |
| Ferret | smtp.fastmail.com:465 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | smtp.gmail.com:465 | ok / - / ok / ok | ok / ok / ok | yes | ecdsa_secp256r1_sha256 | P-256, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | smtp.gmail.com:587/smtp | ok / - / ok / ok | ok / ok / ok | yes | ecdsa_secp256r1_sha256 | P-256, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | smtp.mail.me.com:587/smtp | - / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA384 | 0 |
| Ferret | smtp.mail.ru:465 | - / - / - / - | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-4096, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | smtp.mail.yahoo.com:465 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | smtp.office365.com:587/smtp | - / ok / - / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | smtp.zoho.com:465 | - / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | static.crates.io:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-4096, RSA-4096 | RSA/SHA256, RSA/SHA384, RSA/SHA384 | 0 |
| Ferret | tripletex.no:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | www.dropbox.com:443 | ok / - / ok / ok | - / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-384, P-384 | ECDSA/SHA384, ECDSA/SHA384, ECDSA/SHA384 | 0 |
| Ferret | www.ecb.europa.eu:443 | ok / ok / ok / ok | - / - / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-256 | ECDSA/SHA256, ECDSA/SHA384 | 0 |
| Ferret | www.googleapis.com:443 | ok / - / ok / ok | ok / ok / ok | yes | ecdsa_secp256r1_sha256 | P-256, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | www.icloud.com:443 | ok / - / ok / ok | - / ok / ok | no | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256 | 0 |
| Ferret | www.okx.com:443 | ok / ok / ok / ok | - / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-256, P-384 | ECDSA/SHA256, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ferret | www.tradingview.com:443 | ok / ok / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-2048, RSA-2048, RSA-2048 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ember | api.github.com:443 | - / - / ok / ok | - / ok* / ok | yes | ecdsa_secp256r1_sha256 | P-256, P-256, P-384 | ECDSA/SHA256, ECDSA/SHA384, ECDSA/SHA384 | 0 |
| Ember | ghcr.io:443 | - / - / ok / ok | ok / ok / ok | yes | rsa_pss_rsae_sha256 | RSA-4096, RSA-3072, RSA-4096 | RSA/SHA256, RSA/SHA384, RSA/SHA384 | 0 |
| Ember | Walnut:443 | ok / - / ok / ok | - / ok* / ok* | yes | ecdsa_secp384r1_sha384 | P-384, P-384, P-384, P-384 | ECDSA/SHA384, ECDSA/SHA384, ECDSA/SHA384, RSA/SHA256 | 0 |
| Ember | smtp.gmail.com:465 | ok / - / ok / ok | ok / ok / ok | yes | ecdsa_secp256r1_sha256 | P-256, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |
| Ember | smtp.gmail.com:587/smtp | ok / - / ok / ok | ok / ok / ok | yes | ecdsa_secp256r1_sha256 | P-256, RSA-2048, RSA-4096 | RSA/SHA256, RSA/SHA256, RSA/SHA256 | 0 |

### Raw list: neither X25519MLKEM768 nor P-384 in TLS 1.3

- Plum github.com:443 | TLS 1.2 P-384: - | 1.3: ok | TLSv1.3/X25519,253bits | FAIL(ssl/tls_alert_handshake_failure) ('FAIL(ssl/tls_alert_handshake_failure)', '[with_P-256_cert_curve:kx=ECDH,prime256v1,256bits]')
- Anchor logs-01.loggly.com:443 | TLS 1.2 P-384: - | 1.3: FAIL(ssl/tls_alert_handshake_failure) | TLSv1.2/ECDH,prime256v1,256bits | FAIL(ssl/tls_alert_handshake_failure) ('FAIL(ssl/tls_alert_handshake_failure)', '')
- Anchor Orchid:443 | TLS 1.2 P-384: ok | 1.3: FAIL(errno=10054) | TLSv1.2/ECDH,secp384r1,384bits | FAIL(errno=10054) ('ok', '')
- Anchor Ivory-2:443 | TLS 1.2 P-384: - | 1.3: ok | TLSv1.3/X25519,253bits | FAIL(ssl/tls_alert_handshake_failure) ('FAIL(ssl/tls_alert_handshake_failure)', '')
- Anchor Ivory-1:443 | TLS 1.2 P-384: - | 1.3: ok | TLSv1.3/X25519,253bits | FAIL(ssl/tls_alert_handshake_failure) ('FAIL(ssl/tls_alert_handshake_failure)', '')
- Ferret (inbound) Anchor RDP | TLS 1.2 P-384: ok | 1.3: FAIL(unexpected_eof_while_reading) | TLSv1.2/ | FAIL(unexpected_eof_while_reading) ('ok', '')
- Ferret (inbound) Clover RDP | TLS 1.2 P-384: ok | 1.3: FAIL(unexpected_eof_while_reading) | TLSv1.2/ECDH,secp384r1,384bits | FAIL(unexpected_eof_while_reading) ('ok', '')
- Ferret (inbound) Clover SQL Server | TLS 1.2 P-384: ok | 1.3: FAIL(unexpected_eof_while_reading) | TLSv1.2/ECDH,secp384r1,384bits | FAIL(unexpected_eof_while_reading) ('ok', '')
- Ferret (inbound) Olive:3392 | TLS 1.2 P-384: ok | 1.3: FAIL(errno=104) | TLSv1.2/ECDH,secp384r1,384bits | FAIL(errno=104) ('ok', '')
- Ferret (inbound) Magnet:443 | TLS 1.2 P-384: ok | 1.3: FAIL(errno=104) | TLSv1.2/ECDH,secp384r1,384bits | FAIL(errno=104) ('ok', '')
- Ferret api.github.com:443 | TLS 1.2 P-384: - | 1.3: ok | TLSv1.3/X25519,253bits | FAIL(tls_alert_handshake_failure) ('FAIL(tls_alert_handshake_failure)', '[with_P-256_cert_curve:kx=ECDH,prime256v1,256bits]')
- Ferret codeload.github.com:443 | TLS 1.2 P-384: - | 1.3: ok | TLSv1.3/X25519,253bits | FAIL(tls_alert_handshake_failure) ('FAIL(tls_alert_handshake_failure)', '[with_P-256_cert_curve:kx=ECDH,prime256v1,256bits]')
- Ferret directory.peppol.eu:443 | TLS 1.2 P-384: - | 1.3: FAIL(tlsv1_alert_protocol_version) | TLSv1.2/X25519,253bits | FAIL(tlsv1_alert_protocol_version) ('FAIL(tls_alert_handshake_failure)', '[with_P-256_cert_curve:kx=ECDH,prime256v1,256bits]')
- Ferret github.com:443 | TLS 1.2 P-384: - | 1.3: ok | TLSv1.3/X25519,253bits | FAIL(tls_alert_handshake_failure) ('FAIL(tls_alert_handshake_failure)', '[with_P-256_cert_curve:kx=ECDH,prime256v1,256bits]')
- Ferret imap.mail.ru:993 | TLS 1.2 P-384: ok | 1.3: FAIL(tlsv1_alert_protocol_version) | TLSv1.2/X25519,253bits | FAIL(tlsv1_alert_protocol_version) ('ok', '')
- Ferret models.github.ai:443 | TLS 1.2 P-384: ok | 1.3: ok | TLSv1.3/X25519,253bits | FAIL(tls_alert_handshake_failure) ('ok', '')
- Ferret smtp.mail.ru:465 | TLS 1.2 P-384: ok | 1.3: FAIL(tlsv1_alert_protocol_version) | TLSv1.2/X25519,253bits | FAIL(tlsv1_alert_protocol_version) ('ok', '')
- Ember api.github.com:443 | TLS 1.2 P-384: - | 1.3: ok | TLSv1.3/X25519,253bits | FAIL(ssl/tls_alert_handshake_failure) ('FAIL(ssl/tls_alert_handshake_failure)', '[with_P-256_cert_curve:kx=ECDH,prime256v1,256bits]')
- Ember ghcr.io:443 | TLS 1.2 P-384: ok | 1.3: ok | TLSv1.3/X25519,253bits | FAIL(ssl/tls_alert_handshake_failure) ('ok', '')

### No TLS answer

- Anchor Ivory-3 (by address):443 UNREACHABLE_OR_NO_TLS(errno=10054)
- Olive Cactus:7777 UNREACHABLE_OR_NO_TLS(timeout)
- Ferret (inbound) Clover:5001 UNREACHABLE_OR_NO_TLS(wrong_version_number)
- Ferret (inbound) Coral:3387 UNREACHABLE_OR_NO_TLS(wrong_version_number)
- Ferret (inbound) Coral:636 UNREACHABLE_OR_NO_TLS(errno=104)
- Ferret (inbound) Clover:8000 UNREACHABLE_OR_NO_TLS(wrong_version_number)
- Ferret (inbound) Coral:3269 UNREACHABLE_OR_NO_TLS(errno=104)
- Ferret (inbound) Olive:636 UNREACHABLE_OR_NO_TLS(errno=104)
- Ferret (inbound) Olive:3269 UNREACHABLE_OR_NO_TLS(errno=104)
- Ferret (inbound) Beetle:443 UNREACHABLE_OR_NO_TLS(system_lib)
- Ferret (inbound) Fennel:16992 UNREACHABLE_OR_NO_TLS(Connection_refused)
- Ferret (inbound) Clover:18018 UNREACHABLE_OR_NO_TLS(unexpected_eof_while_reading)
- Ferret (inbound) Coral:18018 UNREACHABLE_OR_NO_TLS(unexpected_eof_while_reading)
- Ferret (inbound) Juniper:18018 UNREACHABLE_OR_NO_TLS(unexpected_eof_while_reading)
- Ferret (inbound) Anchor:18018 UNREACHABLE_OR_NO_TLS(unexpected_eof_while_reading)
- Ferret (inbound) Anchor:6111 UNREACHABLE_OR_NO_TLS(unexpected_eof_while_reading)
- Ferret (inbound) Lantern:9247 UNREACHABLE_OR_NO_TLS(errno=104)
- Ferret (inbound) Lantern:9246 UNREACHABLE_OR_NO_TLS(errno=104)
- Ferret (inbound) Lantern:9245 UNREACHABLE_OR_NO_TLS(errno=104)
- Ferret (inbound) Lantern:9444 UNREACHABLE_OR_NO_TLS(timeout)
- Coral Cactus:7778 UNREACHABLE_OR_NO_TLS(timeout)
- Coral Cactus:443 UNREACHABLE_OR_NO_TLS(timeout)
- Ferret auth.nets.eu:443 UNREACHABLE_OR_NO_TLS(system_lib)
- Ferret api.visma.com:443 UNREACHABLE_OR_NO_TLS(system_lib)
- Ferret smp.elma.no:443 UNREACHABLE_OR_NO_TLS(system_lib)
- Ferret api.nets.eu:443 UNREACHABLE_OR_NO_TLS(timeout)

### Every certificate

- Plum acme-v02.api.letsencrypt.org:443 | CN=acme-v02.api.letsencrypt.org | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=YE1,O=Let's Encrypt,C=US | until Mar 2027
- Plum acme-v02.api.letsencrypt.org:443 | CN=YE1,O=Let's Encrypt,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=Root YE,O=ISRG,C=US | until Sep 2028
- Plum acme-v02.api.letsencrypt.org:443 | CN=Root YE,O=ISRG,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=ISRG Root X2,O=Internet Security Research Group,C=US | until Sep 2032
- Plum acme-v02.api.letsencrypt.org:443 | CN=ISRG Root X2,O=Internet Security Research Group,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Plum deb.nodesource.com:443 | CN=deb.nodesource.com | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA256 | issuer CN=WE1,O=Google Trust Services,C=US | until Jan 2027
- Plum deb.nodesource.com:443 | CN=WE1,O=Google Trust Services,C=US | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=GTS Root R4,O=Google Trust Services LLC,C=US | until Feb 2029
- Plum deb.nodesource.com:443 | CN=GTS Root R4,O=Google Trust Services LLC,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
- Plum dl.cloudsmith.io:443 | CN=*.cloudsmith.io | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Amazon RSA 2048 S20,O=Amazon,C=US | until Jun 2027
- Plum dl.cloudsmith.io:443 | CN=Amazon RSA 2048 S20,O=Amazon,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Amazon Root CA 1,O=Amazon,C=US | until Jul 2029
- Plum dl.cloudsmith.io:443 | CN=Amazon Root CA 1,O=Amazon,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Starfield Services Root Certificate Authority - G2,O=Starfield Technologies\, Inc.,L=Scottsdale,ST=Arizona,C=US | until Dec 2037
- Plum fonts.googleapis.com:443 | CN=upload.video.google.com | id-ecPublicKey 256 prime256v1 | sig sha256WithRSAEncryption | issuer CN=WR2,O=Google Trust Services,C=US | until Feb 2027
- Plum fonts.googleapis.com:443 | CN=WR2,O=Google Trust Services,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GTS Root R1,O=Google Trust Services LLC,C=US | until Feb 2029
- Plum fonts.googleapis.com:443 | CN=GTS Root R1,O=Google Trust Services LLC,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
- Plum fonts.gstatic.com:443 | CN=*.gstatic.com | id-ecPublicKey 256 prime256v1 | sig sha256WithRSAEncryption | issuer CN=WR2,O=Google Trust Services,C=US | until Feb 2027
- Plum fonts.gstatic.com:443 | CN=WR2,O=Google Trust Services,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GTS Root R1,O=Google Trust Services LLC,C=US | until Feb 2029
- Plum fonts.gstatic.com:443 | CN=GTS Root R1,O=Google Trust Services LLC,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
- Plum github.com:443 | CN=github.com | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA256 | issuer CN=Sectigo Public Server Authentication CA DV E36,O=Sectigo Limited,C=GB | until Jan 2027
- Plum github.com:443 | CN=Sectigo Public Server Authentication CA DV E36,O=Sectigo Limited,C=GB | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=Sectigo Public Server Authentication Root E46,O=Sectigo Limited,C=GB | until Mar 2036
- Plum github.com:443 | CN=Sectigo Public Server Authentication Root E46,O=Sectigo Limited,C=GB | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=USERTrust ECC Certification Authority,O=The USERTRUST Network,L=Jersey City,ST=New Jersey,C=US | until Jan 2038
- Plum pkgs.tailscale.com:443 | CN=pkgs.tailscale.com | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Amazon RSA 2048 M04,O=Amazon,C=US | until Mar 2027
- Plum pkgs.tailscale.com:443 | CN=Amazon RSA 2048 M04,O=Amazon,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Amazon Root CA 1,O=Amazon,C=US | until Aug 2030
- Plum pkgs.tailscale.com:443 | CN=Amazon Root CA 1,O=Amazon,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Starfield Services Root Certificate Authority - G2,O=Starfield Technologies\, Inc.,L=Scottsdale,ST=Arizona,C=US | until Dec 2037
- Plum registry.npmjs.org:443 | CN=npmjs.org | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=WE6,O=Google Trust Services,C=US | until Feb 2027
- Plum registry.npmjs.org:443 | CN=WE6,O=Google Trust Services,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=GTS Root R4,O=Google Trust Services LLC,C=US | until Oct 2029
- Plum registry.npmjs.org:443 | CN=GTS Root R4,O=Google Trust Services LLC,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
- Anchor dl.acronis.com:443 | CN=dl.acronis.com,O=Acronis International GmbH,L=Schaffhausen,C=CH | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | until Feb 2027
- Anchor dl.acronis.com:443 | CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Mar 2031
- Anchor dl.managed-protection.com:443 | CN=dl.acronis.com,O=Acronis International GmbH,L=Schaffhausen,C=CH | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | until Feb 2027
- Anchor dl.managed-protection.com:443 | CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Mar 2031
- Anchor ecs.office.com:443 | CN=ecs.office.com,O=Microsoft Corporation,L=Redmond,ST=WA,C=US | rsaEncryption 2048 | sig sha384WithRSAEncryption | issuer CN=Microsoft TLS G2 RSA CA OCSP 02,O=Microsoft Corporation,C=US | until Jun 2027
- Anchor ecs.office.com:443 | CN=Microsoft TLS G2 RSA CA OCSP 02,O=Microsoft Corporation,C=US | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=Microsoft TLS RSA Root G2,O=Microsoft Corporation,C=US | until Jun 2029
- Anchor ecs.office.com:443 | CN=Microsoft TLS RSA Root G2,O=Microsoft Corporation,C=US | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Jun 2029
- Anchor fe2cr.update.microsoft.com:443 | CN=fe2cr.update.microsoft.com,OU=DSP,O=Microsoft,L=Redmond,ST=WA,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=Microsoft ECC Update Secure Server CA 2.1,O=Microsoft Corporation,L=Redmond,ST=Washington,C=US | until Nov 2027
- Anchor fe2cr.update.microsoft.com:443 | CN=Microsoft ECC Update Secure Server CA 2.1,O=Microsoft Corporation,L=Redmond,ST=Washington,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=Microsoft ECC Product Root Certificate Authority 2018,O=Microsoft Corporation,L=Redmond,ST=Washington,C=US | until Sep 2033
- Anchor login.live.com:443 | CN=login.live.com,O=Microsoft Corporation,L=Redmond,ST=Washington,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | until Mar 2027
- Anchor login.live.com:443 | CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Mar 2031
- Anchor logs-01.loggly.com:443 | CN=logs-01.loggly.com | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Starfield TLS Intermediate CA DV - R1v1,O=Starfield Technologies,C=US | until Apr 2027
- Anchor logs-01.loggly.com:443 | CN=Starfield TLS Intermediate CA DV - R1v1,O=Starfield Technologies,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=Starfield TLS Root CA - R1,O=Starfield Technologies,C=US | until Aug 2040
- Anchor logs-01.loggly.com:443 | CN=Starfield TLS Root CA - R1,O=Starfield Technologies,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=Starfield Root Certificate Authority - G2,O=Starfield Technologies\, Inc.,L=Scottsdale,ST=Arizona,C=US | until Dec 2037
- Anchor logs-01.loggly.com:443 | CN=Starfield Root Certificate Authority - G2,O=Starfield Technologies\, Inc.,L=Scottsdale,ST=Arizona,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Starfield Root Certificate Authority - G2,O=Starfield Technologies\, Inc.,L=Scottsdale,ST=Arizona,C=US | until Dec 2037
- Anchor Barley:443 | CN=Barley | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=YR1,O=Let's Encrypt,C=US | until Mar 2027
- Anchor Barley:443 | CN=YR1,O=Let's Encrypt,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Root YR,O=ISRG,C=US | until Sep 2028
- Anchor Barley:443 | CN=Root YR,O=ISRG,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Anchor Indigo.mail.protection.outlook.com:25/smtp | CN=mail.protection.outlook.com,O=Microsoft Corporation,L=Redmond,ST=WA,C=US | rsaEncryption 2048 | sig sha384WithRSAEncryption | issuer CN=Microsoft TLS G2 RSA CA OCSP 02,O=Microsoft Corporation,C=US | until May 2027
- Anchor Indigo.mail.protection.outlook.com:25/smtp | CN=Microsoft TLS G2 RSA CA OCSP 02,O=Microsoft Corporation,C=US | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=Microsoft TLS RSA Root G2,O=Microsoft Corporation,C=US | until Jun 2029
- Anchor Indigo.mail.protection.outlook.com:25/smtp | CN=Microsoft TLS RSA Root G2,O=Microsoft Corporation,C=US | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Jun 2029
- Anchor settings-win.data.microsoft.com:443 | CN=settings-win.data.microsoft.com,OU=WSE,O=Microsoft,L=Redmond,ST=WA,C=US | rsaEncryption 3072 | sig sha384WithRSAEncryption | issuer CN=Microsoft Secure Server CA 2026,O=Microsoft Corporation,C=US | until Oct 2027
- Anchor settings-win.data.microsoft.com:443 | CN=Microsoft Secure Server CA 2026,O=Microsoft Corporation,C=US | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=Microsoft Root Certificate Authority 2011,O=Microsoft Corporation,L=Redmond,ST=Washington,C=US | until Oct 2027
- Anchor telemetry.acronis.com:443 | CN=telemetry.acronis.com,O=Acronis International GmbH,L=Schaffhausen,C=CH | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | until Dec 2026
- Anchor telemetry.acronis.com:443 | CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Mar 2031
- Anchor telemetry.acronis.com:443 | CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Jan 2038
- Anchor v20.events.data.microsoft.com:443 | CN=*.events.data.microsoft.com,OU=WSE,O=Microsoft,L=Redmond,ST=WA,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Microsoft Secure Server CA 2011,O=Microsoft Corporation,L=Redmond,ST=Washington,C=US | until Jul 2027
- Anchor v20.events.data.microsoft.com:443 | CN=Microsoft Secure Server CA 2011,O=Microsoft Corporation,L=Redmond,ST=Washington,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=Microsoft Root Certificate Authority 2011,O=Microsoft Corporation,L=Redmond,ST=Washington,C=US | until Oct 2027
- Anchor wdcp.microsoft.com:443 | CN=wdcp.microsoft.com | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Microsoft Secure Server CA 2011,O=Microsoft Corporation,L=Redmond,ST=Washington,C=US | until Sep 2027
- Anchor wdcp.microsoft.com:443 | CN=Microsoft Secure Server CA 2011,O=Microsoft Corporation,L=Redmond,ST=Washington,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=Microsoft Root Certificate Authority 2011,O=Microsoft Corporation,L=Redmond,ST=Washington,C=US | until Oct 2027
- Anchor Orchid:443 | CN=Orchid | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GoDaddy TLS Intermediate CA DV - R1v1,O=GoDaddy.com,C=US | until Mar 2027
- Anchor Orchid:443 | CN=GoDaddy TLS Intermediate CA DV - R1v1,O=GoDaddy.com,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=GoDaddy TLS Root CA - R1,O=GoDaddy.com,C=US | until Aug 2040
- Anchor Orchid:443 | CN=GoDaddy TLS Root CA - R1,O=GoDaddy.com,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=Go Daddy Root Certificate Authority - G2,O=GoDaddy.com\, Inc.,L=Scottsdale,ST=Arizona,C=US | until Dec 2037
- Anchor Ivory-2:443 | CN=Ivory-2 | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GeoTrust TLS RSA CA G1,OU=www.digicert.com,O=DigiCert Inc,C=US | until Mar 2027
- Anchor Ivory-2:443 | CN=GeoTrust TLS RSA CA G1,OU=www.digicert.com,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Nov 2027
- Anchor Ivory-2:443 | CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Jan 2038
- Anchor Ivory-1:443 | CN=Ivory-1 | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GeoTrust TLS RSA CA G1,OU=www.digicert.com,O=DigiCert Inc,C=US | until Mar 2027
- Anchor Ivory-1:443 | CN=GeoTrust TLS RSA CA G1,OU=www.digicert.com,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Nov 2027
- Anchor Ivory-1:443 | CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Jan 2038
- Olive acme-v02.api.letsencrypt.org:443 | CN=acme-v02.api.letsencrypt.org | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=YE2,O=Let's Encrypt,C=US | until Mar 2027
- Olive acme-v02.api.letsencrypt.org:443 | CN=YE2,O=Let's Encrypt,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=Root YE,O=ISRG,C=US | until Sep 2028
- Olive acme-v02.api.letsencrypt.org:443 | CN=Root YE,O=ISRG,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=ISRG Root X2,O=Internet Security Research Group,C=US | until Sep 2032
- Olive acme-v02.api.letsencrypt.org:443 | CN=ISRG Root X2,O=Internet Security Research Group,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Olive Cactus:44445 | OU=AcronisStorage,O=Acronis,L=Schaffhausen,C=CH,CN=Front End Server | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer emailAddress=Team-IT-Reports-OBDC@acronis.com,OU=EU2 ABC Datacenter,O=Acronis GmbH,L=Frankfurt,ST=Hesse,C=DE,CN=Registration Server CA | until Jul 2029
- Olive Cactus:44445 | emailAddress=Team-IT-Reports-OBDC@acronis.com,OU=EU2 ABC Datacenter,O=Acronis GmbH,L=Frankfurt,ST=Hesse,C=DE,CN=Registration Server CA | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer emailAddress=Team-IT-Reports-OBDC@acronis.com,CN=Datacenter CA,OU=EU2 ABC Datacenter,O=Acronis GmbH,L=Frankfurt,ST=Hesse,C=DE | until Jul 2029
- Olive Cactus:44445 | emailAddress=Team-IT-Reports-OBDC@acronis.com,CN=Datacenter CA,OU=EU2 ABC Datacenter,O=Acronis GmbH,L=Frankfurt,ST=Hesse,C=DE | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer emailAddress=vakos@acronis.com,CN=Acronis Storage Root CA,OU=Acronis Storage,O=Acronis International GmbH,L=Schaffhausen,C=CH | until Aug 2027
- Olive Cactus:44445 | emailAddress=vakos@acronis.com,CN=Acronis Storage Root CA,OU=Acronis Storage,O=Acronis International GmbH,L=Schaffhausen,C=CH | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer emailAddress=vakos@acronis.com,CN=Acronis Storage Root CA,OU=Acronis Storage,O=Acronis International GmbH,L=Schaffhausen,C=CH | until Dec 2034
- Olive dc.services.visualstudio.com:443 | CN=in.applicationinsights.azure.com,O=Microsoft Corporation,L=Redmond,ST=WA,C=US | rsaEncryption 2048 | sig sha384WithRSAEncryption | issuer CN=Microsoft TLS G2 RSA CA OCSP 10,O=Microsoft Corporation,C=US | until Mar 2027
- Olive dc.services.visualstudio.com:443 | CN=Microsoft TLS G2 RSA CA OCSP 10,O=Microsoft Corporation,C=US | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=Microsoft TLS RSA Root G2,O=Microsoft Corporation,C=US | until Jun 2029
- Olive dc.services.visualstudio.com:443 | CN=Microsoft TLS RSA Root G2,O=Microsoft Corporation,C=US | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Jun 2029
- Olive Dolphin-3:443 | CN=*.Dolphin | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=YR2,O=Let's Encrypt,C=US | until Jan 2027
- Olive Dolphin-3:443 | CN=YR2,O=Let's Encrypt,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Root YR,O=ISRG,C=US | until Sep 2028
- Olive Dolphin-3:443 | CN=Root YR,O=ISRG,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Olive Dolphin-2:443 | CN=*.Dolphin | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=YR2,O=Let's Encrypt,C=US | until Jan 2027
- Olive Dolphin-2:443 | CN=YR2,O=Let's Encrypt,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Root YR,O=ISRG,C=US | until Sep 2028
- Olive Dolphin-2:443 | CN=Root YR,O=ISRG,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Olive Dolphin-4:443 | CN=*.Dolphin | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=YR1,O=Let's Encrypt,C=US | until Jan 2027
- Olive Dolphin-4:443 | CN=YR1,O=Let's Encrypt,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Root YR,O=ISRG,C=US | until Sep 2028
- Olive Dolphin-4:443 | CN=Root YR,O=ISRG,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Olive smtp.office365.com:587/smtp | CN=outlook.com,O=Microsoft Corporation,L=Redmond,ST=Washington,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | until Jul 2027
- Olive smtp.office365.com:587/smtp | CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Mar 2031
- Olive Dolphin-1:443 | CN=*.Dolphin | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=YR2,O=Let's Encrypt,C=US | until Jan 2027
- Olive Dolphin-1:443 | CN=YR2,O=Let's Encrypt,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Root YR,O=ISRG,C=US | until Sep 2028
- Olive Dolphin-1:443 | CN=Root YR,O=ISRG,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Olive telemetry.acronis.com:443 | CN=telemetry.acronis.com,O=Acronis International GmbH,L=Schaffhausen,C=CH | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | until Dec 2026
- Olive telemetry.acronis.com:443 | CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Mar 2031
- Olive telemetry.acronis.com:443 | CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Jan 2038
- Olive Dolphin-5:443 | CN=*.Dolphin | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=YR1,O=Let's Encrypt,C=US | until Jan 2027
- Olive Dolphin-5:443 | CN=YR1,O=Let's Encrypt,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Root YR,O=ISRG,C=US | until Sep 2028
- Olive Dolphin-5:443 | CN=Root YR,O=ISRG,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret (inbound) Anchor RDP | CN=Anchor | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Anchor | until Mar 2027
- Ferret (inbound) Clover RDP | CN=Clover | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Clover | until Mar 2027
- Ferret (inbound) Clover SQL Server | CN=SSL_Self_Signed_Fallback | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=SSL_Self_Signed_Fallback | until Dec 2056
- Ferret (inbound) Jasper:443 | CN=Jasper | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=YE2,O=Let's Encrypt,C=US | until Mar 2027
- Ferret (inbound) Jasper:443 | CN=YE2,O=Let's Encrypt,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=Root YE,O=ISRG,C=US | until Sep 2028
- Ferret (inbound) Jasper:443 | CN=Root YE,O=ISRG,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=ISRG Root X2,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret (inbound) Jasper:443 | CN=ISRG Root X2,O=Internet Security Research Group,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret (inbound) Almond:443 | CN=Almond | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=YE1,O=Let's Encrypt,C=US | until Mar 2027
- Ferret (inbound) Almond:443 | CN=YE1,O=Let's Encrypt,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=Root YE,O=ISRG,C=US | until Sep 2028
- Ferret (inbound) Almond:443 | CN=Root YE,O=ISRG,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=ISRG Root X2,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret (inbound) Almond:443 | CN=ISRG Root X2,O=Internet Security Research Group,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret (inbound) Garnet:443 | CN=Garnet | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=YE1,O=Let's Encrypt,C=US | until Mar 2027
- Ferret (inbound) Garnet:443 | CN=YE1,O=Let's Encrypt,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=Root YE,O=ISRG,C=US | until Sep 2028
- Ferret (inbound) Garnet:443 | CN=Root YE,O=ISRG,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=ISRG Root X2,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret (inbound) Garnet:443 | CN=ISRG Root X2,O=Internet Security Research Group,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret (inbound) Olive:3392 | CN=Olive | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Olive | until Jan 2022
- Ferret (inbound) Walnut:443 | CN=Walnut | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=YE2,O=Let's Encrypt,C=US | until Mar 2027
- Ferret (inbound) Walnut:443 | CN=YE2,O=Let's Encrypt,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=Root YE,O=ISRG,C=US | until Sep 2028
- Ferret (inbound) Walnut:443 | CN=Root YE,O=ISRG,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=ISRG Root X2,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret (inbound) Walnut:443 | CN=ISRG Root X2,O=Internet Security Research Group,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret (inbound) Ferret:443 | CN=Ferret | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=YE1,O=Let's Encrypt,C=US | until Mar 2027
- Ferret (inbound) Ferret:443 | CN=YE1,O=Let's Encrypt,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=Root YE,O=ISRG,C=US | until Sep 2028
- Ferret (inbound) Ferret:443 | CN=Root YE,O=ISRG,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=ISRG Root X2,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret (inbound) Ferret:443 | CN=ISRG Root X2,O=Internet Security Research Group,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret (inbound) Ferret:8790 | CN=Ferret | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=YE1,O=Let's Encrypt,C=US | until Mar 2027
- Ferret (inbound) Ferret:8790 | CN=YE1,O=Let's Encrypt,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=Root YE,O=ISRG,C=US | until Sep 2028
- Ferret (inbound) Ferret:8790 | CN=Root YE,O=ISRG,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=ISRG Root X2,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret (inbound) Ferret:8790 | CN=ISRG Root X2,O=Internet Security Research Group,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret (inbound) Magnet:443 | CN=Magnet | rsaEncryption 3072 | sig sha256WithRSAEncryption | issuer CN=YR2,O=Let's Encrypt,C=US | until Mar 2027
- Ferret (inbound) Magnet:443 | CN=YR2,O=Let's Encrypt,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Root YR,O=ISRG,C=US | until Sep 2028
- Ferret (inbound) Magnet:443 | CN=Root YR,O=ISRG,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret (inbound) Ember:443 | CN=Ember | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=YE1,O=Let's Encrypt,C=US | until Mar 2027
- Ferret (inbound) Ember:443 | CN=YE1,O=Let's Encrypt,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=Root YE,O=ISRG,C=US | until Sep 2028
- Ferret (inbound) Ember:443 | CN=Root YE,O=ISRG,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=ISRG Root X2,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret (inbound) Ember:443 | CN=ISRG Root X2,O=Internet Security Research Group,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret (inbound) Ember:8443 | CN=Ember | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=YE1,O=Let's Encrypt,C=US | until Mar 2027
- Ferret (inbound) Ember:8443 | CN=YE1,O=Let's Encrypt,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=Root YE,O=ISRG,C=US | until Sep 2028
- Ferret (inbound) Ember:8443 | CN=Root YE,O=ISRG,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=ISRG Root X2,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret (inbound) Ember:8443 | CN=ISRG Root X2,O=Internet Security Research Group,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret (inbound) Ember:8650 | CN=Ember | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=YE1,O=Let's Encrypt,C=US | until Mar 2027
- Ferret (inbound) Ember:8650 | CN=YE1,O=Let's Encrypt,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=Root YE,O=ISRG,C=US | until Sep 2028
- Ferret (inbound) Ember:8650 | CN=Root YE,O=ISRG,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=ISRG Root X2,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret (inbound) Ember:8650 | CN=ISRG Root X2,O=Internet Security Research Group,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret (inbound) Radish:443 | CN=Radish | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=YE2,O=Let's Encrypt,C=US | until Mar 2027
- Ferret (inbound) Radish:443 | CN=YE2,O=Let's Encrypt,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=Root YE,O=ISRG,C=US | until Sep 2028
- Ferret (inbound) Radish:443 | CN=Root YE,O=ISRG,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=ISRG Root X2,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret (inbound) Radish:443 | CN=ISRG Root X2,O=Internet Security Research Group,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Coral Indigo.mail.protection.outlook.com:25/smtp | CN=mail.protection.outlook.com,O=Microsoft Corporation,L=Redmond,ST=WA,C=US | rsaEncryption 2048 | sig sha384WithRSAEncryption | issuer CN=Microsoft TLS G2 RSA CA OCSP 02,O=Microsoft Corporation,C=US | until May 2027
- Coral Indigo.mail.protection.outlook.com:25/smtp | CN=Microsoft TLS G2 RSA CA OCSP 02,O=Microsoft Corporation,C=US | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=Microsoft TLS RSA Root G2,O=Microsoft Corporation,C=US | until Jun 2029
- Coral Indigo.mail.protection.outlook.com:25/smtp | CN=Microsoft TLS RSA Root G2,O=Microsoft Corporation,C=US | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Jun 2029
- Ferret accounts.google.com:443 | CN=accounts.google.com | id-ecPublicKey 256 prime256v1 | sig sha256WithRSAEncryption | issuer CN=WR2,O=Google Trust Services,C=US | until Feb 2027
- Ferret accounts.google.com:443 | CN=WR2,O=Google Trust Services,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GTS Root R1,O=Google Trust Services LLC,C=US | until Feb 2029
- Ferret accounts.google.com:443 | CN=GTS Root R1,O=Google Trust Services LLC,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
- Ferret api-test.tripletex.tech:443 | CN=tripletex.tech | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Amazon RSA 2048 S23,O=Amazon,C=US | until Jun 2027
- Ferret api-test.tripletex.tech:443 | CN=Amazon RSA 2048 S23,O=Amazon,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Amazon Root CA 1,O=Amazon,C=US | until Jul 2029
- Ferret api-test.tripletex.tech:443 | CN=Amazon Root CA 1,O=Amazon,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Starfield Services Root Certificate Authority - G2,O=Starfield Technologies\, Inc.,L=Scottsdale,ST=Arizona,C=US | until Dec 2037
- Ferret api.anthropic.com:443 | CN=api.anthropic.com | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA256 | issuer CN=WE1,O=Google Trust Services,C=US | until Feb 2027
- Ferret api.anthropic.com:443 | CN=WE1,O=Google Trust Services,C=US | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=GTS Root R4,O=Google Trust Services LLC,C=US | until Feb 2029
- Ferret api.anthropic.com:443 | CN=GTS Root R4,O=Google Trust Services LLC,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
- Ferret api.binance.com:443 | CN=*.binance.com,O=Binance Holdings Limited,L=GEORGE TOWN,C=KY | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GeoTrust TLS RSA CA G1,OU=www.digicert.com,O=DigiCert Inc,C=US | until Jan 2027
- Ferret api.binance.com:443 | CN=GeoTrust TLS RSA CA G1,OU=www.digicert.com,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Nov 2027
- Ferret api.binance.com:443 | CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Jan 2038
- Ferret api.bybit.com:443 | CN=*.bybit.com | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Amazon RSA 2048 M01,O=Amazon,C=US | until Feb 2027
- Ferret api.bybit.com:443 | CN=Amazon RSA 2048 M01,O=Amazon,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Amazon Root CA 1,O=Amazon,C=US | until Aug 2030
- Ferret api.bybit.com:443 | CN=Amazon Root CA 1,O=Amazon,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Starfield Services Root Certificate Authority - G2,O=Starfield Technologies\, Inc.,L=Scottsdale,ST=Arizona,C=US | until Dec 2037
- Ferret api.exchange.coinbase.com:443 | CN=exchange.coinbase.com | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA256 | issuer CN=WE1,O=Google Trust Services,C=US | until Feb 2027
- Ferret api.exchange.coinbase.com:443 | CN=WE1,O=Google Trust Services,C=US | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=GTS Root R4,O=Google Trust Services LLC,C=US | until Feb 2029
- Ferret api.exchange.coinbase.com:443 | CN=GTS Root R4,O=Google Trust Services LLC,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
- Ferret api.fastmail.com:443 | CN=*.fastmail.com | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=YR1,O=Let's Encrypt,C=US | until Feb 2027
- Ferret api.fastmail.com:443 | CN=YR1,O=Let's Encrypt,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Root YR,O=ISRG,C=US | until Sep 2028
- Ferret api.fastmail.com:443 | CN=Root YR,O=ISRG,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret api.github.com:443 | CN=*.github.com | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA256 | issuer CN=Sectigo Public Server Authentication CA DV E36,O=Sectigo Limited,C=GB | until Jan 2027
- Ferret api.github.com:443 | CN=Sectigo Public Server Authentication CA DV E36,O=Sectigo Limited,C=GB | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=Sectigo Public Server Authentication Root E46,O=Sectigo Limited,C=GB | until Mar 2036
- Ferret api.github.com:443 | CN=Sectigo Public Server Authentication Root E46,O=Sectigo Limited,C=GB | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=USERTrust ECC Certification Authority,O=The USERTRUST Network,L=Jersey City,ST=New Jersey,C=US | until Jan 2038
- Ferret api.kraken.com:443 | CN=api.kraken.com | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA256 | issuer CN=WE1,O=Google Trust Services,C=US | until Jan 2027
- Ferret api.kraken.com:443 | CN=WE1,O=Google Trust Services,C=US | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=GTS Root R4,O=Google Trust Services LLC,C=US | until Feb 2029
- Ferret api.kraken.com:443 | CN=GTS Root R4,O=Google Trust Services LLC,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
- Ferret api.login.yahoo.com:443 | CN=*.login.yahoo.com,O=Yahoo Holdings Inc.,L=New York,ST=New York,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | until Feb 2027
- Ferret api.login.yahoo.com:443 | CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Sep 2030
- Ferret api.openai.com:443 | CN=api.openai.com | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA256 | issuer CN=WE1,O=Google Trust Services,C=US | until Feb 2027
- Ferret api.openai.com:443 | CN=WE1,O=Google Trust Services,C=US | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=GTS Root R4,O=Google Trust Services LLC,C=US | until Feb 2029
- Ferret api.openai.com:443 | CN=GTS Root R4,O=Google Trust Services LLC,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
- Ferret api.telegram.org:443 | CN=api.telegram.org | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GoDaddy TLS Intermediate CA DV - R1v1,O=GoDaddy.com,C=US | until May 2027
- Ferret api.telegram.org:443 | CN=GoDaddy TLS Intermediate CA DV - R1v1,O=GoDaddy.com,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=GoDaddy TLS Root CA - R1,O=GoDaddy.com,C=US | until Aug 2040
- Ferret api.telegram.org:443 | CN=GoDaddy TLS Root CA - R1,O=GoDaddy.com,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=Go Daddy Root Certificate Authority - G2,O=GoDaddy.com\, Inc.,L=Scottsdale,ST=Arizona,C=US | until Dec 2037
- Ferret api.telegram.org:443 | CN=Go Daddy Root Certificate Authority - G2,O=GoDaddy.com\, Inc.,L=Scottsdale,ST=Arizona,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Go Daddy Root Certificate Authority - G2,O=GoDaddy.com\, Inc.,L=Scottsdale,ST=Arizona,C=US | until Dec 2037
- Ferret api.trello.com:443 | CN=*.frontend.public.atl-paas.net | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Amazon RSA 2048 S25,O=Amazon,C=US | until Jul 2027
- Ferret api.trello.com:443 | CN=Amazon RSA 2048 S25,O=Amazon,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Amazon Root CA 1,O=Amazon,C=US | until Jul 2029
- Ferret api.trello.com:443 | CN=Amazon Root CA 1,O=Amazon,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Starfield Services Root Certificate Authority - G2,O=Starfield Technologies\, Inc.,L=Scottsdale,ST=Arizona,C=US | until Dec 2037
- Ferret chatgpt.com:443 | CN=chatgpt.com | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA256 | issuer CN=WE1,O=Google Trust Services,C=US | until Feb 2027
- Ferret chatgpt.com:443 | CN=WE1,O=Google Trust Services,C=US | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=GTS Root R4,O=Google Trust Services LLC,C=US | until Feb 2029
- Ferret chatgpt.com:443 | CN=GTS Root R4,O=Google Trust Services LLC,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
- Ferret cli.github.com:443 | CN=*.github.io | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=YR2,O=Let's Encrypt,C=US | until Feb 2027
- Ferret cli.github.com:443 | CN=YR2,O=Let's Encrypt,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Root YR,O=ISRG,C=US | until Sep 2028
- Ferret cli.github.com:443 | CN=Root YR,O=ISRG,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret codeberg.org:443 |  | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=YE2,O=Let's Encrypt,C=US | until Feb 2027
- Ferret codeberg.org:443 | CN=YE2,O=Let's Encrypt,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=Root YE,O=ISRG,C=US | until Sep 2028
- Ferret codeberg.org:443 | CN=Root YE,O=ISRG,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=ISRG Root X2,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret codeberg.org:443 | CN=ISRG Root X2,O=Internet Security Research Group,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret codeload.github.com:443 | CN=*.github.com | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA256 | issuer CN=Sectigo Public Server Authentication CA DV E36,O=Sectigo Limited,C=GB | until Jan 2027
- Ferret codeload.github.com:443 | CN=Sectigo Public Server Authentication CA DV E36,O=Sectigo Limited,C=GB | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=Sectigo Public Server Authentication Root E46,O=Sectigo Limited,C=GB | until Mar 2036
- Ferret codeload.github.com:443 | CN=Sectigo Public Server Authentication Root E46,O=Sectigo Limited,C=GB | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=USERTrust ECC Certification Authority,O=The USERTRUST Network,L=Jersey City,ST=New Jersey,C=US | until Jan 2038
- Ferret controlplane.tailscale.com:443 | CN=controlplane.tailscale.com | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=YE2,O=Let's Encrypt,C=US | until Mar 2027
- Ferret controlplane.tailscale.com:443 | CN=YE2,O=Let's Encrypt,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=Root YE,O=ISRG,C=US | until Sep 2028
- Ferret controlplane.tailscale.com:443 | CN=Root YE,O=ISRG,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=ISRG Root X2,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret controlplane.tailscale.com:443 | CN=ISRG Root X2,O=Internet Security Research Group,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret crates.io:443 | CN=crates.io | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Atlas R3 DV TLS CA 2025 Q4,O=GlobalSign nv-sa,C=BE | until Feb 2027
- Ferret crates.io:443 | CN=GlobalSign Atlas R3 DV TLS CA 2025 Q4,O=GlobalSign nv-sa,C=BE | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GlobalSign,O=GlobalSign,OU=GlobalSign Root CA - R3 | until Jul 2027
- Ferret cvws.icloud-content.com:443 | CN=cvws.icloud-content.com,O=Apple Inc.,ST=California,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Apple Public Server RSA CA 1 - G1,O=Apple Inc.,C=US | until Jun 2027
- Ferret cvws.icloud-content.com:443 | CN=Apple Public Server RSA CA 1 - G1,O=Apple Inc.,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Dec 2030
- Ferret cvws.icloud-content.com:443 | CN=Apple Public Server RSA CA 1 - G1,O=Apple Inc.,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Apple Root CA,OU=Apple Certification Authority,O=Apple Inc.,C=US | until Dec 2029
- Ferret data.binance.vision:443 | CN=*.binance.vision | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Amazon RSA 2048 M01,O=Amazon,C=US | until Mar 2027
- Ferret data.binance.vision:443 | CN=Amazon RSA 2048 M01,O=Amazon,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Amazon Root CA 1,O=Amazon,C=US | until Aug 2030
- Ferret data.binance.vision:443 | CN=Amazon Root CA 1,O=Amazon,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Starfield Services Root Certificate Authority - G2,O=Starfield Technologies\, Inc.,L=Scottsdale,ST=Arizona,C=US | until Dec 2037
- Ferret data.norges-bank.no:443 | CN=data.norges-bank.no | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA256 | issuer CN=WE1,O=Google Trust Services,C=US | until Mar 2027
- Ferret data.norges-bank.no:443 | CN=WE1,O=Google Trust Services,C=US | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=GTS Root R4,O=Google Trust Services LLC,C=US | until Feb 2029
- Ferret data.norges-bank.no:443 | CN=GTS Root R4,O=Google Trust Services LLC,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
- Ferret data.tradingview.com:443 | CN=*.tradingview.com,O=TradingView\, Inc.,L=New York,ST=New York,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | until May 2027
- Ferret data.tradingview.com:443 | CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Mar 2031
- Ferret datafeed.dukascopy.com:443 | CN=dukascopy.com | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA256 | issuer CN=ZeroSSL ECC DV SSL CA 2,O=ZeroSSL GmbH,C=AT | until Jan 2027
- Ferret datafeed.dukascopy.com:443 | CN=ZeroSSL ECC DV SSL CA 2,O=ZeroSSL GmbH,C=AT | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=Sectigo Public Server Authentication Root E46,O=Sectigo Limited,C=GB | until Sep 2035
- Ferret datafeed.dukascopy.com:443 | CN=Sectigo Public Server Authentication Root E46,O=Sectigo Limited,C=GB | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=USERTrust ECC Certification Authority,O=The USERTRUST Network,L=Jersey City,ST=New Jersey,C=US | until Jan 2038
- Ferret deb.nodesource.com:443 | CN=deb.nodesource.com | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA256 | issuer CN=WE1,O=Google Trust Services,C=US | until Jan 2027
- Ferret deb.nodesource.com:443 | CN=WE1,O=Google Trust Services,C=US | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=GTS Root R4,O=Google Trust Services LLC,C=US | until Feb 2029
- Ferret deb.nodesource.com:443 | CN=GTS Root R4,O=Google Trust Services LLC,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
- Ferret directory.peppol.eu:443 | CN=*.peppol.eu | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=YE2,O=Let's Encrypt,C=US | until Feb 2027
- Ferret directory.peppol.eu:443 | CN=YE2,O=Let's Encrypt,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=Root YE,O=ISRG,C=US | until Sep 2028
- Ferret directory.peppol.eu:443 | CN=Root YE,O=ISRG,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=ISRG Root X2,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret directory.peppol.eu:443 | CN=ISRG Root X2,O=Internet Security Research Group,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret dl.google.com:443 | CN=*.google.com | id-ecPublicKey 256 prime256v1 | sig sha256WithRSAEncryption | issuer CN=WR2,O=Google Trust Services,C=US | until Feb 2027
- Ferret dl.google.com:443 | CN=WR2,O=Google Trust Services,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GTS Root R1,O=Google Trust Services LLC,C=US | until Feb 2029
- Ferret dl.google.com:443 | CN=GTS Root R1,O=Google Trust Services LLC,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
- Ferret download.docker.com:443 | CN=*.docker.com | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Amazon RSA 2048 M04,O=Amazon,C=US | until Mar 2027
- Ferret download.docker.com:443 | CN=Amazon RSA 2048 M04,O=Amazon,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Amazon Root CA 1,O=Amazon,C=US | until Aug 2030
- Ferret download.docker.com:443 | CN=Amazon Root CA 1,O=Amazon,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Starfield Services Root Certificate Authority - G2,O=Starfield Technologies\, Inc.,L=Scottsdale,ST=Arizona,C=US | until Dec 2037
- Ferret download.geofabrik.de:443 | CN=download.geofabrik.de | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=YE2,O=Let's Encrypt,C=US | until Mar 2027
- Ferret download.geofabrik.de:443 | CN=YE2,O=Let's Encrypt,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=Root YE,O=ISRG,C=US | until Sep 2028
- Ferret download.geofabrik.de:443 | CN=Root YE,O=ISRG,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=ISRG Root X2,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret download.geofabrik.de:443 | CN=ISRG Root X2,O=Internet Security Research Group,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret drive.google.com:443 | CN=*.google.com | id-ecPublicKey 256 prime256v1 | sig sha256WithRSAEncryption | issuer CN=WR2,O=Google Trust Services,C=US | until Feb 2027
- Ferret drive.google.com:443 | CN=WR2,O=Google Trust Services,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GTS Root R1,O=Google Trust Services LLC,C=US | until Feb 2029
- Ferret drive.google.com:443 | CN=GTS Root R1,O=Google Trust Services LLC,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
- Ferret fapi.binance.com:443 | CN=*.binance.com,O=Binance Holdings Limited,L=GEORGE TOWN,C=KY | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GeoTrust TLS RSA CA G1,OU=www.digicert.com,O=DigiCert Inc,C=US | until Jan 2027
- Ferret fapi.binance.com:443 | CN=GeoTrust TLS RSA CA G1,OU=www.digicert.com,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Nov 2027
- Ferret fapi.binance.com:443 | CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Jan 2038
- Ferret files.pythonhosted.org:443 | CN=*.pythonhosted.org | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Atlas R46 DV TLS CA 2026 Q4,O=GlobalSign nv-sa,C=BE | until Jun 2027
- Ferret files.pythonhosted.org:443 | CN=GlobalSign Atlas R46 DV TLS CA 2026 Q4,O=GlobalSign nv-sa,C=BE | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=GlobalSign Root R46,O=GlobalSign nv-sa,C=BE | until Jul 2028
- Ferret files.pythonhosted.org:443 | CN=GlobalSign Root R46,O=GlobalSign nv-sa,C=BE | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=GlobalSign,O=GlobalSign,OU=GlobalSign Root CA - R3 | until Mar 2029
- Ferret futures.kraken.com:443 | CN=futures.kraken.com | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA256 | issuer CN=WE1,O=Google Trust Services,C=US | until Mar 2027
- Ferret futures.kraken.com:443 | CN=WE1,O=Google Trust Services,C=US | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=GTS Root R4,O=Google Trust Services LLC,C=US | until Feb 2029
- Ferret futures.kraken.com:443 | CN=GTS Root R4,O=Google Trust Services LLC,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
- Ferret generativelanguage.googleapis.com:443 | CN=upload.video.google.com | id-ecPublicKey 256 prime256v1 | sig sha256WithRSAEncryption | issuer CN=WR2,O=Google Trust Services,C=US | until Feb 2027
- Ferret generativelanguage.googleapis.com:443 | CN=WR2,O=Google Trust Services,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GTS Root R1,O=Google Trust Services LLC,C=US | until Feb 2029
- Ferret generativelanguage.googleapis.com:443 | CN=GTS Root R1,O=Google Trust Services LLC,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
- Ferret git.sr.ht:443 | CN=git.sr.ht | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=YR2,O=Let's Encrypt,C=US | until Mar 2027
- Ferret git.sr.ht:443 | CN=YR2,O=Let's Encrypt,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Root YR,O=ISRG,C=US | until Sep 2028
- Ferret git.sr.ht:443 | CN=Root YR,O=ISRG,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret github.com:443 | CN=github.com | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA256 | issuer CN=Sectigo Public Server Authentication CA DV E36,O=Sectigo Limited,C=GB | until Jan 2027
- Ferret github.com:443 | CN=Sectigo Public Server Authentication CA DV E36,O=Sectigo Limited,C=GB | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=Sectigo Public Server Authentication Root E46,O=Sectigo Limited,C=GB | until Mar 2036
- Ferret github.com:443 | CN=Sectigo Public Server Authentication Root E46,O=Sectigo Limited,C=GB | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=USERTrust ECC Certification Authority,O=The USERTRUST Network,L=Jersey City,ST=New Jersey,C=US | until Jan 2038
- Ferret gitlab.com:443 | CN=gitlab.com | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Sectigo Public Server Authentication CA DV R36,O=Sectigo Limited,C=GB | until May 2027
- Ferret gitlab.com:443 | CN=Sectigo Public Server Authentication CA DV R36,O=Sectigo Limited,C=GB | rsaEncryption 3072 | sig sha384WithRSAEncryption | issuer CN=Sectigo Public Server Authentication Root R46,O=Sectigo Limited,C=GB | until Mar 2036
- Ferret gitlab.com:443 | CN=Sectigo Public Server Authentication Root R46,O=Sectigo Limited,C=GB | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=USERTrust RSA Certification Authority,O=The USERTRUST Network,L=Jersey City,ST=New Jersey,C=US | until Jan 2038
- Ferret gmail.googleapis.com:443 | CN=upload.video.google.com | id-ecPublicKey 256 prime256v1 | sig sha256WithRSAEncryption | issuer CN=WR2,O=Google Trust Services,C=US | until Feb 2027
- Ferret gmail.googleapis.com:443 | CN=WR2,O=Google Trust Services,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GTS Root R1,O=Google Trust Services LLC,C=US | until Feb 2029
- Ferret gmail.googleapis.com:443 | CN=GTS Root R1,O=Google Trust Services LLC,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
- Ferret graph-video.facebook.com:443 | CN=*.facebook.com,O=Meta Platforms\, Inc.,L=Menlo Park,ST=California,C=US | id-ecPublicKey 256 prime256v1 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | until Dec 2026
- Ferret graph-video.facebook.com:443 | CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Mar 2031
- Ferret graph.facebook.com:443 | CN=*.facebook.com,O=Meta Platforms\, Inc.,L=Menlo Park,ST=California,C=US | id-ecPublicKey 256 prime256v1 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | until Dec 2026
- Ferret graph.facebook.com:443 | CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Mar 2031
- Ferret graph.microsoft.com:443 | CN=graph.microsoft.com,O=Microsoft Corporation,L=Redmond,ST=WA,C=US | rsaEncryption 2048 | sig sha384WithRSAEncryption | issuer CN=Microsoft TLS G2 RSA CA OCSP 04,O=Microsoft Corporation,C=US | until Mar 2027
- Ferret graph.microsoft.com:443 | CN=Microsoft TLS G2 RSA CA OCSP 04,O=Microsoft Corporation,C=US | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=Microsoft TLS RSA Root G2,O=Microsoft Corporation,C=US | until Jun 2029
- Ferret graph.microsoft.com:443 | CN=Microsoft TLS RSA Root G2,O=Microsoft Corporation,C=US | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Jun 2029
- Ferret hist.databento.com:443 | CN=*.databento.com | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=YE1,O=Let's Encrypt,C=US | until Jan 2027
- Ferret hist.databento.com:443 | CN=YE1,O=Let's Encrypt,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=Root YE,O=ISRG,C=US | until Sep 2028
- Ferret hist.databento.com:443 | CN=Root YE,O=ISRG,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=ISRG Root X2,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret hist.databento.com:443 | CN=ISRG Root X2,O=Internet Security Research Group,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret imap-mail.outlook.com:993 | CN=outlook.com,O=Microsoft Corporation,L=Redmond,ST=Washington,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | until Jul 2027
- Ferret imap-mail.outlook.com:993 | CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Mar 2031
- Ferret imap.aol.com:993 | CN=*.imap.mail.aol.com,O=Yahoo Holdings Inc.,L=New York,ST=New York,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | until Feb 2027
- Ferret imap.aol.com:993 | CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Mar 2031
- Ferret imap.aol.com:993 | CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Jan 2038
- Ferret imap.domeneshop.no:993 | CN=*.domeneshop.no,O=DOMENESHOP AS,L=Oslo,C=NO | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=DigiCert G5 TLS RSA4096 SHA384 2021 CA1,O=DigiCert\, Inc.,C=US | until Jun 2027
- Ferret imap.domeneshop.no:993 | CN=DigiCert G5 TLS RSA4096 SHA384 2021 CA1,O=DigiCert\, Inc.,C=US | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=DigiCert TLS RSA4096 Root G5,O=DigiCert\, Inc.,C=US | until Apr 2031
- Ferret imap.domeneshop.no:993 | CN=DigiCert TLS RSA4096 Root G5,O=DigiCert\, Inc.,C=US | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=DigiCert Global Root CA,OU=www.digicert.com,O=DigiCert Inc,C=US | until Nov 2031
- Ferret imap.fastmail.com:993 | CN=*.fastmail.com | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=YR1,O=Let's Encrypt,C=US | until Feb 2027
- Ferret imap.fastmail.com:993 | CN=YR1,O=Let's Encrypt,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Root YR,O=ISRG,C=US | until Sep 2028
- Ferret imap.fastmail.com:993 | CN=Root YR,O=ISRG,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret imap.gmail.com:993 | CN=imap.gmail.com | id-ecPublicKey 256 prime256v1 | sig sha256WithRSAEncryption | issuer CN=WR2,O=Google Trust Services,C=US | until Feb 2027
- Ferret imap.gmail.com:993 | CN=WR2,O=Google Trust Services,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GTS Root R1,O=Google Trust Services LLC,C=US | until Feb 2029
- Ferret imap.gmail.com:993 | CN=GTS Root R1,O=Google Trust Services LLC,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
- Ferret imap.gmx.com:993 | CN=mout.gmx.com,O=1&1 Mail & Media GmbH,ST=Rheinland-Pfalz,C=DE | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Sectigo Public Server Authentication CA OV R36,O=Sectigo Limited,C=GB | until Mar 2027
- Ferret imap.gmx.com:993 | CN=Sectigo Public Server Authentication CA OV R36,O=Sectigo Limited,C=GB | rsaEncryption 3072 | sig sha384WithRSAEncryption | issuer CN=Sectigo Public Server Authentication Root R46,O=Sectigo Limited,C=GB | until Mar 2036
- Ferret imap.gmx.com:993 | CN=Sectigo Public Server Authentication Root R46,O=Sectigo Limited,C=GB | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=USERTrust RSA Certification Authority,O=The USERTRUST Network,L=Jersey City,ST=New Jersey,C=US | until Jan 2038
- Ferret imap.mail.me.com:993 | CN=imap.mail.me.com,O=Apple Inc.,ST=California,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer C=US,ST=California,O=Apple Inc.,CN=Apple Public Server RSA CA 11 - G1 | until Feb 2027
- Ferret imap.mail.me.com:993 | C=US,ST=California,O=Apple Inc.,CN=Apple Public Server RSA CA 11 - G1 | rsaEncryption 2048 | sig sha384WithRSAEncryption | issuer CN=USERTrust RSA Certification Authority,O=The USERTRUST Network,L=Jersey City,ST=New Jersey,C=US | until Dec 2030
- Ferret imap.mail.ru:993 | CN=*.mail.ru | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=YR1,O=Let's Encrypt,C=US | until Mar 2027
- Ferret imap.mail.ru:993 | CN=YR1,O=Let's Encrypt,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Root YR,O=ISRG,C=US | until Sep 2028
- Ferret imap.mail.ru:993 | CN=Root YR,O=ISRG,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret imap.mail.yahoo.com:993 | CN=*.imap.mail.yahoo.com,O=Yahoo Holdings Inc.,L=New York,ST=New York,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | until Feb 2027
- Ferret imap.mail.yahoo.com:993 | CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Mar 2031
- Ferret imap.mail.yahoo.com:993 | CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Jan 2038
- Ferret imap.zoho.com:993 | CN=*.zoho.com | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Thawte TLS RSA CA G1,OU=www.digicert.com,O=DigiCert Inc,C=US | until Jan 2027
- Ferret imap.zoho.com:993 | CN=Thawte TLS RSA CA G1,OU=www.digicert.com,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Nov 2027
- Ferret index.crates.io:443 | CN=index.crates.io | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Atlas R46 DV TLS CA 2026 Q4,O=GlobalSign nv-sa,C=BE | until Jun 2027
- Ferret index.crates.io:443 | CN=GlobalSign Atlas R46 DV TLS CA 2026 Q4,O=GlobalSign nv-sa,C=BE | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=GlobalSign Root R46,O=GlobalSign nv-sa,C=BE | until Jul 2028
- Ferret index.crates.io:443 | CN=GlobalSign Root R46,O=GlobalSign nv-sa,C=BE | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=GlobalSign,O=GlobalSign,OU=GlobalSign Root CA - R3 | until Mar 2029
- Ferret Walnut:443 | CN=Walnut | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=YE2,O=Let's Encrypt,C=US | until Mar 2027
- Ferret Walnut:443 | CN=YE2,O=Let's Encrypt,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=Root YE,O=ISRG,C=US | until Sep 2028
- Ferret Walnut:443 | CN=Root YE,O=ISRG,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=ISRG Root X2,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret Walnut:443 | CN=ISRG Root X2,O=Internet Security Research Group,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret live.tradovateapi.com:443 | CN=*.tradovateapi.com | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GoDaddy TLS Intermediate CA DV - R1v1,O=GoDaddy.com,C=US | until May 2027
- Ferret live.tradovateapi.com:443 | CN=GoDaddy TLS Intermediate CA DV - R1v1,O=GoDaddy.com,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=GoDaddy TLS Root CA - R1,O=GoDaddy.com,C=US | until Aug 2040
- Ferret live.tradovateapi.com:443 | CN=GoDaddy TLS Root CA - R1,O=GoDaddy.com,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=Go Daddy Root Certificate Authority - G2,O=GoDaddy.com\, Inc.,L=Scottsdale,ST=Arizona,C=US | until Dec 2037
- Ferret live.tradovateapi.com:443 | CN=Go Daddy Root Certificate Authority - G2,O=GoDaddy.com\, Inc.,L=Scottsdale,ST=Arizona,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Go Daddy Root Certificate Authority - G2,O=GoDaddy.com\, Inc.,L=Scottsdale,ST=Arizona,C=US | until Dec 2037
- Ferret login.microsoftonline.com:443 | CN=stamp2.login.microsoftonline.com,O=Microsoft Corporation,L=Redmond,ST=Washington,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | until Mar 2027
- Ferret login.microsoftonline.com:443 | CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Mar 2031
- Ferret login.tailscale.com:443 | CN=login.tailscale.com | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=YE2,O=Let's Encrypt,C=US | until Mar 2027
- Ferret login.tailscale.com:443 | CN=YE2,O=Let's Encrypt,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=Root YE,O=ISRG,C=US | until Sep 2028
- Ferret login.tailscale.com:443 | CN=Root YE,O=ISRG,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=ISRG Root X2,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret login.tailscale.com:443 | CN=ISRG Root X2,O=Internet Security Research Group,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret mail.gmx.com:587/smtp | CN=mout.gmx.com,O=1&1 Mail & Media GmbH,ST=Rheinland-Pfalz,C=DE | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Sectigo Public Server Authentication CA OV R36,O=Sectigo Limited,C=GB | until Mar 2027
- Ferret mail.gmx.com:587/smtp | CN=Sectigo Public Server Authentication CA OV R36,O=Sectigo Limited,C=GB | rsaEncryption 3072 | sig sha384WithRSAEncryption | issuer CN=Sectigo Public Server Authentication Root R46,O=Sectigo Limited,C=GB | until Mar 2036
- Ferret mail.gmx.com:587/smtp | CN=Sectigo Public Server Authentication Root R46,O=Sectigo Limited,C=GB | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=USERTrust RSA Certification Authority,O=The USERTRUST Network,L=Jersey City,ST=New Jersey,C=US | until Jan 2038
- Ferret mail.mailo.com:465 | CN=*.mailo.com | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=YR1,O=Let's Encrypt,C=US | until Mar 2027
- Ferret mail.mailo.com:465 | CN=YR1,O=Let's Encrypt,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Root YR,O=ISRG,C=US | until Sep 2028
- Ferret mail.mailo.com:465 | CN=Root YR,O=ISRG,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret mail.mailo.com:993 | CN=*.mailo.com | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=YR1,O=Let's Encrypt,C=US | until Mar 2027
- Ferret mail.mailo.com:993 | CN=YR1,O=Let's Encrypt,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Root YR,O=ISRG,C=US | until Sep 2028
- Ferret mail.mailo.com:993 | CN=Root YR,O=ISRG,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret manage.office.com:443 | CN=manage.office.com,O=Microsoft Corporation,L=Redmond,ST=WA,C=US | rsaEncryption 2048 | sig sha384WithRSAEncryption | issuer CN=Microsoft TLS G2 RSA CA OCSP 02,O=Microsoft Corporation,C=US | until Mar 2027
- Ferret manage.office.com:443 | CN=Microsoft TLS G2 RSA CA OCSP 02,O=Microsoft Corporation,C=US | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=Microsoft TLS RSA Root G2,O=Microsoft Corporation,C=US | until Jun 2029
- Ferret manage.office.com:443 | CN=Microsoft TLS RSA Root G2,O=Microsoft Corporation,C=US | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Jun 2029
- Ferret manage.office.com:443 | CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Jan 2038
- Ferret mirrors.edge.kernel.org:443 | CN=ams.mirrors.kernel.org | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=YE1,O=Let's Encrypt,C=US | until Jan 2027
- Ferret mirrors.edge.kernel.org:443 | CN=YE1,O=Let's Encrypt,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=Root YE,O=ISRG,C=US | until Sep 2028
- Ferret mirrors.edge.kernel.org:443 | CN=Root YE,O=ISRG,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=ISRG Root X2,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret mirrors.edge.kernel.org:443 | CN=ISRG Root X2,O=Internet Security Research Group,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret models.github.ai:443 | CN=*.github.ai | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=Sectigo Public Server Authentication CA DV R36,O=Sectigo Limited,C=GB | until Jan 2027
- Ferret models.github.ai:443 | CN=Sectigo Public Server Authentication CA DV R36,O=Sectigo Limited,C=GB | rsaEncryption 3072 | sig sha384WithRSAEncryption | issuer CN=Sectigo Public Server Authentication Root R46,O=Sectigo Limited,C=GB | until Mar 2036
- Ferret models.github.ai:443 | CN=Sectigo Public Server Authentication Root R46,O=Sectigo Limited,C=GB | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=USERTrust RSA Certification Authority,O=The USERTRUST Network,L=Jersey City,ST=New Jersey,C=US | until Jan 2038
- Ferret oauth2.googleapis.com:443 | CN=upload.video.google.com | id-ecPublicKey 256 prime256v1 | sig sha256WithRSAEncryption | issuer CN=WR2,O=Google Trust Services,C=US | until Feb 2027
- Ferret oauth2.googleapis.com:443 | CN=WR2,O=Google Trust Services,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GTS Root R1,O=Google Trust Services LLC,C=US | until Feb 2029
- Ferret oauth2.googleapis.com:443 | CN=GTS Root R1,O=Google Trust Services LLC,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
- Ferret objects.githubusercontent.com:443 | CN=*.github.io | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=YR2,O=Let's Encrypt,C=US | until Feb 2027
- Ferret objects.githubusercontent.com:443 | CN=YR2,O=Let's Encrypt,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Root YR,O=ISRG,C=US | until Sep 2028
- Ferret objects.githubusercontent.com:443 | CN=Root YR,O=ISRG,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret open-upload.tiktokapis.com:443 | CN=*.tiktokapis.com | id-ecPublicKey 256 prime256v1 | sig sha256WithRSAEncryption | issuer CN=GeoTrust TLS RSA CA G1,OU=www.digicert.com,O=DigiCert Inc,C=US | until Jun 2027
- Ferret open-upload.tiktokapis.com:443 | CN=GeoTrust TLS RSA CA G1,OU=www.digicert.com,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Nov 2027
- Ferret open-upload.tiktokapis.com:443 | CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Jan 2038
- Ferret open.tiktokapis.com:443 | CN=*.tiktokapis.com | id-ecPublicKey 256 prime256v1 | sig sha256WithRSAEncryption | issuer CN=GeoTrust TLS RSA CA G1,OU=www.digicert.com,O=DigiCert Inc,C=US | until Jun 2027
- Ferret open.tiktokapis.com:443 | CN=GeoTrust TLS RSA CA G1,OU=www.digicert.com,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Nov 2027
- Ferret open.tiktokapis.com:443 | CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Jan 2038
- Ferret outlook.office.com:443 | CN=outlook.com,O=Microsoft Corporation,L=Redmond,ST=Washington,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | until Jul 2027
- Ferret outlook.office.com:443 | CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Mar 2031
- Ferret outlook.office365.com:443 | CN=outlook.com,O=Microsoft Corporation,L=Redmond,ST=Washington,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | until Jul 2027
- Ferret outlook.office365.com:443 | CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Mar 2031
- Ferret outlook.office365.com:993 | CN=outlook.com,O=Microsoft Corporation,L=Redmond,ST=Washington,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | until Jul 2027
- Ferret outlook.office365.com:993 | CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Mar 2031
- Ferret packages.microsoft.com:443 | CN=packages.microsoft.com,O=Microsoft Corporation,L=Redmond,ST=WA,C=US | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=Microsoft TLS G2 RSA CA OCSP 16,O=Microsoft Corporation,C=US | until Mar 2027
- Ferret packages.microsoft.com:443 | CN=Microsoft TLS G2 RSA CA OCSP 16,O=Microsoft Corporation,C=US | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=Microsoft TLS RSA Root G2,O=Microsoft Corporation,C=US | until Jun 2029
- Ferret packages.microsoft.com:443 | CN=Microsoft TLS RSA Root G2,O=Microsoft Corporation,C=US | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Jun 2029
- Ferret packages.microsoft.com:443 | CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Jan 2038
- Ferret people.googleapis.com:443 | CN=upload.video.google.com | id-ecPublicKey 256 prime256v1 | sig sha256WithRSAEncryption | issuer CN=WR2,O=Google Trust Services,C=US | until Feb 2027
- Ferret people.googleapis.com:443 | CN=WR2,O=Google Trust Services,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GTS Root R1,O=Google Trust Services LLC,C=US | until Feb 2029
- Ferret people.googleapis.com:443 | CN=GTS Root R1,O=Google Trust Services LLC,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
- Ferret pine-facade.tradingview.com:443 | CN=*.tradingview.com | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Amazon RSA 2048 M01,O=Amazon,C=US | until Mar 2027
- Ferret pine-facade.tradingview.com:443 | CN=Amazon RSA 2048 M01,O=Amazon,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Amazon Root CA 1,O=Amazon,C=US | until Aug 2030
- Ferret pine-facade.tradingview.com:443 | CN=Amazon Root CA 1,O=Amazon,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Starfield Services Root Certificate Authority - G2,O=Starfield Technologies\, Inc.,L=Scottsdale,ST=Arizona,C=US | until Dec 2037
- Ferret pkgs.tailscale.com:443 | CN=pkgs.tailscale.com | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Amazon RSA 2048 M04,O=Amazon,C=US | until Mar 2027
- Ferret pkgs.tailscale.com:443 | CN=Amazon RSA 2048 M04,O=Amazon,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Amazon Root CA 1,O=Amazon,C=US | until Aug 2030
- Ferret pkgs.tailscale.com:443 | CN=Amazon Root CA 1,O=Amazon,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Starfield Services Root Certificate Authority - G2,O=Starfield Technologies\, Inc.,L=Scottsdale,ST=Arizona,C=US | until Dec 2037
- Ferret planet.openstreetmap.org:443 |  | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=YE2,O=Let's Encrypt,C=US | until Feb 2027
- Ferret planet.openstreetmap.org:443 | CN=YE2,O=Let's Encrypt,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=Root YE,O=ISRG,C=US | until Sep 2028
- Ferret planet.openstreetmap.org:443 | CN=Root YE,O=ISRG,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=ISRG Root X2,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret planet.openstreetmap.org:443 | CN=ISRG Root X2,O=Internet Security Research Group,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret ppa.launchpadcontent.net:443 | CN=ppa.launchpadcontent.net | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=YR1,O=Let's Encrypt,C=US | until Jan 2027
- Ferret ppa.launchpadcontent.net:443 | CN=YR1,O=Let's Encrypt,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Root YR,O=ISRG,C=US | until Sep 2028
- Ferret ppa.launchpadcontent.net:443 | CN=Root YR,O=ISRG,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret pypi.org:443 | CN=pypi.org | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Atlas R46 DV TLS CA 2026 Q4,O=GlobalSign nv-sa,C=BE | until Jul 2027
- Ferret pypi.org:443 | CN=GlobalSign Atlas R46 DV TLS CA 2026 Q4,O=GlobalSign nv-sa,C=BE | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=GlobalSign Root R46,O=GlobalSign nv-sa,C=BE | until Jul 2028
- Ferret pypi.org:443 | CN=GlobalSign Root R46,O=GlobalSign nv-sa,C=BE | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=GlobalSign,O=GlobalSign,OU=GlobalSign Root CA - R3 | until Mar 2029
- Ferret query1.finance.yahoo.com:443 | CN=*.yahoo.com,O=Yahoo Holdings Inc.,L=New York,ST=New York,C=US | id-ecPublicKey 256 prime256v1 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | until Feb 2027
- Ferret query1.finance.yahoo.com:443 | CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Sep 2030
- Ferret registry.npmjs.org:443 | CN=npmjs.org | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=WE6,O=Google Trust Services,C=US | until Feb 2027
- Ferret registry.npmjs.org:443 | CN=WE6,O=Google Trust Services,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=GTS Root R4,O=Google Trust Services LLC,C=US | until Oct 2029
- Ferret registry.npmjs.org:443 | CN=GTS Root R4,O=Google Trust Services LLC,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
- Ferret registry.yarnpkg.com:443 | CN=registry.yarnpkg.com | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA256 | issuer CN=WE1,O=Google Trust Services,C=US | until Jan 2027
- Ferret registry.yarnpkg.com:443 | CN=WE1,O=Google Trust Services,C=US | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=GTS Root R4,O=Google Trust Services LLC,C=US | until Feb 2029
- Ferret registry.yarnpkg.com:443 | CN=GTS Root R4,O=Google Trust Services LLC,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
- Ferret rupload.facebook.com:443 | CN=*.facebook.com,O=Meta Platforms\, Inc.,L=Menlo Park,ST=California,C=US | id-ecPublicKey 256 prime256v1 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | until Dec 2026
- Ferret rupload.facebook.com:443 | CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Mar 2031
- Ferret smtp-mail.outlook.com:587/smtp | CN=outlook.com,O=Microsoft Corporation,L=Redmond,ST=Washington,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | until Jul 2027
- Ferret smtp-mail.outlook.com:587/smtp | CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Mar 2031
- Ferret smtp.aol.com:465 | CN=smtp.aol.com,O=Yahoo Holdings Inc.,L=New York,ST=New York,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | until Jan 2027
- Ferret smtp.aol.com:465 | CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Sep 2030
- Ferret smtp.domeneshop.no:465 | CN=*.domeneshop.no,O=DOMENESHOP AS,L=Oslo,C=NO | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=DigiCert G5 TLS RSA4096 SHA384 2021 CA1,O=DigiCert\, Inc.,C=US | until Jun 2027
- Ferret smtp.domeneshop.no:465 | CN=DigiCert G5 TLS RSA4096 SHA384 2021 CA1,O=DigiCert\, Inc.,C=US | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=DigiCert TLS RSA4096 Root G5,O=DigiCert\, Inc.,C=US | until Apr 2031
- Ferret smtp.domeneshop.no:465 | CN=DigiCert TLS RSA4096 Root G5,O=DigiCert\, Inc.,C=US | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=DigiCert Global Root CA,OU=www.digicert.com,O=DigiCert Inc,C=US | until Nov 2031
- Ferret smtp.fastmail.com:465 | CN=*.fastmail.com | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=YR1,O=Let's Encrypt,C=US | until Feb 2027
- Ferret smtp.fastmail.com:465 | CN=YR1,O=Let's Encrypt,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Root YR,O=ISRG,C=US | until Sep 2028
- Ferret smtp.fastmail.com:465 | CN=Root YR,O=ISRG,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ferret smtp.gmail.com:465 | CN=smtp.gmail.com | id-ecPublicKey 256 prime256v1 | sig sha256WithRSAEncryption | issuer CN=WR2,O=Google Trust Services,C=US | until Feb 2027
- Ferret smtp.gmail.com:465 | CN=WR2,O=Google Trust Services,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GTS Root R1,O=Google Trust Services LLC,C=US | until Feb 2029
- Ferret smtp.gmail.com:465 | CN=GTS Root R1,O=Google Trust Services LLC,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
- Ferret smtp.gmail.com:587/smtp | CN=smtp.gmail.com | id-ecPublicKey 256 prime256v1 | sig sha256WithRSAEncryption | issuer CN=WR2,O=Google Trust Services,C=US | until Feb 2027
- Ferret smtp.gmail.com:587/smtp | CN=WR2,O=Google Trust Services,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GTS Root R1,O=Google Trust Services LLC,C=US | until Feb 2029
- Ferret smtp.gmail.com:587/smtp | CN=GTS Root R1,O=Google Trust Services LLC,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
- Ferret smtp.mail.me.com:587/smtp | CN=smtp.mail.me.com,O=Apple Inc.,ST=California,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer C=US,ST=California,O=Apple Inc.,CN=Apple Public Server RSA CA 11 - G1 | until Jan 2027
- Ferret smtp.mail.me.com:587/smtp | C=US,ST=California,O=Apple Inc.,CN=Apple Public Server RSA CA 11 - G1 | rsaEncryption 2048 | sig sha384WithRSAEncryption | issuer CN=USERTrust RSA Certification Authority,O=The USERTRUST Network,L=Jersey City,ST=New Jersey,C=US | until Dec 2030
- Ferret smtp.mail.ru:465 | CN=*.mail.ru | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=HARICA DV TLS RSA,O=Hellenic Academic and Research Institutions CA,C=GR | until Feb 2027
- Ferret smtp.mail.ru:465 | CN=HARICA DV TLS RSA,O=Hellenic Academic and Research Institutions CA,C=GR | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=HARICA TLS RSA Root CA 2021,O=Hellenic Academic and Research Institutions CA,C=GR | until Mar 2036
- Ferret smtp.mail.ru:465 | CN=HARICA TLS RSA Root CA 2021,O=Hellenic Academic and Research Institutions CA,C=GR | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=Hellenic Academic and Research Institutions RootCA 2015,O=Hellenic Academic and Research Institutions Cert. Authority,L=Athens,C=GR | until Aug 2029
- Ferret smtp.mail.yahoo.com:465 | CN=smtp.mail.yahoo.com,O=Yahoo Holdings Inc.,L=New York,ST=New York,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | until Jan 2027
- Ferret smtp.mail.yahoo.com:465 | CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Sep 2030
- Ferret smtp.office365.com:587/smtp | CN=outlook.com,O=Microsoft Corporation,L=Redmond,ST=Washington,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | until Jul 2027
- Ferret smtp.office365.com:587/smtp | CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Mar 2031
- Ferret smtp.zoho.com:465 | CN=*.zoho.com | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Thawte TLS RSA CA G1,OU=www.digicert.com,O=DigiCert Inc,C=US | until Jan 2027
- Ferret smtp.zoho.com:465 | CN=Thawte TLS RSA CA G1,OU=www.digicert.com,O=DigiCert Inc,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Nov 2027
- Ferret static.crates.io:443 | CN=static.crates.io | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Atlas R46 DV TLS CA 2026 Q3,O=GlobalSign nv-sa,C=BE | until Mar 2027
- Ferret static.crates.io:443 | CN=GlobalSign Atlas R46 DV TLS CA 2026 Q3,O=GlobalSign nv-sa,C=BE | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=GlobalSign Root R46,O=GlobalSign nv-sa,C=BE | until Apr 2028
- Ferret static.crates.io:443 | CN=GlobalSign Root R46,O=GlobalSign nv-sa,C=BE | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=GlobalSign,O=GlobalSign,OU=GlobalSign Root CA - R3 | until Mar 2029
- Ferret tripletex.no:443 | CN=tripletex.no | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Amazon RSA 2048 M01,O=Amazon,C=US | until Mar 2027
- Ferret tripletex.no:443 | CN=Amazon RSA 2048 M01,O=Amazon,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Amazon Root CA 1,O=Amazon,C=US | until Aug 2030
- Ferret tripletex.no:443 | CN=Amazon Root CA 1,O=Amazon,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Starfield Services Root Certificate Authority - G2,O=Starfield Technologies\, Inc.,L=Scottsdale,ST=Arizona,C=US | until Dec 2037
- Ferret www.dropbox.com:443 | CN=*.app.dropbox.com,O=Dropbox\, Inc,L=San Francisco,ST=California,C=US | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=DigiCert G5 TLS ECC SHA384 2021 CA1,O=DigiCert\, Inc.,C=US | until May 2027
- Ferret www.dropbox.com:443 | CN=DigiCert G5 TLS ECC SHA384 2021 CA1,O=DigiCert\, Inc.,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=DigiCert TLS ECC P384 Root G5,O=DigiCert\, Inc.,C=US | until Apr 2031
- Ferret www.dropbox.com:443 | CN=DigiCert TLS ECC P384 Root G5,O=DigiCert\, Inc.,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=DigiCert Global Root G3,OU=www.digicert.com,O=DigiCert Inc,C=US | until Mar 2036
- Ferret www.ecb.europa.eu:443 | CN=www.ecb.europa.eu,O=European Central Bank,ST=Hessen,C=DE | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA256 | issuer CN=Sectigo Public Server Authentication CA OV E36,O=Sectigo Limited,C=GB | until Feb 2027
- Ferret www.ecb.europa.eu:443 | CN=Sectigo Public Server Authentication CA OV E36,O=Sectigo Limited,C=GB | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=Sectigo Public Server Authentication Root E46,O=Sectigo Limited,C=GB | until Mar 2036
- Ferret www.googleapis.com:443 | CN=upload.video.google.com | id-ecPublicKey 256 prime256v1 | sig sha256WithRSAEncryption | issuer CN=WR2,O=Google Trust Services,C=US | until Feb 2027
- Ferret www.googleapis.com:443 | CN=WR2,O=Google Trust Services,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GTS Root R1,O=Google Trust Services LLC,C=US | until Feb 2029
- Ferret www.googleapis.com:443 | CN=GTS Root R1,O=Google Trust Services LLC,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
- Ferret www.icloud.com:443 | CN=www.icloud.com,O=Apple Inc.,L=Cupertino,ST=California,C=US,serialNumber=C0806592,jurisdictionST=California,jurisdictionC=US,businessCategory=Private Organization | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Apple Public EV Server RSA CA 1 - G1,O=Apple Inc.,C=US | until May 2027
- Ferret www.icloud.com:443 | CN=Apple Public EV Server RSA CA 1 - G1,O=Apple Inc.,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=DigiCert Global Root G2,OU=www.digicert.com,O=DigiCert Inc,C=US | until Apr 2030
- Ferret www.okx.com:443 | CN=www.okx.com | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA256 | issuer CN=WE1,O=Google Trust Services,C=US | until Mar 2027
- Ferret www.okx.com:443 | CN=WE1,O=Google Trust Services,C=US | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=GTS Root R4,O=Google Trust Services LLC,C=US | until Feb 2029
- Ferret www.okx.com:443 | CN=GTS Root R4,O=Google Trust Services LLC,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
- Ferret www.tradingview.com:443 | CN=tradingview.com | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Amazon RSA 2048 S25,O=Amazon,C=US | until May 2027
- Ferret www.tradingview.com:443 | CN=Amazon RSA 2048 S25,O=Amazon,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Amazon Root CA 1,O=Amazon,C=US | until Jul 2029
- Ferret www.tradingview.com:443 | CN=Amazon Root CA 1,O=Amazon,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=Starfield Services Root Certificate Authority - G2,O=Starfield Technologies\, Inc.,L=Scottsdale,ST=Arizona,C=US | until Dec 2037
- Ember api.github.com:443 | CN=*.github.com | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA256 | issuer CN=Sectigo Public Server Authentication CA DV E36,O=Sectigo Limited,C=GB | until Jan 2027
- Ember api.github.com:443 | CN=Sectigo Public Server Authentication CA DV E36,O=Sectigo Limited,C=GB | id-ecPublicKey 256 prime256v1 | sig ecdsa-with-SHA384 | issuer CN=Sectigo Public Server Authentication Root E46,O=Sectigo Limited,C=GB | until Mar 2036
- Ember api.github.com:443 | CN=Sectigo Public Server Authentication Root E46,O=Sectigo Limited,C=GB | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=USERTrust ECC Certification Authority,O=The USERTRUST Network,L=Jersey City,ST=New Jersey,C=US | until Jan 2038
- Ember ghcr.io:443 | CN=*.ghcr.io | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=Sectigo Public Server Authentication CA DV R36,O=Sectigo Limited,C=GB | until Mar 2027
- Ember ghcr.io:443 | CN=Sectigo Public Server Authentication CA DV R36,O=Sectigo Limited,C=GB | rsaEncryption 3072 | sig sha384WithRSAEncryption | issuer CN=Sectigo Public Server Authentication Root R46,O=Sectigo Limited,C=GB | until Mar 2036
- Ember ghcr.io:443 | CN=Sectigo Public Server Authentication Root R46,O=Sectigo Limited,C=GB | rsaEncryption 4096 | sig sha384WithRSAEncryption | issuer CN=USERTrust RSA Certification Authority,O=The USERTRUST Network,L=Jersey City,ST=New Jersey,C=US | until Jan 2038
- Ember Walnut:443 | CN=Walnut | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=YE2,O=Let's Encrypt,C=US | until Mar 2027
- Ember Walnut:443 | CN=YE2,O=Let's Encrypt,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=Root YE,O=ISRG,C=US | until Sep 2028
- Ember Walnut:443 | CN=Root YE,O=ISRG,C=US | id-ecPublicKey 384 secp384r1 | sig ecdsa-with-SHA384 | issuer CN=ISRG Root X2,O=Internet Security Research Group,C=US | until Sep 2032
- Ember Walnut:443 | CN=ISRG Root X2,O=Internet Security Research Group,C=US | id-ecPublicKey 384 secp384r1 | sig sha256WithRSAEncryption | issuer CN=ISRG Root X1,O=Internet Security Research Group,C=US | until Sep 2032
- Ember smtp.gmail.com:465 | CN=smtp.gmail.com | id-ecPublicKey 256 prime256v1 | sig sha256WithRSAEncryption | issuer CN=WR2,O=Google Trust Services,C=US | until Feb 2027
- Ember smtp.gmail.com:465 | CN=WR2,O=Google Trust Services,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GTS Root R1,O=Google Trust Services LLC,C=US | until Feb 2029
- Ember smtp.gmail.com:465 | CN=GTS Root R1,O=Google Trust Services LLC,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
- Ember smtp.gmail.com:587/smtp | CN=smtp.gmail.com | id-ecPublicKey 256 prime256v1 | sig sha256WithRSAEncryption | issuer CN=WR2,O=Google Trust Services,C=US | until Feb 2027
- Ember smtp.gmail.com:587/smtp | CN=WR2,O=Google Trust Services,C=US | rsaEncryption 2048 | sig sha256WithRSAEncryption | issuer CN=GTS Root R1,O=Google Trust Services LLC,C=US | until Feb 2029
- Ember smtp.gmail.com:587/smtp | CN=GTS Root R1,O=Google Trust Services LLC,C=US | rsaEncryption 4096 | sig sha256WithRSAEncryption | issuer CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE | until Jan 2028
