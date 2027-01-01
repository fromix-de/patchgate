<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.png">
    <img src="docs/logo.png" alt="patchGate" width="420">
  </picture>
</h1>

<p align="center"><a href="README.md">Deutsch</a> | <strong>English</strong></p>

**patchGate supplies isolated systems with updates without opening the internet to them.** Servers, clients and network
devices reach only the sources you have approved, through a proxy. Everything else is blocked, logged and can be decided
on with a few clicks.

patchGate was developed at [FROMIX](https://www.fromix.de) for public authorities, critical infrastructure and other
operators of separated networks. It runs as a ready-made appliance on [gateOS](https://github.com/fromix-de/gateos),
which is based on OpenBSD, entirely in your own network and under the MIT licence.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/en/overview-dark.webp">
  <img src="docs/images/en/overview.webp" alt="Overview of patchGate: requests of the day, open blocks awaiting a decision and anomalies">
</picture>

**[Quick start](docs/MANUAL.md#quick-start)** · **[Manual](docs/MANUAL.md)** ·
**[Documents for procurement and audits](#documents-for-procurement-and-audits)**

## The problem

Systems in separated networks are not supposed to reach the internet, yet they need security updates. In practice this
often leads to broad firewall rules, address lists nobody maintains any more, or systems without updates. patchGate puts
one point in between where every connection has to match an approved destination, and where it remains traceable who
approved what and when.

```mermaid
flowchart LR
    C["Servers, clients,<br>network devices"] --> P["patchGate<br>approved destinations only"]
    P --> U["Update sources<br>of the vendors"]
    C --> F["Firewall blocks<br>the direct path"]
```

## At a glance

### Control access

| | |
|---|---|
| **Closed until approved** | Without an approval the proxy permits no connection. The last valid configuration stays in force even when patchGate itself is stopped. |
| **26 ready-made allow lists** | Windows Update and WSUS, Debian, Ubuntu, Red Hat, SUSE, the BSDs and more, plus network and firewall devices by Cisco, Fortinet, Palo Alto Networks, Sophos, LANCOM, HPE Aruba and Juniper. |
| **Groups instead of single rules** | Put systems into groups, assign allow lists, done. Exceptions stay marked as such. |
| **Approve from the live log** | Open a blocked request, choose destination and scope, approve it or ignore it for good. |
| **Whole networks** | Assign a network to a group in one step, with exceptions for single addresses. |
| **Temporary exceptions** | An approval ends by itself if you want it to. The overview reminds you before it expires. |
| **Access check** | Answers for every host whether it reaches a destination and which rule decides that. |
| **Optional TLS inspection** | The default is passing through. For individual groups, hosts, lists or destinations patchGate can inspect connections and approve them down to the URL, with an intermediate CA from your PKI and exceptions. |

### Detect and prove

| | |
|---|---|
| **Anomaly detection** | Six indicators compare every host with its own behaviour: more blocks than usual, many unknown destinations, IP addresses as destinations, unusual hour, ports not allowed, systems gone silent. |
| **A system that documents itself** | One click creates a PDF with network, rules, users, services, hardening and configuration files, mapped to the German IT-Grundschutz-Kompendium (Edition 2023). The PDF is in German. |
| **Audit log** | Every change made in the interface with person, time and address, kept for 730 days, can be filtered and exported as PDF. |
| **A record of every request** | Allowed and blocked, with host, destination and result in the live log. Audit log and requests go to your syslog server if you want, also over TLS. |
| **Statistics** | Timeline, hosts and destinations for up to a year, with continuous zoom. |
| **Daily e-mail** | New hosts, anomalies and faults in one message, faults immediately if you want. Without events there is none. |

### Operate reliably

With gateOS as the foundation you also get:

| | |
|---|---|
| **High availability** | Two nodes with shared addresses and synchronised configuration. If one fails, the other takes over. |
| **Changes with a way back** | Changes are collected in a draft and checked before they apply. Risky changes to network and access are taken back after 120 seconds unless someone confirms them. |
| **Signed updates** | patchGate, gateOS, OpenBSD patches and packages on one page, only with a valid signature, also without internet access. |
| **Backup** | Automatically every night, optionally encrypted to another system, plus a full backup for replacement hardware. |
| **Network connection** | IPv6 in addition to IPv4 on every interface, LACP bundles and VLANs. |
| **Separated networks** | Administration, clients and internet use interfaces of their own and separate routing domains. |
| **Monitoring** | SNMPv3, read-only, tested with Checkmk. |

### Made for your environment

| | |
|---|---|
| **No cloud required, no telemetry** | No vendor account, no externally loaded content, no usage data to FROMIX or third parties. |
| **Internal addresses stay internal** | The destinations learn neither the address of your systems nor the name of the proxy. |
| **Open source** | MIT licence, with a software bill of materials (SBOM) for each version. OpenBSD and the proxy server Squid underneath are open source as well. |
| **Separated duties** | Six roles from approval to auditing, optionally a second factor for each account and sign-in through Active Directory or LDAP. |
| **Minimal privileges** | The service runs without root privileges and sees only the files it needs (`pledge`, `unveil`). |
| **Accessible and bilingual** | Designed for WCAG 2.1 AA and BITV 2.0, usable by keyboard, light and dark, German and English. |

## Insights

| Deciding on a blocked request | Investigating anomalies |
|---|---|
| [![Approval page with destination, request and choice of the allow list](docs/images/en/approve.webp)](docs/images/en/approve.webp) | [![Overview with the anomalies of a host unfolded](docs/images/en/anomalies.webp)](docs/images/en/anomalies.webp) |
| **Evaluating statistics** | **Checking the access of a host** |
| [![Statistics with timeline and composition of the requests](docs/images/en/stats.webp)](docs/images/en/stats.webp) | [![Host page with the result of the access check](docs/images/en/host.webp)](docs/images/en/host.webp) |

<details>
<summary>A page of the system documentation: mapping to IT-Grundschutz (German)</summary>

<img src="docs/images/en/pdf-grundschutz.webp" alt="Page of the PDF with requirement, contribution of the system and tasks of the operator" width="640">

</details>

All pictures show invented sample data. More of them in the [manual](docs/MANUAL.md#user-interface).

## First steps

1. Provide a computer or virtual machine with an amd64 processor, 2 GB of memory and a disk of at least 11 GB, preferably
   with three network cards.
2. Start from the installation medium. It sets up gateOS and patchGate together, without internet access.
3. Sign in to the web interface. A checklist guides you through commissioning.

Step by step with pictures: **[Quick start](docs/MANUAL.md#quick-start)**. patchGate can also be
[installed](docs/MANUAL.md#installation-on-openbsd) on an existing OpenBSD system; the functions of gateOS are then not
available.

## Scope and limits

- **patchGate does not replace a firewall.** The firewall must block direct connections of the systems to the internet,
  otherwise the proxy can be bypassed.
- **It does not distribute updates.** Releasing and installing patches remains the task of your patch management.
- **It does not scan content for malware**, not even in decrypted TLS connections.
- **The second factor is off by default.** Every account switches it on itself. One-time codes do not protect against a
  forged sign-in page; restrict access to the administration network.
- **The cluster has been tested with virtual machines**, not yet on dedicated hardware.

The controlled acceptance of log data is the task of [syslogGate](https://github.com/fromix-de/sysloggate).

## Documents for procurement and audits

| Document | For whom | Content |
|---|---|---|
| [Manual](docs/MANUAL.md) | Administration | quick start, operation, installation, technology and security |
| [COMPLIANCE.md](COMPLIANCE.md) (German) | Information security officers | requirements of NET.3.2, OPS.1.1.3, OPS.1.1.5 and CON.3 mapped one by one, with text modules for the security concept |
| [DATENSCHUTZ.md](DATENSCHUTZ.md) (German) | Data protection officers | templates for the record of processing activities and the data protection impact assessment |
| [ACCESSIBILITY.md](ACCESSIBILITY.md) (German) | Procurement, accessibility officers | manufacturer's statement on WCAG 2.1 AA and BITV 2.0 with test results and known limitations |
| [Manual of gateOS](https://github.com/fromix-de/gateos/blob/main/docs/MANUAL.md) | Administration | operating system, network, cluster, backup and updates |

> [!NOTE]
> These documents are self-assessments of the manufacturer, not certificates. patchGate is
> neither certified by the BSI nor tested for accessibility by an external body. No product
> fulfils an IT-Grundschutz module on its own; the mapping states for every requirement which
> tasks remain with you.

## Support and contact

Introduction, operation and questions on the security concept: [www.fromix.de](https://www.fromix.de).
Please report errors and wishes as an [issue](https://github.com/fromix-de/patchgate/issues), but vulnerabilities
confidentially through the contact on [www.fromix.de](https://www.fromix.de).

## Licence

[MIT](LICENSE). patchGate is based on OpenBSD and is not affiliated with the OpenBSD project.
