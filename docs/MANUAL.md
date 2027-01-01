# patchGate: manual for operation and technology

**English** | [Deutsch](HANDBUCH.md) · [Back to the overview](../README.en.md)

patchGate opens individual destinations, above all update sources, to systems without internet access. It manages the
approvals per host or group, generates the configuration of the proxy server **Squid** on OpenBSD from them and evaluates
its log. All traffic passes through Squid only; without an approval, Squid denies every connection (default deny).

**New here?** The [quick start](#quick-start) leads to the first update in seven steps. All other chapters are meant for
reference.

| Chapter | Content |
|---|---|
| **[Quick start](#quick-start)** | From the installation medium to the first approved update |
| **[User interface](#user-interface)** | Every page of the web interface |
| · Daily work | [Overview](#overview), [Anomalies](#anomalies), [Approving and ignoring](#approving-and-ignoring), [Hosts and groups](#hosts-and-groups), [Allow lists](#allow-lists) |
| · Evaluation | [Statistics](#statistics), [Audit log](#audit-log), [System documentation](#system-documentation-pdf) |
| · Setup | [Settings](#settings), [Activating changes](#reviewing-and-activating-changes), [Notification](#daily-notification), [Backup](#backup-and-restore), [High availability](#high-availability) |
| **[Ports, protocols and TLS inspection](#ports-protocols-and-tls-inspection)** | Allowed ports, optional decryption of TLS |
| **[Error pages](#error-pages-of-the-proxy)**, **[Parent proxy](#parent-proxy)** | Messages to the clients, forwarding |
| **[System requirements](#system-requirements)**, **[Installation](#installation-on-openbsd)** | Sizing, installation without gateOS, updates, firewall, certificate, SNMP, syslog |
| **[Troubleshooting](#troubleshooting)** | Frequent observations and their causes |
| **[Architecture](#architecture)**, **[Security](#security)** | Structure, privileges, remaining risks |
| **[Extensibility](#extensibility-modules)**, **[Build](#build)**, **[Test status](#test-status)** | Modules, building from source, what has been tested |

The pictures show invented sample data.

## Quick start

This section leads from the installation medium to the first approved update. It is limited to what is necessary and
refers to the details in each step.

### The principle

```mermaid
flowchart LR
    C["Host<br>requests a destination"] --> Q{"approved?"}
    Q -->|yes| Z["Squid connects<br>to the destination"]
    Q -->|no| L["blocked, appears<br>in the live log"]
    L --> A["Administrator<br>approves or ignores"]
```

Four terms are enough to begin with:

| Term | Meaning |
|---|---|
| **Host** | A system that uses the proxy. patchGate creates it by itself on the first request. |
| **Group** | Hosts with the same needs, for example "Linux servers". |
| **Allow list** | Destinations that belong together, for example "Debian Updates & Security". 26 lists are included. |
| **Exception** | A single rule for a host or a group, limited in time if you want. |

A host reaches exactly the destinations of the allow lists of its groups, of the lists assigned to it directly and of the
exceptions. Everything else stays blocked.

### 1. Install the appliance

Start the computer or virtual machine from the installation medium and follow the installer. It sets up gateOS and
patchGate together and asks for the roles of the network cards, addresses, administrator and permitted networks. **The
selected disk is erased completely.** Details are in the
[manual of gateOS](https://github.com/fromix-de/gateos/blob/main/docs/MANUAL.md#installation), the way without gateOS under
[Installation on OpenBSD](#installation-on-openbsd).

### 2. Sign in

After the start the console shows the address of the web interface and the fingerprint of its certificate. Compare it with
the one shown by the browser before signing in for the first time, then sign in with the administrator account from the
installation. The start page shows the commissioning checklist:

![Commissioning checklist with the proxy address and commands for Windows, apt and dnf](images/en/setup.webp)

### 3. Point the hosts to the proxy

The checklist names the proxy address and ready-made entries for Windows, Debian, Ubuntu, RHEL and Fedora. Change one
host and search for updates there. The first request is blocked, and the step counts as done: the path to the proxy
works.

### 4. Block the direct path

On the firewall in front of the hosts, block all other outgoing traffic so that they reach only the proxy port. Without
this rule patchGate can be bypassed. Then confirm it in the checklist; patchGate cannot check the rule itself.

### 5. Create a group and assign an allow list

Under **Groups**, create a group, add the hosts and assign the matching allow list. The change applies at once. The
sentence at the top of the page states how many destinations the group now reaches:

![Page of a group with members, allow lists, access check and exceptions](images/en/group.webp)

Search for updates on the host again. The requests appear in the **live log** as "allowed".

### 6. Approve missing destinations

Whatever is still blocked is listed on the **overview** under "Open blocks". "Approve" opens the request. As a rule, add
the destination to the allow list so that it applies to all hosts with this list:

![Request with the choice of the destination and the decision: allow list, rule or ignore](images/en/approve.webp)

Take destinations that are to stay blocked, such as telemetry, off the list with "Ignore".

### 7. Secure the operation

- **E-mail:** switch on the [daily summary](#daily-notification) under Settings › E-mail.
- **Certificate:** replace the self-signed [certificate of the web interface](#web-interface-and-certificate) with one
  from your own PKI.
- **Backup:** with gateOS switch on the [backup on another system](https://github.com/fromix-de/gateos/blob/main/docs/MANUAL.md#backing-up-to-another-system-every-night),
  otherwise copy the nightly [backups](#backup-and-restore) to another system regularly.
- **Accounts:** create an account for every person; the role "viewer" is sufficient for looking things up.
- **Documentation:** create the first [PDF](#system-documentation-pdf) under Settings › Documentation and file it.

### Everyday work

| How often | Task | Where |
|---|---|---|
| When needed | Approve or ignore open blocks, assign new hosts to a group | [Overview](#overview) |
| When needed | Investigate anomalies and respond to them | [Anomalies](#anomalies) |
| Weekly | Check for updates and install them | [Update](#update) |
| Regularly | Review exceptions and rules no longer needed | All rules |
| After major changes | Create the system documentation again | [System documentation](#system-documentation-pdf) |

**What next?** [User interface](#user-interface) describes every page, [TLS inspection](#tls-inspection-ssl-bump) the
optional decryption, [High availability](#high-availability) the operation with two nodes and
[Troubleshooting](#troubleshooting) the most frequent faults.

## User interface

The menu is on the left and divided into sections: overview and live log, *Access*
(hosts, groups, allow lists), *Evaluation*
(statistics, all rules, audit log) and *System* (settings and, if needed, commissioning;
administrators only). Numbers in the menu state open tasks.
Modules receive a section of their own. At the bottom of the menu, "Appearance" switches
between "as system", light and dark; the choice is stored in the cookie `sg_theme`.

The interface targets BITV 2.0 and WCAG 2.1 AA: text reaches a contrast ratio of at least
4.5:1, the focus ring and input borders at least 3:1 in both colour schemes. On narrow
screens, tables scroll horizontally within their container, not the whole page. Chart
colours reach at least 3:1 against the background. A skip link leads directly to the
content by keyboard. Below a width of 760 px the navigation is collapsed behind the "Menu"
button; without JavaScript it stays open. Small controls (remove buttons, checkboxes in
tables) have a target size of at least 24 × 24 px.

In the user interface, clients are called "hosts" and presets "allow lists". URLs,
database, export and configuration format use the terms `clients` and `presets`.

Approvals, hosts and groups apply as soon as they are saved. Values under *Settings*, in contrast,
are collected in a [draft](#reviewing-and-activating-changes).

**Search (Ctrl+K).** The search field at the top of every page finds pages and settings and, if you
want, looks for a term in the live log or in the rules. Terms need not match the name exactly:
"cert" leads to TLS inspection and to the web interface.

![Search with the hits for a term](images/en/search.webp)

**Roles.** An account has one or more fixed roles; their rights add up.

| Role | May |
|---|---|
| Administrator | everything |
| System management | change network, accounts, updates, the backup schedule and the other settings, but no rules and approvals, and neither create nor download backups. Can only give out the roles system management, audit and viewer |
| Rule management | change groups, rules, allow lists, ports and the TLS inspection, and everything “approval” may do |
| Approval | approve or ignore hosts and open requests |
| Audit | read everything including settings, audit log and system documentation, change nothing |
| Viewer | read overview, live log, hosts, groups and statistics |

In the shared draft everyone activates and discards only changes their roles allow. So that nobody can do everything alone, give
system management, rule management and audit to different persons and keep the administrator account for emergencies.

### Commissioning

As long as a required step is open, the start page shows administrators a checklist instead of the
overview. The steps are determined from the state of the system:

| Step | Done when |
|---|---|
| Check the access list of the proxy | gateOS reports permitted clients (omitted without gateOS) |
| Point the clients to the proxy | the first request has arrived; the page checks this every 10 seconds |
| Block direct internet access of the clients | an administrator has confirmed the implementation (`setup.confirm`, revoked with `setup.revoke`) |
| Create groups and assign allow lists | at least one group has an allow list |
| Daily notification (recommended) | the notification is switched on |
| Certificate of the web interface (recommended) | the certificate is valid and not self-signed |

The step for the clients names the proxy address (host from `proxy.listen`, otherwise the service
address of gateOS) with commands for Windows (WinHTTP), apt and dnf. "To the overview" shows the
overview once (`/?view=overview`); the checklist remains available at `/setup`, through the tile
"System and settings" and through the search. While a step is open, it is also listed in the menu
under "System" with the number of open steps (yellow for required, grey for recommended steps only;
delayed by at most 5 minutes). Viewers always see the overview. As long as no request has arrived,
the cards of the overview explain what will appear there.

### Overview

![Overview with header, requests of the day, open blocks, anomalies and tiles](images/en/overview.webp)

The start page shows only items that require attention:

- **Header:** the state in one sentence ("2 hosts flagged, 9 open tasks"), a coloured dot (red:
  anomalies, yellow: tasks, green: normal), time and search (Ctrl+K).
- **Requests today:** number, share of blocked requests and comparison with the average of the seven
  previous days at the same time; bars per hour (allowed above, blocked below the baseline), the
  dashed line is the average of the previous days. A click opens the flow of the last 24 hours
  (hosts, patchGate, destinations).
- **Open blocks** of the last 24 hours with "Approve", "Ignore" and "Done", next to it the card
  **Anomalies** (see below).
- **Tiles** "Active hosts" (with hosts without a group and group selection), "Expiring exceptions"
  (within 24 hours, with "Extend") and "System and settings" (TLS certificate, notification, draft,
  warnings of the settings); a click opens the list below.

Allow lists are assigned on the page of the group, the host or the allow list, not in the
overview.

### Anomalies

![Two unfolded indicators with the host concerned and the button "Respond"](images/en/anomalies.webp)

Six indicators compare every host with its own behaviour on the previous days, over 24 hours each.
The card of the overview lists every indicator with a finding, with an explanation and the hosts
concerned; its footer names the indicators without a finding and those switched off.

| Indicator | Reported when |
|---|---|
| Increase in blocked requests | a host is blocked considerably more often than on the average of the previous days |
| Many destinations | a host requests many different blocked destinations |
| IP address destinations | requests go to IP addresses instead of host names |
| Unusual hour | a host is active at an hour at which it is otherwise never active |
| Ports not allowed | CONNECT requests go to ports outside the port table |
| Inactive hosts | a host of a group has sent no requests for several days |

The thresholds are set under Settings › Indicators.

For every reported host, administrators have the menu *Respond*:

- *Acknowledge* with an optional note: the host is considered noted. The acknowledgement
  ends automatically as soon as the indicator no longer reports the host, at the latest
  when the anomaly leaves the 24-hour window; a new anomaly is open again.
- *Mute* for one of the durations from Settings › Approvals, for example during
  maintenance.
- *False positive: exclude host*, permanently or time-limited, with an optional note. The
  indicator no longer reports the host; the exclusions are listed under Settings ›
  Indicators and can be revoked there.
- *Investigate:* live log of the host, host page and, for indicators that count blocked
  requests, the open blocked requests of the host (`/log/open?client=<address>`), where
  every destination can be approved or ignored directly.

Acknowledged and muted hosts do not count as anomalous and are no longer listed among
the anomalies. They are shown collapsed under "Handled anomalies" with user, time and
note and can be revoked there. An indicator that reports only such hosts shows a status
indicator with a green outline and "handled". The host page lists the responses for its
host. Every response and every revocation is recorded in the audit log (`anomaly.ack`,
`anomaly.mute`, `anomaly.exclude`, `anomaly.reaction.delete`). patchGate checks every
15 minutes whether acknowledged hosts are still reported.

### Approving and ignoring

![Live log with allowed and blocked requests](images/en/log.webp)

The live log has three tabs: *All*, *Open* (blocked destinations of the last 24 hours that
are neither approved nor ignored, grouped by destination) and *Ignored*. The tabs show the
number of open and ignored entries.

Under *All*, the log is displayed as a continuous stream: one line per request, newest at
the top, with a separator per minute. A coloured edge on the left indicates the result
(orange blocked, blue allowed). The columns are time, host, method, destination, TLS and
result: the destination name is highlighted, the TLS column shows the TLS handling
(inspected or passed through) and protocol errors, the result column shows the result as
a word with the Squid code below. Blocked lines offer "Approve" and "Ignore", allowed lines
show the duration. Once a blocked destination has been decided on, the line shows "approved"
or "ignored" (a link to the *Ignored* tab) instead, according to the rules that apply to the
host when the page loads. Lines with the protocol error keep the buttons, because only a rule
without TLS inspection helps there. Filters are "All requests / Blocked only", host (selection list) and a
search; the toggle and the host selection take effect immediately. "Pause" stops the
display; new requests are counted and inserted with "Resume". Search results and older
entries are not updated continuously.

The tab *Open* groups the blocked destinations and shows which hosts and groups requested them:

![Tab "Open" with blocked destinations, hosts, groups and actions](images/en/log-open.webp)

"Approve" and "Ignore" open the same page. At the top is the request: the destination,
below it time, host with groups, method, Squid result and the number of blocked requests
of the last 24 hours. Below, the decision is made: first the *destination* (exact domain,
wildcard, URL, prefix), then one of the following options:

![Approval page with request and decision](images/en/approve.webp)

- **Add to allow list.** This is the standard case. The selection contains all lists with
  the number of groups and hosts concerned; lists that already apply to the requesting host
  are at the top, one of them is preselected. "Create new allow list …" opens a dialog for
  name and assignment to a group of the host; "Create and approve" creates the list and
  adds the destination.
- **Rule for the group** or **rule for this host only:** an exception directly on a group
  of the host or on the host itself, with its own validity per line. Exceptions are
  equivalent, but are marked "Exception" everywhere and counted in the overview.
- **Ignore** (under "Keep blocked"), with scope and note. The button then reads "Ignore"
  instead of "Approve".

"Ignore" keeps a destination blocked but removes it from "Open" and from the live display
of the overview. It applies to all hosts, a group of the host or the host only. Under
Live log › Ignored every entry is listed with the hits of the last 7 days and can be
revoked. A setting determines whether ignored destinations count towards the indicators.

"Done" (under *Open* and in the overview) removes a destination from "Open" only until it
is blocked next time: it stays blocked, and as soon as a host requests it again, it appears
again. This applies to all hosts. The entries stay visible in the live log under *All*.

New hosts are not assigned to a group automatically. They appear in the overview under
"without group" until they are assigned.

### Settings

![Overview of the settings with the state of every area](images/en/settings.webp)

The overview shows the current state of every area; a click opens the page. A coloured edge marks
areas that are in order or need attention.

Every value is checked when it is saved. An invalid value does not enter the draft; the page
keeps the input and names the field and the allowed range. `gatectl` checks network, time and
access settings without changing anything. If Squid cannot open a new proxy address (not an
address of the system, or the port is in use), patchGate restores the previous address and
reports it; the same applies to the address of the web interface.

*Settings* contains the values that can be changed during operation: footer, language,
time zone, page sizes, password length, automatic creation of hosts, DNS server for name
resolution, validity periods, retention, address and certificate of the web interface,
the indicator thresholds and the daily notification. The product name (page title and
placeholder `{product}` in e-mails) is set by `product.name` in `config.yaml`; it takes
effect after a restart.

The information symbol next to a name opens the explanation of a field or section: while
pointing at it, or until closed after a click.

The menu is arranged by task, one topic per page:

| Group | Pages |
|---|---|
| Network | Interfaces and roles¹, Routing¹, Parent proxy |
| Security | Ports & protocols, TLS inspection, Access lists¹, Web interface |
| Users | Web users (with the minimum password length), Directory service, System accounts (SSH)¹ |
| Notifications | E-mail, Indicators, Syslog¹ |
| Approvals and display | Approvals, Display, Proxy error pages |
| Operation | Status and services¹, Updates¹, Backup, NTP and time zone¹, Monitoring (SNMP)¹, Retention, High availability¹, Backup on another system¹, Maintenance¹, Documentation, Expert view |

¹ on gateOS only

Rarely needed values stand at the end of a page under *Advanced*. The folded line tells how many
of them differ from their standard. The part opens by itself when it holds a changed or invalid
value or a hit of the search. Switches, access lists, the state of certificates and warnings are
never placed there.

- *Approvals* contains the validity periods and the automatic creation of hosts, under *Advanced*
  the *DNS server for host names* (`dns.resolver`), which resolves the IP addresses of requesting hosts to names by
  PTR lookup (an address without port is given port 53, a change applies immediately to new
  lookups). *Web interface* contains address and port and the certificate, see
  [Web interface and certificate](#web-interface-and-certificate). *Indicators* shows a switch per
  indicator and the excluded hosts, under *Advanced* the thresholds. Each page is saved with the
  bar at its end.
- Settings are stored in `settings_file` (default
  `/etc/patchgate/settings/settings.yaml`, owner `_patchgate`). On the first start,
  patchGate creates the file with the values from `config.yaml`. Afterwards the values
  from the file apply; the same keys in `config.yaml` (marked `[settings]` in the example)
  no longer have any effect.
- The directory belongs to `_patchgate` because the file is replaced atomically through a
  temporary file. `config.yaml` remains owned by root and is never written.
- Manual changes to the file are not overwritten by the user interface. After a manual
  change, restart patchGate.
- The switch and certificate mode of TLS inspection and the proxy address are also stored
  in the settings file. All three are set under Settings › TLS inspection.
  The port table and the exceptions of TLS inspection are stored in the database.
- System values (paths, HTTPS certificate, sandbox, doas, `tls_inspection.dir`) are only
  displayed on the page *Expert view*. They can be changed only in `config.yaml`.

### Reviewing and activating changes

"Save" first puts a setting into the draft. It takes effect with "Review and activate" on the page
*Changes*. Values that belong together can thus be collected and put into force together:

![Page "Changes" with a draft, old and new value](images/en/changes.webp)

- **Comparison:** every entry shows the current and the new value, who saved it and when. Single
  entries or the whole draft can be discarded.
- **Order:** product settings first, then system settings, then all network changes together, and
  the access to the administration last. On an error the activation ends, the remaining changes stay
  in the draft.
- **Password:** if the draft contains system settings of gateOS, your own password is asked once.
- **On probation (gateOS):** changes that could cut off access to the administration apply for 120
  seconds first. Without a confirmation from a new connection, gateOS restores the previous state.
  The page shows the time left.
- **Taking back (gateOS):** the latest network change can be taken back once on this page, as long
  as the network files have not been changed since.
- **Draft out of date:** the settings file was changed after the draft had been saved, for example
  at the console. Discard the draft and enter the changes again.

Users, approvals, hosts and groups are not part of the draft and apply at once.

### Network, access and services (gateOS)

These pages change the operating system through `gatectl`. The same values can be set at the
console; the [manual of gateOS](https://github.com/fromix-de/gateos/blob/main/docs/MANUAL.md) describes the technology behind it.

**Interfaces and roles.** Assigns administration (MGMT), clients (INT) and internet (EXT) to the
network cards, with address and DNS servers per role. In a pair, the shared address is shown below
the node's own.

![Interfaces with addresses and routing domains, below them the assignment of the roles](images/en/network.webp)

**Access lists (ACL).** Sets which networks reach SSH and the web interface and which clients reach
the proxy. The lower part shows where the services of the system itself may connect to.

![Access lists for administration and proxy, and the outgoing traffic of the services](images/en/access.webp)

**Status and services.** Shows uptime, load, services, storage and interfaces. Services can be
restarted one by one, the system can be restarted or shut down.

![State of the system, services, usage and network interfaces](images/en/status.webp)

### Users

Accounts for the web interface are created under *Users › Web users*, with one or more
[roles](#user-interface). Changes apply at once. With gateOS a personal system account for SSH can be created along
with it; its keys and passwords are under *System accounts (SSH)*.

![Web users with their role and the form for a new account](images/en/users.webp)

**Signing in.** The sign-in page opens a session. It ends with *Sign out*, after 15 minutes without activity and at the
latest after 8 hours (configurable under *Settings › Web interface*), also on a restart of the service and a change of
password or role. An open page that refreshes itself does not keep the session open. After five failed attempts for an
account from the same address the wait grows up to 5 minutes; an account is never locked for good. With IPv6 the /64
network counts as one address. Sign-ins, sign-outs and failed attempts are in the audit log. Scripts with basic auth are
not supported.

**Confirming the password.** Creating or deleting an account and changing its password or roles needs your own password.
An account created on the command line is recorded in the audit log as well.

**Second factor.** Off by default. Every user switches it on for their own account under *Account*: read the QR code with
an authenticator app (TOTP), enter a code and store the ten recovery codes safely. From then on signing in also needs a
code, and so does every change that asks for the password again. It can be switched off in the same place. The codes need
the correct time. They do not protect against a forged sign-in page that uses password and code at once. After the loss of
the device and the recovery codes another administrator resets the factor under *Users*, or root at the console, in a
cluster on the active node:

```sh
doas -u _patchgate patchgate -config /etc/patchgate/config.yaml -reset-second-factor NAME
```

**Directory service.** Under *Settings › Directory service* users sign in with their account from Active Directory or
another LDAP directory, only over LDAPS with a checked certificate authority. One group each gives a role;
members of several groups get all their roles, without a group there is no access. No service account is needed. With the directory service set up, the sign-in page
offers the choice between *Local account* and *Directory service*; without it there is none. Local users stay valid,
even if the directory fails. A directory user with the name of a local user is refused. A lock or a change of groups in the directory takes effect at the next sign-in, at the latest
after the longest duration of the session. Users from the directory get no system account. Test the sign-in with *Check*
after the activation; the packet filter of gateOS needs some seconds for it. In a cluster the first sign-in of a directory
user is possible on the active node only.

### Daily notification

![E-mail settings with recipients, time and selectable events](images/en/notifications.webp)

Under Settings › E-mail a daily summary by e-mail can be enabled.

- **Delivery:** patchGate hands the e-mail to the local mail server without
  authentication and without TLS (`mail.smtp` in `config.yaml`, default `127.0.0.1:25`).
  OpenBSD's smtpd forwards it (see installation). patchGate does not manage any
  credentials.
- **Recipients:** one or more addresses, separated by commas, without display names.
  Without a sender, `patchgate@<hostname>` is used.
- **Time:** in the time zone from Settings › Display. The summary covers the period since
  the previous summary up to this time. If the system was switched off at this time, the
  summary is sent at the next start. The check runs every `mail.check_interval` (default
  5 minutes); after a delivery error, the next run tries again.
- **Events** (selectable individually):
  - new hosts (created within the period)
  - the six anomaly indicators of the overview; they are reported only if the indicator is
    enabled under Indicators, and refer to the 24 hours before the configured time. Each
    host appears once per indicator and summary; acknowledged, muted and excluded hosts
    are not reported.
  - system events:
    - TLS certificate expiring
    - Squid rejected or did not load the configuration
    - Squid restart failed
    - TLS inspection enabled but not effective
    - certificate helper does not respond
    - syslog server not connected (gateOS, TCP and TLS only; select it once on existing
      installations)

  patchGate stores system events when they occur (table `system_events`). Repetitions
  within one hour are counted in one entry; the e-mail states the first and last
  occurrence and the count. The TLS events are determined by the hourly certificate status
  check (`tls_inspection.status_interval`). They are deleted with the retention period of
  the live log.
- **Report faults at once:** with this switch, faults of the group System are also sent by e-mail at once, and so is
  their end. A fault counts as begun after about three minutes and as over after five minutes without it. Faults that already exist
  when the switch is turned on are shown only in the overview. On gateOS this
  includes full file systems, stopped services and failed network cards (gateOS manual, section “Alarms”). If the whole
  system fails, only monitoring from outside reports it.
- **Without events** no e-mail is sent.
- **Text:** subject and text are prefilled and editable. Placeholders:

  | Placeholder | Content |
  |---|---|
  | `{hostname}` | Host name of this system |
  | `{product}` | Product name |
  | `{date}` | Date of the summary |
  | `{period}` | Period |
  | `{count}`, `{count_hosts}`, `{count_anomalies}`, `{count_system}` | Total count or count per event type |
  | `{new_hosts}`, `{anomalies}`, `{system_events}` | List per event type, "none" if empty |
  | `{events}` | All lists with subheadings; empty lists are omitted |

  Unknown placeholders are rejected when saving. As long as the default text is
  unchanged, it follows the default language of the user interface; a modified text stays
  as it is. Lists and dates always follow the default language. "Restore default text"
  resets subject and text.
- **Preview and test e-mail** (under *Advanced*) use the values of the form without saving them. The test
  e-mail contains sample data and the subject prefix "[Test]".
- **Logging:** delivery, test e-mail and the first error of a series of errors are
  recorded in the audit log (user `system` or the signed-in user). A delivery error appears
  as a task in the overview until a summary has been delivered.
- When the notification is enabled, the most recent configured time counts as done; the
  first e-mail follows at the next configured time.

### Backup and restore

![Backup with time, stored backups and content](images/en/backup.webp)

This backup covers patchGate. With gateOS, the encrypted
[full backup](https://github.com/fromix-de/gateos/blob/main/docs/MANUAL.md#backup-and-restore) covers the whole system including network and keys.

A backup is a `tar.gz` archive with the following content:

- `patchgate.db`, a consistent copy made with `VACUUM INTO`
- `config.yaml`
- `settings.yaml`
- `MANIFEST.txt` with time and paths

Settings › Backup offers such a backup for download at any time.

**Nightly backup:** patchGate also creates a backup every night in the directory
`database.backup_dir` (default `/var/db/patchgate-backups`, readable by `_patchgate`
only). The same page sets:

- whether the nightly backup is active (default: active),
- the time in the time zone of the interface (default 02:00),
- the number of backups kept, 1 to 90 (default 7). After each backup patchGate deletes the
  oldest ones beyond this number.

If the system was off at the set time, patchGate creates the backup at the next start. The
page lists the stored backups with a download. If a backup fails, the page shows the
error; it also appears in the audit log and as the event "Nightly backup failed" in the
daily notification. The next attempt follows the next night.

The nightly backups are stored on the same system. They protect against a disk failure
only if they are copied to another system regularly, for example with `scp` or `rsync`
from a cron job.

The private keys of the TLS certificates are not included because `_patchgate` cannot read
them. In the modes "Manually placed certificate" and "Intermediate certificate from own
PKI", back up the key separately. A CA generated by patchGate is not backed up: after the
loss of the system, generate a new CA and distribute its certificate to the clients again.

Restore on the system:

```sh
rcctl stop patchgate
tar -xzf patchgate-backup-*.tar.gz -C /tmp/restore
install -o _patchgate -g _patchgate -m 0640 /tmp/restore/patchgate.db /var/db/patchgate/patchgate.db
rm -f /var/db/patchgate/patchgate.db-wal /var/db/patchgate/patchgate.db-shm
install -o root -g _patchgate -m 0640 /tmp/restore/config.yaml /etc/patchgate/config.yaml
install -o _patchgate -g _patchgate -m 0640 /tmp/restore/settings.yaml /etc/patchgate/settings/settings.yaml
rcctl start patchgate
```

A nightly backup is restored the same way; the file extracted is then the one in
`/var/db/patchgate-backups`.

On start, patchGate rewrites the Squid configuration from the database.

### Hosts and groups

![Table of the hosts with groups, approved destinations, TLS inspection and blocks](images/en/hosts.webp)

Hosts and groups are separate menu items with tables of the same structure:

- **Hosts** is a table of all hosts: name with IP address and PTR name, groups (or
  "without group"), number of approved destinations with the number of exceptions, TLS
  inspection with its origin (on the host or through a group), time of the last request
  and the blocked requests of the last 24 hours. Filters: search by name, IP address or PTR
  name, group (including "without group"), TLS inspection and "with exceptions only". The
  page size is set by `ui.page_size`. Administrators can select several hosts and add them
  to a group or remove them from a group together. Hosts that have not sent a request for
  longer than set for the anomaly "Inactive hosts" are marked.
- **Groups** is a table analogous to the host table: group with description, members
  (number and the first names), allow lists, exceptions and TLS inspection. Filters: search
  by group, description or member, allow list (including "without allow list"), TLS
  inspection and "with exceptions only"; the page size is also set by `ui.page_size`. In
  the allow list column, "+ List" opens a selection of the lists not yet assigned;
  "Assign" assigns the list to the group, the "×" on a list removes the assignment.
  Administrators can select several groups and assign a list to them or remove it
  together. If there are hosts without a group and no filter is set, a highlighted row
  "without group" with the button "Assign" at the end leads to the filtered host table.

![Table of the groups with members, allow lists and exceptions](images/en/groups.webp)

A click opens the detail page of the host or group.

![Host page with profile, origin of the approvals and result of the access check](images/en/host.webp)

**Host page.** On the left, a profile panel contains all details of the host: name
(rename), IP address, PTR name (or "no DNS name"), time of the last request, "Resolve
name again", link to the log, the last 24 hours (requests, of which blocked as a small
bar, different destinations), groups, directly assigned allow lists, TLS inspection and
delete. Groups and lists appear as outlined labels; lists violet, groups grey, own rules
blue. On the right follow:

- a sentence stating how many destinations the host may reach, with a bar showing their
  origin (own rules, exceptions of the groups, allow lists) and the TLS state,
- the **access check**: after entering a URL (`http://`, `https://`, `ftp://`) or
  `host[:port]`, patchGate shows whether the host or group may reach the destination,
  which rule allows it or why it is blocked, and whether the connection is intercepted. A
  blocked destination can be approved directly, for the host or one of its groups. The
  check evaluates the stored configuration, not an actual request through Squid. A host
  name without scheme and port denotes HTTPS on port 443. Rules for names apply only to
  requests with that name: Squid does not look up the name of a destination given as an IP
  address.
- **Exceptions**: the rules on the host and its groups with origin and validity. Own rules
  can be revoked here; "Approve destination" shows the form.
- **From allow lists**: one row per list with the group through which it applies and the
  number of its destinations. Expanding a row shows the destinations with type and note.

"Resolve name again" (administrators only) immediately queries the configured DNS server
(`dns.resolver`, Settings › Approvals › Advanced) for the PTR name of the IP address again and
stores the answer like the background resolution, with the same validity. The message
states whether a name was found, whether none exists or whether the lookup failed
(details in the system log). Without an alias, the page then shows the new name as its
heading.

**Group page.** Same structure: on the left name and description (edit), link to the rules
of the group, members (with their own TLS setting, if set), assigned allow lists, TLS
inspection as toggle "inspect / pass through" and delete. On the right the sentence stating
how many destinations the hosts of the group may reach, with the origin bar, followed by
the access check, the exceptions of the group and its allow lists, collapsed.

![Group page with members and allow lists](images/en/group.webp)

**Revocation and connections in progress.** A revoked approval applies to every new request at
once. A download in progress and an existing HTTPS tunnel without TLS inspection continue until
they end; with TLS inspection every further request in the connection is checked. If connections
in progress must end immediately, restart Squid: with gateOS on the page Settings › Status and
services, otherwise with `rcctl restart squid`. Within a few seconds this disconnects all hosts,
not only the one concerned.

### Approving networks

Under *Hosts › Networks*, an administrator approves a whole network (IPv4 /16 to /31, IPv6 /48 to /127), for a limited time if required.
The network becomes a member of one or more groups; the allow lists and rules of the group then
apply to every address in it. A network has no rules of its own.

- **Approvals add up:** if an address belongs to several networks and groups, everything applies that one of them allows.
- **Exceptions:** single addresses can be excluded from a network. Another network that contains the address still
  applies to it.
- **Traceability:** the page of the network shows who approved it and which addresses were active in the last 24 hours.
  Approval, changes and end are in the audit log.
- **Packet filter:** the approval does not open it. If gateOS does not allow the whole network, the page says so.

### Allow lists

![Table of the allow lists with usage and TLS mode](images/en/presets.webp)

**Overview** (`/presets`). A table with name and description, number of entries, "Used by"
(groups with the number of their hosts, individual hosts), TLS mode as a word and date of
change. Above it are the toggle "All / Assigned / Not assigned" with counts and a search in
name, description and in destinations and notes of the entries
(`?show=assigned|unassigned&q=…`). "Export", "Import" and "New allow list" open as menus
at the top right.

**List page** (`/presets/<id>`). Structured like the host and group pages: on the left
name and description (edit), "Used by" with removal per group or host and a selection
"Assign group or host", TLS mode as toggle and delete. On the right the sentence stating
how many destinations the list approves and for how many hosts it applies (directly or
through a group, each host counted once), with the TLS behaviour. Below are the entries with
destination, note and type; "Add entry" shows the form. Assigning and removing are the same
actions as on the group and host pages and are recorded in the audit log as
`assignment.set`.

![Page of an allow list with entries, usage and TLS mode](images/en/preset.webp)

### Statistics

![Statistics with key figures, timeline and composition](images/en/stats.webp)

*Evaluation › Statistics* (`/stats`) shows statistics for a selectable period: the quick
selection from `stats.ranges`, a free range in whole days or a section zoomed in the
timeline. Displayed are:

- key figures as a band above the timeline: requests, blocked with share, active hosts,
  different destinations, active rules and rules about to expire
- the timeline as one chart: allowed requests above, blocked requests mirrored below the
  time axis, each with its own scale so that the usually few blocked requests remain
  visible. Hourly up to 72 hours, daily beyond. Hovering over a bar shows period and
  values.
- the composition as four split bars of equal length with percentage and value:
  allowed/blocked, TLS inspected/passed through, HTTP methods and Squid result codes (the
  four most frequent each, the rest as "Other")
- rankings as tables with bars: hosts and destinations by requests (bar split into allowed
  and blocked, columns requests, blocked, share) and by blocked requests; every entry links
  to the filtered live log

**Zooming the timeline:**

- The mouse wheel over the chart zooms around the mouse position, dragging moves the
  period, a double click shows the day by hour. The smallest window is 12 hours, the
  largest the retention period.
- Keyboard: focus the chart, the arrow keys move, `+` and `-` zoom. The buttons `+` and
  `−` next to the chart zoom as well.
- Below the chart, an overview shows the entire data set as daily values; the displayed
  section is marked, a click jumps to the position.
- After a short pause, key figures, composition and rankings follow the section. The
  address contains the section to the hour (`?from=2026-12-03T08:00&to=…`) and can be
  saved as a bookmark.
- The page loads the time series once through `GET /stats/series` (hourly values of the
  entire retention period, with the UTC offsets of the configured time zone). Without
  JavaScript, the page shows the timeline without zoom.

The chart colours have been checked for colour vision deficiencies and have a light and a
dark variant.

The statistics are based on hourly aggregates (`stats_traffic`, `stats_results`), which
are written during log processing in the same transaction as the log entries. They are
deleted independently of the live log after `stats.retention_days` (default 365 days).
The page is not updated continuously.

For TLS connections, Squid additionally writes a line `NONE_NONE/200 CONNECT` with the
bump mode when a TLS step ends. It appears in the live log but is not counted: the result
of the connection has its own lines (`TCP_TUNNEL` when passing through, the decrypted
requests when intercepting).

With TLS inspection, a blocked HTTPS request produces two lines: `TCP_DENIED/200 CONNECT` and
`NONE_NONE/403` for the error page delivered. Both appear in the live log, only the first is
counted.

The result codes of Squid are explained briefly: in the live log and on the approval page
when pointing at or clicking the code with the dotted underline, in the statistics behind
the information symbol. Codes without the underline have no explanation; see
<https://wiki.squid-cache.org/SquidFaq/SquidLogs>.

### System documentation (PDF)

patchGate documents itself: instead of maintaining an operating manual by hand, you create it from the
actual state. The document is written in German.

![Page "Documentation" with the details of the operator and documents created so far](images/en/documentation.webp)

*Settings › Documentation* (group Operation) creates a single PDF that describes the whole system at the time of
creation. The function is available to all roles except approval and viewer. The document contains
security-relevant details of the configuration. Protect it accordingly.

| Cover | Mapping to IT-Grundschutz |
|---|---|
| ![Cover of the PDF with system, document ID and details of the operator](images/en/pdf-cover.webp) | ![Page of the PDF with requirements, contribution of the system and tasks of the operator](images/en/pdf-grundschutz.webp) |

- **Cover:** system, software version, time, user, document ID, details provided by the operator
  and completeness. Details that could not be collected are named individually.
- **Chapters:** system overview, network, access protection, users and permissions, services and
  cryptography, product function, logging, backup and recovery, patch and change management with
  an excerpt of the audit log, hardening.
- **Product function:** proxy, parent proxy, TLS inspection and the approvals in force: allow
  lists in use, reachable destinations per host with their source, port table and exceptions.
  Expired rules, ignored destinations and log data are not included.
- **Assignment to IT-Grundschutz:** contribution of the system and remaining tasks of the
  operator per requirement (IT-Grundschutz-Kompendium, Edition 2023). The details are without
  guarantee and must be checked against the individual requirements of the institution.
- **Appendix:** configuration files verbatim with owner, permissions and SHA-256 checksum.
  Passwords and other secrets are replaced by `********`; these files have no checksum.

Organisational details (operator, responsible unit, location, classification marking,
protection need) are maintained on the same page *Documentation*. The classification
marking appears in the footer of every page.

Without gateOS, details of the operating system are omitted; the cover says so.

patchGate does not store the documents. Every creation is recorded in the audit log as
`documentation.create` with the document ID and the SHA-256 checksum and listed on the page; a
filed document can thus be checked for changes (`sha256 system-documentation-*.pdf`).

### High availability

![Page "High availability" with role, partner, shared addresses and commands](images/en/pair.webp)

Two nodes can form a pair (gateOS, set up with `gatectl`, see
[Cluster of two nodes](https://github.com/fromix-de/gateos/blob/main/docs/MANUAL.md#cluster-of-two-nodes)). Both keep the same rules, users and settings; the master serves the shared
addresses, the backup takes them over when it fails.

- **Backup:** rules, hosts, groups, users and common settings cannot be changed there,
  the server refuses such forms. A notice on every page leads to the master. Settings
  that concern this node only stay available, such as the web interface, its own network
  addresses, backup, updates and restart.
- **Notices:** a partner that cannot be reached, a state that may be outdated, a conflict,
  two masters and settings not transferred are shown on every page, as a task on the
  overview and in the audit log. After a takeover it can take up to a minute until the web
  interface shows the new role.
- **E-mail:** event "High availability" under Settings › E-mail. A takeover and severe problems are
  reported at once, once for each state and with an all-clear. The daily summary of the
  backup contains only its own system events.
- **Page "High availability"** (Settings › Operation): role, partner, preferred master, shared addresses, last contact and
  comparison, and the commands. The pair is changed only with `gatectl`.

### Audit log

![Audit log with time, user, address, action and details](images/en/audit.webp)

The audit log contains all changes made in the web interface and the actions of the system. It
can be filtered by period and user, and the selection can be exported as PDF (at most 10,000
entries). The export itself is recorded as `audit.export` with the filter and the SHA-256
checksum of the file.

Entries are kept for 730 days by default (*Settings › Retention*, at least 90, 0 = unlimited).
The cleanup runs daily and is recorded as `audit.prune`, a change of the retention as
`audit.retention`. The newest entry of a change of the approvals is always kept, because the
PDF report states its date.

### Bundled allow lists

patchGate includes allow lists for the updates of common operating systems and for network
and firewall appliances. The host names are taken from the documentation of the vendors
and projects:

| Allow list | Destinations |
|---|---|
| Debian Updates & Security | `.debian.org`, `.debian.net` |
| Ubuntu Updates & Security | `.archive.ubuntu.com`, `security.ubuntu.com`, `ports.ubuntu.com` |
| Ubuntu Pro (ESM & Livepatch) | `contracts.canonical.com`, `esm.ubuntu.com`, `livepatch.canonical.com`, `livepatch-files.canonical.com`, `api.snapcraft.io`, `.snapcraftcontent.com` |
| Red Hat Enterprise Linux | `cdn.redhat.com`, `subscription.rhsm.redhat.com`, `subscription.rhn.redhat.com` |
| Rocky Linux | `mirrors.rockylinux.org`, `dl.rockylinux.org`, `download.rockylinux.org` |
| AlmaLinux | `mirrors.almalinux.org`, `repo.almalinux.org` |
| CentOS Stream | `mirrors.centos.org`, `mirror.stream.centos.org` |
| Fedora | `mirrors.fedoraproject.org`, `dl.fedoraproject.org` |
| Oracle Linux | `yum.oracle.com` |
| SUSE Linux Enterprise | `scc.suse.com`, `updates.suse.com`, `installer-updates.suse.com` |
| openSUSE Leap & Tumbleweed | `cdn.opensuse.org`, `download.opensuse.org` |
| Alpine Linux | `dl-cdn.alpinelinux.org` |
| Arch Linux | `geo.mirror.pkgbuild.com` |
| FreeBSD Update & Packages | `.freebsd.org` |
| NetBSD | `cdn.netbsd.org`, `ftp.netbsd.org` |
| OpenBSD Base, Syspatch & Packages | `.openbsd.org` |
| Oracle Solaris 11 | `pkg.oracle.com` (TLS "never inspect": the support repository requires a client certificate) |
| Windows Update & Delivery Optimization | Windows clients and Windows Server without WSUS |
| Windows Server Update Services (WSUS) | Upstream synchronisation of the first WSUS server |

Network and firewall appliances (all with TLS "never inspect"):

| Allow list | Content | Source |
|---|---|---|
| Cisco Smart Licensing | `smartreceiver.cisco.com`, `tools.cisco.com` | Cisco, FMC/FTD Smart License Registration |
| HPE Aruba Networking Central & Activate | `.central.arubanetworks.com` (all regions), Activate, firmware registry, AOS-CX firmware, gateway IDS/IPS rules, Webroot BrightCloud | Classic Central, "Opening Firewall Ports for Device Communication" |
| Juniper Mist Cloud | `.mist.com`, `.mistsys.net` (all regions), `redirect.juniper.net`, `cdn.juniper.net`, `signatures.juniper.net`, SSR hosts | "Firewall Ports and IP Addresses" (Mist Management) |
| LANCOM Management Cloud & Firmware | `pairing.`, `control.`, `devicetunnel.cloud.lancom.de`, `update.` and `downloads.lancom-systems.de` | LANCOM Knowledge Base, LMC URLs and ports |
| Fortinet FortiGuard & FortiGate Cloud | FortiGuard updates and HTTPS rating, FortiCare registration, FortiGate Cloud, GeoIP (anycast and non-anycast) | FortiOS 7.6 ports, "Anycast and unicast services" |
| Palo Alto Networks Content Updates & Cloud Services | Update servers, PAN-DB, DNS Security, Inline ML, Cloud Services, WildFire (all regions) | PAN-OS 11.1, "Content Delivery Network Infrastructure" |
| Sophos Firewall Updates & Sophos Central | `.sophosupd.com`, `.sophos.com`, `4.sophosxl.net`, Central reporting and backup (region eu-central-1) | SFOS 21.0, "Default services" |

Notes:

- **Mirror lists:** Rocky Linux, AlmaLinux, CentOS Stream, Fedora and openSUSE often
  select third-party mirrors through a mirror list or redirector; these are not contained
  in any list and are blocked. Remedy: in the repository configuration, set `baseurl` to
  the vendor's server (`dl.rockylinux.org`, `repo.almalinux.org`,
  `mirror.stream.centos.org`, `dl.fedoraproject.org`, `cdn.opensuse.org`). The note on the
  entry names the host.
- **Arch Linux** uses `geo.mirror.pkgbuild.com` only if it is listed in
  `/etc/pacman.d/mirrorlist`.
- **FreeBSD** locates its mirrors (`update1.FreeBSD.org` etc.) by DNS; the client
  requires name resolution for this.
- **Windows Update** downloads with HTTP range requests; Squid should pass them through.
- **Appliances** reach their vendors through the proxy only if the device supports an
  explicit HTTP proxy and the proxy is configured for the respective service. The lists
  contain only HTTPS and HTTP destinations. Services over UDP or other TCP ports (for
  example Mist `oc-term` TCP 2200, FortiGuard rating over UDP, Aruba cloud guest TCP 2083)
  do not use the proxy and require a firewall rule.
- **TLS "never inspect":** the devices verify the vendors' certificates and do not know
  the proxy's CA; Cisco and Juniper Mist explicitly advise against TLS decryption in
  transit.
- **Regions:** Aruba and Mist are approved for all regions by wildcard. For Sophos,
  Central Firewall Reporting and Backup are included only for the region eu-central-1;
  other regions follow the same pattern and can be added to the list.
- **Not included:** Cisco Meraki connects primarily over UDP 7351 and does not support an
  HTTP proxy. For Securepoint UTM, the licensing of Palo Alto Networks and the security
  services of LANCOM LCOS FX, no public host list is available.
- Each list is created once: on the first start or on the first start of a version that
  adds it. Deleted lists are not recreated, modified lists remain unchanged, and an own
  list with the same name is not overwritten.

## Ports, protocols and TLS inspection

### Port table

![Port table with allowed ports and the meaning of the protocols](images/en/ports.webp)

The page Settings › Ports & protocols determines which destination ports are allowed and which
protocol is expected there. patchGate blocks all other requests and records them in the
live log. "Edit" changes the protocol and note of a port in its row, "Add port" adds a new
one. Changes go to the draft and take effect after "Review and activate".

| Protocol | Meaning |
|---|---|
| `http` | Unencrypted HTTP through the proxy; Squid sees the complete URL |
| `https` | CONNECT tunnel with TLS; passed through or, if enabled, intercepted |
| `ftp` | `ftp://` URLs that clients request from the proxy; Squid retrieves the file by FTP |
| `tunnel` | CONNECT tunnel that is passed through uninspected (for example FTPS on port 990, SSH); any protocol is possible, only destination and port can be checked |

On the first start, the initial values come from `ports.seed` in `config.yaml` (80 http,
443 https, 21 ftp). Afterwards the table is maintained only in the user interface.

Individual rules for domains and wildcards can additionally define their own port with a
protocol, for example `ftps.example.org` port 990 `tunnel`. Such a rule applies only to
this port and independently of the port table.

**Packet filter:** With gateOS, Squid may use only the outgoing ports that result from the
port table, single rules and the parent proxy. patchGate adjusts the packet filter with every
change. If the parent proxy is the only way out, only its port is open, and only to its address
if it is configured by IP address. With a DNS name or additional direct destinations all
addresses stay allowed. The same applies to time servers and the log target: an IP address
limits the packet filter, a DNS name does not. "Access lists (ACL)" in the settings shows the
allowed destinations. While FTP is allowed, the ports from 1024 are open as well for its data
connections. If the adjustment fails, the "Ports & protocols" page shows a notice. Without
gateOS, adjust `pf.conf` by hand if it restricts outgoing traffic.

**Tunnels and SSH:** Squid passes `tunnel` connections through before it reads any data
from the client. Protocols without TLS, such as SSH, therefore pass as well. Squid checks
only source, destination and port. A tunnel port in the port table applies to all hosts and
all allowed domains and wildcards; the "Ports & protocols" page points this out. Allow SSH
as a single rule instead: host or group, exact destination (host name or IP address), port
22, protocol `tunnel`. Adding a wildcard with `tunnel` shows a notice.

Approving a CONNECT to a port outside the port table from the live log preselects a rule for
the group or host with this port, protocol `tunnel` (selectable: `https`). Allow lists apply
only to the ports of the port table.

Over SSH a client can forward further connections (`ssh -D`, `-L`, `-R`); on the destination
server this should be disabled for the account in use (`AllowTcpForwarding no`).

### TLS inspection (SSL bump)

![Page "TLS inspection" with setup steps, proxy address, CA and exceptions](images/en/tls.webp)

The default is passing through: Squid then sees only `host:443`. Interception can be
enabled for groups. Each host has three settings: "as group" (default: intercept if one of
its groups intercepts), "always inspect" and "never inspect" (do not intercept, even if a
group does). Squid then sees complete `https://` URLs, and HTTP must be used within the
connection. Otherwise Squid blocks the request and logs it with `ERR_PROTOCOL_UNKNOWN`; the
live log then shows "no HTTP".

Interception can also be enabled per destination instead of for the whole host:

- **Rule:** when approving a domain or wildcard, select "Always inspect this destination".
  This applies only to the host or group of the rule and only without its own port or with
  protocol `https`. The rule tables mark such destinations with "TLS always".
- **Allow list:** TLS inspection "as host", "always inspect" or "never inspect". "Always
  inspect" intercepts the domains and wildcards of the list for all hosts and groups to
  which the list is assigned.

Individual URLs cannot be treated separately: Squid decides during the TLS handshake on the
basis of the host name (SNI), before any URL is visible. To inspect a single path, approve
an HTTPS URL or prefix rule; this host is then intercepted for the host or group.

URL and prefix rules do not apply to addresses with the path segments `.` and `..`, also not in
encoded form (`%2e`) or in the query: the destination server could resolve them to another path.
Squid refuses requests with invalid host names.

Squid decides per connection in the following order:

1. Rules with their own port and protocol `tunnel`, and tunnel ports: always pass through,
   without reading any data from the client.
2. Destinations with HTTPS URL or prefix rules: always intercept. This is the only way to
   check the URL. The CONNECT to these hosts is allowed only for this reason and is
   accepted only on the ssl-bump port (`tls_inspection.port_name`). If TLS inspection is
   not effective, patchGate does not generate this port, and the hosts are blocked instead
   of open.
3. The global exceptions "Never intercept" and allow lists with "never inspect": pass
   through.
4. Destinations with "always inspect" (rule or allow list): intercept, except for hosts
   with "never inspect". "Never" therefore takes precedence over "always"; the access check
   on the host page states the reason.
5. Hosts with "always inspect" and members of intercepting groups with "as group":
   intercept on `https` ports. Hosts with "never inspect" are not in this list; step 2
   applies to them nevertheless.
6. Everything else: pass through.

**Effectiveness:** TLS inspection is effective only if all three conditions are met:

1. The switch under Settings › TLS inspection is enabled.
2. The certificate of the selected mode is usable (all checks passed, within its validity
   period).
3. The proxy address contains an IP address (for example `192.0.2.10:3128`, with IPv6
   `192.0.2.10:3128 [2001:db8::10]:3128`). With a port
   only, Squid on OpenBSD listens separately on `[::]` and `0.0.0.0` and demands a client
   certificate on the copied IPv4 port (a Squid 7 bug; clients report
   `certificate required`, access.log `ERR_SECURE_ACCEPT_FAIL`).

If a condition is not met, patchGate writes a plain `http_port` and no `ssl_bump` rules;
all TLS connections are passed through. Settings › TLS inspection shows the state and the
steps (certificate, distribution, proxy address, enabling); open steps are marked. The
steps are collapsed while TLS inspection is in effect and nothing needs attention, such as
a CA about to expire. Below follow the proxy address, the switch and the certificates of
the modes; "Set up" or "Manage" opens the row of a mode, "Use this CA" in it
changes the mode. The exceptions follow at the end under "Never decrypt". Without a
usable certificate, the switch and the exceptions are locked; hosts, groups and allow lists
refer to the page with a notice. The switch can be enabled only with a usable certificate
of the selected mode and a proxy address with an IP address. If it is already enabled, the
mode can still be changed; TLS inspection is then suspended until the certificate of the
new mode is usable. patchGate checks the certificate every hour
(`tls_inspection.status_interval`); when it expires, TLS inspection ends automatically.

**Proxy port:** patchGate generates `http_port` itself in its include file, with effective
TLS inspection including `ssl-bump`, `tls-cert`/`tls-key` of the selected mode as well as
`sslcrtd_program`, `sslcrtd_children` and `tls_outgoing_options cafile=…`. Therefore
`squid.conf` must not contain its own `http_port`, `https_port`, `sslcrtd_*` or
`tls_outgoing_options` lines; `install.sh` comments them out, and Settings › TLS inspection
warns about remaining port lines. When address, switch or mode change, patchGate restarts
Squid with `rcctl` instead of `squid -k reconfigure`; with effective TLS inspection, the
restart recreates the certificate database (`cert_db`). Existing connections are briefly
interrupted.

How long Squid waits for open connections when shutting down is set by
`shutdown_lifetime`. patchGate writes `squid.shutdown_lifetime` from `config.yaml` for
this (default 3 seconds; Squid's own default is 30 seconds). The value applies to every
shutdown of Squid, including `rcctl restart squid` and the shutdown of the system. A mode
change therefore takes a few seconds. `squid.conf` must not set `shutdown_lifetime`
itself, otherwise its value applies.

**Setup:**

1. Check whether the Squid package supports SSL bump:
   `squid -v | tr ' ' '\n' | grep -E 'openssl|ssl-crtd'`.
2. Under Settings › TLS inspection, select the mode and provide its certificate (see
   below). The other modes can be prepared in advance; their sections are collapsed.
3. Distribute the CA certificate to the clients (download on the same tab).
4. On the same tab, enter the proxy address with an IP address and enable TLS inspection.
5. Enable interception per group or host and maintain exceptions on the same tab
   under "Never decrypt", for example for banking or applications with certificate pinning.

**CA for TLS inspection (Settings › TLS inspection):** for interception, Squid requires a
certificate authority (CA) with a private key. With it, Squid issues a server certificate
for the requested destination at runtime for every intercepted connection
(`security_file_certgen`, cache `cert_db`); the clients trust these certificates because
they trust the CA. An ordinary server certificate is not sufficient for this. This CA is
independent of the server certificate of the web interface (see
[Web interface and certificate](#web-interface-and-certificate)). Each mode has its own CA:

> [!IMPORTANT]
> **An intermediate CA certificate is sufficient and recommended.** The root CA of the
> organisation's PKI and its key remain in the PKI. The intermediate CA is issued for the
> proxy only, restricted with `pathlen:0` and, where possible, name constraints, and can be
> revoked if necessary without affecting the rest of the PKI. The root CA generated by
> patchGate is intended for environments without a PKI of their own.

| Mode | Files | Origin |
|---|---|---|
| Manually placed CA | `tls_inspection.cert_file`, `key_file` | Placed in the file system manually |
| Intermediate CA from own PKI | `<dir>/csr/ca.pem`, `ca.key` | Key and CSR on the system, signed by the own PKI as intermediate CA |
| patchGate root CA | `<dir>/local_ca/ca.pem`, `ca.key` | Root CA generated in the web interface |

`<dir>` is `tls_inspection.dir` (default `/etc/squid/ssl`). The helper creates the
directories as `root:_squid` with mode 0750; keys belong to `_squid` with mode 0400.

For each mode, the page checks

- whether the certificate is a CA (`CA:TRUE`, `keyCertSign`),
- whether `pathLen` is 0,
- whether the key matches and has no passphrase,
- whether the certificate is valid,
- whether the key is readable only by `_squid`.

The check is performed by a helper that `_patchgate` starts as root through doas
(`patchgate -config … tls status|csr|install|discard|ca|restart`). The web process has no
access to keys.

- **Manually placed certificate:** place certificate and key manually under `cert_file`
  (and `key_file`, if separate), owner `_squid`, mode 0400, and select "Check again". An
  intermediate CA dedicated to the proxy is recommended (`pathlen:0`, name constraints
  where possible).
- **Intermediate certificate from own PKI:**
  1. Generate key (ECDSA P-256 or RSA 3072) and CSR on the system. They are stored as
     `pending.key`/`pending.csr` in `<dir>/csr`.
  2. Download the CSR and have it signed by the own CA.
  3. Upload the signed certificate. The helper checks
     - that it matches the pending key,
     - that it is a CA,
     - that it is valid,
     - that the upload contains no key.

     It then backs up the previous pair as `.bak`, installs the new one and runs
     `squid -k parse`. If Squid rejects the configuration, it restores the previous pair.
- **patchGate CA:** enter common name, organisation, key type (ECDSA P-256 or RSA 3072)
  and validity (1, 3, 5 or 10 years, default 1 year). The helper generates a self-signed
  root CA (`CA:TRUE`, `pathlen:0`, `keyCertSign`, `cRLSign`) and installs it as above with
  backup and `squid -k parse`. A new CA replaces the previous one; clients trust it only
  after it has been distributed again.

If the replaced mode is currently effective, patchGate restarts Squid and clears `cert_db`
(the certificates generated with the previous CA).

**Distribution:** all signed-in users can download the public CA certificate, viewers
through the link on the page of a host while TLS inspection is in effect: `/tls/ca.crt` (DER, only the first certificate of the file) and
`/tls/ca.pem` (PEM, with all chain certificates). `?mode=manual|csr|local_ca` retrieves the
certificate of a specific mode. The private key is never delivered.

The overview warns if the switch is enabled and the certificate is missing, expires in
fewer than `anomalies.certificate.warn_days` days or the proxy address contains no IP
address.

**Limitations of interception:** applications with certificate pinning, client
certificates (mTLS) and clients with their own trust store without the proxy's root CA,
for example Java, Python `certifi` or Docker. Exceptions are provided for such
destinations.

## Error pages of the proxy

![Settings of the error pages with organisation and contact](images/en/error-page.webp)

When Squid does not carry out a request, it answers the client with an error page. patchGate
replaces all templates of Squid with its own. They name cause, destination, method, client,
proxy (with two nodes the one that answered), time and error code (`ERR_…`) and are readable in
the output of `curl` as well. Settings › Proxy error pages adds organisation, contact (one line
of up to 200 characters each), a note of up to 1000 characters, for example how to request an
approval, and the language, which does not depend on the client.

Everyone who reaches the proxy can see these details. The files `ERR_*` are next to the value
lists in `/etc/squid/whitelists` and are written again with every change. Squid also looks for
`error-details.txt` there and notes in `cache.log` when loading that it is missing; it then uses
the file it came with.

**Limit with HTTPS:** Without TLS inspection Squid already refuses the connection (`CONNECT`).
It sends the page, but most programs show only the status 403 (`curl -v` also shows the header
`X-Squid-Error` with the error code).

## Parent proxy

![Settings of the parent proxy](images/en/parent.webp)

Under Settings › Parent proxy, patchGate forwards all requests to another proxy, for example to the
central internet access of the authority. Squid receives `cache_peer <address> parent <port> …` and
`never_direct allow all` for this. Without an address, patchGate connects to the destinations directly.
Like all settings, the change goes through draft and activation.

| Field | Meaning |
|---|---|
| Address, port | Host name or IP address of the parent proxy; without a port 3128 |
| User name, password | Only for authentication with user and password (Basic); Kerberos is not supported. An empty password field keeps the stored one, without a user name there is no authentication |
| Without forwarding | Domains (with subdomains), IP addresses and networks that Squid reaches directly, for example an internal WSUS server |

If the parent proxy cannot be reached, the requests fail; patchGate does not fall back to direct
connections. If Squid reported requests it could not forward (`ERR_CANNOT_FORWARD`,
`ERR_CONNECT_FAIL`) in the last 15 minutes and no request has succeeded since, the tile "Parent proxy"
in the overview of the settings reports the fault.

Squid requires the password in plain text in its configuration. patchGate therefore writes the Squid
files with the mode 0640 (readable by root, patchGate and the group `_squid`). The password is also
stored in the settings file, in the draft until the activation and in the encrypted full backup. The
interface does not show it, the file view masks it.

During the installation, `install.sh` asks for the parent proxy (`PARENT_PROXY`, in the form
`[user:password@]address[:port]`) and writes it to `squid.parent` in `config.yaml` as the initial
value. The gateOS installer offers a field of its own for it, prefilled with the HTTP proxy of the
system; both values can be changed separately afterwards.

## System requirements

| | Minimum | Recommended |
|---|---|---|
| Operating system | OpenBSD 8.0, amd64 | OpenBSD 8.0, amd64 |
| Processor | 1 vCPU | 2 vCPU |
| Memory | 512 MB | 1 GB; 2 GB when building from source |
| Disk | 8 GB | 16 GB, with sufficient space in `/var` (see below) |
| Network | Internet access for the installation and the approved destinations | as minimum |

The minimum corresponds to the tested system (1 vCPU, 512 MB, no swap) and is sufficient
to run the release package. The 8 GB disk corresponds to the recommendation of the
OpenBSD FAQ for an installation.

The recommendation doubles processor and memory to provide headroom for load peaks:

- **Memory:** by default, Squid keeps up to 256 MB of cached objects in memory
  (`cache_mem`). With TLS inspection enabled, additional helper processes generate the
  certificates. When building from source, the compiler alone requires about 650 MB for
  the package `modernc.org/sqlite/lib` (see [Build](#build)).
- **Processor:** when intercepting, Squid sets up two TLS sessions per connection, one
  to the client and one to the destination. With a second core, the web interface and log
  processing remain usable under load.
- **Concurrent connections:** each forwarded connection takes two open files in Squid. The
  default of the OpenBSD package (4096) ends at about 2,000 connections; `install.sh` sets
  16384. In the lab (2 vCPU, 2 GB) Squid then held about 4,500 connections and used about
  245 MB. New connections above the limit wait; `cache.log` then shows
  `running out of filedescriptors`.
- **Disk:** the database grows with the number of requests. Measurements show about
  0.3 KB per request including statistics; Squid's access.log takes about 110 bytes per
  request. The live log is kept for 30 days by default (`logs.retention_days`), the hourly
  statistics for 365 days, the audit log for 730 days. In addition, every update creates a backup under
  `/var/backups/patchgate`, and the nightly backups are kept under
  `/var/db/patchgate-backups` (seven by default). Both contain the database.

| Requests per day | Database at 30 days retention | access.log per day |
|---|---|---|
| 10,000 | approx. 90 MB | approx. 1.1 MB |
| 100,000 | approx. 0.9 GB | approx. 11 MB |
| 1,000,000 | approx. 9 GB | approx. 110 MB |

Database and logs reside in `/var`; the partition must be sized accordingly. The figures
were measured on a demo installation and serve as a guideline.

## Installation on OpenBSD

The ready-made appliance does not need this section, see [Quick start](#1-install-the-appliance).
These instructions apply to a dedicated physical or virtual host. Building from source: [Build](#build). Online installation requires internet access.

OpenBSD 8.0 on amd64 is supported. On other versions the script stops with a notice;
`doas env FORCE=yes ksh install.sh` installs nevertheless.

**Without gateOS.** On an existing OpenBSD system patchGate manages only itself. The system pages
(network, services, maintenance, access lists, system accounts) belong to the module `system`, which
only the gateOS profile enables (`PATCHGATE_SYSTEM=yes`, requires `/usr/local/sbin/gatectl`). Without
the module these menu items and tiles are omitted, the user management offers no system accounts, and
commissioning does not check the access list of the proxy. No doas rule for system changes is created.
Network, time, logging, SSH access and packet filter remain the task of the system administration.
Squid permits only approved destinations in any case; which networks reach the proxy port at all is
set by `pf.conf`. If `pf.conf` restricts outgoing traffic as well, changed ports have to be added by
hand.

The script runs as root because it installs packages, creates a user and writes to
`/etc`. It does not call `doas` itself; start it with `doas` or as root.

### Online

Recommended: download, review, then run.

```sh
base=https://github.com/fromix-de/patchgate/releases/latest/download
ftp -o install.sh $base/install.sh
ftp -o SHA256.sig $base/SHA256.sig
signify -C -p /etc/signify/fromix-patchgate-1.pub -x SHA256.sig install.sh
less install.sh
doas ksh install.sh
```

`ftp(1)` is part of the base system; curl or wget are not required. The script consists of
one function that is called only at the end; an interrupted download therefore does not
run an incomplete installation. A specific version is installed with
`doas env PATCHGATE_VERSION=1.0.0 ksh install.sh`. `doas` resets the environment, so
variables are always passed with `env`.

### From the release package

```sh
tar -xzf patchgate-openbsd-amd64.tar.gz
cd patchgate-openbsd-amd64 && doas ksh install.sh
```

### Update

![Updates with available system patches and packages](images/en/updates.webp)

On gateOS: **Settings › Updates**. Upload the release (archive and `SHA256.sig`) or, with
online retrieval switched on, use "Search for updates" and
"Download and check". After the signature check the page
shows the release notes and installs after the password is entered. If patchGate does not
start with the new version, the previous one is restored automatically; after a successful
update it remains available under "Restore the previous version". Older versions are refused.
The same page installs OpenBSD binary patches and packages as well as releases of gateOS.
Update patchGate first, then gateOS.

"Update sources" holds the OpenBSD mirror, an HTTP proxy for updates and the interval of the
automatic search (hourly, daily, weekly, monthly or on request only). Findings appear on the
overview and in the daily notification; nothing is downloaded or installed without a request.
"Test connection" tests both sources. If the proxy intercepts TLS, fetching product releases
fails because gateOS trusts public certificate authorities only; upload the release instead.

Without gateOS, use the [online installation](#online) procedure.

The script detects the existing installation, stops the service, backs up the previous
state to `/var/backups/patchgate` and starts patchGate with the new version.
`config.yaml`, `settings.yaml`, the database and the administrator account are kept; it
does not ask the questions of a new installation. The installed version is shown at the
bottom of the sidebar in the web interface.

patchGate also writes the privacy settings and the access log itself, see
[Access log and internal addresses](#access-log-and-internal-addresses). The script comments out
existing lines for these in `squid.conf`; no manual work is needed.

### What the script does

- It checks system, architecture (amd64) and OpenBSD version.
- Without a release package in the same directory, it downloads
  `patchgate-openbsd-amd64.tar.gz` from the GitHub release, verifies its signify signature
  (`SHA256.sig`) with `/etc/signify/fromix-patchgate-1.pub` (aborting without the key or with an
  invalid signature; install the key once and compare its fingerprint with FROMIX through a
  second channel; verify a manually copied archive the same way before unpacking it with
  `signify -C -p /etc/signify/fromix-patchgate-1.pub -x SHA256.sig patchgate-openbsd-amd64.tar.gz`)
  and runs the `install.sh` contained in it.
- It installs the package `squid` if it is missing.
- If patchGate is already installed, it stops the service and first backs up
  `/etc/patchgate`, `/var/db/patchgate`, `squid.conf`, the include file, `doas.conf`, the
  rc.d script and the binary to `/var/backups/patchgate/patchgate-<timestamp>.tgz`
  (readable by root only). At the end it states the command that restores this state.
- It creates the user `_patchgate` as a member of the group `_squid` so that it can read
  the access.log.
- It installs the binary, the directories and the rc.d script and creates
  `/etc/patchgate/settings` for the settings file and `/var/db/patchgate-backups` for the
  nightly backups (owner `_patchgate`).
- It places the template `/etc/patchgate/config.example.yaml`. On an update it shows the
  changes compared with the template of the installed version as a diff. `config.yaml` and
  `settings.yaml` remain unchanged; new keys have default values and can be adopted from
  the template if required.
- On a new installation it asks for:
  - the IP address of the web interface (default: address of the interface `egress`;
    `0.0.0.0` for all interfaces, `127.0.0.1` for local access only); it must be
    configured on an interface,
  - the port of the web interface (default 8443); it must not be in use,
  - the proxy address for the clients (default: address of the interface `egress`, port
    3128),
  - whether `/etc/squid/squid.conf` is to be replaced by the template (backup
    `squid.conf.bak`) or kept,
  - the administrator account with password (entered twice, at least twelve characters by
    default, `auth.min_password_length`; on an error it asks again, at most three times).
- It adds exactly the following rules to `/etc/doas.conf` and checks the file with
  `doas -C`:
  ```
  permit nopass _patchgate as root cmd /usr/local/sbin/squid args -k parse
  permit nopass _patchgate as root cmd /usr/local/sbin/squid args -k reconfigure
  permit nopass _patchgate as root cmd /usr/local/bin/patchgate args -config /etc/patchgate/config.yaml tls status
  permit nopass _patchgate as root cmd /usr/local/bin/patchgate args -config /etc/patchgate/config.yaml tls csr
  permit nopass _patchgate as root cmd /usr/local/bin/patchgate args -config /etc/patchgate/config.yaml tls install
  permit nopass _patchgate as root cmd /usr/local/bin/patchgate args -config /etc/patchgate/config.yaml tls discard
  permit nopass _patchgate as root cmd /usr/local/bin/patchgate args -config /etc/patchgate/config.yaml tls ca
  permit nopass _patchgate as root cmd /usr/local/bin/patchgate args -config /etc/patchgate/config.yaml tls restart
  ```
- In an existing `squid.conf`, it comments out the directives that patchGate generates itself
  (backup `squid.conf.bak`): `http_port`, `https_port`, `sslcrtd_*`, `tls_outgoing_options`,
  `forwarded_for`, `via`, `logfile_rotate`, `logformat patchgate` and `access_log` for the file patchGate reads.
  Other `access_log` lines are kept. If the file does not yet contain the line
  `include /etc/squid/conf.d/*.conf`, add it as in `squid.conf.example`.
- It adds the daily rotation of `access.log` and `cache.log` to `/etc/newsyslog.conf` (seven
  archives).
- It raises the number of open files to 16384 for Squid (`/etc/login.conf.d/squid`) and to 32768
  for the system (`kern.maxfiles` in `/etc/sysctl.conf`), see
  [System requirements](#system-requirements). Values you changed yourself are kept. If Squid is
  already running, the script restarts it once for this.
- It enables Squid and patchGate with `rcctl` and starts patchGate. On the first start,
  patchGate generates the certificate of the web interface, writes the proxy port and
  restarts Squid once.
- Finally it states the address of the web interface and the SHA256 fingerprint of the
  certificate for comparison with the browser, and points out the firewall, a missing
  `ntpd` and a missing `smtpd`.

Without a terminal, for example when called from configuration management, the defaults
or the variables `WEB_ADDRESS`, `WEB_PORT` (default 8443), `PROXY_LISTEN`,
`SQUID_CONF_ACTION` (`replace` or `keep`) and `ADMIN_USER` apply, passed with
`doas env NAME=value ksh install.sh`. An invalid value then ends the installation. In this
case the administrator account is created on the command line (see below); a password is
deliberately never read from a variable. Alternatively, `ADMIN_PASSWORD_FILE` names a file
whose first line is the password; `install.sh` then creates the account `ADMIN_USER`.
`ADMIN_PASSWORD_HASH_FILE` names a file with the bcrypt hash of the password instead (cost
at least `auth.bcrypt_cost`); the password itself is then never stored in plain text. On
the command line, `-create-user NAME -password-hash` does the same with the hash on stdin.

`CHROOT=yes` installs into a system that is not running, for example from an
installation image: without questions and without checking addresses and ports against the running
system. The services are enabled and start with the next boot.

### Access log and internal addresses

In every installation, patchGate writes the following lines to its include file
`/etc/squid/conf.d/patchgate.conf`:

```
forwarded_for delete
via off
logformat patchgate %ts.%03tu %6tr %>a %Ss/%03>Hs %rm %ru %mt %ssl::bump_mode %err_code %>p %<a %<p
access_log daemon:/var/squid/logs/access.log logformat=patchgate
logfile_rotate 0
```

- **`forwarded_for delete` and `via off`:** without these lines, Squid tells the destinations the
  internal IP address of the requesting host (`X-Forwarded-For`) and the name of the proxy
  (`Via`), in plain HTTP and in intercepted TLS connections.
- **`logformat`:** the last three fields are the source port and the IP address and port of the
  destination. The source port allows an entry to be matched with the connection in the firewall
  log; the IP address documents the server actually reached. patchGate does not display these
  fields, they are in the file only.
- **`access_log`:** the path corresponds to `squid.access_log` in `config.yaml`.
- **`logfile_rotate 0`:** Squid keeps no archives of its own. `newsyslog(8)` rotates the files:
  every day at midnight for `access.log` and `cache.log`, compressed, seven archives.
  `install.sh` adds the rules to `/etc/newsyslog.conf` and leaves existing rules for these files
  unchanged; a different retention is set there. After a rotation patchGate reads the renamed
  file until it has been quiet for ten seconds, then the new one. If patchGate is stopped during the rotation,
  lines not read until then are no longer imported; they are in the archive.

A `-` in the last two fields means that Squid did not connect to the destination, for example for
blocked requests. For allowed HTTPS connections, too, Squid first logs the TLS step without a
destination IP address and then the actual connection with it; both lines have the same source
port.

Do not add these directives to `squid.conf` as well: a second `access_log` line for the same file
writes every entry twice, and a later `forwarded_for` or `via` overrides the values of patchGate.

### Firewall

patchGate decides which destinations are reachable through the proxy. This protection is
effective only if the clients cannot also reach the internet directly. At the internet
boundary, the clients may therefore reach only the proxy port of the patchGate system; all
other outbound traffic of the clients must be blocked. Where this rule is implemented
depends on the network: on the gateway or firewall in front of the clients, or in
`pf.conf` of the patchGate system if it is the gateway itself.

The web interface should be reachable only from the management network.

### Web interface and certificate

patchGate serves the web interface over HTTPS itself. It identifies itself with an
ordinary server certificate for the names and addresses of the system; this certificate
is not a CA and is unrelated to the CA for TLS inspection. If `http.cert_file` and
`http.key_file` (default `/var/db/patchgate/webui.crt` and `/var/db/patchgate/webui.key`)
are missing, patchGate generates a self-signed certificate on the first start (ECDSA
P-256, valid for five years) for the host name, `localhost` and the addresses of the
system. Settings › Web interface shows the certificate (subject, issuer, names, validity,
SHA-256) and offers three ways to replace it. The new certificate takes effect immediately
without a restart. The page tells if the certificate does not cover the current host name.

- **Issue again** (self-signed only), for example after a new host name or before it expires:
  creates a new key and certificate with the current host name and addresses. Browsers then
  show a warning again; compare the new fingerprint at the console before accepting it. A
  changed host name deliberately does not renew the certificate by itself. The previous pair
  is kept as `.bak`.
- **Manually:** place the certificate as PEM at `webui.crt` (server certificate first,
  followed by the intermediate certificates) and the key as PEM without passphrase at
  `webui.key`; both belong to `_patchgate`, the key has mode 0400. Then select "Reload
  files". If certificate and key do not match, the previous certificate remains in
  operation and the page states the error.
- **From own PKI:** enter name (CN), organisation, the names and IP addresses (subject
  alternative names, prefilled with the name from the browser's address bar and the listen
  address) and the key type. patchGate generates key and CSR on the system
  (`webui.key.pending`, `webui.key.csr` next to the key); the key never leaves the system.
  Download the CSR, have the CA issue a server certificate and upload the result
  (optionally with chain). Before installing it, patchGate checks that the certificate
  matches the pending key, is not a CA, is currently valid and, if specified, permits the
  usage serverAuth. The previous pair is kept as `.bak`.

The address is set under Settings › Web interface:

- a port only, for example `8443`: all interfaces,
- `127.0.0.1:8443`: local only, access through an SSH tunnel
  (`ssh -L 8443:127.0.0.1:8443 proxy`, then `https://localhost:8443`),
- a specific address, for example `192.0.2.10:8443`.

The change takes effect immediately and without a restart: patchGate first opens the new
address, then saves and closes the previous one; the browser switches to the new address.
If the address cannot be opened, the configuration remains unchanged. Ports below 1024 are
not available to the service user.

If relayd is to take over the certificate, patchGate listens with `http.tls: false` on a
loopback address (see `relayd.conf.example`). patchGate rejects unencrypted HTTP on other
addresses because the browser transmits the credentials with every request.

### Notification and additional users

The daily notification requires OpenBSD's smtpd to be running. The default configuration
`/etc/mail/smtpd.conf` accepts mail from `lo0` and delivers it directly by MX. To send
through an own mail server, adjust the action `outbound`, for example:

```
action "outbound" relay host smtp+tls://mail.example.org
```

```sh
smtpd -n && rcctl enable smtpd && rcctl restart smtpd
```

Additional users are created in the user interface; the roles are `admin`, `system`, `rules`, `approval`,
`audit` and `viewer`, several separated by commas.
On the command line:

```sh
su -s /usr/local/bin/patchgate _patchgate -config /etc/patchgate/config.yaml -create-user alice -role viewer
patchgate -config /etc/patchgate/config.yaml -hash-password
patchgate -config /etc/patchgate/config.yaml -check-config
```

### Monitoring with SNMP

![SNMP settings with querying systems, user and methods](images/en/snmp.webp)

On gateOS, *Settings › Monitoring (SNMP)* switches on the service `snmpd` of OpenBSD; it is
off by default. Monitoring systems read load, memory, disks, network cards, firewall counters
and the cluster role with it; they cannot change anything.

1. Enter the *Querying systems*. The firewall admits only these.
2. Set the *SNMPv3 user* and two passwords of 12 to 64 characters. Enter the same values in
   the monitoring system: authentication with SHA-256, encryption with AES-128.
3. Switch on *Enable SNMP* and activate the draft.
4. If needed, download the MIB files and import them into the monitoring system.

Values in the monitoring system, for example in Checkmk:

| Field in the monitoring system | Value |
|---|---|
| Security level | authPriv (with authentication and privacy) |
| Security name | *SNMPv3 user* |
| Authentication protocol | same as *Authentication method*, SHA-256 by default |
| Authentication password | *Authentication password* |
| Privacy protocol | AES-128, also called CFB-AES-128 or AES |
| Privacy password | *Encryption password* |

If the monitoring system reports a decryption error, the privacy protocol or the encryption
password does not match. DES, AES-192 and AES-256 do not work.

For systems without SNMPv3, SNMPv2c can be allowed under *Advanced*. Community and values are
then sent unencrypted. Values of patchGate itself, such as the number of blocked requests, are
not available through SNMP; traps are not sent.

### Forwarding to a syslog server

patchGate itself does not send messages to remote syslog servers. Forwarding is handled by
OpenBSD's syslogd. On gateOS it is set up under *Settings › Syslog*, otherwise
manually (see below).

| Log | Path to syslogd | to the syslog server |
|---|---|---|
| patchGate operational log | rc.d script (`daemon_logger="daemon.info"`, program name `patchgate`) | always |
| Audit log | as a line `msg=audit` in the operational log, with action, user, address and details | always |
| Squid access log | switch *Send proxy requests as well* (`local4.info`) | only when switched on |
| Squid operational log (`cache.log`) | none | no, stays local |
| Packet filter log (`pflog`) | none, binary format | no, stays local |

The audit log in the database remains authoritative for the evaluation in patchGate. The copy on
the syslog server proves the entries independently of the system. Entries longer than 1,024 bytes
are split into several messages by `logger(1)`.

**1. Squid access log to syslog.** On gateOS, *Send proxy requests as well* switches the
transmission on. Without gateOS, `squid.access_log_syslog: true` in `settings.yaml` (in
`config.yaml` for a new installation) and a restart of patchGate have the same effect. patchGate
then additionally writes:

```
access_log syslog:local4.info logformat=patchgate
```

Squid continues to write the file `access.log` because patchGate evaluates it. If
`squid.conf` already has such a line, remove it there, otherwise every request arrives twice.

**2. Forwarding in syslogd.** Add to `/etc/syslog.conf` (example with TLS on port 6514):

```
# patchGate: operational log
!patchgate
*.*							@tls://loghost.example.org:6514
!*

# Squid: access log
local4.info						@tls://loghost.example.org:6514
```

Further targets: `@udp://loghost:514` (or short `@loghost`) and `@tcp://loghost:514`. TLS
or TCP are preferable: the access log produces one line per request, and over UDP messages
are lost without notice under load or when the receiver is unavailable.

For TLS, syslogd verifies the server certificate against `/etc/ssl/cert.pem`. On gateOS, an
own CA is stored under *Settings › Syslog* (protocol TLS). Without gateOS and for a
client certificate, start parameters are used:

```sh
rcctl set syslogd flags -C /etc/ssl/loghost-ca.pem -c /etc/ssl/syslog-client.crt -k /etc/ssl/private/syslog-client.key
```

Then run `rcctl restart syslogd`. Verify with `logger -p local4.info -t test "syslog test"`
and the display on the receiver; syslogd reports delivery errors in `/var/log/messages`.

Notes:

- The operational log arrives entirely with the priority `daemon.info`, regardless of the
  severity of the message. The severity is part of the text (`level=WARN`, `level=ERROR`);
  the receiver filters on it.
- The lines of the access log contain client addresses and requested destinations and are
  therefore personal data. Regulate retention and access on the receiver accordingly.

## Troubleshooting

The quickest way usually leads through the live log (does the request arrive?) and the access check on the page of the
host (which rule decides?).

| Observation | Cause and remedy |
|---|---|
| The host does not appear in the live log | The request does not reach the proxy. Check the proxy entry on the host, then under Access lists (ACL) whether its network is permitted. |
| The client reports 403 | The destination is not approved. The entry is in the live log and can be approved there. |
| Updates fail despite the allow list | The vendor often refers to mirrors run by third parties. The remedy is described under [Bundled allow lists](#bundled-allow-lists). |
| Protocol error in the live log | Another protocol than HTTP was used in a decrypted connection. Exclude this destination from TLS inspection. |
| Certificate errors on the client with TLS inspection | The client does not trust the CA, or the application expects a fixed certificate. Distribute the CA or add the destination under "Never decrypt". |
| A revoked approval still works | Downloads and tunnels in progress do not end by themselves, see [Hosts and groups](#hosts-and-groups). |
| The tile "Parent proxy" reports a fault | The [parent proxy](#parent-proxy) cannot be reached or refuses. |
| No daily e-mail | Without events none is sent. Otherwise send a test e-mail (under *Advanced*) and check the mail server. |
| Approvals cannot be changed | The system is the backup of a pair. The notice on the page leads to the master. |
| Connections wait under high load | Look for `running out of filedescriptors` in `cache.log`, see [System requirements](#system-requirements). |
| The browser reports a changed certificate | Expected after issuing it again. Compare the fingerprint at the console. |

Messages of the service are in `/var/log/daemon` under the name `patchgate`, messages of Squid in
`/var/squid/logs/cache.log`. To check whether the configuration is valid:

```sh
patchgate -config /etc/patchgate/config.yaml -check-config
squid -k parse
```

## Architecture

```
Squid access.log ──► logtail ──► ingest ──► SQLite ◄── web (UI, SSE /events)
                                   │  │                    │
                                   │  └► PTR worker (UDP)  ▼
                                   └► module hooks       policy.Applier
                                                           │  (transaction)
                                                           ▼
                                   squidconf: render ► write atomically ►
                                   doas squid -k parse ─(error)► roll back files + DB
                                                       └(OK)► doas squid -k reconfigure
```

| Package | Purpose |
|---|---|
| `cmd/patchgate` | CLI, wiring, life cycle, privileges of the service |
| `internal/config`, `internal/settings` | Values of patchGate in `config.yaml` and in the settings |
| `internal/rule` | Kinds of destinations and their validation |
| `internal/store` | Tables, queries and migrations of patchGate |
| `internal/squidconf` | Render and check the Squid files |
| `internal/policy` | A change is committed only if Squid accepts the configuration |
| `internal/squidlog`, `internal/ingest` | Parse the Squid log, store it, create hosts |
| `internal/tlscert` | Certificates of TLS inspection |
| `internal/anomaly`, `internal/notify` | Anomaly indicators and events of the notifications |
| `internal/presets` | Default allow lists (each created once), import and export as JSON or YAML |
| `internal/report` | Product chapter of the system documentation: approvals in force and assignment to IT-Grundschutz |
| `internal/check` | Access check: evaluates the stored configuration for a host or group and a destination in the same way as the generated Squid configuration |
| `internal/web` | Pages, colours and logo of patchGate |
| `internal/locales` | Texts of patchGate, German and English |

The shared library `github.com/fromix-de/libgate` is a separate Go module.

| Package in `libgate` | Purpose |
|---|---|
| `webui` | Sign-in, sessions and roles, CSRF protection, security headers, layout, common pages, charts, SSE |
| `config`, `settings`, `validate` | Common configuration and settings; unknown keys are errors |
| `store` | SQLite (modernc, WAL), parameterised statements only, migrations, users, audit log |
| `atomicfile` | Replace files completely or not at all, shared by the products and `gatectl` |
| `activate` | Write the configuration, check, load; rollback of files and database |
| `logtail`, `dnsptr` | Follow the log (rotation, truncation); PTR lookups directly over UDP to the configured resolver |
| `backup`, `notify`, `anomaly` | Backup, daily notification, reactions to anomalies |
| `cert`, `doas`, `rootfile` | Certificates and the call of the certificate helper with root privileges |
| `pdf`, `report` | PDF output without dependencies, using the standard fonts Helvetica, Helvetica-Bold and Courier; structure of the reports |
| `i18n` | Language catalogues German and English, extensible by directory or module |
| `module` | Module interface and registry |
| `sandbox` | `unveil(2)` and `pledge(2)` on OpenBSD |

## Security

- **Input:** every value that reaches a Squid file is checked against strict allowlists
  when it is saved and again when the file is generated. Line breaks, quotation marks,
  spaces and paths are thereby excluded. Only the include file and files matching
  `preset_N*.txt`, `client_N_*.txt`, `group_N_*.txt` and `tls_*.txt` are written.
- **TLS:** the web process has no access to CA keys and writes only the proxy port and
  `ssl_bump` decisions. Keys, CSR, CA and installation are handled by a helper running as
  root with fixed arguments (doas rules above). It reads input only from stdin, limits its
  size and writes only `cert_file`, `key_file`, the files under `tls_inspection.dir`, their
  `.bak` and `pending.*`. Paths, sizes and the address of the proxy port are checked
  against strict patterns before writing. Connections allowed only because of HTTPS URL
  rules are accepted by Squid only on the named ssl-bump port. If this port is missing,
  they are blocked instead of open.
- **Approval from the live log:** the server verifies that the approved value belongs to
  the blocked request. This endpoint therefore cannot be used to approve arbitrary hosts.
- **Evasion:** names are not checked by a reverse lookup, whose answer the owner of the address
  chooses freely. URL rules accept no dot segments, and Squid checks host names
  (`check_hostnames`). Requests with an unknown method or an overlong URL appear in the live log
  shortened or as `OTHER`.
- **Web:**
  - HTTPS with TLS 1.2 or later; unencrypted HTTP only on a loopback address.
  - Sign-in page with a session in the cookie `__Host-session` (`Secure`, `HttpOnly`, `SameSite=Strict`); the server stores
    only the hash of its ID. Passwords with bcrypt. Unknown users are checked against a dummy hash, the number of
    parallel checks is limited, failed attempts are delayed, with a growing wait for each account.
  - One-time codes (RFC 6238) for each account, each valid only once; recovery codes only as a hash. The secret of the
    one-time codes is readable in the database. The nodes of a cluster do not exchange used codes: a code is briefly
    valid a second time on the other node.
  - CSRF token for each session and additionally `http.CrossOriginProtection`.
  - Strict content security policy without inline code, `X-Frame-Options: DENY`,
    `nosniff` and `no-store`.
  - Redirects to local paths only, limited request size.
- **Process:**
  - The service refuses to start as root.
  - After start, `unveil` exposes only the following paths: database directory (rwc),
    directory of the nightly backups (rwc), access.log (r), `conf.d` and `whitelists`
    (rwc), the directory of the settings file (rwc), `config.yaml` (r, for the backup), `/usr/bin/doas` and the patchgate binary (x)
    and `/dev/null` (rw).
  - `pledge` then allows only `stdio rpath wpath cpath fattr flock inet proc exec`.
- **External programs:** `exec.Command` is always called with an explicit argument list,
  never through a shell.
- **Residual risk (inherent to the design):** `_patchgate` may write a Squid include file
  that the Squid main process running as root reads. Whoever compromises the web process
  can therefore inject Squid directives. Countermeasures:
  - validation when saving and when generating,
  - pledge and unveil,
  - HTTPS for the web interface, which can additionally be restricted to one address,
  - doas restricted to fixed commands with fixed arguments.

## Extensibility (modules)

A fresh gateOS installation enables the module `system` (system pages of the settings, see
the gateOS operating manual). Standalone installs leave it disabled.

Modules are compiled in. Go plugins are not available on OpenBSD without CGO.

1. A package `modules/<name>` implements `module.Module` (`Name`, `Init`) and registers
   itself in `init()` with `module.Register("<name>", factory)`.
2. It is included in `cmd/patchgate/modules.go` by blank import.
3. It is enabled in `config.yaml` under `modules.<name>.enabled: true`. The settings are
   read strictly with `env.DecodeSettings(&cfg)`.

Optional interfaces: `Runner` (background task), `RouteProvider` (own pages under `/modules/<name>/`, with authentication, CSRF protection
and roles), `TranslationProvider` and `SandboxPathProvider`.

## Build

The shared packages come from [libgate](https://github.com/fromix-de/libgate). A release pins
their version in `go.mod`. To develop both together, place the repositories side by side and
connect them with a Go workspace (`go.work`).

Go 1.27 or later is required (see `go.mod`). No C compiler is needed (`CGO_ENABLED=0`);
the binary is statically linked and has no dependencies apart from the base system.

### Building on OpenBSD

As an alternative to the release package, patchGate can be built from source and
installed directly on the target system:

```sh
doas pkg_add go git
git clone https://github.com/fromix-de/patchgate.git
cd patchgate
tag=$(git describe --tags --abbrev=0)
git checkout "$tag" &&
go version &&
cp "$(go list -m -f '{{.Dir}}' github.com/fromix-de/libgate)/release/install-lib.sh" deploy/ &&
go vet ./... && go test ./... &&
CGO_ENABLED=0 GOOS=openbsd GOARCH=amd64 govulncheck ./... &&
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${tag#v}" \
  -o deploy/patchgate ./cmd/patchgate &&
doas ksh deploy/install.sh
```

`git describe` finds a reachable annotated tag. Check the intended version before checkout. Without `git checkout` the current state of
`main` is built. `go version` must report at least 1.27; the Go package of OpenBSD 8.0
meets this requirement. It sets `GOTOOLCHAIN=local` and therefore does not download a newer
Go version. The build requires internet access to the Go module proxy to download the
dependencies.

The build requires a considerable amount of memory: the package `modernc.org/sqlite/lib`
alone takes about 650 MB to compile, and Go compiles several packages in parallel. If the
compiler aborts with `signal: killed`, memory and swap are insufficient
(`sysctl hw.physmem`, `swapctl -l`), or the `datasize` limit of the login class is too low
(`ulimit -d`). `GOFLAGS=-p=1` before `go test` and `go build` compiles the packages one
after another. With 512 MB of memory and no swap, the build still fails; in this case,
create a swap file for the duration of the build (check the free space in `/var` with
`df -h /var` first):

```sh
doas dd if=/dev/zero of=/var/swap.build bs=1m count=2048
doas chmod 600 /var/swap.build
doas swapctl -a /var/swap.build
GOFLAGS=-p=1 go test ./...
doas swapctl -d /var/swap.build
doas rm /var/swap.build
```

If this is not possible, use the release package.

`deploy/install.sh` finds the built binary in the same directory and installs it like a
release package (see [Installation on OpenBSD](#installation-on-openbsd)).

### Release package on Windows

```powershell
.\build.ps1 -Version 1.0.0
```

The script runs `go vet` and `go test ./...` for patchGate and `libgate` and creates in `build\release`:

- `patchgate-openbsd-amd64\` with the binary for `openbsd/amd64` and the deploy files,
- `patchgate-openbsd-amd64.tar.gz` and `patchgate-openbsd-amd64.tar.gz.sha256`, which
  `install.sh` downloads from the GitHub release,
- `install.sh` as a separate release asset for the download link,
- `VERSION`, read by the automatic search for updates,
- `patchgate-openbsd-amd64.cdx.json`, the bill of materials in CycloneDX format,
- `SHA256`, the checksum list of the archive, `install.sh`, `VERSION` and the bill of materials.

The archive contains `release-notes\<version>.md` as `RELEASE-NOTES.md`; without this file the
build stops.

On the separate OpenBSD signing host, run `ksh sign-release.ksh /path/fromix-patchgate-1.sec`
in the release directory; the script is in `libgate` under `release`, and the public key must be
next to the secret one. It compares `SHA256` with the files, creates `SHA256.sig`
and verifies it. The secret key never leaves the signing host. Publish `SHA256.sig` as well. The matching public
key is kept in `keys/fromix-patchgate-1.pub` for traceability. It is not part of the release
archive, because an archive must not supply the key it is verified with.

### Screenshots of this manual

The pictures come from an instance with invented sample data (`internal/web/demo_test.go`), so that they contain no
details of real networks. After changes to the interface this command takes all or single pictures again; it needs Go,
Node.js and Chrome:

```sh
node docs/images/capture.mjs
node docs/images/capture.mjs overview log
```

### On other systems

Go builds the OpenBSD binary on any system:

```sh
CGO_ENABLED=0 GOOS=openbsd GOARCH=amd64 govulncheck ./... &&
CGO_ENABLED=0 GOOS=openbsd GOARCH=amd64 \
  go build -trimpath -ldflags "-s -w -X main.version=1.0.0" -o patchgate ./cmd/patchgate
```

The deploy files are in the directory `deploy/`.

## Test status

Tested as an appliance in a lab with VirtualBox:

- installation from the medium with BIOS and UEFI, commissioning and the functions on the fresh system
- pair of two nodes: pairing, synchronisation, takeover on a failure and return
- 500 simulated hosts and about 4,500 simultaneous connections
- SNMPv3 with Checkmk
- TLS inspection with an own CA, exceptions and rules for HTTPS paths
- Parent proxy with authentication and destinations without forwarding

Not tested are the operation on dedicated hardware and fetching a release from the internet.

**Standalone product without gateOS.** The following items are individual results for this type of installation; they are not repeated for every state.

The automated tests are platform-independent. The items that depend on the target system
were verified on OpenBSD 8.0 (amd64) with the package `squid-7.8p0v0`.

**Confirmed:**

- Programs started through `doas` are not restricted by the `unveil` rules of the service:
  `squid -k parse` and the certificate helper read files the service has not unveiled.
- Squid accepts `include` with a glob and `access_log daemon:… logformat=`. The log module
  `syslog:` is included.
- `daemon_logger` forwards the output to syslog under the program name `patchgate`; the
  selection `!patchgate` in `syslog.conf` matches it.
- Log rotation by renaming (`squid -k rotate`) is detected and the new access.log is read.
  The access.log is readable for the group `_squid`.
- TLS inspection:
  - Squid is built with `--with-openssl` and `--enable-ssl-crtd`; the helper is located at
    `/usr/local/libexec/squid/security_file_certgen`.
  - `squid -k parse` accepts the generated ACLs with `ssl_bump`, `at_step` and
    `myportname`.
  - `proto HTTPS` applies to requests within intercepted connections.
  - Non-HTTP traffic within intercepted connections is logged with `ERR_PROTOCOL_UNKNOWN`
    (method `-`, URL `error:invalid-request`, status 400).
  - `%ssl::bump_mode` is `bump` or `splice` for the CONNECT and `bump` for allowed
    subsequent requests. Denied subsequent requests and protocol errors are logged with `-`.
  - With a fixed address in `http_port`, Squid does not demand a client certificate. The
    observed `ERR_SECURE_ACCEPT_FAIL` entries come from clients that do not trust the
    proxy's CA (TLS alert `unknown ca`).
  - A rule with protocol `tunnel` is passed through at step 1 (`ssl_bump splice` before
    `peek`). SSH therefore passes and is logged as `TCP_TUNNEL/200`.
- Certificate helper: doas starts it only with exactly the configured arguments; a
  different spelling of the path is refused. `security_file_certgen -c -s <cert_db> -M 16MB`
  creates an empty database, and `rcctl stop/start squid` completes without errors with an
  empty `cert_db`.
- Squid accepts the `http_port` from the include file and reports "Accepting SSL bumped"
  exactly once in `cache.log` after the restart.
- The daily notification is handed over to `127.0.0.1:25` under pledge and unveil, accepted
  by smtpd and forwarded.
- Installation: `pkg_add -I squid--` selects the package without flavor; `ftp -o -` and the
  download of the release follow GitHub's redirects, `sha256 -C` accepts the checksum file;
  the port check with `netstat -an -p tcp` detects ports in use.
- The backup under `/var/backups/patchgate` can be restored completely with the stated
  command (content, owners and permissions). Files added after the backup are not removed
  by the command.
- Access log and internal addresses: patchGate writes the lines itself, and the
  update comments out existing ones in `squid.conf`. Squid accepts the
  `logformat` with source port, destination IP address and destination port, and patchGate still
  reads it. Unencrypted requests contain neither `X-Forwarded-For` nor the `Via` of the proxy.

**Still open:**

1. That clients trust the CA once its certificate has been distributed (Windows
   certificate store, macOS keychain, Firefox).
2. That changing the address of the web interface under pledge ("inet") works without a
   restart and that switching between `8443` and `127.0.0.1:8443` on the same port works.
