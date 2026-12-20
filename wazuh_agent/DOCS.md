# Wazuh Agent for Home Assistant

This app is the [Wazuh](https://wazuh.com) agent of your Home Assistant OS device. Installing it
does what installing the Wazuh agent directly on the device would do, which Home Assistant OS itself
does not let you do: the device is enrolled in **your existing Wazuh manager** and monitored like any
other endpoint, by its own name, address, operating system, processes, files and logs. Its alerts,
inventory and file integrity events appear in the Wazuh dashboard under **Agents**.

> **Protection mode must be off.** Reaching the device takes more access than a protected app has
> (see *Security*). After installing, open the app's **Info** tab, turn **Protection mode** off,
> then start it. The security rating Home Assistant shows for the app is low because of this access,
> and that is on purpose.

> **Testing.** The project's tests run the app against real Wazuh managers and a stand-in for the
> Home Assistant OS device (enrollment, restarts, journal collection, file integrity, what the
> manager records about the host, the Python packages of Home Assistant Core and the Supervisor, the
> configuration assessment, registration passwords), with the app's AppArmor profile loaded
> into the test machine's kernel. Home Assistant itself (the Supervisor, its handling of Protection
> mode, how it installs the profile, ingress) is not part of the automated tests.

Bundled agent: **Wazuh 5.0.0** (see the changelog for the version in each release).

## Before you start

| You need | Details |
| --- | --- |
| A Wazuh **5** manager | Version 5.0.0 or newer, reachable from the Home Assistant device. A Wazuh 5 manager is a new deployment (Wazuh does not upgrade a 4.x manager in place), and a 5.x agent does not connect to a 4.x manager. If yours is still 4.x, keep this app at version 1.1.x (the Wazuh 4.14 agent) until you have one. |
| Port **1517/tcp** open to the manager | The one port a Wazuh 5 agent uses: it talks to the manager over HTTPS, to enroll and to send everything. Ports 1514 and 1515 are not used. |
| A compatible manager version | Wazuh requires the manager to be the same version as the agent **or newer**. An agent from a newer release (for example 5.1) will not connect to a 5.0 manager: upgrade the manager first. |
| **Protection mode off** for this app | On the app's **Info** tab. Home Assistant shares the device's process namespace with an app only while Protection mode is off, and the agent needs it to run on the device. (To monitor only the app's own container instead, see `monitor_host`.) |
| A supported device | `aarch64` (Raspberry Pi 4/5, Home Assistant Green and Yellow) or `amd64`. |

## Connect to Wazuh

1. **Install** the app.
2. Open its **Info** tab and turn **Protection mode** off.
3. Open its **Configuration** tab and set **Wazuh manager address** to the IP address or host name
   of your manager.
4. Give the agent a way to enroll, if your manager asks for one. A Wazuh 5 manager asks for a registration
   password by default (its `authd.pass`): enter it in **Registration password**. Or, better, create an
   **enrollment token** in the manager's API (`POST /agents/enrollment-tokens`) and paste it into
   **Enrollment token**: the token also gives the agent the manager's certificate authority, so it can check
   that it is talking to your manager (see *Verifying the manager*). Leave both empty only if your manager
   does not ask for either.
5. *Optional:* choose an **Agent name** (the default is the Home Assistant host name) and
   **Agent groups** (they must already exist on the manager).
6. **Start** the app. In the **Log** tab you should see, within about half a minute:

   ```text
   The agent will run in the host's file system; its files are at /mnt/data/supervisor/addons/data/... on the host.
   wazuh-agentd: INFO: Valid key received
   wazuh-agentd:https-client: INFO: Starting https_client (server=[your-manager]:1517, agent=001, ...).
   ```

7. In the Wazuh dashboard open **Agents**: the device is listed as *Active* under the name
   you chose, with its real address (for example `192.168.1.20`), the operating system
   *Home Assistant OS* and its own CPU, memory, processes and ports.

That is the whole setup. Everything else in this document is optional tuning.

### If it does not connect

| What you see | What it means | What to do |
| --- | --- | --- |
| The status page says **Host access is needed**; the log says the agent was not started | Protection mode is on (or the app was not restarted after turning it off) | Info tab → Protection mode **off** → restart the app. To monitor only the app's own container, set `monitor_host` to `false`. |
| The log says the agent could not start in the host's file system | The device's system could not run the agent | Open an issue with the lines shown; meanwhile set `monitor_host` to `false`. |
| The app stops right away with a list of problems | A setting is invalid | The message names the option; fix it and start again. |
| `manager_address: required` | No manager address | Set **Wazuh manager address**. |
| The log shows connection errors to port 1517 | The manager is unreachable | Check that 1517/tcp is open from this device to the manager (firewall, container networking), and that the address is the one the manager's certificate is for. |
| The agent does not connect to a Wazuh 4 manager | A Wazuh 5 agent speaks only to a Wazuh 5 manager | Install a Wazuh 5 manager, or keep the app at 1.1.x (see *Moving from Wazuh 4*). |
| Enrollment is refused with a password error | The manager requires a registration password | Set **Registration password** to the manager's `authd.pass`, or **Enrollment token** to a token from its API. |
| `(4118)` or `(1215)` and the app stops | A certificate file named in the options cannot be read | Check `enrollment_ca_path`, `enrollment_certificate_path` and `enrollment_key_path`. |
| `ERROR: Duplicate agent name: <name>. Unable to add agent (from manager)` | Another agent already uses that name | Set a different **Agent name** (each Home Assistant installation needs its own), or delete the old agent on the manager and turn on **Enroll again on the next start** for one start. |
| The agent enrolled but shows *Disconnected* | The manager rejected or cannot reach the agent | Check the manager version (see above) and the manager's log (`/var/wazuh-manager/logs/wazuh-manager.log`). |
| The agent was deleted on the manager | Its saved key is no longer valid | Turn on **Enroll again on the next start**, start the app, then turn it **off** again. |

The container's health status (`docker ps` shows it) turns *healthy* only once the agent
is connected to the manager.

### Verifying the manager

A Wazuh 5 agent connects over HTTPS and can check the manager's certificate. How strictly is
`manager_tls_verification`:

| Value | What the agent does |
| --- | --- |
| `auto` (default) | With an **enrollment token** or a CA certificate (`enrollment_ca_path`), the agent verifies the manager against that authority (`certificate`). With neither it has nothing to verify against, connects anyway and says so in its log (`TLS verification is disabled`), and the status page shows the manager as not verified. |
| `certificate` | The certificate must be signed by the authority the agent knows (the token's, or `enrollment_ca_path`). |
| `full` | As `certificate`, and the manager's address must also be one the certificate names. |
| `system` | The authorities in this system's own list. Do not set `enrollment_ca_path` with it. |
| `none` | No verification. Anyone on the network path can pretend to be the manager. |

An enrollment token is the simplest way to a verified connection: it names the manager, carries a fingerprint of
its certificate authority and can be limited to a number of uses, and the agent keeps the authority it
verifies against afterwards.

## Moving from Wazuh 4

This app version bundles the Wazuh **5** agent, which cannot talk to a Wazuh 4 manager. To move:

1. Set up a Wazuh 5 manager (a new deployment: Wazuh 5 is not an upgrade in place of a 4.x manager, and its alerts
   and inventory are kept in a Wazuh indexer instead of files on the manager).
2. Update the app. Its options are unchanged, so it starts with the configuration you had. Set
   **Wazuh manager address** to the new manager, and give it a **Registration password** or an **Enrollment
   token**. The agent enrolls again as a new agent on the new manager: the old key belongs to the old manager.
   Turn on **Enroll again on the next start** for that one start if the app already has a key from the old
   manager, and turn it off afterwards.
3. The options that only made sense for Wazuh 4 (a second manager, UDP, retries, labels, ...) do nothing; the
   app log lists the ones you have set (see *Configuration reference*). If you stay on a Wazuh 4 manager,
   stay on app version 1.1.x.

Things that behave differently with Wazuh 5: the agent uses port **1517** only; agent **labels** are gone, so the
Home Assistant labels are no longer on events; and the rootkit checks of known files and trojans, and a few
other settings, are gone (the options say so).

## The status page

Turn on **Show in sidebar** on the app's page and a **Wazuh Agent** entry appears in the Home
Assistant sidebar (or use **Open Web UI**). It refreshes every few seconds and has a dark and a
light theme.

The banner at the top says what state the agent is in:

| Banner | Meaning |
| --- | --- |
| **Running and connected** | The agent is connected to the manager and sending events. |
| **Connecting** | The agent is starting its connection to the manager. |
| **Cannot reach the manager** | The agent runs but is not connected: check the address, port 1517 (HTTPS), and the manager's log. |
| **Running with a problem** | Connected, but one of the agent's services has stopped; the app restarts the agent if it does not come back. |
| **Agent stopped** | The agent is not running. The app restarts it; if this persists, read the log. |
| **Host access is needed** | The agent was asked to monitor the device and cannot: most often Protection mode is on. The banner says what to do; nothing was started. |
| **Starting** / **Status is not updating** | The app has only just started, or its supervisor has stopped reporting. |

Below it, cards show:

| Card | What it tells you |
| --- | --- |
| **Registration** | The name and agent ID the manager knows this device by, its groups, config profile and how it enrolled. The agent's key is never shown. |
| **Connection** | Manager address, last keep-alive and reply, messages sent and waiting (a Wazuh 5 agent reports neither a last reply nor a queue, so they show a dash), and a **Test the connection** button that tries the manager's port from the app. |
| **Agent services** | Each Wazuh service (connection, log collection, file integrity, inventory, ...) and whether it runs. |
| **What is monitored** | Which sources are switched on: journal, file integrity, inventory, rootkit checks, configuration assessment, and whether active response and remote commands are allowed. |
| **Updates** | Whether Wazuh has published a newer agent than the one in this app, and whether a newer version of the app exists. Updating the agent means updating the app (see *Updating*). |
| **This device** | Where the agent runs (the device, or only the app's container), the device's name and the Home Assistant versions. |
| **Agent log** | The tail of the agent's log, with a copy button. |

The page is read-only: it cannot start, stop or change anything. It is served by an
unprivileged account and answers only the Supervisor's ingress gateway, on the Supervisor's own
network interface, so it is not reachable from your network and the app opens no port. Its update
lookup is the only thing that goes beyond the manager: one HTTPS request to `packages.wazuh.com`
(Wazuh's package index) at most every few hours. Set `ui_update_check` to off to stop it; the page
then says it is disabled.

## What is monitored

The agent runs inside the device's own file system, so every Wazuh feature looks at the device:

| Source | What you get | On by default |
| --- | --- | --- |
| **Host journal** | SSH logins (`sshd`, `dropbear`), `sudo`/`su`/`login`, kernel warnings, **Home Assistant Core** logs (including failed web login attempts), **Supervisor** logs, and errors from any service. Optionally every app's logs, or the entire journal. | Yes (not apps/all) |
| **File integrity** | Added, changed and deleted files in the Home Assistant configuration and certificates, **and** what a Wazuh agent watches on any Linux machine (`/etc`, `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`) plus the boot partition (`/mnt/boot`, where a `CONFIG` folder with SSH keys is put to be imported), root's SSH keys (`/root/.ssh`, where the debug login keeps them) and your own apps (`/mnt/data/supervisor/addons/local`). Real time where it matters. | Yes |
| **System inventory** | The device's hardware (CPU name, cores, memory), its operating system and version, network interfaces and its real address, **processes**, **listening ports** (with the process that opened them), **user accounts and groups**, **services**, and the **Python packages of Home Assistant Core and of the Supervisor**. | Yes |
| **Rootkit checks** | Known rootkit files, trojaned binaries, `/dev`, network interfaces and system file permissions, on the device. | Yes (process and port checks: no) |
| **Configuration assessment (SCA)** | The app's own checks of the device (remote access, accounts, the Docker socket, free space, kernel protections; see *Configuration assessment* below), and policies you supply. | Yes (the app's own checks) |
| **Custom logs and commands** | Any file or command output you add. Commands run on the device. | None |
| **Active response** | Scripts the manager triggers run on the device. | No |

Wazuh's built-in rules apply on the manager: for example, a failed SSH login on the device
raises **rule 5710** with its MITRE ATT&CK mapping, and a change to `configuration.yaml`
raises a file integrity alert.

### Configuration assessment

Security configuration assessment (SCA) checks a machine against a policy and shows what passes and what
does not. In the Wazuh dashboard it is the **Configuration Assessment** module of the agent. Wazuh's own
policies are written for Debian, Ubuntu, Red Hat and similar systems and do not describe Home Assistant OS (the
agent skips them, and says so in its log), so the app ships a policy of its own, `home_assistant_os`, which
the agent runs against the device. It is on by default (`sca_host_policy`), runs when the agent starts and
then every `sca_interval` (12 hours unless you change it), and has these checks:

| Check | What it looks at |
| --- | --- |
| Debug SSH access to the device is turned off | Whether `/root/.ssh/authorized_keys` exists. Home Assistant OS runs an SSH server on port 22222, with root access to the device itself, only while that file holds a key. |
| No SSH key is waiting to be imported from the boot partition | `/mnt/boot/CONFIG/authorized_keys`. Home Assistant OS imports the `CONFIG` folder of the boot partition when it starts. |
| Only root has user ID 0 | `/etc/passwd`. |
| The Docker socket cannot be used by every account | The permissions of `/run/docker.sock`, which Home Assistant OS creates so that only root and the docker group can use it. |
| The data partition is less than 90% full | `df -P /mnt/data`: Home Assistant's database, backups and the data of every app are there. |
| The kernel protects hard links, symbolic links, regular files and FIFOs in shared directories | `/proc/sys/fs/protected_*`, which Home Assistant OS turns on. |
| No file in `/etc` can be changed by every account | `find /etc -xdev -type f -perm -0002`. |
| The Wazuh manager cannot run commands on this device through the agent | This app's own agent settings (`remote_commands`, which `allow_remote_commands` controls). |

A *failed* check reports a state, not necessarily a fault: the first one fails on a device whose owner opened
debug SSH access on purpose. Each check says in the dashboard what it looked at, why it matters and what to
do. They were written from the files of Home Assistant OS 18.3 and from Wazuh's own source; where a file of
another version is not there, Wazuh reports the check as *not applicable*.

To add checks of your own (for example for your Home Assistant configuration), write a policy in the
[format Wazuh describes](https://documentation.wazuh.com/current/user-manual/capabilities/sec-config-assessment/creating-custom-policies.html),
put it in the app's configuration folder, list it under `sca_policies` (for example `/config/sca/home-assistant.yml`) and
turn `sca_enabled` on. Its checks run against the device too. Use check IDs that no other policy uses
(this app's own are 910001 to 910008), and write the device's own paths in the rules.

### Paths: the app's folders and the device's

Home Assistant gives the app its folders under short names (`/homeassistant`, `/ssl`, `/config`,
...); on the device they are elsewhere, and the agent works with the device's paths. You keep writing
the short names in the options: the app turns them into the device's paths when it starts (the
agent's alerts and inventory then carry the device's paths).

| In an option, write | On the device it is |
| --- | --- |
| `/homeassistant` | `/mnt/data/supervisor/homeassistant` |
| `/ssl` | `/mnt/data/supervisor/ssl` |
| `/config` (this app's configuration folder) | `/mnt/data/supervisor/addon_configs/<this app's folder>` |
| `/share`, `/media`, `/backup` | `/mnt/data/supervisor/share`, `.../media`, `.../backup` |
| `/data` (this app's data) | `/mnt/data/supervisor/addons/data/<this app's folder>` |
| Anything else (`/etc/ssh`, `/var/log/messages`, `/mnt/boot`) | The device's own path |

The app finds the real locations itself, from the mount tables of the device, and does not assume
these. Where an option takes a regular expression anchored at a folder (`^/ssl/`), the folder is
translated too. In `ossec_extra.conf`, `ossec.conf` and in the commands of `log_commands` nothing is
translated: write the device's paths there.

### Limits

- **Vulnerability detection.** Wazuh's vulnerability detection matches the packages an agent
  reports with vendor and open-source advisories. Home Assistant OS has no package manager and is not
  one of the operating systems Wazuh has vulnerability content for (Wazuh's compatibility matrix
  lists, among others, Debian, Ubuntu, Red Hat, SUSE and Amazon Linux, plus Python and npm packages),
  so it reports nothing about the software of the operating system itself, whatever the permissions of
  the agent. What it can match on a Home Assistant device is Python: Home Assistant Core and the
  Supervisor are Python applications, and the agent reports the packages they run on (see
  `inventory_core_packages`), which Wazuh has advisories for. In the source of Wazuh 4.14.9 the scanner
  chooses the advisories by the package's format first and uses the operating system only for advisories that
  name one, so Python packages should be matched on an operating system Wazuh does not know. The documentation
  does not say so, and the tests cannot run the vulnerability detection (it needs Wazuh's indexer and its feed),
  so this is read from the source and not observed. (That source was Wazuh 4.14.9; Wazuh 5 moves the matching to the manager and its indexer, and this was not read again for it.) Findings appear on a manager that has vulnerability
  detection set up, and only for packages that are vulnerable, so the dashboard's vulnerability counts can be
  zero while the inventory lists well over a thousand packages. The Supervisor's own entry is called
  `supervisor`, like an unrelated package of the Python index; OSV, which Wazuh uses for Python, lists no
  advisory for version 2026.10.2 of that package. The Python packages of apps (add-ons) are not included, and
  the packages of other software in the standard places (dpkg, rpm, apk, npm) are in the inventory only when
  **Inventory - packages** is on.
- **Container security.** Wazuh's Docker listener needs the `docker` Python module on the monitored
  machine. Home Assistant OS does not have it: some builds carry a small Python 3.12 of their own (checked on
  the Raspberry Pi 5 build of 18.3: no `docker` module, and no SSL support), others none (the generic x86-64
  build of 18.3), so the listener is not set up. What the Supervisor does with its containers is in its log,
  which is in the journal (`journal_supervisor`, on by default).
- **The device's own agent management.** The agent is part of this app's image, so it is updated
  by updating the app (see *Updating*), not by the manager's remote upgrade.
- **Security configuration assessment.** Wazuh's built-in policies do not fit Home Assistant OS. The
  app's own policy (see *Configuration assessment*) is short on purpose: each check looks at something
  Home Assistant OS itself sets up, or that its owner can change. Write more with `sca_policies`.

## Labels

Wazuh 5 removed agent labels, so the app no longer adds the `ha_*` labels (`ha_os`, `ha_core_version`, ...) to
events, and `auto_labels` and `agent_labels` have no effect (the app says so in its log when `agent_labels` is
set). The Home Assistant versions are still on the app's status page. Use the agent's name, its groups and the
configuration profile to tell devices apart in Wazuh.

## Configuration reference

Every option can be set in the app's **Configuration** tab (list options in YAML mode).
Defaults are shown in the tab itself; the grouping below follows it.

### Where the agent runs

| Option | Purpose |
| --- | --- |
| `monitor_host` | On (the default): the agent runs against the Home Assistant OS device, as described above. Needs Protection mode off. Off: the agent monitors only this app's own container (its Debian system, the host journal and the Home Assistant folders mapped into it); Protection mode can stay on. The privileges the app declares do not change with this option. |

### Connection

| Option | Purpose |
| --- | --- |
| `manager_address` | **Required.** Manager IP address or host name. |
| `manager_https_port` | The manager's HTTPS port (default 1517). The agent uses it for enrollment and for everything else. |
| `manager_tls_verification` | How the agent checks the manager's certificate: `auto` (default), `certificate`, `full`, `system` or `none`. See *Verifying the manager*. |
| `notify_time` | Keep-alive interval, in seconds. |
| `auto_restart` | Restart when the manager pushes new centralized configuration. |
| `config_profile` | Profile name(s) the manager can target in `agent.conf`. Default `homeassistant`. |
| `manager_port`, `manager_protocol`, `manager_failover_addresses`, `server_max_retries`, `server_retry_interval`, `time_reconnect`, `crypto_method`, `buffer_enabled`, `buffer_queue_size`, `buffer_events_per_second` | **No effect with Wazuh 5.** A Wazuh 5 agent connects to one manager over HTTPS, and its reconnection and queue are not configurable. They stay in the configuration so that an installation that sets them keeps starting; the app warns when one that matters (a second manager, UDP) is set. |

### Enrollment and identity

| Option | Purpose |
| --- | --- |
| `enrollment_enabled` | Automatic enrollment (the manager is the one in `manager_address`, on `manager_https_port`). |
| `enrollment_password` | The manager's registration password, if it requires one. |
| `enrollment_token` | An enrollment token from the manager's API. It is used once, for the first start (or after **Enroll again**); the agent then keeps the manager's certificate authority and the secret it needs to enroll again. |
| `enrollment_ca_path` | CA certificate to verify the manager's identity, for example `/config/ca.pem`. |
| `enrollment_address`, `enrollment_port` | **No effect with Wazuh 5:** the agent enrolls with the manager it connects to. |
| `enrollment_certificate_path`, `enrollment_key_path` | Agent certificate and key, to prove the agent's identity to the manager. Set both or neither. |
| `enrollment_delay`, `enrollment_use_source_ip` | Wait after enrolling; register with the source IP (leave off behind NAT). |
| `force_reenroll` | Discard the saved key and enroll again on this start. **Turn it off afterwards.** |
| `agent_name`, `agent_groups` | Name in Wazuh and groups to join. |
| `auto_labels`, `agent_labels` | **No effect with Wazuh 5** (it removed labels). |

### Log collection

| Option | Purpose |
| --- | --- |
| `journal_enabled` | Read the host journal at all. |
| `journal_auth`, `journal_kernel`, `journal_homeassistant`, `journal_supervisor`, `journal_errors` | Which parts of the journal to send (default on). |
| `journal_apps`, `journal_all` | Every app's logs, or the whole journal (default off, can be very noisy). |
| `journal_filters` | Extra filters on one journal field each (`field`, `pattern`, `ignore_if_missing`). |
| `ha_core_log_enabled` | Also read `home-assistant.log` in the Home Assistant configuration folder (already in the journal). |
| `log_files` | Extra log files: `path`, `format`, `only_future_events`, `ignore`, `restrict`, `exclude`, `age`, and for the `multi-line-regex` format `multiline_regex`, `multiline_match`, `multiline_replace`, `multiline_timeout`. |
| `log_commands` | Command output as events: `command`, `format`, `frequency`, `alias`. The command runs on the device. |

#### Example: the audit log

Home Assistant OS has the Linux audit daemon enabled (18.3: `auditd.service`, which writes
`/var/log/audit/audit.log` unless the kernel is started with `audit=0`), and ships no audit rules of its own.
The file is where the kernel's audit records go, such as AppArmor denials, and Wazuh has a log format and rules
for it. It is not collected by default, because what it holds depends on the audit rules you load on the device. To
collect it, add to `log_files`:

```yaml
log_files:
  - path: /var/log/audit/audit.log
    format: audit
```

Wazuh's rules then report what they know of it: a sample AppArmor denial line is reported by rule 80730, whose
description says *Auditd: SELinux permission check* although the line is AppArmor's.

#### Example: events that span several lines

Set `format: multi-line-regex` and give `multiline_regex`, the pattern of the line that starts an event, to read
several lines as one event (a Python traceback, for example):

```yaml
log_files:
  - path: /share/myapp/error.log
    format: multi-line-regex
    multiline_regex: ^Traceback
    multiline_replace: wspace
```

`multiline_match` says where an event ends (`start`, the default: just before the next line that matches; `end`: at
the line that matches; `all`: when the whole event matches), `multiline_replace` what the line breaks inside an event
become (`no-replace`, `wspace`, `tab` or `none`) and `multiline_timeout` how many seconds to wait for the next line
(1 to 120, default 5; it must not exceed `age`). These options are refused with any other format.

### File integrity monitoring

| Option | Purpose |
| --- | --- |
| `fim_enabled`, `fim_frequency` | Turn it on, full-scan interval. (`fim_scan_on_start` has no effect with Wazuh 5.) |
| `fim_host_defaults` | Also watch the device's system files: `/etc`, `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`, the boot partition `/mnt/boot`, root's SSH keys `/root/.ssh` and your own apps `/mnt/data/supervisor/addons/local`, with the ignores a Wazuh package ships. Only when monitoring the device. Your own directories are added to these. |
| `fim_directories` | Paths to watch: `path`, `realtime`, `report_changes`, `check_all`, `restrict`, `tags`, `recursion_level`. |
| `fim_ignore`, `fim_ignore_sregex` | Paths and patterns to leave out (defaults skip logs, databases, caches). |
| `fim_nodiff`, `fim_nodiff_sregex` | Paths whose **content is never sent** (default: `secrets.yaml`, `.storage`, `/ssl`; with `fim_host_defaults` also the password files). |
| `fim_max_eps`, `fim_process_priority`, `fim_file_limit` | Throttling, scanner priority, file cap. |
| `fim_diff_disk_quota`, `fim_diff_file_size` | With `report_changes` on, the disk the stored copies of changed files may take (default `1GB`) and the largest file that shows what changed (default `50MB`), as a number and `KB`, `MB` or `GB`. |
| `fim_sync_enabled`, `fim_sync_interval` | Synchronization of the file inventory with the manager. (`fim_sync_max_eps` has no effect with Wazuh 5.) |

`fim_ignore_sregex` uses Wazuh's *simple* regular expressions: `^` and `$` anchor, `|` means
"or", and everything else, including `.`, matches literally.

### Rootkit checks, SCA and inventory

`rootcheck_*` toggle each check and its frequency (`rootcheck_check_files` and `rootcheck_check_trojans` have no
effect with Wazuh 5, which removed those two checks). `sca_host_policy` switches the app's own
checks of the device, and `sca_enabled`, `sca_interval`, `sca_scan_on_start` and
`sca_policies` control security configuration assessment in general (list your own policy files in
`sca_policies`, and turn `sca_enabled` on to run them). `inventory_*` toggle the inventory sections and the
interval.

| Option | Purpose |
| --- | --- |
| `sca_host_policy` | Assess the device against the app's own policy (see *Configuration assessment*). On by default, and independent of `sca_enabled`, which runs your own policies. Only when monitoring the device. |
| `inventory_host_details` | Report the device's processes, listening ports, user accounts, groups and services (on by default). Only when monitoring the device. |
| `inventory_core_packages` | Include the Python packages Home Assistant Core and the Supervisor run on in the inventory (on by default). They are what Wazuh's vulnerability detection can match on a Home Assistant device. The app finds both through their processes, and says in its log when it has found them. Only when monitoring the device. |
| `inventory_ports`, `inventory_processes` | The same for the app's own container; only used when `monitor_host` is off. |
| `inventory_packages` | Installed packages of the standard package managers (dpkg, rpm, apk) and of Python and npm in their usual places. Home Assistant OS has none of its own (see *Limits*); for the app's own container it lists the Debian packages of its image. |

The rootkit checks for hidden processes and hidden ports are off by default: on a device that runs
many containers they can raise false alarms. They are meaningful on the device, so turn them on if
you want them.

### Response and advanced

| Option | Purpose |
| --- | --- |
| `active_response_enabled` | Let the manager run response scripts on the agent. They run on the device. Off by default. |
| `allow_remote_commands` | Let the manager push command execution settings. **Off by default**; see *Security*. |
| `debug_level` | 0 normal, 1 debug, 2 verbose. |
| `log_max_size_mb` | The agent's own log files are trimmed above this size. |
| `use_custom_ossec_conf` | Use `/config/ossec.conf` verbatim. |

### Characters that are not allowed

The Wazuh configuration format cannot represent a few characters inside values, so the
app refuses them with a clear message instead of writing a broken file: **`<`**, line
breaks, and a single backslash at the very end of a value. Everything else, including `&`,
quotes and backslashes elsewhere, is written exactly as you typed it (type a regular
expression once; do not double its backslashes). If you need `<`, use `ossec_extra.conf`.

## The app's configuration folder

The app mounts its own configuration folder, read-only, at `/config`. Open it with the
File editor or Samba app (look for a folder ending in `_wazuh_agent` under `addon_configs`;
newer Home Assistant versions call the share `app_configs`). Files you can put there:

| File | Effect |
| --- | --- |
| `ossec_extra.conf` | Extra `<ossec_config>` blocks appended to the generated configuration. Use it for anything without an option. Write the device's own paths in it. |
| `local_internal_options_extra.conf` | Extra lines appended to Wazuh's `local_internal_options.conf`. |
| `ossec.conf` | A complete configuration, used instead of the generated one when `use_custom_ossec_conf` is on. |
| Certificates, policies | Anything you reference by path in the options: CA and agent certificates (`/config/ca.pem`), SCA policies (`/config/sca/home-assistant.yml`). |

Example `ossec_extra.conf`:

```xml
<ossec_config>
  <localfile>
    <log_format>syslog</log_format>
    <location>/share/myapp/app.log</location>
  </localfile>
</ossec_config>
```

## Security

### Why the security rating is low

Home Assistant rates every app from 1 to 8 by the access it asks for. This app is rated **3**, and
that is deliberate: it is the Wazuh agent of the device, not of a container, and a container cannot
see the device it runs on. An agent installed on the device runs as root and sees everything; this
app asks Home Assistant for what it takes to do the same, and the rating reports that.

| Setting | What it gives the app | What the agent uses it for |
| --- | --- | --- |
| `host_pid` | The device's process namespace (Home Assistant applies it only while **Protection mode is off**) | Seeing the device's processes, and reaching the device's file system to run the agent in it |
| `host_network` | The device's network | The device's real address, its interfaces and its listening ports, instead of the container's |
| `host_uts` | The device's host name | Reporting the device's name |
| `SYS_PTRACE` | Reading the namespaces of processes that hold more privileges than the container (the kernel refuses otherwise, whatever the user) | Finding and joining the device's file system |
| `SYS_ADMIN` | Joining the device's mount namespace, and mounting inside a private copy of it | Running the agent in the device's file system, with the private overlay below |

With Protection mode off, the Supervisor writes a warning to its log every time the app starts ("running with disabled protected mode"); that is this, and expected.

**Treat the app as having root on the device.** Wazuh agents do on any machine they monitor, and
this one is no different. What it does not ask for: full access to the hardware, the Docker API,
published ports, or a Supervisor role above the default (it makes info calls only, for the agent name
and the labels). A custom **AppArmor profile** still limits what the app's processes may signal and
trace, and denies the kernel's memory image and the sysrq trigger. The image is built from a
**digest-pinned Debian base**, and the agent is installed from Wazuh's official apt repository: the
build fails if the repository's signing key ever differs from the pinned fingerprint.

The security rating Home Assistant shows is computed from the app's declared access, so
`monitor_host: false` does not raise it. Home Assistant applies `host_network`, `host_uts` and the
capabilities whatever Protection mode says; only the device's process namespace depends on it. With
Protection mode on and `monitor_host` off, the agent sees the app's own container.

### How the agent runs on the device

Home Assistant OS is a read-only image with no package manager, so the agent cannot be installed in
it. Instead the app starts the agent's daemons from its own data folder (which the device sees
under `/mnt/data/supervisor/addons/data/...`), inside a **private copy of the device's mount
namespace**. In it, every path is the device's own, exactly as for an agent installed there. The
private copy has three things laid over the device's files, and only the agent sees them:

- the device's account files with one more line each, for the `wazuh` account every Wazuh package
  creates (the agent drops to it), and
- on ARM, a `/proc/cpuinfo` with the CPU's name added (Wazuh reads the name only from there, and ARM
  kernels do not print it), and
- an empty `/home` with a folder for Home Assistant Core and one for the Supervisor, which Wazuh reads as
  the places where a user keeps Python packages and which lead to the Python packages of those two
  programs. Home Assistant OS's own Python has none of their packages; Core and the Supervisor are
  containers, and their file systems are reachable through their processes (`/proc/<pid>/root`), read-only as
  the agent uses it. The app keeps the links current when either restarts, and finds the processes by the way
  Home Assistant's containers start them (`python3 -m homeassistant`, with or without the options before `-m`
  that Home Assistant adds from time to time, and `python3 -m supervisor`).

Nothing about the device is changed: the app's own data folder is the only thing it writes on it, the
overlay mounts cannot propagate back (the tests check the real device's account files, `cpuinfo`, `/home`
and mount table afterwards), and when the app stops, the agent's processes are stopped with it.

The agent's processes are supervised by the app, not by the device: a Wazuh 5 agent reloads itself, when the
manager pushes new configuration, by running its own `bin/wazuh-control`, which would start daemons the app does
not supervise (and, on the device, outside the device's file system). The app installs a `wazuh-control` that
asks the app to restart the agent for a reload or restart, and hands every other command to Wazuh's own
script.

### Permissions, and how they were checked

Wazuh's documentation lists what an agent needs from the **network** (outbound 1517/tcp, over HTTPS, to
enroll and to send events) and nothing about Linux capabilities, so the
test suite measures them: against a real manager, in a plain container, the agent enrolls, connects
and runs all five daemons with only `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETGID`, `SETUID` and `KILL`,
with the reduced set a current Supervisor leaves a container, and not at all with none. Running on the
device adds `SYS_PTRACE` and `SYS_ADMIN` (and `SYS_CHROOT`, which every container has by default).

What the agent can read is decided by the device it runs on; the folders Home Assistant maps into the
app (configuration and certificates, read-only) and the host journal are also there for the
container-only mode.

### What your Wazuh manager can do

An agent trusts its manager. The manager can push centralized configuration to this agent, including
extra files to monitor, and **with the agent on the device that means files of the whole device**.
The defaults limit the damage of a compromised or mistaken manager: the content of `secrets.yaml`,
`.storage`, `/ssl` and the password files is never sent (`fim_nodiff*`), `allow_remote_commands` is
off (so the manager cannot make the agent run commands), and active response is off. Turn the last two
on only if you need them, and know that they then act on the device. Keep your manager patched and its
enrollment protected with a registration password.

### Secrets

The registration password is written to a file readable only by root and the agent's
account and is never written to the configuration file, the log or a command line. An enrollment token is
handed to the agent in a file only root can read, which the agent consumes at its first start and the app removes
afterwards; it too is never written to the configuration file or the log, and the app keeps nothing of it but the
option you typed. The
agent's key is stored in the app's persistent storage and is included in Home Assistant
backups: restore a backup only onto the device it came from, or two devices would claim
the same Wazuh identity.

## Updating

Updating the Wazuh agent means a **new version of this app**: the agent is part of the
image and is never replaced while the app runs. Home Assistant shows the update in the
normal way (and you can enable automatic updates). Each release's changelog says which
Wazuh agent version it contains. A scheduled job in the project's repository checks
weekly and opens a change when Wazuh has published a new stable agent; it is tested against
a real manager and scanned before it is released.

**Update your Wazuh manager first** when an update moves to a newer Wazuh minor version
(for example 5.0 to 5.1), because the manager must not be older than the agent.

The agent keeps its identity and databases across updates.

## Backups

The app uses *cold* backups (it is stopped while the backup runs), so the agent's
databases are consistent. A restored backup comes back with the agent's key; see *Secrets*.

## Troubleshooting

- **More detail:** set `debug_level` to 1 or 2 and restart; the agent's own log is shown in
  the app's **Log** tab.
- **The app starts but nothing is monitored:** the status page says **Host access is needed**. Turn
  Protection mode off on the Info tab and restart the app.
- **No journal events:** the app log says `Host journal found; using its machine ID...` when
  it runs in the container, or the journal is the device's own when it runs on the device. If there
  is nothing, check that the app was updated to a version declaring `journald`.
- **No Python packages in the inventory, or the vulnerability panels show nothing:** open the app's
  **Log** tab. It says, once, whether it found Home Assistant Core and the Supervisor
  (`Home Assistant Core (process 1234): its Python packages are in the inventory.`) or did not
  (`... is not among the device's processes`). In the Wazuh dashboard the packages are in the agent's
  inventory data, under *Software*; the vulnerability panels count only packages with a known vulnerability, so
  they can be empty while the packages are there. Before 1.0.4 the app did not recognise Core of Home Assistant
  2026.9 and later, whose command line changed, and listed nothing.
- **Configuration assessment is empty:** it needs the agent to run on the device (not `monitor_host: false`),
  the option `sca_host_policy` on, and a few minutes after the app starts for the first scan to reach the manager.
  The Log tab shows `sca: INFO: Scan started` and `Scan ended`, and no `skipped` line for
  `home_assistant_os`. The Debian policy that comes with Wazuh is loaded and skipped each time
  (`Policy "cis_debian7" skipped: its requirements are not met`); that is expected.
- **Alerts carry other paths than before 1.0.3:** file integrity paths are the device's own now (for
  example `/mnt/data/supervisor/homeassistant/configuration.yaml`); adjust rules and dashboards that
  match the old ones.
- **File integrity "inotify" messages:** real-time watching is limited by the host's
  `fs.inotify.max_user_watches`. Watch fewer directories in real time, or set
  `realtime: false` for large ones.
- **Several Home Assistant installations:** give each its own `agent_name`.
- **Check the generated configuration:** it is rewritten at every start; compare with your
  options if something is not applied.
