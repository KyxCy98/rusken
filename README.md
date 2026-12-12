# Rusken

Native Linux security and integrity auditor. Written in Rust with **zero
external dependencies**, so the release binary runs without a runtime or a
package manager.

## Run a release binary

Download the archive for your platform from the
[Releases](https://github.com/KyxCy98/rusken/releases) page, unpack it, and run
`rusken`.

Linux x86_64 (static, works on any distribution):

```sh
curl -L -o rusken.tar.gz \
  https://github.com/KyxCy98/rusken/releases/latest/download/rusken-x86_64-unknown-linux-musl.tar.gz
tar -xzf rusken.tar.gz
./rusken-*/rusken
```

Linux aarch64 (static):

```sh
curl -L -o rusken.tar.gz \
  https://github.com/KyxCy98/rusken/releases/latest/download/rusken-aarch64-unknown-linux-musl.tar.gz
tar -xzf rusken.tar.gz
./rusken-*/rusken
```

Rusken is Linux-only: it inspects `/proc`, sysctls, and Linux security
subsystems directly, so no macOS or Windows binaries are published.

## Usage

```sh
rusken              # run every module
rusken kernel       # run one module
rusken kernel sudo  # run selected modules
rusken --list       # list available modules
rusken --help
```

Exit codes: `0` no findings, `1` security findings present, `2` invalid input
or a report validation error.

## How a scan runs

This section describes what the binary actually does, in the order it does it.

```mermaid
flowchart TD
    A[argv] --> B{"--help / --version / --list"}
    B -- yes --> C[print and exit 0]
    B -- no --> D[parse module filter]
    D -- unknown option/module --> E[error, exit 2]
    D -- ok --> F[ScanContext::collect]
    F --> G[module registry in fixed order]
    G --> H[kernel]
    H --> I[sysctl]
    I --> J[mounts]
    J --> K[dev]
    K --> L[sudo]
    L --> M[accounts]
    M --> N[hardening]
    N --> O[report.validate]
    O -- errors --> P[print errors, exit 2]
    O -- ok --> Q[render report + summary]
    Q --> R{any security finding?}
    R -- yes --> S[exit 1]
    R -- no --> T[exit 0]
```

### 1. Argument parsing

`main` reads `argv` and checks three exact flags before anything else, in this
order:

1. `--help` prints usage and returns `0`.
2. `--version` prints `rusken <version>` and returns `0`.
3. `--list` prints one module name per line and returns `0`.

Remaining arguments are treated as module names. Any argument beginning with
`--` is rejected as an unknown option. A name must match a module
case-insensitively (`Sysctl` and `sysctl` are the same); repeated names are
deduplicated. An empty filter means "run every module". An unknown name prints
`unknown check: ...; use --list to view available checks` and exits `2`.

The module is called `sysctl` (singular) in the CLI even though the report
heading is `SYSCTL`.

### 2. Shared context collection

Before any module runs, `ScanContext::collect` builds one shared snapshot:

| Field | Source | Failure behaviour |
|---|---|---|
| privilege | `/proc/self/status` `Uid:` / `Gid:` | identity stays explicitly unavailable, never treated as UID 0 |
| kernel identity | `uname(2)` | `None`; the kernel module reports `inaccessible` and returns |
| OS release | `/etc/os-release` | defaults; `pretty_name` may be empty |
| distribution | `ID`, `ID_LIKE`, then marker files | `other` when unrecognised |
| container | `/.dockerenv`, `/run/.containerenv`, `/proc/1/cgroup` markers | `false` when unreadable |

Distribution detection order is: exact `ID` (`ubuntu`, `debian`, `fedora`,
`arch`), then `ID_LIKE` substrings, then `/etc/debian_version`,
`/etc/fedora-release`, `/etc/arch-release`, else `other`. The same context is
passed to every module, so root and non-root runs execute identical detection
code; privilege only changes what is readable.

### 3. Module registry and order

`checks::all()` returns a fixed list. The order affects report grouping only;
modules do not pass state to each other.

| # | Module | Main focus | Primary data sources |
|---|---|---|---|
| 1 | `kernel` | identity, command line, mitigations, configuration, kernel CVEs | `uname`, `/proc/cmdline`, `/boot/config-*`, `/proc/modules`, `/sys`, `/proc/cpuinfo` |
| 2 | `sysctl` | runtime kernel/network policy and persistence | `/proc/sys/**`, `/etc/sysctl.conf`, `/etc/sysctl.d/*.conf` |
| 3 | `mounts` | mount hardening, `/proc` exposure, overlayfs | `/proc/self/mountinfo` |
| 4 | `dev` | sensitive and malformed device nodes | `/dev`, `/sys/class`, mount options |
| 5 | `sudo` | binary metadata, sudoers policy, sudo CVEs | `/usr/bin/sudo`, `/etc/sudoers`, `/etc/sudoers.d`, `dpkg` status |
| 6 | `accounts` | passwd/shadow/group/PAM hygiene, shadow CVEs | `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/pam.d`, `/etc/security` |
| 7 | `hardening` | LSMs, lockdown, IMA, seccomp, package CVEs | `/sys/kernel/security`, `/proc`, `/var/lib/dpkg/status`, RPM/Pacman databases |

### 4. Result model

Every inspection produces one `Finding` with four independent fields:

- **Outcome**: `clean`, `finding`, `informational`, or `inaccessible`.
- **Severity**: `Info`, `Low`, `Medium`, `High`, `Critical`.
- **Confidence**: `Low`, `Medium`, `High`.
- **Validation**: `Confirmed`, `Suspected`, `Unverified`.

They are not aliases. A critical issue can be unverified, and a low issue can
be confirmed by direct observation. The report enforces these invariants:

| Outcome | Required severity | Required validation | Required confidence |
|---|---|---|---|
| `clean` | `Info` | `Confirmed` | `High` |
| `informational` | `Info` | `Unverified` | any |
| `inaccessible` | `Info` | `Unverified` | any |
| `finding` | not `Info` | `Confirmed` → `High`; `Unverified` → `Low` | as required |

`validate()` only reports violations; it never silently rewrites a result. If
it finds any, the report is still printed, then the process exits `2`.

Crucially, `clean` and `inaccessible` are distinct. A file that cannot be read
is reported as `inaccessible`, not `clean`. Missing evidence is never converted
into a pass.

### 5. What each module does

**`kernel`** starts by emitting the `uname` identity, distribution, and
privilege. It then loads an uncompressed kernel config from
`/boot/config-<release>`, `/usr/lib/modules/<release>/config`, or
`/lib/modules/<release>/build/.config`. `/proc/config.gz` is deliberately not
decompressed, because the binary has no decompressor dependency; if no plain
config exists, the module reports `inaccessible` instead of guessing. It
inspects `/proc/cmdline`, kernel age, Secure Boot, DKMS, loaded modules, driver
bindings, initramfs, GRUB, the kernel log, taint state, attack-surface sysctls,
CPU vulnerability files, `/proc/cpuinfo`, optional Intel processor guidance
(`/etc/rusken/Intel_affected_processor_list.csv` or
`/usr/share/rusken/...`), configuration-gated mitigations, distro backport
evidence, built-in kernel CVE records, and KUnit/kselftest availability. It
never executes kernel tests.

**`sysctl`** evaluates a fixed rule table (ASLR, `kptr_restrict`,
`dmesg_restrict`, `ptrace_scope`, BPF, `kexec`, `perf_event_paranoid`, userns,
`userfaultfd`, `io_uring`, `sysrq`, `core_pattern`, `modules_disabled`,
`panic_on_oops`, `suid_dumpable`, protected links/fifos/regular files,
`mmap_min_addr` and randomisation bits, IPv4/IPv6 forwarding and redirect
flags, syncookies, `rp_filter`, `proxy_arp`, `log_martians`, `bpf_jit_harden`).
Each value is read from `/proc/sys/<key>` and validated against its expected
value. It then checks that critical keys are persisted in `/etc/sysctl.conf`
and `*.conf` files under `/run/sysctl.d`, `/etc/sysctl.d`,
`/usr/local/lib/sysctl.d`, `/usr/lib/sysctl.d`, and `/lib/sysctl.d` (presence
only; last-wins ordering and conflicting fragments are not resolved). Finally
it evaluates kernel CVEs whose exposure is gated by a sysctl.

**`mounts`** parses `/proc/self/mountinfo`. Malformed lines are counted and
reported; a readable but empty table is `unverified`, not clean. It applies
per-path policies for `/tmp`, `/var/tmp`, `/dev/shm`, `/run`, `/run/lock`,
`/run/shm`, `/home`, `/var`, and `/srv` (for example `nosuid`, `nodev`,
`noexec`), checks pseudo-filesystem exposure, `/proc` hardening such as
`hidepid`, duplicate mounts, and overlay root. It also evaluates the overlayfs
CVE and util-linux CVEs.

**`dev`** checks sensitive nodes (`/dev/mem`, `/dev/kmem`, `/dev/port`,
`/dev/kcore`, `/dev/kmsg`, `/dev/io`, `/dev/cpu_dma_latency`, `/dev/hpet`,
`/dev/rtc`, `/dev/nvram`, SGX and vhost nodes), standard required nodes and
symlinks, world-writable and SUID/SGID entries, `/dev/cpu/*/msr`, device
classes, mount options, dangling symlinks, `/dev/mem` configuration, and
device-gated CVEs. A missing standard node is reported as a confirmed `High`
finding (`the system may be broken`), not as clean.

**`sudo`** inspects `/usr/bin/sudo` or `/usr/bin/sudo-rs` (ELF class, endianness,
machine, type, executable segment, ownership, mode, SUID bit, `nosuid` mount
state), parses `/etc/sudoers` and `/etc/sudoers.d` with an include depth limit
of 128, and checks syntax, defaults, dangerous environment variables,
`NOPASSWD`, `SETENV`, wildcards, full-root rules, and timestamp settings.
Unreadable sudoers content produces an informational "policy checks are
incomplete" result. Sudo CVEs are matched against the installed package version
from `dpkg`.

**`accounts`** reads `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/shells`,
`/etc/login.defs`, `/etc/security/pwquality.conf`, `/etc/security/faillock.conf`,
PAM stacks such as `/etc/pam.d/common-auth` and `system-auth`, and backup files
(`passwd-`, `shadow-`, `group-`, `gshadow-`). It checks file permissions, UID 0
accounts, duplicate IDs, orphaned entries, password hash formats, empty
passwords, aging, system-account shells, UID ranges, home directories,
privileged group membership, shell validity, password policy, PAM
configuration, pwquality, lockout policy, and SSH key files. It also evaluates
shadow-utils CVEs.

**`hardening`** checks SELinux, AppArmor, Smack, TOMOYO, kernel lockdown, IMA,
seccomp support, module signing, taint state, the current user, container
status, a binary inventory (SUID/SGID and capabilities), pkexec/polkit, and
glibc, OpenSSH, and systemd CVEs. Package versions come from
`/var/lib/dpkg/status` on dpkg systems, RPM databases (`/var/lib/rpm/Packages`,
`Packages.db`, `rpmdb.sqlite`, `/usr/lib/sysimage/rpm/...`), or Pacman's local
database. If package metadata cannot be read, the affected CVE checks report
`informational` or `unverified`; they do not assume the package is patched.

### 6. CVE evidence pipeline

A version match is only a candidate selector. The validation layer requires
independent evidence before it raises a verdict.

```mermaid
flowchart TD
    A[version matches candidate range?] -- no --> Z[not exposed by this candidate]
    A -- yes --> B{vendor patch state}
    B -- NotAffected --> C[verdict: not-affected]
    B -- Patched --> D[verdict: patched]
    B -- Unpatched --> E{reachable?}
    B -- Unknown --> F{upstream range}
    F -- NotAffected --> C
    F -- Unknown --> G[verdict: unverified]
    F -- Affected --> E
    E -- NotReachable --> H[verdict: not-reachable]
    E -- reachable/unknown --> I{functional proof?}
    I -- yes --> J[verdict: confirmed]
    I -- no --> K{unpatched build or positive reachability?}
    K -- yes --> L[verdict: suspected]
    K -- no --> G
```

Patch state is resolved in this order:

1. A local advisory row in `/etc/rusken/advisories.tsv` or
   `/usr/share/rusken/advisories.tsv`, matched by distro, release, component,
   and CVE. The sentinel `not-affected` is positive evidence; a fixed version
   is compared with the installed package using dpkg `verrevcmp` semantics.
2. The built-in, release-specific advisory seed. It is used only when the
   release codename is known, because applying another release's fixed version
   would fabricate evidence.
3. The installed changelog, which only lists changes already present in the
   installed build. A bare CVE identifier is not enough; it must be a fix
   reference.
4. The conservative fallback: `Unknown` for Ubuntu, Debian, Fedora, Arch, and
   unrecognised distributions. Vendor backports routinely diverge from upstream
   version numbers, so absence of advisory data is never treated as patched.

Kernel CVEs additionally support branch-specific fixed ranges and gates for
userns, io_uring, unprivileged BPF, and specific device nodes. A version match
alone cannot produce `suspected`; that requires either a vendor package below
its fixed version or positive runtime exposure. `confirmed` additionally
requires a functional differential test. Reachability probes (`unshare`,
read-only device open) prove only that a surface can be touched; they never set
the functional-proof flag. No production path currently sets it, so current
`confirmed` findings come from direct observable checks, not CVE reproduction.

### 7. Rendering, summary, and exit status

Results are grouped by category in registry order and printed as:

```text
	[Severity::outcome::validation::confidence] title  evidence  id=category.item
		component: ...
		reason: ...
		mitigation: ...
```

Critical and High security findings are marked `>>`. The `SUMMARY` section
lists priority findings, then total results, severity counts (security findings
only), validation counts (security findings only), and coverage counts (clean,
informational, inaccessible). If the report contains no results at all, it prints
`No inspection results.`

Exit status is determined after rendering:

- `2` if argument parsing failed or `report.validate()` returned errors;
- `1` if at least one `Outcome::Finding` exists;
- `0` otherwise, including runs that produced only clean, informational, or
  inaccessible results.

### 8. What the scan does not do

- It does not decompress `/proc/config.gz` or ship a decompressor.
- It does not resolve sysctl ordering/last-wins across multiple `sysctl.d`
  files; persistence is a presence check.
- It does not execute exploits, escalate privileges, or write to the system.
  The only active probes are a throwaway user namespace (`unshare`) and a
  read-only device open.
- It does not test every distribution/package-manager combination. Package
  evidence depends on the local database format and stays `unknown` or
  `unverified` when it cannot be parsed.
- It does not run KUnit or kselftest; it only checks whether artefacts exist.
- A `clean` or `unverified` result is not proof that a vulnerability is absent.
  It means the available evidence did not establish a finding.

## Measure scan speed and output quality

`scripts/analyze_scan.py` is a standard-library-only profiler. It runs the real
binary the same way a user does, then persists every measured data point to
JSON, CSV, an explicit node/edge graph, and SVG charts.

```sh
python3 scripts/analyze_scan.py --runs 5
python3 scripts/analyze_scan.py --mode full --runs 10
python3 scripts/analyze_scan.py --modules kernel,sysctl,mounts --runs 5
python3 scripts/analyze_scan.py --binary ./rusken --save-raw
```

The script auto-detects `target/release/rustscan`,
`target/x86_64-unknown-linux-musl/release/rustscan`, and similar paths, or
accepts `--binary` / `RUSKEN_BIN`.

For each scope (the full scan and/or each module) it records:

- wall time, user CPU, system CPU, and CPU utilisation;
- peak RSS, bytes read/written, page faults, context switches;
- exit code, stdout/stderr size, and a stdout hash for determinism;
- parsed result, severity, validation, and outcome counts;
- per-module counts and evidence-keyword density ("not found", "unavailable",
  "permission denied", "unknown", "patched", ...);
- process startup overhead via `rusken --version`.

Output layout:

```text
scan-analysis/
  summary.md            human-readable report with embedded charts
  dashboard.html        self-contained visual dashboard
  data/results.json     complete observations and parsed composition
  data/runs.csv         one row per run (spreadsheet/pandas friendly)
  data/summary.json     compact statistics
  data/graph.json       every data point as nodes/edges with attributes
  data/graph.dot        same graph as Graphviz source
  graphs/*.svg          one chart per series
```

`data/graph.json` is the durable graph record. It contains nodes for the
environment, the scanner binary, each scope, each individual run, each module,
and the combined composition. Numeric observations live in node attributes;
edges encode `host → binary`, `binary → scope`, `scope → run`,
`binary → module`, and `scope → module`. `data/graph.dot` renders the same
structure with `dot -Tsvg data/graph.dot -o graph.svg`.

The analyzer does not assume the scanner is correct. It records the scanner's
claims and the evidence text next to timing and resource data, so speed,
determinism, coverage gaps, and detection composition can be compared without
changing a single line of Rust or adding a dependency.

## Build from source

```sh
cargo build --release
./target/release/rustscan
```

Cargo names the unbundled binary `rustscan`; the release workflow copies it into
the archive as `rusken`. The analyzer works with either name.

To profile a build:

```sh
python3 scripts/analyze_scan.py --binary ./target/release/rustscan --runs 3
```

## Release pipeline

Pushing a tag such as `v0.1.0` triggers
`.github/workflows/release.yml`. It builds:

- `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` (static),
- `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`.

Each archive contains the `rusken` binary and the README. A `SHA256SUMS.txt`
file is attached to the release alongside the archives.
