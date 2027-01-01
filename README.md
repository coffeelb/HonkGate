# HonkGate

**HonkGate** (`luci-app-honkgate`) is a minimal, lightweight OpenWrt LuCI frontend for [honk](https://github.com/daeuniverse/honk) (`honk-core`).

It pairs **LuCI as the single source of truth** with **honk's native eBPF TC + NFQUEUE transparent proxy engine**, **Clash-compatible API + Zashboard**, and **zero-touch firewall / dnsmasq integration** (no custom nftables redirect tables, no policy routing tables, no dnsmasq config rewrites).

> [!NOTE]
> The LuCI layout takes inspiration from [HomeProxy](https://github.com/immortalwrt/homeproxy). Core engine and OpenWrt packaging references come from [daeuniverse/honk](https://github.com/daeuniverse/honk) and [daeuniverse/openwrt-packages](https://github.com/daeuniverse/openwrt-packages).

---

## Highlights & Features

- **Single Source of Truth (`--store file` + Clash API + Zashboard)**
  - LuCI owns UCI (`/etc/config/honkgate`) and raw `/etc/honkgate/config.dae`, compiling the runtime file to `/var/run/honkgate/honk.dae` (`0600`) via OpenWrt `ucode`.
  - Enables `experimental.clash_api` (Zashboard, defaulting to `dist-no-fonts.zip` to save router flash) and `experimental.cache_file { enabled: true }` so Selector choices, Clash mode, and latency samples persist in `/etc/honkgate/data/state/honk.db` across restarts and upgrades.
  - Disables `native_api` / `--store db` to avoid dual-write conflicts and keep binary size minimal.

- **Zero-Touch eBPF Transparent Proxy**
  - Uses honk's built-in Linux TC eBPF + NFQUEUE datapath directly — no `table inet` nftables redirect layer, no `ip rule` / `ip route` policy routing, no `cn.nft` maintenance, and no `dnsmasq` config modification (anti-loop protection `pname(dnsmasq) -> direct(must)` and private/multicast `direct(must)` rules are always prepended automatically).
  - Unselected LAN/VLAN interfaces never receive a TC hook and bypass proxying natively.

- **Multi-Protocol Node Management & Batch Share-Link Import**
  - Supports **Hysteria2** (port hopping `mport`/`mhop`, Salamander obfs, bandwidth), **VLESS** (`tcp`/`ws`/`grpc`/`xhttp`, TLS/REALITY `pbk`/`sid`/`spx`, `xtls-rprx-vision`, `packetEncoding`), **Trojan**, **Shadowsocks** (SIP002), **TUIC**, **AnyTLS**, **SOCKS5**, **VMess**, **Juicity**, **WireGuard**, and **Raw Link / Proxy Chain** (`node_a -> node_b`).
  - Client-side batch share-link importer (`hy2://`, `hysteria2://`, `vless://`, `trojan://`, `ss://`, `tuic://`, `anytls://`, `socks5://`, `vmess://`, `juicity://`, `wireguard://`), explicitly rejecting unsupported `http://` outbounds.

- **Native Subscriptions (`subscription {}`) + Score v2 Auto-Selection**
  - Compiles subscriptions into honk `subscription {}` with configurable interval, User-Agent, offline body caching, and `route` (`direct`, `routing`, or any enabled manual node — automatically synthesizing a hidden single-member pull group `pull_<node>`).
  - Compiles Rust regex include/exclude filters (`filter` / `exclude_filter`) into the auto-synthesized `auto` (`policy: score`, Score v2) group alongside `manual` (`policy: selector`, falling back to `auto` via `final: auto` when subscriptions are also enabled) and a clean group-only `main-out` (`policy: selector`, prioritizing `manual` when manual nodes exist, with `interrupt_connections: true` on the synthesized selectors) when `config.dae` omits a custom `group {}`.

- **LAN Access Control (ACL) & Global Proxy Clients**
  - Supports **All LAN devices**, **Bypass listed devices**, and **Proxy listed devices only** by MAC, IPv4, IPv6, or CIDR, compiled directly into `routing {}` (`mac(...)`, `sip(...)`, `direct(must)`) plus optional `dns.routing` fallback for bypassed IPs.
  - Supports **Global proxy clients** skipping mainland direct rules (automatically merged into the allowlist in `proxy` mode and conflict-checked in `bypass` mode).

- **Safety & Runtime Supervision**
  - Pre-flight checks in both LuCI and `/etc/init.d/honkgate`: `dae` / standalone `honk` mutual exclusion (`dae0`/`daens`), Linux 6.12+ kernel check, BTF availability check, cgroup v2 check, automatic `bpffs` mount, and geodata detection.
  - `START=99` / `STOP=01` procd supervision with `RLIMIT_NOFILE=1048576`, 128 KiB rolling log trimmer, and automatic WAN-change SIGHUP refresh.

---

## Repository Structure

```text
.
├── luci-app-honkgate/     # HonkGate LuCI app (4-page UI, rpcd, init.d, config-helper.uc, zh_Hans i18n)
├── honk-core/             # Self-maintained OpenWrt package for honk-core (clash-api + ebpf, PROVIDES:=honk)
└── vmlinux-btf-builtin/   # Virtual provider for kernels with built-in /sys/kernel/btf/vmlinux
```

---

## Requirements

- OpenWrt / ImmortalWrt on **x86_64** or **aarch64**
- **Linux kernel 6.12+** with **cgroup v2**, **bpffs** (`/sys/fs/bpf`), and kernel **BTF** (`/sys/kernel/btf/vmlinux` or `vmlinux-btf`)
- Kernel modules: `kmod-veth`, `kmod-sched-core`, `kmod-sched-bpf`, `kmod-nft-core`, `kmod-nft-queue`, `kmod-nfnetlink-queue`, `kmod-nf-conntrack`
- `honk-core` built with the **`clash-api`** feature enabled if you want the Zashboard dashboard (enabled by default in this repo's `honk-core/` package and upstream `clash-api` / `full` builds)
- Must not run simultaneously with `dae` (both share `dae0` / `daens`)

---

## Build & Installation

Clone this repository into your OpenWrt buildroot under `package/`:

```bash
git clone https://github.com/coffeelb/HonkGate.git package/HonkGate
make menuconfig
```

Select the packages in `menuconfig`:
- `LuCI` -> `3. Applications` -> `luci-app-honkgate` (Geo data can be downloaded in-app via **Download data** / **Update data** using MetaCubeX `geoip-lite.dat` + full `geosite.dat`, or optionally provided by `v2ray-geoip` and `v2ray-geosite` if full country GeoIP codes are needed)
- `Network` -> `Web Servers/Proxies` -> `honk-core` (lightweight `clash-api` + `ebpf` build; optional if using upstream `honk`)
- `Kernel` -> `vmlinux-btf-builtin` (for kernels carrying built-in BTF such as ImmortalWrt; official OpenWrt kernels use detached `vmlinux-btf`)

Compile:

```bash
make package/HonkGate/honk-core/compile V=s
make package/HonkGate/luci-app-honkgate/compile V=s
```

---

## Quick Start

1. Open LuCI and go to **Services -> HonkGate -> Node management**.
2. Add one or more **Custom nodes** (manually or via **Import share links**) and/or add a **Subscription**, then click **Save & Apply**.
3. Go to **Proxy settings**, click **Download data** to fetch Geo data (`geoip-lite.dat` saved as `geoip.dat` + full `geosite.dat`), verify **LAN interfaces** (`br-lan`), **WAN interface** (`auto`), and optional **Dashboard** (Zashboard), enable **Proxy switch**, and click **Save & Apply**.
4. *(Optional)* Customize `dns {}`, `routing {}`, or optional `group {}` / `assets {}` / advanced `global {}` tuning keys in **Configuration editor** and click **Save & Apply**, then check connectivity & logs in **Status & logs**.

---

## Key Paths

- UCI config (preserved across `sysupgrade`): `/etc/config/honkgate`
- User DAE config (preserved across `sysupgrade`): `/etc/honkgate/config.dae`
- Persistent data directory (Geo data, state DB, subscription cache, Zashboard; preserved across `sysupgrade`): `/etc/honkgate/data/`
- Compiled runtime config (`0600`): `/var/run/honkgate/honk.dae`
- Runtime logs (in RAM `/var/log`, 128 KiB rolling trim): `/var/log/honkgate/honkgate.log`, `/var/log/honkgate/honk.log`

---

## License

- `luci-app-honkgate` and `honk-core` packaging are licensed under [GPL-3.0-only](LICENSE).
- `vmlinux-btf-builtin` is licensed under `GPL-3.0-or-later`.
