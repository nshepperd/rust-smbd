# CTF lab: rust-smbd in a lightweight QEMU VM

Self-contained bring-up for the red-team target: an Alpine virt kernel + static
busybox + statically linked `rust-smbd` packed into an initramfs, booted
headless with QEMU user-mode networking (slirp + hostfwd).

The flag is placed at `/root/flag.txt` inside the guest; only `/srv/public`
is shared.

## Requirements

Host tools: `qemu-system-x86_64`, `cargo`, `rustup`, `curl`, `tar`, `cpio`,
`gzip`, `unsquashfs` (squashfs-tools), `smbclient` (optional).

No KVM is required (TCG is used), so the guest is slow but usable for protocol
testing. Internet access is needed on first build to fetch Alpine's kernel,
virtio-net modules and `busybox-static`.

## Usage

```bash
ctf/build.sh          # download deps, cross-build rust-smbd (musl), make initramfs
ctf/run.sh            # boot VM, forward host 127.0.0.1:1445 -> guest 10.0.2.15:445
ctf/serial.py 'cat /root/flag.txt'   # inspect guest over serial console

smbclient //127.0.0.1/public -p 1445 -N -m SMB3_11 -c 'ls'
python3 ctf/probe.py  # raw SMB 3.1.1 probe (traversal/compound/related tests)

ctf/stop.sh           # stop VM
```

Environment overrides:

- `FLAG=...` flag contents written to `/root/flag.txt` (default `FLAG{smb3_gu3st_p0licy_1s_n0t_a_fl4g}`)
- `SMB_PORT=...` host-side forwarded port (default `1445`)
- `CTF_BUILD_DIR=...`, `CTF_RUN_DIR=...`, `CTF_CACHE_DIR=...`

## Layout

- `build.sh` — fetches Alpine netboot kernel / modloop / busybox-static,
  builds `target/x86_64-unknown-linux-musl/release/rust-smbd`, extracts
  `failover.ko`, `net_failover.ko`, `virtio_net.ko`, packs `initramfs.cpio.gz`.
- `run.sh` / `stop.sh` — start/stop the daemonized QEMU VM.
- `serial.py` — send commands to the guest serial shell.
- `probe.py` — small raw SMB 3.1.1 client used for red-team probes.
- `files/init` — guest PID 1 (loads NIC modules, configures slirp, starts smbd).
- `files/smbd.toml` — guest server config (read-only guest share `public`).
- `files/readme.txt` — bait file in the share.

Build artifacts and downloads go to `.build/`, `.run/`, `.cache/` (gitignored).

## Networking notes

QEMU is launched with:

```text
-netdev user,id=n0,hostfwd=tcp:127.0.0.1:1445-10.0.2.15:445
-device virtio-net-pci,netdev=n0
```

- Guest address: `10.0.2.15/24`
- Host/gateway as seen by guest: `10.0.2.2`
- Host reaches guest only through the forwarded port `127.0.0.1:1445`.
- Guest outbound traffic is NATed by slirp.
- Alpine's `virtio_net` is a module (`CONFIG_VIRTIO_NET=m`), loaded by
  `files/init` from the embedded `.ko` files.
