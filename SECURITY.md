# Security policy

## Scope

Miragem is security research tooling for a **Roku H536X (Philco PTV24G5YR2CP)**
television running Roku OS **15.0.4.5537** (Linux 4.9.118, ARMv7). It was written
and tested on a device owned by the researcher. It is published so that the
findings can be reviewed, reproduced on other owned devices, and fixed by the
vendor.

**It is not a product and comes with no warranty.** A wrong address in the
kernel write primitive, a bad flash write, or a partial update can brick the TV.

## Using it safely

- Run it **only** on hardware you own or are explicitly authorized to test.
- Keep the TV and the host PC on a trusted, isolated LAN.
- The installed **SSH server (Dropbear, TCP 22)** accepts **public-key auth**
  (optional; installed from the PC's public keys) and **root password auth**.
  The password is stored only as a salted **SHA-512 crypt (`$6$`) hash** in
  `/nvram/miragem/ssh/shadow` (copied to `/tmp/miragem/ssh/shadow`, mode 600),
  not in the read-only Roku rootfs; no private key is stored in the repo or the
  TV. The **default root password is `miragem`** — change it as soon as
  possible with `ROKU_HOST=<tv> bash tools/ssh_setup.sh --password 'new'` or
  `ssh root@<tv> "sh /nvram/miragem/ssh/start.sh --set-password 'new'"`.
  Forwarding/agent forwarding are compiled out. Host keys are generated on the
  TV under `/nvram/miragem/ssh`. See `docs/SSH.md`.
- The **legacy** root agent still opens **unauthenticated** shells on TCP
  **2222** (PTY) and optionally **2323** (command/file transfer) for the
  initial root flow and as fallback. Anyone on the same network can use them
  while they are up. Prefer SSH, stop the legacy agent when done
  (`/api/tvsh/stop` in the manager, or kill the agent), stop SSH with
  `sh /nvram/miragem/ssh/start.sh stop`, and never expose these ports to the
  internet.
- The mitmproxy foothold impersonates third-party hosts and uses a forged
  certificate chain. Do not point it at traffic that is not yours.
- Do not accept a Roku OS update while researching this chain without a target:
  16.0 removes the certificate chain the foothold depends on, and 16.1 patches
  the ParseJSON UAF (`docs/DEV-PORTAL-DCL.md`).

## What is not in this repository

- Roku firmware images, boot images, NAND dumps.
- Roku proprietary source (including `roku_mfg_lib` / the MFG app).
- Certificates, private keys, device keys, TV serial numbers or MAC addresses.
- `.pkg` / `.jwt` channel packages or decrypted plugin payloads.
- Account credentials, tokens, or the researcher's LAN addressing.

If you find any of the above here, treat it as a mistake and open an issue (or a
private report) so it can be removed.

## Reporting

- **Bugs in this repository**: open an issue with the model, Roku OS build,
  kernel version, and the exact step that failed. Do not attach firmware or
  proprietary files.
- **Vulnerabilities in Roku products**: report them through Roku's own
  responsible-disclosure channel. Do not send this repository's exploit at a
  device you do not own.
- **Leaked secrets in this repository**: contact the maintainers privately
  before opening a public issue.

## Experimental dev-portal DCL method (validated only on Roku OS 16.1.4 target)

The **dev-portal DCL command injection** (`InstallLib_...` + `Convert to
squash`, uid 33, output in `/pkgs/out`) is a **legacy developer-portal path**:
it was observed on the old **Telstra TV 2** and is still present on Roku OS
**16.1.4**; it is **not conceptually 16.1-only**. The Miragem Studio/CLI label
is therefore generic (**Portal dev DCL experimental**), but the currently
validated automated root chain — `root_orch3` GhostLock helper, offsets and
strict target gate — is limited to the **experimental, hidden and unofficial**
target `3930br-16.1.4.1227` (Roku Express 3930BR/3930X, OS **16.1.4** build
**`AEH.14E01227A`**, kernel `4.9.185-grsec`), outside the normal catalog. The
ParseJSON UAF is **patched** in 16.1 (the BrightScript interning table now
increments the `roString` refcount). No root is claimed on older builds or
other versions without target-specific GhostLock/offset/helper validation;
future validated targets may reuse the portal core without loosening the
current gate. It requires **dev mode + the portal password + the same LAN** and
only runs when model, exact build, OS and post-root kernel match; all other
models/builds fail closed.

The Studio auto-routes **Roku OS 16.1+** to the Portal dev DCL tab (ParseJSON
UAF shown as patched/unavailable) and on **pre-16.1** offers both ParseJSON UAF
and Portal dev DCL for the user to choose. On any Roku with dev mode/portal the
**generic uid 33 probe** (`runPortalDclProbe` / CLI `--probe`) may run a fixed
whitelist of diagnostic commands through the DCL injection, but it **never**
uploads the GhostLock helper/offsets and is **not root**; automated root stays
fail-closed until a target-specific helper/offsets are validated (currently
only `3930br-16.1.4.1227`).

- **No flash/MTD/NVRAM/bootloader/update/reboot** and **no root persistence**
  (`root_persist*.sh` reject `root_method=dev-portal-dcl-ghostlock` /
  `parsejson_uaf=patched`). No firmware, serial, MAC, device-id, keys or portal
  password are stored in the repo or logs; the portal password is entered by
  the user in Studio and is never logged, and the Roku app embeds no password.
- Validated only on the owner's Express 16.1.4 (root shell 23230, uid=0,
  kernel check); **superroot, persistence and the best-effort manager/SSH
  handoff were not validated** on 16.1.4. Use only on hardware you own.
- **Attribution:** the dev-portal DCL command-injection technique was found in
  the public GitHub repo **`RebeccaSkittles/Telinux`** (no README/license) and
  independently reimplemented here; no Telinux binaries/assets/`blockD.zip` are
  redistributed. Telinux's kernel exploit (CVE-2017-11176) does not apply to
  the Roku 4.9.185 kernel and was not used. See `docs/DEV-PORTAL-DCL.md`.

## Supported versions

The kernel offsets are specific to the exact build/model. The normal validated
catalog covers H536X 15.0.4.5537 / 15.3.4.2402 (4.9.118) and 16.0.4.853 targets
(3940X2/3940BR2/3940RW2, 3930BR/3930X, 3941X; 4.9.185-grsec); 4850X 16.0.4.853
is experimental. The 16.1.4.1227 target above is experimental/hidden/unofficial.
Other builds are unsupported and will likely panic the device. See
`docs/RE.md` and `docs/DEV-PORTAL-DCL.md`.


## Experimental Roku 3 4200X 16.1.4 GhostLock v3 target (UNVALIDATED)

Target `4200x-16.1.4.1227` (Roku 3 4200X, OS 16.1.4 build `04H.14E01227A`, kernel `3.0.82-grsec`) is present as hidden/experimental/unofficial with **`verified: []` and `superroot.verified: []`**. It was derived statically from the official firmware (AImage padded bundle -> uImage self-extracting LZMA -> Linux 3.x absolute kallsyms + ARM disassembly) and compared Python/JS in parity; the v3 plist primitive/zero-write path was only validated in QEMU vanilla 3.0.82, **not on real 4200X hardware**. The strict portal gate rejects it; root/superroot/handoff/persistence require explicit opt-in and confirmation, the ParseJSON/test-ZIP path is blocked on 16.1 (UAF patched), and the portal helper `root_orch3_v3` has no PC callback/IP (logs to stderr//pkgs/out).
