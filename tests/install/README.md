# Windows PowerShell installer

Run the offline suite from the repository root in both shells.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\install\test-install.ps1
pwsh -NoProfile -File .\tests\install\test-install.ps1
```

Each run creates ZIPs and checksums in a temporary directory. The suite
substitutes the user PATH, host architecture, Npcap detection and GitHub
requests. It exercises the real file handling, hashing, rollback and process
PATH logic. The Installer workflow runs both shells.

For a live check, dispatch **Release smoke** with platform `windows`,
architecture `x86_64` or `aarch64`, and a published tag such as `v0.7.3`.
Choose an older tag to exercise an upgrade to the latest stable version.
This job writes the disposable runner's user PATH. CLI checks require Npcap.

## Manual acceptance on a disposable Windows VM

1. With a standard account and no Npcap, paste the [README command](../../README.md#windows).
   Expect no elevation prompt, a successful install and Npcap instructions.
   Reopen the terminal from Start. Check `Get-Command flowlens -All` and
   `where.exe flowlens` against the user installation directory.
2. Install Npcap separately. Run `flowlens --version`, `flowlens --help` and
   `flowlens`. Confirm interface selection and capture on a test interface.
3. Run the direct `irm ... | iex` form twice. Confirm the shell stays open,
   the command resolves immediately and PATH contains one installation entry.
4. With FlowLens running, try `-Force`. Verify failure preserves the old
   installation. Close it, reinstall, then run `-Uninstall`. Reopen the
   terminal and verify the original PATH, user files and Npcap are intact.
5. Repeat on native ARM64 including an emulated x64 shell. Check that
   `install.json` reports `aarch64` and the ARM64 binary starts.

# Disposable Linux system-install regression

`test-system-install.sh` exercises public `bash install.sh` system installation
using a real, already downloaded and verified published Linux binary. It does
not build FlowLens, fetch the latest public release or run the full fixture
suite. Run it **only inside disposable Docker containers on an explicitly
authorized Linux test host**, never directly as root on a host or developer
machine. This test is opt-in and is not wired into CI.

## Prerequisites, prepared by the outer operator

- Confirm **no bind mounts or host-directory mounts**; copy the checkout,
  archive, original `SHA256SUMS` and optional baseline installer into the
  container. `/.dockerenv` and the explicit opt-in guard do not prove no binds.
- Use an isolated Docker bridge network, allow `NET_RAW` and `SETFCAP`, drop
  `NET_ADMIN`, and disable `no-new-privileges`.
- Prepare a Debian/Ubuntu container with Bash, curl, Python 3, CA certificates,
  `runuser`, GNU coreutils, tar, awk, sed, `ldd`, apt-get, apt-cache and dpkg-query.
  **Leave setcap absent**: the installer must bootstrap `libcap2-bin` (setcap,
  getcap, capsh). The test does not perform initial apt setup itself.
- Mount an independent, executable, **container-only tmpfs at `/test-tmp`**,
  on a different filesystem from `/usr/local/bin` and `/usr/local/share`.
- Start without `/usr/local/bin/flowlens` or
  `/usr/local/share/flowlens/install-manifest`, including symlinks. Supply no
  `FLOWLENS_VERSION`, `FLOWLENS_INSTALL_DIR`, `FLOWLENS_NO_MODIFY_PATH`,
  `FLOWLENS_FORCE` or `FLOWLENS_SETCAP` overrides.
- Keep **HOME unchanged**. The test never sets, unsets, replaces or derives paths
  from HOME; nobody capture uses `runuser --preserve-environment`. Make the
  copied checkout and `scripts/smoke-capture.py` readable/traversable by nobody.

## Invocation — only inside the prepared disposable container

Supply a standard `flowlens-vX.Y.Z-linux-(x86_64|aarch64).tar.gz` matching the
container architecture and its original release `SHA256SUMS`. The test rechecks
the checksum and serves that version and original sums from a random localhost
HTTP port. Only API_BASE/DOWNLOAD_BASE are changed in a temporary installer copy;
an exact reverse comparison verifies the rest is unchanged. Synthetic latest
JSON selects the supplied release, not a changing public latest release.

```bash
FLOWLENS_DISPOSABLE_INSTALL_TEST=1 bash tests/install/test-system-install.sh "$ARCHIVE" "$SHA256SUMS"
```

For baseline red/current green, use **two independent fresh containers**. The
optional third argument is a copied pre-fix installer. Expected baseline red
identifies missing default setcap bootstrap / CAP_NET_RAW, not command-not-found.

```bash
FLOWLENS_DISPOSABLE_INSTALL_TEST=1 bash tests/install/test-system-install.sh "$ARCHIVE" "$SHA256SUMS" /work/pre-fix-install.sh
```

Coverage: inert dry-run; default libcap2-bin bootstrap, only `cap_net_raw=ep`
and manifest true; real nobody loopback UDP capture; SETFCAP-denied reinstall;
manifest-publication fault with cross-filesystem TMPDIR and preservation of
binary SHA/inode, manifest SHA and caps; capture after both failures; capability
removal and denied capture; default reinstall recovery; `--no-setcap` with
manifest false/denied capture; default system uninstall and no staging/rollback
leftovers. The existing smoke script supplies up to eight seconds of traffic per
successful capture, unchanged. Failures name the scenario and print relevant
logs; the private fixed-`/tmp` mktemp directory is printed at startup.

The installer alone uninstalls its real container-local system binary/manifest.
The test has no recursive cleanup; its trap only stops its own mirror PID.
**Destroy the container from outside on success or failure** to discard retained
test files and logs. Local `bash -n`, ShellCheck and `git diff --check` are static
checks only, not installation-test evidence.
