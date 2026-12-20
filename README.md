# aws-quick-linux

Unofficial, clean-room **Rust** recreation of the AWS Quick desktop app
for x86_64 Linux — built for old/weak laptops: no Electron/Chromium, no
bundled browser. A small GTK4 + WebKitGTK (system) shell supervises the
local helper exactly like the official Electron main process did, and
reuses the official renderer UI (extracted on your machine from Amazon's
installer) over a faithful `window.quickwork` preload shim.

> Not affiliated with Amazon/AWS. Contains no Amazon code or binaries;
> `scripts/extract-installer.sh` downloads Amazon's official installer
> and unpacks it locally under your own Quick account. Don't redistribute
> the extracted files.

See `../ANALYSIS.md` for the full reverse-engineering findings
(architecture, ports, auth flow, evidence map).

## Installation

Prebuilt packages are attached to the
[GitHub releases](https://github.com/souravrouth5/aws-quick-linux/releases).
The `latest` download URLs below always point at the newest release (the
release page also keeps the versioned copies).

The package contains only this clean-room shell. The official renderer,
preload and Windows helper are **not** bundled or redistributed: they are
extracted once on your machine from Amazon's own installer, for your own use
under your Quick account.

### Debian / Ubuntu / Mint

```sh
# 1. download and install the shell (apt pulls in GTK4 + WebKitGTK 6.0)
wget https://github.com/souravrouth5/aws-quick-linux/releases/latest/download/aws-quick-linux_amd64.deb
sudo apt install ./aws-quick-linux_amd64.deb

# 2. Wine runs the official Windows helper
sudo apt install --no-install-recommends wine64

# 3. one-time extraction of the official runtime (needs curl, 7z, python3;
#    downloads Amazon's ~510 MB installer)
/usr/share/aws-quick-linux/extract-installer.sh

# 4. launch and sign in (the helper opens your browser for SSO/social)
aws-quick-linux
```

### Other distributions (tar.gz)

```sh
wget https://github.com/souravrouth5/aws-quick-linux/releases/latest/download/aws-quick-linux-amd64.tar.gz
tar xzf aws-quick-linux-amd64.tar.gz
sudo install -m755 aws-quick-linux-*/aws-quick-linux /usr/local/bin/
./aws-quick-linux-*/extract-installer.sh
aws-quick-linux
```

Runtime requirements: GTK 4 and WebKitGTK 6.0 (e.g. `webkitgtk6.0` on Fedora,
`webkit2gtk-6.0` on Arch), plus Wine for the helper.

The first launch takes a moment: the Wine-hosted helper needs ~30–40 s to boot
before the window can connect. Building from source is described below.

## Uninstall

```sh
# stop a running instance first
pkill -x aws-quick-linux; pkill -x quickwork-agent

# the shell package (your extracted runtime is not owned by apt)
sudo apt remove --purge aws-quick-linux

# optional: official runtime, installer cache, profile/session data
rm -rf ~/.local/share/aws-quick-linux ~/.cache/aws-quick-linux ~/.quickwork

# optional: Wine and its default prefix, if nothing else uses them
sudo apt remove --purge wine64
sudo apt autoremove --purge
rm -rf ~/.wine
```

Your Quick account and conversations live on AWS; only the local copies are
removed. Reinstalling and signing in again restores them.

## Status

| Piece | State |
|---|---|
| `quick-core` (token, helper supervision, env allowlist, stdout protocol, SNCS session client, deep links, SigV4, local-folder guard, IPC defaults, Gateway WSS codec/client, cell discovery, `nook-invoke-agent`) | ✅ implemented, 61 unit tests passing (incl. live TLS loopback Gateway round-trip) |
| Helper protocol vs. fake outpost (stdin token → `OUTPOST_PORT:` → `/health` → `/auth/sncs-session`) | ✅ verified locally, and live against the real helper under Wine |
| Extraction script vs. real installer v1.2.4760 | ✅ verified (1,916 renderer files, preload.js, 4,730 helper files incl. `_internal/`) |
| GUI (`--features gui`, GTK4 + WebKitGTK 6.0 via `webkit6` 0.6 / `gtk4` 0.11) | ✅ builds on x86_64 Linux (Mint 22.3, Rust 1.100, GTK 4.14.5, WebKitGTK 6.0 = 2.52.6) and arm64 Ubuntu 26.04; real extracted renderer boots under Xvfb and drives the 91-channel IPC bridge — sign-in screen renders |
| Helper runtime on Linux | ✅ `quickwork-agent.exe` runs under `wine64` 9.0 (`/usr/lib/wine/wine64`): `OUTPOST_PORT:8780`, `GET /health` OK, `/auth/sncs-session` → `no_session` before sign-in. LEP egress proxy fails to start under Wine (logged; outpost continues) |
| Chat transport (`sncs-ws-*` / `sncs-team-ws-<n>-*` Gateway proxy, AIDP browser WebSocket, `resolve-gateway-cell-host`) | ✅ implemented: CBOR+event-stream codec, rustls WSS client, ping/idle watchdogs (4002/4003), 60-min cell-host cache; verified end-to-end against a local TLS Gateway mock (renderer ↔ bridge ↔ Rust ↔ mock) |
| `nook-invoke-agent` (Gateway `/invocations/rpc` or AIDP DataPlane `qbs-event`) | ✅ implemented with the SNCS bearer token and working-session/outpost-id propagation; attribute normalization unit-tested against HTTP mocks, pending live-account validation |
| Remaining helper bridges (`nook-http-invoke`, uploads/DLP, S3 presign get/put, QuickCollab media, legacy `nook-ws-*`) | ❌ next phase — returns `not_implemented_linux_v1` (binary payloads need a bridge encoding) |
| Sign-in (`quick-suite-auth`, spaceneedle `#mbtc` scrape) | ✅ logic implemented + parser-tested; needs live test with your account |

## Build (your x86_64 laptop)

```sh
./scripts/build.sh            # apt/dnf/pacman deps + cargo build --release --features gui
sudo install -m755 target/release/aws-quick-linux /usr/local/bin/

./scripts/extract-installer.sh   # downloads official installer, extracts renderer+preload+helper
sudo apt install --no-install-recommends wine64   # runs the Windows helper
aws-quick-linux check            # verifies extraction, spawns helper, polls /health + SNCS
aws-quick-linux                  # launches the GUI
```

Notes:

- The helper (`quickwork-agent.exe --outpost-only --manifest desktop --port 8780`)
  runs under **Wine**; the UI runs natively. `wine64` on Ubuntu/Mint installs
  `/usr/lib/wine/wine64` without a `/usr/bin/wine` symlink, so the resolver
  checks PATH, then `/usr/lib/wine/wine64`; `AWS_QUICK_WINE` overrides it.
  If a native Linux helper ever appears, drop it at
  `~/.local/share/aws-quick-linux/agent/quickwork-agent` (preferred
  automatically), or override with `AWS_QUICK_HELPER_CMD="…"`.
- Wine specifics handled by `quick-core`: stdout+stderr of the Wine child are
  merged (Wine's Python needs both to be the same handle or it fails
  `init_sys_streams`), helper stdout is decoded lossily (Windows console bytes),
  and Wine 9.0's builtin `ucrtbase.dll` lacks `crealf`, so
  `extract-installer.sh` copies the bundle's real `ucrtbase.dll` next to the
  exe and the helper runs with `WINEDLLOVERRIDES=ucrtbase=n`.
- That override is inherited by Wine child processes the helper spawns to open
  the sign-in URL (`os.startfile` → `winebrowser.exe`). Without a native
  `ucrtbase.dll` in the prefix, `winebrowser.exe` fails to import Wine's own
  DLLs and the sign-in URL silently never reaches the browser, so `Helper::spawn`
  copies the bundled DLL to `$WINEPREFIX/drive_c/windows/system32/ucrtbase.dll`
  (backing up the previous file once as `ucrtbase.dll.wine-backup`).
- Startup no longer blocks the GTK window on helper readiness: the helper boots
  in ~15–20 s under Wine; a background probe logs
  `helper healthy at http://127.0.0.1:8780` and the renderer retries session
  calls in the meantime.
- Sign-in uses the official cloud-mode flow: the renderer's *Continue with SSO*
  / *social account* buttons POST `{provider}` to the helper's
  `/auth/profile-login`; for SSO the helper starts a loopback callback server
  on `127.0.0.1:18080` and opens
  `https://quicksight.aws.amazon.com/sn/start/app-integrations/quickwork-enterprise-login?qwSurface=…`
  in the Linux default browser (via Wine's `winebrowser` → `xdg-open`). After
  the browser completes sign-in, the callback mints the session and the
  renderer calls `get-sncs-jwt` (`/auth/sncs-session`) through the proxy. The
  older `quick-suite-auth` cookie-seeded spaceneedle window remains available
  for that IPC channel as a fallback.
- Data dirs: app data `~/.local/share/aws-quick-linux/`
  (`AWS_QUICK_LINUX_HOME` / `XDG_DATA_HOME` respected); quickwork base
  `~/.quickwork` (`QUICKWORK_BASE` respected), mirroring the original.
- Deep links: `amazonquick://` and `awsquick://` are registered via the
  `.desktop` file (`x-scheme-handler/amazonquick`).

## Linux-specific implementation notes

- **Chat transports**: the official renderer picks one of two paths from the
  SNCS provider. Gateway providers (`gateway`, `social_gateway`) send
  `sncs-ws-*` IPC calls; the Rust proxy dials `wss://<cell host><ws path>` with
  the SNCS bearer token, encodes/decodes the CBOR + AWS event-stream bidi
  frames (`gateway_codec.rs`), and runs the same 25 s ping / 60 s (130 s boot)
  inbound-idle watchdogs as the official main process. AIDP providers
  (`enterprise`, `social`) open the chat WebSocket directly from the renderer;
  `shim.js` wraps `window.WebSocket` to append `?token=<sncs jwt>` when the
  cell host is an AIDP dp-zone host and the renderer intentionally omitted it
  (WebKitGTK has no per-request header hook). `resolve-gateway-cell-host`
  queries `{tenantUrl}/v1/discovery` and caches the cell host for 60 minutes.
- **Renderer is served over loopback HTTP** (`127.0.0.1:<ephemeral>`) by a tiny
  std-only static server in `gui.rs`: the official Vite bundle uses
  `<script type="module" crossorigin>`, and WebKit refuses ES-module fetches
  from `file://` (CORS), which leaves the window blank.
- **Same-origin helper proxy**: the same loopback server reverse-proxies the
  helper's `/auth/*`, `/local/*` and `/health` routes (and WebSocket upgrades)
  while injecting `Authorization: Bearer <instance-token>` — equivalent to the
  official Electron `webRequest.onBeforeSendHeaders` injector, without CORS
  preflights and without exposing the token to page JS. The renderer's
  `outpostUrl` points at this proxy; `__quickwork_native_fetch` is set to
  same-origin `fetch`. Sign-in posts to `/auth/profile-login` through it.
- **preload shim** (`assets/shim.js`) supplies `require("electron")`,
  `ipcRenderer`, `contextBridge`, `webFrame` stub, and `process.{env,argv,
  platform,versions,getHeapStatistics}`; the original `preload.js` is appended
  after it and wrapped in try/catch.
- **Renderer diagnostics**: load-time JS exceptions, `error` and
  `unhandledrejection` events are forwarded to stderr as `[renderer:...]`.
  Set `AWS_QUICK_DEBUG=1` to log every IPC call; `AWS_QUICK_DEVTOOLS=1` enables
  WebKit developer extras.
- **Window**: GTK4 `ApplicationWindow` with a `HeaderBar` + `WebKitWebView`;
  the renderer supplies the complete sign-in UI. The preload's
  `quick-suite-auth` IPC channel still opens the legacy WebKit spaceneedle
  window and polls for `#mbtc` if the renderer ever requests it.

## Layout

```
crates/quick-core/     pure Rust core (builds/tests anywhere)
crates/quick-linux/    binary: headless CLI by default, GUI with --features gui
assets/shim.js         fake electron.ipcRenderer transport for preload.js
scripts/               extract-installer.sh, build.sh
packaging/             aws-quick-linux.desktop
```

Headless CLI (works even without the GUI deps):

```sh
aws-quick-linux check [--no-helper]   # extraction + helper + health + SNCS probe
aws-quick-linux auth-url              # prints the spaceneedle sign-in URL
aws-quick-linux --version
```
