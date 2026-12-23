# acceleration_ui

## tl;dr

- One app for the Xbox 360 files you work with, on the desktop or in a browser.
- Open XContent packages (CON, LIVE, PIRS). Inspect their headers and hash tables, edit titles, IDs and images, manage their files, then rehash and resign them. You can also create new packages.
- Inspect XEX executables, apply patches and title updates, and keep your own patch presets.
- Create title updates. You give it the original and updated `.xex` files, and it makes the patch and the package with the right versions and name.
- Browse FATX disk images, memory unit and USB storage folders, and recover deleted files.
- Read retail flash images, check their ECC, and replace the keyvault or SMC.
- Inspect and decrypt keyvaults.
- Build shadowboot images.
- Browse game disc images, extract them to a folder or a zip file, and convert them to Games on Demand packages.
- Manage a development kit over XBDM: files, screenshots, launching titles and disk images. This is available in the desktop app, and in browsers that support the [Direct Sockets API](https://wicg.github.io/direct-sockets/).

## Using it

The web version runs at [landaire.net/acceleration](https://landaire.net/acceleration/). It is rebuilt from the default branch on every push.

The desktop app is on the [releases page](https://github.com/landaire/acceleration/releases): a disk image with Acceleration.app for macOS, a Flatpak bundle for Linux, and a portable zip for Windows. Its window title shows the build date and revision.

Drop a file anywhere in the window. The app picks the tool that understands it, or the tool under the pointer when you drop on a tab. Every tool opens in a tab, and you can open as many tabs of the same tool as you like.

Files open inside one another. A package on a console, a XEX inside a package, or a package on a FATX image opens in its own tab, and saving writes it back to where it came from.

Press Ctrl+Shift+P for the command palette.

Packages are signed with a bundled keyvault unless you choose your own in Settings.

## Running

The desktop app, from the repository root:

`buck2 run -c rust.profile=release //crates/ui:acceleration_ui-bin`

On Linux the executable links only libc, libm and libgcc_s. It loads the X11 or Wayland libraries when it starts.

To build a release package for the platform you are on, run `build_defs/package_app.py --version <version> --target <triple>`. The Linux package needs `flatpak` and the `org.freedesktop.Platform` runtime the script names.

## Web build

The web build uses [Trunk](https://trunkrs.dev/). From this directory:

`trunk build --release`

The site is written to `dist/`. Serve it from any static file server. Long-running work runs in Web Workers, and a service worker keeps the last build available offline.

In browsers without the [File System Access API](https://developer.mozilla.org/en-US/docs/Web/API/File_System_API), saved files are downloaded instead of written in place.
