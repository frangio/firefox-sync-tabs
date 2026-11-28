<img src="Design/AppIcon-Rounded.png" width="128" height="128" alt="FF Tabs app icon">

# FF Tabs (iOS & iPadOS)

Read-only iPhone and iPad SwiftUI app that fetches your open Firefox desktop tabs from Mozilla Sync and opens any tapped tab directly in Safari.

<img src="docs/screenshot.png" alt="Synced tabs from two devices" width="300">

## How it works

- **Sign-in without Fastly bot workarounds:** Uses Mozilla's official mobile OAuth + WebChannel flow (`WKWebView` on `accounts.firefox.com`) with Firefox for iOS's public OAuth client ID (`1b1a3e44c54fbb58`). Supports both **QR code pairing** (`firefox.com/pair` on your MacBook) and **Mozilla Account email/password/passkey sign-in**.
- **End-to-end decryption on device:** Decrypts the ECDH-ES/A256GCM scoped-key JWE (`oldsync` `kSync`), authenticates to Mozilla's Sync Tokenserver, fetches `storage/crypto/keys` and `storage/tabs?full=1` with Hawk-signed GET requests, and decrypts BSO payloads with HMAC-SHA256 + AES-256-CBC.
- **Sync access & security note:** This app reads your synced tabs (`storage/crypto/keys`, `storage/tabs`, `storage/clients`) and registers only its own minimal FxA device + `storage/clients` record (so desktop Firefox enables 5-second tab quick-writes when it is your only Firefox browser; cleaned up on sign-out). It never writes to `storage/tabs` or any other Sync data collection, and stores credentials exclusively in this device's Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`). However, Mozilla's `https://identity.mozilla.com/apps/oldsync` scope and root `kSync` key technically grant read/write access to all Sync collections on your account, and reusing Firefox for iOS's public client ID (`1b1a3e44c54fbb58`) is intended strictly for personal use—do not distribute this app publicly under that client ID.

## Project layout

- `Packages/FirefoxSyncCore/` — Pure-Swift package (zero third-party dependencies) implementing OAuth PKCE/JWK, ECDH-ES JWE decryption, Sync 1.5 Hawk signing, AES-256-CBC/HMAC-SHA256 BSO decryption, and `tabs` record parsing, with unit tests against Mozilla's official test vectors.
- `App/` — Universal SwiftUI app for iPhone (grouped list) and iPad (`NavigationSplitView` by device), with search, pull-to-refresh, QR scanner, and Safari handoff.
- `Design/` — App icon artwork as SVG (default, dark, and tinted appearances). The PNGs in `App/Resources/Assets.xcassets` and the rounded preview above are exported from these.
- `FirefoxSyncTabs.xcodeproj` — Ready-to-open Xcode project (generated from `project.yml`).

## Run on your iPhone or iPad (free Apple ID)

1. Open `FirefoxSyncTabs.xcodeproj` in Xcode on your MacBook.
2. Select the `FirefoxSyncTabs` target → **Signing & Capabilities** → pick your Apple ID under **Team**, and change the **Bundle Identifier** to something unique (for example `com.yourname.FirefoxSyncTabs`).
   - To keep your team out of the project file, put it in `Config/Local.xcconfig` instead, which git ignores: `DEVELOPMENT_TEAM = YOURTEAMID`.
3. Plug in your iPhone or iPad, select it as the run destination, and press **Run** (`⌘R`).
   - On first install, trust your developer profile in **Settings → General → VPN & Device Management** (and enable **Developer Mode** under **Settings → Privacy & Security** if prompted).
4. In the app, tap **Pair with QR Code** (and visit `firefox.com/pair` in Firefox on your MacBook) or **Sign in with Mozilla Account**.

## Run unit tests

```sh
swift test --package-path Packages/FirefoxSyncCore
```
