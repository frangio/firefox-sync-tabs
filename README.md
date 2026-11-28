<img src="Design/AppIcon-Rounded.png" width="96" height="96" alt="FF Tabs">

# FF Tabs

An iOS and iPadOS app that connects to Firefox's built-in Sync to view open tabs from your other devices and open them in Safari.

<img src="docs/screenshot.png" alt="Synced Firefox tabs grouped by device" width="300">

## How It Works

FF Tabs talks directly to Mozilla's built-in Firefox Sync service, with no browser extension or companion server needed. Sign-in uses the standard Mozilla Account OAuth and WebChannel flow on `accounts.firefox.com`: scan the QR code at `firefox.com/pair` in a signed-in Firefox browser, or sign in with your email, password, or passkey.

All Sync protocol and cryptographic logic lives in [`FirefoxSyncCore`](Packages/FirefoxSyncCore), a Swift package with no third-party dependencies. It implements OAuth PKCE, ECDH-ES (`A256GCM`) scoped-key unwrapping, Tokenserver authentication, Hawk request signing, and Sync 1.5 record decryption (`AES-256-CBC` + `HMAC-SHA256`). Tabs are decrypted locally on device, and credentials are stored in the Keychain (`WhenUnlockedThisDeviceOnly`).

## Building

Requires Xcode and iOS 17.0 or later. A free Apple ID is sufficient to install on your own device.

1. Set your signing team by creating `Config/Local.xcconfig` (git-ignored):
   ```xcconfig
   DEVELOPMENT_TEAM = YOUR_TEAM_ID
   ```
   Alternatively, open `FirefoxSyncTabs.xcodeproj` and choose your team under **Signing & Capabilities**, updating the **Bundle Identifier** if needed.
2. Select your iPhone or iPad and run (`⌘R`). If installing with a personal team for the first time, enable **Developer Mode** in **Settings → Privacy & Security** and trust your developer profile under **Settings → General → VPN & Device Management**.

To run the `FirefoxSyncCore` test suite, which validates the cryptographic and protocol implementation against Mozilla's test vectors:

```sh
swift test --package-path Packages/FirefoxSyncCore
```

## Account Access & Scope

FF Tabs only reads `crypto/keys`, `tabs`, and `clients`; it never modifies `tabs` or other synced user collections. On sign-in, it registers its own FxA device and `clients` entry so desktop Firefox enables frequent tab syncing even when no other mobile client is connected. Signing out deletes both records.

Two protocol constraints to keep in mind:

- Mozilla's `oldsync` OAuth scope issues a single root key (`kSync`), which technically grants access to all Sync 1.5 collections rather than tabs alone.
- Sign-in uses Firefox for iOS's public OAuth client ID. This project is intended strictly for personal builds, not redistribution.
