# Nostr Sync (fork addition)

This fork adds a **sidecar Nostr sync layer** next to Gadgetbridge's existing
SQLite/greenDAO storage. The local database stays the source of truth; the sync
layer only reads from it, aggregates health data per day, encrypts it with
NIP-44 v2 and publishes one addressable event per day to a Nostr relay.

## Settings

Open **Settings → Nostr Sync**.

| Setting | Default | Notes |
| --- | --- | --- |
| Enable Nostr sync | off | Enables trigger-based / periodic syncing (manual sync always works). |
| Relay URL | `wss://chat.srcz.one/` | Any `wss://` (or `ws://` for local testing) relay. |
| Private key | empty | `nsec1...` or 64-char hex. Used to sign events and (by default) to encrypt to yourself. |
| Recipient public key | empty | Optional `npub1...` or hex. Empty = encrypt to your own pubkey (self-encryption). Set it if another key should decrypt. |
| Event kind | `30079` | Addressable kind in `30000–39999`. Deliberately not `30078` (NIP-78 app data) to avoid clashing with other tools. |
| d-tag prefix | `gb-daily-` | Final d-tag is `<prefix>YYYY-MM-DD`. |
| Days to sync | `7` | Last N local days including today. Increase temporarily to backfill. |
| Periodic sync interval | `6` hours | Alarm fallback used in power save mode / after reboots. |
| Sync now | — | Runs a sync immediately. |
| Reset publish state | — | Forgets the per-day content hashes so the next sync re-publishes all days. |

The **Generate new keypair** action creates a fresh key, stores its `nsec`, and
shows both `npub` and `nsec`. The current `npub` can be copied from the settings
screen.

## Triggering

- **Real-time push**: when Gadgetbridge finishes fetching new data
  (`GBApplication.ACTION_NEW_DATA`), or when power is connected, a sync is
  scheduled ~4 seconds later **if** the phone "has power": it is charging, or
  `PowerManager.isPowerSaveMode()` is `false`.
- **Power save + not charging**: no real-time push; the periodic alarm
  (`NostrSyncScheduler`, default every 6 hours) and the manual **Sync now**
  button take over. The alarm is re-armed on boot / app start.
- Syncs run serially on a single background executor; concurrent triggers are
  ignored while one sync is running.

## Events

One event per day:

- `kind`: configured kind (`30079` by default), addressable (`30000–39999`)
- `pubkey`: x-only pubkey derived from the configured private key
- `created_at`: unix seconds at publish time
- `tags`:
  - `["d", "gb-daily-YYYY-MM-DD"]` (prefix configurable)
  - `["t", "gadgetbridge"]`
  - `["client", "gadgetbridge"]`
- `content`: NIP-44 v2 encrypted payload (base64 `version || nonce || ciphertext || mac`),
  encrypting the UTF-8 JSON payload below.

The day payload is deterministic (no generated timestamp), so the sync layer
hashes it (SHA-256 hex) and stores the hash per date in the `nostr_sync_state`
SharedPreferences file. Unchanged days are not re-published; changed days
(including "today" as new data arrives) are replaced via the same `d` tag.
Days with no data at all (steps/distance/calories/sleep/heart rate all empty)
are skipped and never overwrite an existing event.

### Decrypting on the MCP / companion side

Because events are addressable, keep the newest `created_at` per `d` tag.

- Self-encryption (default, recipient empty): the conversation key is
  `NIP-44 conversation key(own nsec, event.pubkey)`, where `event.pubkey` is
  the Gadgetbridge key's own pubkey.
- Recipient configured: use the recipient's `nsec` and `event.pubkey` (the
  sender's pubkey) to derive the conversation key.

Then `plaintext = nip44_decrypt(event.content, conversationKey)` and parse the
result as JSON.

The app performs NIP-42 AUTH automatically if the relay sends an `AUTH`
challenge or replies `auth-required:` (needed for private Haven relays). The
AUTH event is `kind: 22242` with `["relay", <url>]` and
`["challenge", <challenge>]` tags.

### Payload schema (schema = 1)

```json
{
  "schema": 1,
  "source": "gadgetbridge",
  "date": "2026-12-16",
  "timezone": "Asia/Shanghai",
  "timezone_offset_minutes": 480,
  "steps": 12345,
  "distance_m": 9123,
  "active_calories": 321,
  "resting_calories": 1450,
  "sleep_minutes": {
    "total": 290,
    "light": 150,
    "deep": 80,
    "rem": 60,
    "awake": 5
  },
  "sleep_sessions": [
    {
      "start": 1765778400,
      "end": 1765802400,
      "light_minutes": 150,
      "deep_minutes": 80,
      "rem_minutes": 60,
      "awake_minutes": 5
    }
  ],
  "heart_rate": [
    [1765800000, 62],
    [1765800060, 65]
  ]
}
```

- `date`/`timezone` use the phone's local timezone; timestamps are unix seconds.
- `steps`, `distance_m`, `active_calories`, `resting_calories` come from
  Gadgetbridge's `DailyTotals` for the local calendar day, summed over paired
  supported devices.
- Sleep uses Gadgetbridge's day attribution: the window
  `[midnight − 12h, midnight + 12h)` of the named day, i.e. the night ending on
  that date; `total` excludes awake time. Sessions come from the device's
  `SleepSessionProvider.getSleepSessionsCenteredIn` (so device-specific sleep
  providers, e.g. Xiaomi stage overlays, are used). Generic `SLEEP_ANY` stages
  are counted as light sleep.
- `heart_rate` is the per-sample `[timestamp, bpm]` series from activity
  samples (deduplicated by timestamp, ascending).
- Values are integer minutes/seconds-derived; payload includes only fields
  present in the generic Gadgetbridge `ActivitySample` / `DailyTotals` APIs.

## Implementation notes

- No external Nostr dependency is added: BIP-340 Schnorr, secp256k1 ECDH,
  Bech32 (npub/nsec), HKDF-SHA256, ChaCha20 and NIP-44 v2 are implemented in
  pure Java under `app/src/main/java/nodomain/freeyourgadget/gadgetbridge/nostr/`.
  This keeps the APK free of heavy Kotlin/Rust bindings and works down to
  Android API 24 (the app's minSdk). The WebSocket client (`ws://`/`wss://`,
  TLS 1.2+, SNI, hostname verification, ping/pong, fragmentation) is also
  dependency-free.
- The crypto is covered by JUnit tests using the official BIP-340 test vectors
  and the NIP-44 v2 vectors (including extended length-prefix vectors):

  ```bash
  ./gradlew :app:testMainlineDebugUnitTest --tests "nodomain.freeyourgadget.gadgetbridge.nostr.*"
  ```

- Manifest: `android.permission.INTERNET` was added (upstream intentionally
  omits it, even removing it with `tools:node="remove"`).

## Security notes

- The private key is stored in the app's private default SharedPreferences in
  plaintext (consistent with other app settings). Prefer a dedicated key
  created for Gadgetbridge; anyone holding the same `nsec` can sign and decrypt.
- NIP-44 provides encryption/authentication, not forward secrecy or metadata
  hiding: the relay can see the pubkey, kind, `d` tag (date), `created_at` and
  event size; it cannot read the health payload.
- Deleting data locally does not delete an already-published event. Use a
  different `d` tag or erase/overwrite on the relay if needed.
