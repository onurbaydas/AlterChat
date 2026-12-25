# AlterChat Threat Model

AlterChat is a security-sensitive peer-to-peer communication project. This
document describes the assets, adversaries, implemented mitigations, current
limitations, and recommended hardening work.

It is written for contributors and auditors. It does not claim the project is
production-ready or independently audited.

## Security Goals

AlterChat aims to protect:

- message content
- long-term identity keys
- local profile data
- room state integrity
- direct-message session state
- peer trust decisions
- invite and role authority
- file contents and chunk integrity
- basic metadata such as peer relationships, timing, and requested resources

AlterChat does not currently claim to fully defeat a global passive adversary,
malware on the local device, or physical forensics against a compromised host.

## Assets

| Asset | Stored In | Why It Matters |
| --- | --- | --- |
| libp2p Ed25519 keypair | encrypted keypair file or memory | peer identity and governance signing |
| offline X25519 secret | encrypted local file or memory | DM bootstrap, safety number, sealed envelope paths |
| SQLCipher profile database | `profiles/<random-id>/profile.db` | messages, settings, room state, trust, plugin registry |
| CRDT room blobs | SQLite `rooms` table | shared room state |
| ratchet state blobs | SQLite `ratchet_states` table | forward secrecy and message ordering |
| room invites and grants | SQLite governance tables | room admission and permissions |
| file chunks | `profiles/<random-id>/storage/` | encrypted local file data |
| vault exports | user-supplied export blob | portable profile metadata |
| DHT records | libp2p Kademlia | bootstrap data, prekeys, revocations, offline paths |

## Adversaries

### Local Network Observer

Can observe traffic on the same LAN, block packets, and attempt local discovery
attacks. mDNS intentionally exposes local peer presence for zero-config
discovery.

### Internet Service Provider or Censor

Can observe IP addresses, timing, packet sizes, and protocol fingerprints. Can
block obvious P2P traffic or known bootstrap nodes.

### Malicious Peer

Can send malformed protocol messages, spam rooms, attempt file-transfer abuse,
forge invites, replay old messages, or probe trust/rate-limit behavior.

### Sybil Operator

Can create many peer identities and attempt to pollute DHT routing, overwhelm
rooms, or surround a target with dishonest peers.

### Compromised Bootstrap Node

Can provide poor routing information, disappear, log inbound connection
attempts, or bias discovery. A bootstrap node should not be treated as an
authority.

Bootstrap nodes also run the circuit relay v2 service that peers behind NAT,
Tor, or SOCKS5 use to stay reachable. A malicious or compromised relay can:

- learn which peer ids hold reservations (presence), which pairs of peers talk
  through it, when, and how many bytes they exchange;
- see the source IP of each peer that connects to it directly (in Tor/SOCKS5
  mode, only the exit or proxy address);
- refuse, throttle, or cut circuits (denial of service).

It cannot read or modify relayed traffic, because Noise runs end to end
between the two peers through the circuit. It cannot impersonate a peer,
because the remote peer id is authenticated. It cannot redirect peers with
forged address records, because those records are signed by the peer's
identity key, bound to their DHT key, and rejected if stale or rolled back.
Users who do not want to expose this metadata to a relay can turn off
`relay_fallback_enabled`. They then stay unreachable from behind NAT.

### Malware on the User's Device

Can read process memory, intercept keystrokes, steal unlocked database contents,
or tamper with the UI. AlterChat cannot fully protect against active malware on
the host.

### Physical Attacker

Can copy disk data, attempt password guessing, inspect crash dumps, and recover
deleted data from storage layers. Panic wipe is best-effort and not guaranteed
forensic erasure.

## Implemented Mitigations

### Transport Encryption

libp2p Noise is used for transport-level encryption and peer authentication.
Yamux multiplexes streams over TCP paths. QUIC support is available through the
configured transport preference path.

Residual risk:

- transport encryption does not hide IP metadata by itself
- Identify can reveal peer information
- traffic timing and volume remain observable without additional privacy layers

### Local Profile Encryption

The Tauri backend opens SQLite databases with SQLCipher support by setting a
database key pragma. Keypair and vault helper functions use Argon2id plus
AES-256-GCM.

Residual risk:

- password strength is critical
- memory is not protected from a local privileged attacker
- operating-system caches, backups, and snapshots can retain data
- database migrations need explicit security tests

### Identity and Signatures

Ed25519 identities are used for libp2p peer identity and governance signatures.
Invite tokens, permission grants, trust edges, and revocation announcements are
signed and verified.

Residual risk:

- social verification of peer identity remains a user responsibility
- compromised signing keys can issue valid malicious governance artifacts
- revocation propagation depends on peers receiving and honoring records

### Direct Message Encryption

The canonical DM protocol (`alterchat-core/src/dm.rs`) is X3DH extended with
ML-KEM-768, followed by the Double Ratchet:

- Prekey bundles are signed with the Ed25519 key embedded in the peer id. The
  signatures cover the X3DH identity key, the signed prekey, its timestamp and
  the ML-KEM encapsulation key. Initiators reject bundles that fail
  verification or are older than 30 days.
- The X3DH X25519 identity key is derived from the Ed25519 seed with HKDF and
  a dedicated label. The initial message carries an Ed25519 signature over it,
  so the responder binds it to the sender's peer id. The older "offline"
  X25519 key (the raw Ed25519 seed, used only for sealed sender and onion
  layers) is unchanged for compatibility with stored friend keys.
- Whoever sends first initiates. If both sides initiate at once, the session
  started by the lower peer id wins, and the other side re-encrypts its pending
  messages on it. Messages stay in an encrypted outbox until the recipient
  acknowledges them.
- Ratchet headers, both identity keys, the session id and the message id are
  bound as AEAD associated data. Decryption commits state only on success.
- Signed prekeys rotate weekly, and the newest three are kept. One-time
  prekeys are not used, so a handshake against a still-valid signed prekey has
  no one-time-key replay protection beyond the consumed-session list.
- Legacy static-DH Double Ratchet sessions were dropped (schema v3). The
  deprecated `RatchetPrivateMessage` receive path still exists for old peers.

Offline delivery uses a DHT mailbox (`alterchat-core/src/mailbox.rs`). There
is one record per (recipient, sender), holding Double Ratchet messages from the
same session, signed by the sender. Recipients accept it only from non-blocked
friends and deduplicate by message id. AlterChat clients in DHT server mode
refuse forged overwrites and rollbacks. Bootstrap nodes and non-AlterChat DHT
nodes do not filter records, so an attacker can still delete (overwrite)
mailbox records stored there, though not forge them. Mailbox records reveal
who writes to whom (the key is a hash of both peer ids) to anyone who can
enumerate pairs.

Residual risk:

- no one-time prekeys; signed-prekey compromise exposes handshakes made
  against it until rotation, though ML-KEM and the ratchet limit the damage
- the onion path has no end-to-end acknowledgement: a message is treated as
  sent once the first relay accepts it
- all cryptographic protocol code requires external audit

### Room State Integrity

Rooms use Automerge CRDT state. State merges are deterministic, and room
governance checks are applied in the backend for key actions.

Residual risk:

- CRDT payloads from peers must be treated as untrusted input
- large room states can become a resource-exhaustion vector
- room membership is not the same as cryptographic confidentiality
- retention/TTL behavior is local and cannot force deletion on other peers

### Trust and Abuse Controls

The local database tracks:

- peer trust levels
- block/mute flags
- per-peer rate limits
- PoW requirement flags
- minimum trust thresholds for DMs, files, and invites

PoW primitives exist for tokens and challenge solutions.

Residual risk:

- local trust is not global reputation
- Sybil resistance is partial without network-wide admission policy
- proof-of-work difficulty must be tuned to device class and abuse patterns

### File Safety

File preparation chunks data into 256 KiB blocks, encrypts chunks with
AES-256-GCM, stores per-chunk hashes, and enforces local storage quotas.

Residual risk:

- filenames, sizes, and manifests can leak metadata
- file content scanning is not implemented
- malicious files can still be dangerous after the user opens them
- content retention is local and cannot force peers to delete received data

### Onion and Traffic Privacy Experiments

`onion.rs`, `traffic.rs`, and `pluggable.rs` provide:

- fixed-size onion packets
- chaff payload generation
- padding helpers
- random send delays
- obfs4-style obfuscation helpers
- snowflake-style framing helpers

Onion-routed DMs pick up to two relays uniformly at random from the user's
friends that have a stored offline key, then the recipient (a 2- or 3-layer
onion). With a single eligible relay friend the route has one relay hop. That
relay learns both the sender (network peer) and the recipient (next hop), so
one hop hides the sender only from observers of the recipient's network
connection, not from the relay. With two relays neither relay sees both ends,
but relays are friends, not an independent mix network, and colluding or
observed relays can still link traffic.

Residual risk:

- these are not a complete anonymity network
- traffic-analysis resistance requires deployment, route selection, and
  measurement
- Tor usage through libp2p requires careful avoidance of identifying behavior
- SOCKS5 mode trusts the proxy operator: the proxy (and its exit) sees every
  destination host name and port, and an unauthenticated local proxy can be
  used by any local process. SOCKS5 itself is not encrypted; only the Noise
  layer inside it is. Proxy credentials in `proxy_addr` are stored in the
  encrypted profile database but are sent in cleartext to the proxy (RFC 1929)
- SOCKS5 mode fails closed: no direct TCP, QUIC, DNS transport, listeners,
  mDNS, relay server, or DCUtR hole punching, and the proxy is probed at
  session start so an unreachable proxy surfaces as `session-error`. If the
  proxy goes down mid-session, dials fail; they never fall back to direct.
  The proxy's own address may be resolved locally if it is a host name, so
  use an IP literal for it
- application-layer metadata still leaks through the tunnel: identify publishes
  the peer id, agent string, and protocol list, and DHT records name the peer
- I2P mode only reaches `.i2p` destinations through the router's SOCKS proxy
  (default `127.0.0.1:4447`); non-`.i2p` targets are refused locally so they
  are never handed to an outproxy. Inbound I2P reachability requires a
  manually configured I2P server tunnel; AlterChat does not create tunnels
  (no SAM support), and remote peers learn no `.i2p` address from identify

### Panic Wipe

The panic wipe path overwrites files with zeroes where possible, removes profile
paths, and exits the process.

Residual risk:

- SSD wear leveling can retain data
- journaling filesystems can retain old blocks
- backups and cloud sync can retain copies
- open file handles and memory pages are outside the guarantee

## Threats by Area

### Malformed Peer Messages

Threat:

A malicious peer sends malformed CBOR/bincode payloads, oversized packets, or
unexpected protocol variants to crash the node.

Mitigations:

- Rust type safety
- request-response enums for protocol messages
- many deserialization paths return errors and ignore bad input

Hardening needed:

- size limits for every inbound message type
- fuzz tests for `P2pRequest`, CRDT merge data, onion packets, and ratchet
  envelopes
- removal of panic-prone `unwrap()` paths from production message handling

### DHT Poisoning

Threat:

An attacker publishes false records, floods DHT keys, or attempts to hide valid
records.

Mitigations:

- record keys are deterministic and scoped
- signed governance records can be verified
- content payloads can be encrypted and hashed

Hardening needed:

- signatures on all security-critical DHT records
- sequence numbers and freshness windows where applicable
- DHT quorum and provider strategy review
- peer scoring or S/Kademlia-style routing-table hardening

### Invite Forgery and Replay

Threat:

An attacker forges an invite, replays an old invite, or continues using a
revoked invite.

Mitigations:

- invite tokens are signed
- expiry and max-use fields exist
- local invite state tracks revoked/use count
- distributed revocation command path exists

Hardening needed:

- robust global revocation synchronization
- replay tests across peers
- clearer UI state for revoked and expired invites

### Direct Message Key Compromise

Threat:

An attacker steals current ratchet state or long-term keys.

Mitigations:

- Double Ratchet design supports forward secrecy and post-compromise recovery
- old chain keys are advanced
- skipped-message keys are bounded by `MAX_SKIP`

Hardening needed:

- secure deletion of old serialized state
- canonical migration from the simple ratchet to the Double Ratchet
- X3DH prekey lifecycle
- session versioning and transcript tests

### Metadata Correlation

Threat:

A passive observer correlates timing, packet sizes, and endpoint addresses.

Mitigations:

- optional Tor transport path
- padding and chaff primitives
- random delay helpers
- onion packet experiments

Relay circuits (see Compromised Bootstrap Node) give the relay operator
communication-pair and timing metadata. Spreading reservations over two
relays limits what one operator sees about inbound traffic, but not about a
single conversation.

Hardening needed:

- measured network privacy profiles
- route selection and relay admission policy (any peer that advertises the
  relay hop protocol can currently become a relay, after the bootstrap nodes)
- avoiding Identify leaks in privacy modes
- production guidance for Tor/I2P use

### UI Injection

Threat:

Remote text or file metadata injects script/content into the Tauri webview.

Mitigations:

- React escapes text by default in normal rendering
- privileged actions go through Tauri commands

Hardening needed:

- production CSP; current Tauri config has `csp: null`
- review all uses of raw HTML or file rendering
- strict allowlist for Tauri commands and capabilities
- tests for untrusted message rendering

### Incoming Links

Threat:

A web page, document, or other application opens an `alterchat://` URL, or a
peer sends an `alter://` link, to trigger an action, prefill hostile data, or
make the user visit a tracking site.

Mitigations:

- URLs are parsed and validated in Rust with length limits; unknown actions are
  dropped, and only the latest valid link is kept while the profile is locked
- links never send a message, add a contact, or dial a peer; each needs a click
  on a dialog that shows the content, and an open dialog is not overwritten
- `alter://` links are shown only when the self-certifying address is valid,
  are never fetched or previewed, and need a second confirmation when the
  sender is not a friend
- the backend validates a link again and opens only its normalised form; the
  webview itself may open only `http(s)`, `mailto` and `tel` URLs

Residual risk:

- any application can register `alter://` or `alterchat://` on the device
- opening a site connects AlterNet to its network and can reveal to the
  publisher that the link was opened
- the address checksum detects typing mistakes, not a malicious publisher

See [docs/ALTERNET.md](docs/ALTERNET.md).

### Supply Chain Compromise

Threat:

Malicious Rust crate, npm package, build action, or vendored dependency affects
the release.

Mitigations:

- lockfiles are present
- vendored Tor adapter is included in the repository
- CI workflow exists

Hardening needed:

- dependency review policy
- `cargo audit` / `cargo deny`
- npm lockfile review
- reproducible release notes and signed builds

## Security Boundaries

### Trusted

- the local OS and user session
- Rust standard library and selected dependencies
- Tauri backend command definitions
- user-entered password while the session is active

### Untrusted

- all peer messages
- DHT records
- Gossipsub room bytes
- file metadata from peers
- plugin manifests and events
- WebRTC signaling payloads
- `alterchat://` URLs from the operating system and `alter://` links in messages
- bootstrap-node responses
- UI text received from other users

## Audit Priorities

1. Key derivation and profile unlock path.
2. X3DH + ML-KEM integration and prekey lifecycle.
3. Double Ratchet serialization, skipped-key handling, and migration.
4. Tauri IPC command surface and CSP.
5. Inbound request-response deserialization and size limits.
6. SQLite schema migrations and SQLCipher settings.
7. Panic wipe semantics and user-facing wording.
8. WebRTC media E2EE degradation behavior.
9. Tor transport usage and identity leakage.
10. Plugin execution model.

## Recommended Security Tests

- Two-node local integration test for room merge.
- Two-node DM test with first message, reply, offline state, and restart.
- Ratchet replay and out-of-order message tests against serialized state.
- Fuzzing for onion packet deserialization.
- Fuzzing for CRDT merge input.
- Invite expiry, max-use, and revocation tests.
- SQLCipher profile open with wrong password.
- Panic wipe path tests in a temporary directory.
- CSP regression test for production Tauri builds.

## Disclosure

Please do not open public issues for vulnerabilities. Use the process in
[SECURITY.md](SECURITY.md).
