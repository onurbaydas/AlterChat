# AlterNet Integration

[AlterNet](https://github.com/onurbaydas/AlterNet) is a peer-to-peer site
browser and publisher. AlterChat and AlterNet are separate applications. They
exchange links through URL schemes registered with the operating system and
nothing else: there is no shared process, local server, shared file, or shared
key, and neither application starts the other without a click.

| URL | Handled by | Purpose |
| --- | --- | --- |
| `alter://<host>[/path]` | AlterNet | open a site |
| `alterchat://connect?...` | AlterChat | add a contact |
| `alterchat://share?text=...` | AlterChat | place text in a composer |

The parsers are in `alterchat-core/src/alternet_link.rs` and
`alterchat-core/src/connect_uri.rs`.

## `alter://<host>[/path]`

`<host>` is exactly 56 characters of lowercase RFC 4648 base32 (`a-z2-7`)
without padding, which decode to 35 bytes:

| Bytes | Content |
| --- | --- |
| 1 | version, `0x01` |
| 32 | Ed25519 public key of the publisher |
| 2 | checksum |

The checksum is the first two bytes of BLAKE3 in derive-key mode with the
context string `alternet address checksum v1`, over the version byte and the
key. It catches typing mistakes. It does not prove who owns the address.

Test vector (RFC 8032 test-1 public key `d75a9801…f707511a`):

```text
alter://ahlvvgabqkyqvn6vjp7nhslea45a5yls6pnkmizfv4bbu2hxa5irvzej
```

AlterChat applies these rules before it shows a link or opens it:

- version, checksum, and public key must be valid;
- petnames such as `alter://alice` are never links, because each user assigns
  them locally and the same name can mean another site for the recipient;
- no user info, port, query, or fragment;
- the path is percent-encoded UTF-8 without `.` or `..` segments, encoded
  slashes, backslashes, control characters, or invisible and text-direction
  characters;
- at most 2048 bytes.

A link that fails stays plain text. At most five links per message are shown as
cards. Opening uses a normalised form in which every path character outside
`A-Z a-z 0-9 - _ . ~ /` is percent-encoded.

## `alterchat://share?text=<text>`

`text` is percent-encoded UTF-8, at most 2000 characters after decoding, with
no control characters except newline (`%0A`). Encode a literal `+` as `%2B`; a
raw `+` is read as a space. A second `text` parameter is an error and unknown
parameters are ignored. A URL that breaks a rule is dropped, not shortened.

AlterChat shows the text and asks for a conversation. The text is then added to
that conversation's message box, with newlines replaced by spaces because the
message box has one line. The user sends it or deletes it. There is no
parameter that selects the conversation or sends the message.

Put an `alter://` link on a line of its own. Punctuation at its end then counts
as part of the address and is percent-encoded. Inside a sentence, AlterChat
treats punctuation after a link as the end of the sentence.

## `alterchat://connect?...`

The invite format that AlterChat already uses:
`peer=<peer id>[&pk=<X25519 hex>][&addr=<multiaddr>]...`. The add-contact form
opens with these values and a notice that they came from another application.
Nothing is stored or dialled until the user clicks **Add**.

## Incoming Links

- Every URL is parsed and validated in Rust. Other schemes and actions are
  dropped.
- While the profile is locked, the most recent valid link is kept in memory and
  handled after unlock. An older one is replaced. Links are not written to disk
  by AlterChat.
- A link does not overwrite an add-contact or share dialog that is already
  open. It is handled when that dialog closes.
- The operating system starts AlterChat with the URL as an argument. A second
  launch hands the URL to the running instance and exits, so only one instance
  of AlterChat runs per user session.

Installers register `alterchat://`. The AppImage and development builds
register it when they start: on Linux this writes a `.desktop` file to
`~/.local/share/applications`.

## Privacy Properties

- Receiving or displaying an `alter://` link causes no network traffic. There
  are no previews, titles, or availability checks.
- Links from senders who are not friends, from blocked friends, and from room
  messages without a valid signature carry a warning. Opening one takes a
  second click that shows the full address.
- Opening a link passes the address to AlterNet, which then connects to its
  own network. AlterChat's Tor, I2P, and SOCKS5 settings do not apply to
  AlterNet.
- On Linux, AlterChat asks `xdg-mime` for an `alter://` handler first, because
  `xdg-open` otherwise falls back to a web browser.
- URLs passed as program arguments can be visible to other processes of the
  same user while the program starts, and the operating system or browser may
  record them.
- If AlterNet is not installed, AlterChat shows a link to its
  [releases page](https://github.com/onurbaydas/AlterNet/releases/latest). It
  is opened only on a click.
