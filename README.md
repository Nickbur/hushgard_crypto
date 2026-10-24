# Hushgard Crypto

The lock and key behind every Hushgard conversation, published openly so anyone can check how it
works.

Hushgard is private chat and calls for organizations. Every message, file and call is locked on
the sender's device and can only be opened by the people in the conversation — not by the
organization's server, and not by the company that makes Hushgard. This library is that lock:
it creates each person's keys, seals messages, files and calls, protects the key backup with a
passphrase, produces the safety numbers people compare to make sure nobody is listening in, and
checks that the keys the server hands out have not been swapped.

Nothing in it is home-made: it relies only on well-known, independently reviewed building blocks.
The extra-strong lock used by Hushgard's high-security chats lives next door, in
[hushgard_mls](https://github.com/Nickbur/hushgard_mls).

- How it works, byte by byte: [PROTOCOL.md](PROTOCOL.md) and the [test vectors](test-vectors/).
- License: [GNU AGPL-3.0-only](LICENSE).
- Contributions: [CONTRIBUTING.md](CONTRIBUTING.md) under the [Contributor License Agreement](CLA.md).
- Found a vulnerability? Report it privately as described in [SECURITY.md](SECURITY.md).
