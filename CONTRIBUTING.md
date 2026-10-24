# Contributing

Thank you for helping make Hushgard's cryptography better. This repository is open source under
the [GNU AGPL-3.0](LICENSE).

## Before you start

- **Security issues are never reported here.** Follow [SECURITY.md](SECURITY.md) instead.
- Bugs and questions: open a GitHub issue.
- Pull requests are welcome, but every contributor must first sign the
  [Contributor License Agreement](CLA.md). The CLA Assistant bot asks you to sign it on your first
  pull request; nothing is merged before that.

## What a good pull request looks like

- One focused change, explained in the description.
- **No home-made cryptography.** Only vetted libraries (libsodium, `@peculiar/x509`, OpenMLS via
  `hushgard_mls`) and published standards are used; a change that introduces a custom primitive
  or protocol will not be merged.
- A change to a wire format or a domain-separation label is a protocol change: it updates
  [PROTOCOL.md](PROTOCOL.md) and the [test vectors](test-vectors/) in the same pull request and
  bumps the format version.
- Tests travel with the code: new behaviour comes with tests, changed behaviour updates them.
  Coverage must stay at or above the gate (90% for every metric, 80% per file).
- `npm run build` passes locally (Prettier, ESLint, type check, tests with coverage, compiled
  output). `npm run fix` applies the formatting.

The `./mls` entry needs the `hushgard_mls` engine next to this repository until it is published to
npm: `npm run re-install-deps` builds it (Rust must be installed).

Every change to cryptographic code is reviewed with extra care, so reviews can take a while.
