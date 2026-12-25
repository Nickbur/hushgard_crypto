# Contributing

This repository is open source under the [GNU AGPL-3.0](LICENSE).

## Before you start

- Security issues never go into a public issue. Follow [SECURITY.md](SECURITY.md) instead.
- Bugs and questions: open a GitHub issue.
- A pull request is merged only after you sign the [Contributor License Agreement](CLA.md). The
    CLA Assistant bot asks you to sign it on your first pull request. The Hushgard apps and server
    software are closed source, and the CLA lets an accepted change go into them as well.

## What a good pull request looks like

- One focused change, explained in the description.
- Only vetted libraries (libsodium, `@peculiar/x509`, OpenMLS via `hushgard_mls`) and published
    standards are used. A change that brings in home-made cryptography (a custom primitive or
    protocol) won't be merged.
- A change to a wire format or a domain-separation label is a protocol change: it updates
    [PROTOCOL.md](PROTOCOL.md) and the [test vectors](test-vectors/) in the same pull request and
    bumps the format version.
- Tests travel with the code: new behaviour comes with tests, changed behaviour updates them. The
    coverage gate is 90% for every metric and 80% for every file.
- `npm run build` passes locally: formatting, lint, the text and style check, types, tests with
    coverage and the compile to `dist/`. `npm run fix` applies the Prettier and ESLint fixes.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/)
    (`type(scope): subject`), and a hook checks them.

The `./mls` entry is tested against `@nickbur/hushgard-mls` from npm, at the version named in
`peerDependencies`. A change that needs a new engine waits for its release.

I review every change to cryptographic code with extra care, so a review can take a while.
