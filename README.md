# Rusken

Native Linux security and integrity auditor. Written in Rust with **zero
external dependencies**, so the release binary runs without a runtime or a
package manager.

## Run a release binary

Download the archive for your platform from the
[Releases](https://github.com/KyxCy98/rusken/releases) page, unpack it, and run
`rusken`.

Linux x86_64 (static, works on any distribution):

```sh
curl -L -o rusken.tar.gz \
  https://github.com/KyxCy98/rusken/releases/latest/download/rusken-x86_64-unknown-linux-musl.tar.gz
tar -xzf rusken.tar.gz
./rusken-*/rusken
```

Linux aarch64 (static):

```sh
curl -L -o rusken.tar.gz \
  https://github.com/KyxCy98/rusken/releases/latest/download/rusken-aarch64-unknown-linux-musl.tar.gz
tar -xzf rusken.tar.gz
./rusken-*/rusken
```

macOS and Windows archives are published next to the Linux builds.

## Usage

```sh
rusken              # run every module
rusken kernel       # run one module
rusken kernel sudo  # run selected modules
rusken --list       # list available modules
rusken --help
```

Exit codes: `0` no findings, `1` security findings present, `2` invalid input
or a report validation error.

## Build from source

```sh
cargo build --release
./target/release/rustscan
```

## Release pipeline

Pushing a tag such as `v0.1.0` triggers
`.github/workflows/release.yml`. It builds:

- `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` (static),
- `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`,
- `x86_64-apple-darwin` and `aarch64-apple-darwin`,
- `x86_64-pc-windows-msvc`.

Each archive contains the `rusken` binary and the README. A `SHA256SUMS.txt`
file is attached to the release alongside the archives.
