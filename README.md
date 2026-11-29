# @shieldbattery/stimpack

**@shieldbattery/stimpack:** Rust-based Node.js native module for launching processes and injecting DLLs into them

## Local development

This project uses [pnpm](https://pnpm.io/), pinned via the `packageManager` field in `package.json`.
With [Corepack](https://github.com/nodejs/corepack) enabled (`corepack enable`), the right version
is picked up automatically:

```sh
pnpm install
pnpm run build-debug
```

To do local development and testing, you can utilize `pnpm link` to work off of your local copy:

```sh
cd path/to/shieldbattery/app
pnpm link path/to/stimpack
```

To return to the published version:

```sh
cd path/to/shieldbattery/app
pnpm unlink @shieldbattery/stimpack
```

## Releasing

Releases are built and published locally, since the binary is signed with a hardware token. On a
Windows machine with the token plugged in and `pnpm login` done:

```sh
pnpm run release 1.2.3
```

This runs the tests, bumps the version, builds and signs the binary, checks that the signature is
valid and that the module loads, then commits, tags, publishes to npm, and pushes. Add `--dry-run`
to do everything up to (but not including) the commit, to check that a release would work without
publishing anything.
