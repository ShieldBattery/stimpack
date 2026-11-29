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
