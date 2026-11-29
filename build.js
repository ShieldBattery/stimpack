// Builds the native module with cargo and copies the resulting DLL to native/index.node.
//
// Any arguments are passed along to `cargo build`, e.g. `pnpm run build --release`.

const { spawnSync } = require('child_process')
const fs = require('fs')
const path = require('path')

const NATIVE_DIR = path.join(__dirname, 'native')
const OUTPUT = path.join(NATIVE_DIR, 'index.node')
const CRATE_NAME = 'stimpack'
const TARGET = 'x86_64-pc-windows-msvc'

// With this message format cargo renders compiler diagnostics to stderr as usual, and writes one
// JSON message per line to stdout, including one for every artifact it built (or found up to date).
const cargo = spawnSync(
  'cargo',
  [
    'build',
    `--target=${TARGET}`,
    '--message-format=json-render-diagnostics',
    ...process.argv.slice(2),
  ],
  {
    cwd: NATIVE_DIR,
    stdio: ['inherit', 'pipe', 'inherit'],
    encoding: 'utf8',
    maxBuffer: 256 * 1024 * 1024,
  },
)
if (cargo.error) {
  throw cargo.error
}
if (cargo.status !== 0) {
  process.exit(cargo.status ?? 1)
}

// Asking cargo where the DLL is (rather than assuming a path under native/target) keeps this
// working when the target directory has been moved, e.g. with CARGO_TARGET_DIR.
const dll = cargo.stdout
  .split('\n')
  .filter(line => line.startsWith('{'))
  .map(line => JSON.parse(line))
  .filter(
    message =>
      message.reason === 'compiler-artifact' &&
      message.target.name === CRATE_NAME &&
      message.target.kind.includes('cdylib'),
  )
  .flatMap(message => message.filenames)
  .find(filename => filename.endsWith('.dll'))
if (!dll) {
  throw new Error(`cargo didn't report building a DLL for the ${CRATE_NAME} crate`)
}

fs.copyFileSync(dll, OUTPUT)
console.log(`Copied ${path.relative(__dirname, dll)} to ${path.relative(__dirname, OUTPUT)}`)
