// Builds, signs, and publishes a new release of the package.
//
// The binary is signed with a hardware token, so this has to run on a Windows machine that has the
// token plugged in (which is why it's a local script and not a CI workflow).
//
// Usage:
//   pnpm run release 1.2.3            Do a real release
//   pnpm run release 1.2.3 --dry-run  Build, sign, and pack, but don't commit, publish, or push

const { execFileSync, execSync } = require('child_process')
const fs = require('fs')
const path = require('path')

const ROOT = __dirname
const PACKAGE_JSON = path.join(ROOT, 'package.json')
const BUILT_BINARY = 'native/index.node'
const RELEASE_BRANCH = 'main'

/** Runs a command through the shell (needed for .cmd/.bat files), echoing its output. */
function run(command) {
  console.log(`\n> ${command}`)
  execSync(command, { cwd: ROOT, stdio: 'inherit' })
}

/** Runs a command through the shell and returns its trimmed stdout. */
function capture(command) {
  return execSync(command, { cwd: ROOT, encoding: 'utf8' }).trim()
}

function parseArgs(argv) {
  const dryRun = argv.includes('--dry-run')
  const positional = argv.filter(arg => !arg.startsWith('--'))
  const unknown = argv.filter(arg => arg.startsWith('--') && arg !== '--dry-run')
  if (unknown.length > 0 || positional.length !== 1) {
    throw new Error('Usage: pnpm run release <version> [--dry-run]')
  }

  const version = positional[0].replace(/^v/, '')
  if (!/^\d+\.\d+\.\d+$/.test(version)) {
    throw new Error(`"${positional[0]}" is not a valid version, expected something like 1.2.3`)
  }

  return { version, dryRun }
}

function checkPreconditions(version, dryRun) {
  if (process.platform !== 'win32') {
    throw new Error('Releases can only be built on Windows')
  }

  const currentVersion = JSON.parse(fs.readFileSync(PACKAGE_JSON, 'utf8')).version
  if (version === currentVersion) {
    throw new Error(`package.json is already at version ${version}`)
  }
  if (capture(`git tag --list v${version}`) !== '') {
    throw new Error(`The tag v${version} already exists`)
  }
  if (capture('git status --porcelain') !== '') {
    throw new Error('The working tree has uncommitted changes, commit or stash them first')
  }
  const branch = capture('git rev-parse --abbrev-ref HEAD')
  if (branch !== RELEASE_BRANCH) {
    throw new Error(`Releases are made from ${RELEASE_BRANCH}, but ${branch} is checked out`)
  }
  run(`git fetch origin ${RELEASE_BRANCH}`)
  if (capture(`git rev-list --count HEAD..origin/${RELEASE_BRANCH}`) !== '0') {
    throw new Error(`The local branch is behind origin/${RELEASE_BRANCH}, pull first`)
  }

  if (!dryRun) {
    // Fail before building/signing if the publish at the end couldn't possibly work
    try {
      console.log(`\nPublishing to npm as ${capture('pnpm whoami')}`)
    } catch (err) {
      throw new Error('Not logged in to npm, run `pnpm login` first')
    }
  }
}

function setVersion(version) {
  const pkg = JSON.parse(fs.readFileSync(PACKAGE_JSON, 'utf8'))
  pkg.version = version
  fs.writeFileSync(PACKAGE_JSON, JSON.stringify(pkg, null, 2) + '\n')
}

/**
 * Checks the freshly built binary rather than the prebuild, since a prebuild left over from an
 * earlier release would still have a valid signature even if signing did nothing this time.
 */
function verifySignature() {
  const status = execFileSync(
    'powershell.exe',
    [
      '-NoProfile',
      '-NonInteractive',
      '-Command',
      `(Get-AuthenticodeSignature -LiteralPath '${BUILT_BINARY}').Status`,
    ],
    { cwd: ROOT, encoding: 'utf8' },
  ).trim()
  if (status !== 'Valid') {
    throw new Error(`${BUILT_BINARY} is not correctly signed (signature status: ${status})`)
  }
  console.log(`\n${BUILT_BINARY} has a valid signature`)
}

/** Loads the package the same way a consumer would, to make sure the prebuild actually works. */
function smokeTest() {
  const script = `
    const stimpack = require('./')
    for (const name of ['launch', 'waitForExit', 'terminate']) {
      if (typeof stimpack[name] !== 'function') {
        throw new Error('The built module is missing the ' + name + ' export')
      }
    }
  `
  execFileSync(process.execPath, ['-e', script], { cwd: ROOT, stdio: 'inherit' })
  console.log('The prebuild loads correctly')
}

function main() {
  const { version, dryRun } = parseArgs(process.argv.slice(2))
  const tag = `v${version}`
  checkPreconditions(version, dryRun)

  console.log(`\nReleasing ${tag}${dryRun ? ' (dry run)' : ''}`)
  run('pnpm test')
  try {
    setVersion(version)
    run('pnpm run build-release')
    run('pnpm run sign-binary')
    verifySignature()
    run('pnpm run tag-prebuild')
    smokeTest()

    if (dryRun) {
      // The version bump is left uncommitted in a dry run, so the git checks would fail
      run('pnpm publish --access public --dry-run --no-git-checks')
    }
  } catch (err) {
    run('git checkout -- package.json')
    throw err
  }

  if (dryRun) {
    run('git checkout -- package.json')
    console.log(`\nDry run of ${tag} succeeded, nothing was committed, published, or pushed.`)
    return
  }

  run('git add package.json')
  run(`git commit -m ${tag}`)
  run(`git tag ${tag}`)
  try {
    run('pnpm publish --access public')
    run(`git push --atomic origin ${RELEASE_BRANCH} ${tag}`)
  } catch (err) {
    console.error(
      `\nThe ${tag} commit and tag were created locally, but the release didn't finish.\n` +
        `To finish it by hand, run whichever of these hasn't succeeded yet:\n` +
        `  pnpm publish --access public\n` +
        `  git push --atomic origin ${RELEASE_BRANCH} ${tag}\n` +
        `To undo it instead (only if nothing was published):\n` +
        `  git tag -d ${tag}\n` +
        `  git reset --hard HEAD~1`,
    )
    throw err
  }

  console.log(`\nReleased ${tag}.`)
}

try {
  main()
} catch (err) {
  console.error(`\nRelease failed: ${err.message}`)
  process.exitCode = 1
}
