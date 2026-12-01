import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (relative) => readFile(path.join(root, relative), 'utf8');
const failures = [];
const checks = [];
const check = (name, passed, detail = '') => {
  checks.push({ name, passed: Boolean(passed), detail });
  if (!passed) failures.push(`${name}${detail ? `: ${detail}` : ''}`);
};

try {
  const pkg = JSON.parse(await read('package.json'));
  const runtimePkg = JSON.parse(await read('modules/enigma-runtime/package.json'));
  const appConfig = await read('app.config.ts');
  const server = await read('companion/server.mjs');
  const native = await read('modules/enigma-runtime/android/src/main/java/com/limbo/enigmax/runtime/EnigmaRuntimeModule.kt');
  const gradle = await read('modules/enigma-runtime/android/build.gradle');
  const model = await read('lib/enigma/model.ts');
  const capabilities = await read('lib/enigma/capabilities.ts');
  const workflow = await read('.github/workflows/android-build.yml');
  const readme = await read('README.md');

  const version = pkg.version;
  check('Semantic package version', /^1\.6\.0$/.test(version), version);
  check('Runtime package version alignment', runtimePkg.version === version, runtimePkg.version);
  check('Expo app version alignment', new RegExp(`version:\\s*["']${version.replaceAll('.', '\\.')}["']`).test(appConfig));
  check('Companion version alignment', new RegExp(`const VERSION = ["']${version.replaceAll('.', '\\.')}["']`).test(server));
  check('Native bridge version alignment', new RegExp(`bridgeVersion" to "${version.replaceAll('.', '\\.')}"`).test(native));
  check('Native Gradle module version alignment', new RegExp(`version = ['"]${version.replaceAll('.', '\\.')}['"]`).test(gradle));
  check('Android versionCode', /versionCode:\s*7\b/.test(appConfig));
  check('Package identity', appConfig.includes('androidPackage: "com.limbo.enigmax"'));
  check('Release workflow artifact name', workflow.includes('enigma-x-v1.6.0-android-apks'));
  check('README current release label', readme.includes('v1.6.0 — Source Implementation Candidate'));

  const requiredSlugs = [
    'network-recon', 'web-research', 'exploit-lab', 'wireless', 'android-analysis', 'threat-intel',
    'vulnerability-engine', 'password-audit', 'traffic-lab', 'linux-core', 'ai-security', 'automation', 'plugin-manager', 'reports',
  ];
  const moduleBlock = model.slice(model.indexOf('export const MODULES:'));
  const moduleSlugs = [...moduleBlock.matchAll(/slug:\s*"([a-z-]+)"/g)].map((match) => match[1]);
  check('14 module workspaces', moduleSlugs.length === 14, `found ${moduleSlugs.length}`);
  check('Required module slugs', requiredSlugs.every((slug) => moduleSlugs.includes(slug)), requiredSlugs.filter((slug) => !moduleSlugs.includes(slug)).join(', '));

  const expectedModes = ['recon', 'red-team', 'wireless', 'android', 'forensics', 'blue-team', 'lab'];
  const modeBlock = model.slice(model.indexOf('export const MODES:'), model.indexOf('export const MODULES:'));
  const modeIds = [...modeBlock.matchAll(/id:\s*"([a-z-]+)"/g)].map((match) => match[1]);
  check('Seven operating modes', modeIds.length === 7, `found ${modeIds.length}`);
  check('Required operating modes', expectedModes.every((mode) => modeIds.includes(mode)), expectedModes.filter((mode) => !modeIds.includes(mode)).join(', '));

  const capabilityBlock = capabilities.slice(capabilities.indexOf('export const CAPABILITIES:'), capabilities.indexOf('\n];', capabilities.indexOf('export const CAPABILITIES:')));
  const capabilityCount = [...capabilityBlock.matchAll(/^\s*c\(/gm)].length;
  check('48 capability registry entries', capabilityCount === 48, `found ${capabilityCount}`);
  check('Release audit command registered', typeof pkg.scripts?.['audit:release'] === 'string');
  check('Companion tests include limiter', pkg.scripts?.['test:companion']?.includes('rate-limiter.node-test.mjs'));

  for (const item of checks) process.stdout.write(`${item.passed ? 'PASS' : 'FAIL'}  ${item.name}${item.detail ? ` — ${item.detail}` : ''}\n`);
  if (failures.length) {
    process.stderr.write(`\nRelease audit failed (${failures.length} issue(s)).\n`);
    process.exitCode = 1;
  } else {
    process.stdout.write(`\nRelease audit passed: ${checks.length} checks. Source metadata only; this does not build or validate the Android APK.\n`);
  }
} catch (error) {
  process.stderr.write(`Release audit could not complete: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 1;
}
