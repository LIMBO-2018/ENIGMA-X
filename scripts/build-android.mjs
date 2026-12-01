import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmod, access, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const variant = String(process.argv[2] ?? 'debug').toLowerCase();
if (!['debug', 'release'].includes(variant)) {
  process.stderr.write('Usage: node scripts/build-android.mjs [debug|release]\n');
  process.exit(2);
}

function run(command, args, options = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { cwd: root, stdio: 'inherit', ...options });
    child.once('error', reject);
    child.once('exit', (code, signal) => {
      if (code === 0) resolve();
      else reject(new Error(`${command} failed (${signal ?? code ?? 'unknown'})`));
    });
  });
}

const windows = process.platform === 'win32';
const androidDir = path.join(root, 'android');
const gradleWrapper = path.join(androidDir, windows ? 'gradlew.bat' : 'gradlew');

try {
  if (windows) {
    await run('cmd.exe', ['/d', '/s', '/c', 'pnpm exec expo prebuild --platform android --no-install --non-interactive']);
  } else {
    await run('pnpm', ['exec', 'expo', 'prebuild', '--platform', 'android', '--no-install', '--non-interactive']);
  }
  await access(gradleWrapper);
  if (!windows) await chmod(gradleWrapper, 0o755);
  const task = variant === 'debug' ? 'assembleDebug' : 'assembleRelease';
  if (windows) {
    // The only command text is a repository-generated Gradle wrapper and a fixed task.
    const commandText = `"${gradleWrapper}" ${task}`;
    await run('cmd.exe', ['/d', '/s', '/c', commandText], { cwd: androidDir });
  } else {
    await run(gradleWrapper, ['--no-daemon', task], { cwd: androidDir });
  }
  const output = variant === 'debug'
    ? path.join(androidDir, 'app', 'build', 'outputs', 'apk', 'debug', 'app-debug.apk')
    : path.join(androidDir, 'app', 'build', 'outputs', 'apk', 'release', 'app-release-unsigned.apk');
  await access(output);
  const artifactBytes = await readFile(output);
  const sha256 = createHash('sha256').update(artifactBytes).digest('hex');
  const checksumPath = `${output}.sha256`;
  await writeFile(checksumPath, `${sha256}  ${path.basename(output)}\n`, { encoding: 'utf8', mode: 0o600 });
  process.stdout.write(`\nBuild task completed. Artifact verified: ${output}\nSHA-256: ${sha256}\nChecksum: ${checksumPath}\n`);
  if (variant === 'release') process.stdout.write('Note: the local release APK may be unsigned. Use EAS preview/production with configured signing for distributable signed builds.\n');
} catch (error) {
  process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
}
