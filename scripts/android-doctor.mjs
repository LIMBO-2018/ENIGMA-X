import { access } from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';
import { spawn } from 'node:child_process';

const exists = async (file) => { try { await access(file); return true; } catch { return false; } };
function commandOutput(command, args) {
  return new Promise((resolve) => {
    const child = spawn(command, args, { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
    let output = '';
    child.stdout.on('data', (chunk) => { output += chunk.toString(); });
    child.stderr.on('data', (chunk) => { output += chunk.toString(); });
    child.once('error', () => resolve('NOT_FOUND'));
    child.once('exit', (code) => resolve(code === 0 ? output.trim() : 'NOT_FOUND'));
  });
}

const sdkRoot = process.env.ANDROID_SDK_ROOT || process.env.ANDROID_HOME || '';
const win = process.platform === 'win32';
const suffix = win ? '.exe' : '';
const checks = [];
const java = await commandOutput('java', ['-version']);
const pnpm = win ? await commandOutput('cmd.exe', ['/d', '/s', '/c', 'pnpm --version']) : await commandOutput('pnpm', ['--version']);
const javaMatch = java.match(/(?:version|openjdk)\s+[\"]?(\d+)/i);
const javaMajor = javaMatch ? Number(javaMatch[1]) : null;
checks.push(['Java JDK 17', java === 'NOT_FOUND' || javaMajor !== 17 ? 'MISSING / NOT JDK 17' : '17 DETECTED']);
checks.push(['pnpm 9.12.0', pnpm === 'NOT_FOUND' || pnpm !== '9.12.0' ? `MISSING / VERSION ${pnpm}` : pnpm]);
checks.push(['ANDROID_SDK_ROOT / ANDROID_HOME', sdkRoot || 'MISSING']);
if (sdkRoot) {
  const required = [
    ['Android platform 36', path.join(sdkRoot, 'platforms', 'android-36', 'android.jar')],
    ['Build Tools 36', path.join(sdkRoot, 'build-tools', '36.0.0', `aapt${suffix}`)],
    ['ADB', path.join(sdkRoot, 'platform-tools', `adb${suffix}`)],
    ['SDK Manager', path.join(sdkRoot, 'cmdline-tools', 'latest', 'bin', `sdkmanager${win ? '.bat' : ''}`)],
  ];
  for (const [label, file] of required) checks.push([label, await exists(file) ? 'FOUND' : 'MISSING']);
}
const androidProject = path.join(process.cwd(), 'android');
checks.push(['Generated android/ project', await exists(androidProject) ? 'FOUND' : 'NOT GENERATED (prebuild creates it)']);
for (const [label, value] of checks) process.stdout.write(`${label.padEnd(31)} ${value}\n`);
const missing = checks.some(([label, value]) => value.includes('MISSING') || value.includes('NOT_FOUND')); 
if (missing) {
  process.stdout.write('\nInstall the missing Android build requirements, then rerun: pnpm android:doctor\n');
  process.exitCode = 1;
} else {
  process.stdout.write('\nPreflight checks completed. This does not compile the app or verify a connected phone.\n');
}
