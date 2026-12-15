// SPDX-License-Identifier: AGPL-3.0-only
import { access, lstat, realpath } from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import { signingHealth } from './signature.js';

export class InputError extends Error {}

export function samePath(a, b) {
  return process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b;
}

export function configFromEnv(env = process.env) {
  const java = env.JAVA_HOME && path.join(env.JAVA_HOME, 'bin', process.platform === 'win32' ? 'java.exe' : 'java');
  return Object.freeze({
    samples: env.REVERSELAB_SAMPLES,
    aapt2: env.REVERSELAB_AAPT2,
    java: env.REVERSELAB_JAVA || java,
    jadx: env.REVERSELAB_JADX_JAR,
    ...(env.REVERSELAB_SIGNING_PLUGIN ? { signing: env.REVERSELAB_SIGNING_PLUGIN } : {}),
  });
}

async function available(name, value) {
  if (!value) return 'UNSET';
  if (!path.isAbsolute(value) || value.includes('\0')) return 'INVALID';
  if (name === 'jadx' && (!/\.jar$/i.test(value) || value.includes(path.delimiter) || value.includes('*'))) return 'INVALID';
  if (process.platform === 'win32' && ['java', 'aapt2'].includes(name) && !/\.exe$/i.test(value)) return 'INVALID';
  try {
    const location = path.resolve(value);
    const stat = await lstat(location);
    if (name === 'samples') {
      if (!stat.isDirectory() || !samePath(await realpath(location), location)) return 'INVALID';
      await access(location, constants.R_OK);
    } else {
      // Tool paths are fixed by the operator. Platform JDK launchers may be symlinks.
      if (!(await lstat(await realpath(location))).isFile()) return 'INVALID';
      await access(location, name === 'jadx' ? constants.R_OK : constants.X_OK);
    }
    return 'FOUND';
  } catch {
    return 'UNAVAILABLE';
  }
}

export async function checkTools(config) {
  const checks = {};
  for (const key of ['samples', 'aapt2', 'java', 'jadx']) checks[key] = await available(key, config[key]);
  return checks;
}

export async function doctor(config = configFromEnv()) {
  const checks = await checkTools(config);
  if (config.signing) checks.signing = await signingHealth(config.signing);
  return { checks, configured: Object.values(checks).every(value => value === 'FOUND') };
}
