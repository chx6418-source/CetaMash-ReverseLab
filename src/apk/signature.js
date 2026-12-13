// SPDX-License-Identifier: AGPL-3.0-only
import path from 'node:path';
import { realpath } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { samePath } from './config.js';

async function inspector(root) {
  if (typeof root !== 'string' || !path.isAbsolute(root)) throw new Error('Missing local signing provider.');
  const file = path.resolve(root, 'src', 'backends.mjs');
  if (!samePath(await realpath(file), file)) throw new Error('Linked signing provider.');
  const { createBackends, workspaceTools } = await import(pathToFileURL(file).href);
  const backend = createBackends(await workspaceTools(root));
  return file => backend.inspect('apk', file, { timeoutMs: 12000 });
}

// Only verify. No signing credentials, output artifact or certificate trust decision.
export async function signatureStatus(file, root, load = inspector) {
  try {
    const inspect = await load(root);
    const { integrity, signerSha256, aligned } = await inspect(file);
    if (!['VALID', 'INVALID'].includes(integrity) || !Array.isArray(signerSha256) ||
        signerSha256.length > 64 || !signerSha256.every(hash => typeof hash === 'string' && /^[a-f0-9]{64}$/.test(hash)) ||
        (integrity === 'VALID' && !signerSha256.length)) throw new Error('Invalid verifier result.');
    return { status: 'COMPLETE', integrity, trust: 'NOT_ASSESSED',
      signerSha256, aligned: typeof aligned === 'boolean' ? aligned : null };
  } catch {
    return { status: 'FAILED', reason: 'VERIFIER_UNAVAILABLE' };
  }
}
