// SPDX-License-Identifier: GPL-3.0-only
// Static subset of CetaMesh ReverseLab package preparation. Host review remains mandatory.
import { lstat, mkdir, realpath, writeFile } from 'node:fs/promises';
import path from 'node:path';
import template from '../../extensions/cetamesh-reverselab/extension.json' with { type: 'json' };
import analysis from '../../extensions/cetamesh-reverselab/analysis.json' with { type: 'json' };
import { REVERSELAB_ID, REVERSELAB_TOOL, ANALYSIS_INPUT, HEALTH_INPUT } from './contracts.js';
import { canonicalJson } from './run-contracts.js';

export function staticManifest(workspaceId) {
  if (typeof workspaceId !== 'string' || !/^ws-[a-z0-9_-]{1,100}$/i.test(workspaceId)) {
    throw new Error('Expected an existing CetaMesh Workspace ID (ws-...).');
  }
  const manifest = structuredClone(template);
  const { id, entry, permissions, network, capabilities, scope } = manifest;
  const expected = new Map([[REVERSELAB_TOOL, ANALYSIS_INPUT], ['health', HEALTH_INPUT]]);
  if (manifest.manifestVersion !== 1 || id !== REVERSELAB_ID || manifest.type !== 'tool' ||
      entry !== 'analysis.json' || analysis.schemaVersion !== 1 || analysis.protocol !== 'reverselab-static-v1' ||
      analysis.operation !== REVERSELAB_TOOL || canonicalJson(permissions) !== '["analysis.static"]' ||
      canonicalJson(network) !== '{"hosts":[]}' || canonicalJson(scope.paths) !== '["apps","results"]' ||
      capabilities.length !== 2 || new Set(capabilities.map(c => c.id)).size !== 2 ||
      capabilities.some(c => c.kind !== 'tool' || !expected.has(c.id) ||
        canonicalJson(c.requires) !== canonicalJson(permissions) ||
        canonicalJson(c.inputSchema) !== canonicalJson(expected.get(c.id)))) {
    throw new Error('Unexpected ReverseLab static template.');
  }
  manifest.scope.workspace = workspaceId;
  return manifest;
}

export async function prepareStaticPlugin(workspaceId, workspaceRoot, output) {
  const manifest = staticManifest(workspaceId);
  const root = await realpath(workspaceRoot);
  for (const name of manifest.scope.paths) {
    const dir = path.join(root, name);
    if (!(await lstat(dir)).isDirectory() || path.relative(dir, await realpath(dir)) !== '') {
      throw new Error('Create real apps and results directories in the chosen Workspace.');
    }
  }
  const out = path.resolve(output);
  const parent = await realpath(path.dirname(out));
  const dest = path.join(parent, path.basename(out));
  const relative = path.relative(root, dest);
  if (!path.isAbsolute(relative) && relative !== '..' && !relative.startsWith('..' + path.sep)) {
    throw new Error('Choose a new package directory outside the analysis Workspace.');
  }
  await mkdir(dest, { mode: 0o700 });
  const write = (name, data) => writeFile(path.join(dest, name), JSON.stringify(data, null, 2) + '\n',
    { flag: 'wx', mode: 0o600 });
  await write('analysis.json', analysis);
  await write('extension.json', manifest);
  return { status: 'PREPARED', id: manifest.id, workspaceId, paths: manifest.scope.paths };
}
