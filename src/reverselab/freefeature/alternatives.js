// SPDX-License-Identifier: GPL-3.0-only
import { createHash, getHashes } from 'node:crypto';
import os from 'node:os';
import { reverseLabError } from '../engine-assets.js';

const fileHashDocumentation = 'https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/get-filehash?view=powershell-5.1';
const nodeSources = ['https://nodejs.org/api/crypto.html#cryptocreatehashalgorithm-options', 'https://github.com/nodejs/node/blob/main/LICENSE'];
const androidNotifications = 'https://developer.android.com/develop/ui/compose/notifications/notification-permission';
const knownDigest = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
const desktopPlatforms = ['win32', 'darwin', 'linux'];

export const isFeatureId = value => typeof value === 'string' && /^[a-z][a-z0-9-]{0,63}$/.test(value);
export const isFeaturePlatform = value => [...desktopPlatforms, 'android'].includes(value);
export const isPlatformVersion = value => typeof value === 'string' && /^[a-z0-9][a-z0-9.+_-]{0,63}$/i.test(value);

function fileHashAlternatives(platform, version) {
  const alternatives = [];
  if (platform === process.platform && version === os.release() && getHashes().includes('sha256')) {
    const sha256 = createHash('sha256').update('abc', 'ascii').digest('hex');
    if (sha256 === knownDigest) {
      alternatives.push({ id: 'node-sha256', name: 'Node.js 内置 SHA-256', status: 'VERIFIED_LOCAL',
        license: 'Node.js 项目许可及其第三方声明', sources: [...nodeSources],
        support: '使用现有 Node.js 运行时，在本机计算文件字节的 SHA-256。',
        limitation: '摘要支持字节一致性核对。验证发布者需要单独的数字签名验证。',
        proof: { protocol: 'SHA-256', sample: 'abc', sha256, runtime: process.version, platform, version } });
    }
  }
  if (platform === 'win32') {
    alternatives.push({ id: 'windows-powershell-sha256', name: 'Windows PowerShell Get-FileHash', status: 'DOCUMENTED',
      license: '适用本机 Windows 许可，使用该命令无需单独订阅。',
      sources: [fileHashDocumentation], support: '已安装 Windows PowerShell 5.1 时可在本机计算 SHA-256。',
      limitation: '需要当前账户对目标文件拥有读取权限。可用性取决于本机 Windows 配置。',
      instruction: "Get-FileHash -LiteralPath '待校验文件' -Algorithm SHA256" });
  }
  return alternatives;
}

function alternativesFor(featureId, platform, version) {
  if (featureId === 'file-sha256' && desktopPlatforms.includes(platform)) return fileHashAlternatives(platform, version);
  if (featureId === 'app-notifications' && platform === 'android' &&
    /^\d+(?:\.\d+){0,2}$/.test(version) && Number(version.split('.')[0]) >= 13) {
    return [{ id: 'android-app-notification-settings', name: 'Android 应用通知设置', status: 'DOCUMENTED',
      license: 'Android 系统设置，使用该入口无需单独订阅。', sources: [androidNotifications],
      support: '在应用信息的通知设置中管理非豁免通知的许可。',
      limitation: '仅适用于 Android 13 及以上的这条权限路径。设备界面和系统豁免类别可能不同。' }];
  }
  return [];
}

export function compareAlternatives({ requiredFeatures, platform = process.platform, version = os.release() } = {}) {
  if (!Array.isArray(requiredFeatures) || requiredFeatures.length < 1 || requiredFeatures.length > 12 ||
    new Set(requiredFeatures).size !== requiredFeatures.length || !requiredFeatures.every(isFeatureId) ||
    !isFeaturePlatform(platform) || !isPlatformVersion(version)) {
    throw reverseLabError('FREEFEATURE_INVALID_COMPARISON', '请选择有效的平台版本和功能标识。');
  }
  return { platform, version, matches: requiredFeatures.map(featureId => {
    const alternatives = alternativesFor(featureId, platform, version);
    return { featureId, status: alternatives[0]?.status ?? 'NO_VERIFIED_MATCH', alternatives };
  }) };
}
