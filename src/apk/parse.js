// SPDX-License-Identifier: AGPL-3.0-only
const sdkPrefixes = new Map([
  ['com.google.android.gms.ads.', 'Google Mobile Ads'],
  ['com.applovin.sdk.', 'AppLovin'],
  ['com.unity3d.ads.', 'Unity Ads'],
  ['com.facebook.ads.', 'Meta Audience Network'],
  ['com.ironsource.mediationsdk.', 'ironSource'],
  ['com.vungle.ads.', 'Liftoff/Vungle'],
  ['com.bytedance.sdk.openadsdk.', 'Pangle'],
  ['com.mbridge.msdk.', 'Mintegral'],
  ['com.qq.e.ads.', '腾讯优量汇'],
]);
export const prefixes = Object.freeze([...sdkPrefixes.keys()]);
const relatedPermissions = new Set([
  'android.permission.INTERNET',
  'android.permission.ACCESS_NETWORK_STATE',
  'android.permission.POST_NOTIFICATIONS',
  'android.permission.SYSTEM_ALERT_WINDOW',
  'android.permission.ACCESS_ADSERVICES_AD_ID',
  'com.google.android.gms.permission.AD_ID',
]);

export function parseManifest(stdout) {
  const permissions = new Set();
  const adComponents = [];
  let packageName = null;
  let componentCount = 0;
  let element = '';
  for (const line of stdout.split(/\r?\n/)) {
    const tag = line.match(/^\s*E: ([\w-]+)/);
    if (tag) element = tag[1];
    const attribute = line.match(/^\s*A: (?:https?:\/\/schemas\.android\.com\/apk\/res\/)?([\w.:-]+)(?:\(0x[\da-f]+\))?="([\w.$-]{1,220})"/i);
    if (!attribute) continue;
    const [, key, value] = attribute;
    if (element === 'manifest' && key === 'package') packageName = value;
    if (key !== 'android:name') continue;
    if (element === 'uses-permission' || element === 'uses-permission-sdk-23') permissions.add(value);
    if (!['activity', 'activity-alias', 'provider', 'receiver', 'service', 'meta-data'].includes(element)) continue;
    const prefix = prefixes.find(item => value.startsWith(item));
    if (prefix) {
      componentCount++;
      if (adComponents.length < 24) adComponents.push({ type: element, name: value, family: sdkPrefixes.get(prefix) });
    }
  }
  if (!packageName) throw new Error('AAPT2 未返回可识别的 APK 包名。');
  return { packageName, relatedPermissions: [...permissions].filter(item => relatedPermissions.has(item)), adComponents, componentCount, truncated: componentCount > adComponents.length };
}

export function parseClasses(stdout) {
  const lines = stdout.replace(/(?:\r?\n)+$/, '').split(/\r?\n/);
  const counts = /^CLASSES\t(\d+)\t(\d+)\t(\d+)$/.exec(lines.shift());
  if (!counts || counts.slice(1).some(n => !Number.isSafeInteger(Number(n)))) throw new Error('JADX 未返回 DEX 类清单。');
  const seen = new Set();
  const matches = lines.map(line => {
    const match = /^MATCH\t([\w.]+)\t(\d+)\t([\w.$]{0,220})$/.exec(line);
    if (!match || seen.has(match[1]) || !sdkPrefixes.has(match[1]) || Number(match[2]) < 1 || Number(match[2]) > Number(counts[2])) throw new Error('JADX 广告类结果格式异常。');
    seen.add(match[1]);
    return { family: sdkPrefixes.get(match[1]), prefix: match[1], classCount: Number(match[2]), example: match[3] || null };
  });
  return { dexFiles: Number(counts[1]), indexedClasses: Number(counts[2]), errors: Number(counts[3]), matches };
}
