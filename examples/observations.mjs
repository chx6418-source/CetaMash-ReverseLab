// SPDX-License-Identifier: AGPL-3.0-only
import { normalizeWatchEvent, watchEventId } from '../src/index.js';

const event = normalizeWatchEvent({
  kind: 'android',
  at: '2026-01-01T00:00:00Z',
  package: 'org.example.local',
  change: 'permissions',
  permissions: ['android.permission.INTERNET'],
  permissionsAdded: ['android.permission.INTERNET'],
});
console.log(JSON.stringify({ source: 'synthetic', eventId: watchEventId(event), event }, null, 2));
