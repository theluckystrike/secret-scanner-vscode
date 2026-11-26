'use strict';
module.exports = {
  prefix: 'zovoSecScan',
  triesKey: 'zovoSecScan.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditWorkspace', title: 'Audit workspace .env files for secret leaks', command: 'zovoSecScan.auditWorkspace' },
    { id: 'diffEnvFiles', title: 'Compare two .env files for key drift', command: 'zovoSecScan.diffEnvFiles' },
    { id: 'exportRedacted', title: 'Export redacted .env.example and CSV inventory', command: 'zovoSecScan.exportRedacted' },
  ],
};
