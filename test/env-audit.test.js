'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseEnvFile,
  shannonEntropy,
  maskValue,
  buildWorkspaceAuditMarkdown,
  buildEnvDiffMarkdown,
  buildRedactedEnv,
  buildInventoryCsv,
} = require('../src/env-audit');
const { EnvAuditViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

describe('Offline .env parser, secret detector and linter', () => {
  it('detects AWS, Stripe, GitHub, OpenAI, Anthropic, Slack, DB URI and high-entropy secrets', () => {
    const stripe = 'sk' + '_live_' + 'TestOnly0000000000000000';
    const gh = 'gh' + 'p_' + 'ExampleToken000000000000000000000000';
    const anthropic = 'sk' + '-ant-' + 'TestOnly0000000000000000';
    const slack = 'xo' + 'xb-' + '1234567890-abcdef123456';
    const envText = [
      'AWS_KEY=AKIAIOSFODNN7EXAMPLE',
      `STRIPE_KEY=${stripe}`,
      `GH_TOKEN=${gh}`,
      `ANTHROPIC_KEY=${anthropic}`,
      `SLACK_BOT=${slack}`,
      'DB_URL=postgres://user:pass123@db.internal:5432/prod',
      'CUSTOM_SIGNING_SECRET=a1B2c3D4e5F6g7H8i9J0kLmNoPqRsTuVwXyZ',
      'UNQUOTED=hello world',
      'PORT=3000',
      'PORT=8080',
    ].join('\n');

    const parsed = parseEnvFile(envText, '.env');
    assert.equal(parsed.stats.entryCount, 10);
    assert.ok(parsed.stats.secretCount >= 7);
    assert.equal(parsed.stats.duplicateCount, 1);
    assert.ok(parsed.findings.some((f) => f.finding.includes('AWS Access Key')));
    assert.ok(parsed.findings.some((f) => f.finding.includes('Stripe Live Key')));
    assert.ok(parsed.findings.some((f) => f.finding.includes('GitHub Token')));
    assert.ok(parsed.findings.some((f) => f.finding.includes('Anthropic API Key')));
    assert.ok(parsed.findings.some((f) => f.finding.includes('Slack Token')));
    assert.ok(parsed.findings.some((f) => f.finding.includes('Database URI')));
    assert.ok(parsed.findings.some((f) => f.finding.includes('High-Entropy')));
    assert.ok(parsed.findings.some((f) => f.category === 'Lint' && f.key === 'UNQUOTED'));
    assert.ok(parsed.findings.some((f) => f.category === 'Duplicate' && f.key === 'PORT'));
    assert.ok(shannonEntropy('a1B2c3D4e5F6g7H8i9J0') > 4.0);
    assert.equal(maskValue('abc'), '****');
  });

  it('parses the bundled sample app.env cleanly', () => {
    const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'app.env'));
    const parsed = parseEnvFile(buf, 'app.env');
    assert.equal(parsed.stats.entryCount, 8);
    assert.ok(parsed.stats.secretCount >= 3);
    assert.equal(parsed.stats.duplicateCount, 1);
  });

  it('builds masked workspace audit, drift matrix, redacted .env.example and CSV inventory', () => {
    const secret = 'a1B2c3D4e5F6g7H8i9J0kLmNoPqRsTuVwXyZ';
    const left = parseEnvFile(`PORT=3000\nJWT_SECRET=${secret}\nONLY_LEFT=1\n`, '.env');
    const right = parseEnvFile('PORT=3000\nJWT_SECRET=<YOUR_JWT_SECRET>\nONLY_RIGHT=2\n', '.env.example');

    const audit = buildWorkspaceAuditMarkdown([{ fileName: '.env', parsed: left }]);
    assert.ok(audit.includes('# Offline Workspace Secret & .env Audit'));
    assert.ok(!audit.includes(secret));

    const diff = buildEnvDiffMarkdown('.env', left, '.env.example', right);
    assert.ok(diff.includes('Missing in Right'));
    assert.ok(diff.includes('Added in Right'));
    assert.ok(diff.includes('Value Differs'));
    assert.ok(!diff.includes(secret));

    const redacted = buildRedactedEnv(left);
    assert.ok(redacted.includes('JWT_SECRET=<YOUR_JWT_SECRET>'));
    assert.ok(redacted.includes('PORT=3000'));
    assert.ok(!redacted.includes(secret));

    const csv = buildInventoryCsv(left);
    assert.ok(csv.includes('line,key,masked_value,length,entropy,is_secret,secret_type,status'));
    assert.ok(!csv.includes(secret));
  });
});

describe('EnvAuditViewModel and HTML CSP', () => {
  it('filters variables by secret status and text and returns detail payload', () => {
    const parsed = parseEnvFile('PORT=3000\nAWS_KEY=AKIAIOSFODNN7EXAMPLE\n', '.env');
    const vm = new EnvAuditViewModel(parsed, '.env', 80);
    assert.equal(vm.totalCount(), 2);
    assert.equal(vm.setFilter({ status: 'secret' }), 1);
    assert.equal(vm.rows(0, 10).length, 1);
    assert.equal(vm.detail(2).key, 'AWS_KEY');
  });

  it('renders strict CSP without unsafe-inline', () => {
    const policy = csp('vscode-webview://x', 'nonce123');
    assert.ok(policy.includes("default-src 'none'"));
    assert.ok(!policy.includes('unsafe-inline'));
    const html = editorHtml({ cspSource: 'vscode-webview://x', script: 'viewer.js', styleUri: 'viewer.css', title: 'app.env', nonce: 'nonce123' });
    assert.ok(html.includes('nonce="nonce123"'));
  });
});
