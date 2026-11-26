'use strict';
// Pure offline parser, regex + Shannon entropy secret detector and linter for .env files.
// Zero network calls, zero external dependencies.

const SECRET_KEY_RE = /(secret|token|key|password|passwd|pwd|auth|credential|bearer|private|dsn|connection|database_url|redis_url)/i;
const PLACEHOLDER_RE = /^(?:changeme|replace_me|your[_-].*|example.*|<.*>|\$\{?[A-Z0-9_]+\}?|xxx+|todo|none|null|placeholder|test|dummy)$/i;

const SECRET_PATTERNS = [
  { name: 'AWS Access Key', severity: 'error', re: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: 'Stripe Live Key', severity: 'error', re: /\bsk_live_[0-9A-Za-z]{16,}\b/ },
  { name: 'GitHub Token', severity: 'error', re: /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/ },
  { name: 'Anthropic API Key', severity: 'error', re: /\bsk-ant-[A-Za-z0-9_-]{12,}\b/ },
  { name: 'OpenAI API Key', severity: 'error', re: /\bsk-[A-Za-z0-9_-]{20,}\b/ },
  { name: 'Slack Token', severity: 'error', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { name: 'Database URI with password', severity: 'error', re: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp|mssql):\/\/[^:\s]+:[^@\s]+@/i },
  { name: 'Private Key Header', severity: 'error', re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/ },
];

function shannonEntropy(str) {
  const s = String(str || '');
  if (!s.length) return 0;
  const freq = new Map();
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i];
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  let h = 0;
  for (const count of freq.values()) {
    const p = count / s.length;
    h -= p * Math.log2(p);
  }
  return Number(h.toFixed(2));
}

function maskValue(val) {
  const s = String(val == null ? '' : val);
  if (!s) return '(empty)';
  if (s.length <= 4) return '****';
  return `${s.slice(0, 2)}${'*'.repeat(Math.min(10, s.length - 4))}${s.slice(-2)} (${s.length} chars)`;
}

function detectSecret(key, val) {
  const s = String(val || '').trim();
  if (!s || PLACEHOLDER_RE.test(s)) return null;
  for (const p of SECRET_PATTERNS) {
    if (p.re.test(s)) return { type: p.name, severity: p.severity, method: 'regex' };
  }
  const ent = shannonEntropy(s);
  if (s.length >= 20 && ent >= 3.7 && (SECRET_KEY_RE.test(key) || ent >= 4.2)) {
    return { type: `High-Entropy Secret (${ent} bits)`, severity: 'error', method: 'entropy' };
  }
  if (SECRET_KEY_RE.test(key) && s.length >= 10 && !/^(true|false|\d+)$/i.test(s)) {
    return { type: 'Sensitive Credential Value', severity: 'warning', method: 'key-name' };
  }
  return null;
}

function parseEnvFile(input, fileName = '.env') {
  const rawText = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const lines = rawText.split(/\r?\n/);
  const entries = [];
  const findings = [];
  const seenKeys = new Map();

  let entryIdx = 0;
  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    const noExport = trimmed.replace(/^export\s+/, '');
    const eq = noExport.indexOf('=');
    if (eq === -1) {
      findings.push({
        severity: 'warning',
        category: 'Syntax',
        key: '(line)',
        line: lineNo,
        finding: `Line ${lineNo} has no "=" assignment.`,
      });
      continue;
    }

    const key = noExport.slice(0, eq).trim();
    let rawVal = noExport.slice(eq + 1);
    const valTrimmed = rawVal.trim();
    let value = valTrimmed;
    let quoted = false;
    const eFindings = [];

    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
      eFindings.push({ severity: 'warning', category: 'Syntax', key, line: lineNo, finding: `Key "${key}" contains non-standard characters.` });
    }

    if ((valTrimmed.startsWith('"') && valTrimmed.endsWith('"') && valTrimmed.length >= 2)
      || (valTrimmed.startsWith("'") && valTrimmed.endsWith("'") && valTrimmed.length >= 2)) {
      quoted = true;
      value = valTrimmed.slice(1, -1);
    } else {
      // Strip inline comment if preceded by whitespace
      const hashIdx = value.search(/\s+#/);
      if (hashIdx !== -1) value = value.slice(0, hashIdx).trim();
      if (/\s/.test(value)) {
        eFindings.push({
          severity: 'warning',
          category: 'Lint',
          key,
          line: lineNo,
          finding: `Unquoted value for "${key}" contains whitespace; wrap in quotes to avoid shell parsing issues.`,
        });
      }
    }

    if (seenKeys.has(key)) {
      const firstLine = seenKeys.get(key);
      eFindings.push({
        severity: 'warning',
        category: 'Duplicate',
        key,
        line: lineNo,
        finding: `Duplicate key "${key}" overrides earlier definition on line ${firstLine}.`,
      });
    } else {
      seenKeys.set(key, lineNo);
    }

    const entropy = shannonEntropy(value);
    const secretHit = detectSecret(key, value);
    if (secretHit) {
      eFindings.push({
        severity: secretHit.severity,
        category: 'Secret',
        key,
        line: lineNo,
        finding: `Detected ${secretHit.type} in "${key}" (method: ${secretHit.method}).`,
      });
    }

    for (const f of eFindings) findings.push(f);

    const status = eFindings.some((f) => f.severity === 'error')
      ? 'error'
      : (eFindings.some((f) => f.severity === 'warning') ? 'warning' : 'ok');

    entryIdx += 1;
    entries.push({
      index: entryIdx,
      line: lineNo,
      key,
      value,
      masked: maskValue(value),
      quoted,
      length: value.length,
      entropy,
      secretType: secretHit ? secretHit.type : '',
      isSecret: Boolean(secretHit),
      status,
      errorCount: eFindings.filter((f) => f.severity === 'error').length,
      warningCount: eFindings.filter((f) => f.severity === 'warning').length,
      findings: eFindings,
    });
  }

  const errorCount = findings.filter((f) => f.severity === 'error').length;
  const warningCount = findings.filter((f) => f.severity === 'warning').length;
  const secretCount = entries.filter((e) => e.isSecret).length;
  const duplicateCount = findings.filter((f) => f.category === 'Duplicate').length;

  return {
    fileName,
    lineCount: lines.length,
    entries,
    findings,
    stats: {
      entryCount: entries.length,
      secretCount,
      duplicateCount,
      errorCount,
      warningCount,
    },
  };
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function placeholderFor(entry) {
  if (!entry.value) return '';
  if (/^(true|false)$/i.test(entry.value)) return entry.value;
  if (/^\d+$/.test(entry.value) && !entry.isSecret && entry.value.length <= 6) return entry.value;
  if (/^https?:\/\/localhost/i.test(entry.value)) return entry.value;
  return `<YOUR_${entry.key.toUpperCase().replace(/[^A-Z0-9_]/g, '_')}>`;
}

function buildWorkspaceAuditMarkdown(fileEntries) {
  const lines = [
    '# Offline Workspace Secret & .env Audit',
    '',
    `Scanned **${fileEntries.length}** environment file(s) locally. Raw secret values are never printed.`,
    '',
    '| File | Keys | Secrets | Duplicates | Errors | Warnings |',
    '| --- | ---: | ---: | ---: | ---: | ---: |',
  ];
  let totalErrors = 0;
  let totalWarnings = 0;
  for (const { fileName, parsed } of fileEntries) {
    totalErrors += parsed.stats.errorCount;
    totalWarnings += parsed.stats.warningCount;
    lines.push(`| ${fileName} | ${parsed.stats.entryCount} | ${parsed.stats.secretCount} | ${parsed.stats.duplicateCount} | ${parsed.stats.errorCount} | ${parsed.stats.warningCount} |`);
  }
  lines.push('', `**Total findings:** ${totalErrors} error(s), ${totalWarnings} warning(s).`, '');
  for (const { fileName, parsed } of fileEntries) {
    lines.push(`## ${fileName}`, '');
    if (!parsed.findings.length) {
      lines.push('No secrets or lint issues detected.', '');
      continue;
    }
    lines.push('| Severity | Category | Key | Line | Finding |', '| --- | --- | --- | ---: | --- |');
    for (const f of parsed.findings) {
      lines.push(`| ${f.severity.toUpperCase()} | ${f.category} | \`${f.key}\` | ${f.line} | ${f.finding} |`);
    }
    lines.push('');
  }
  return lines.join('\n');
}

function buildEnvDiffMarkdown(leftName, left, rightName, right) {
  const leftMap = new Map();
  for (const e of left.entries) leftMap.set(e.key, e);
  const rightMap = new Map();
  for (const e of right.entries) rightMap.set(e.key, e);
  const allKeys = [...new Set([...leftMap.keys(), ...rightMap.keys()])].sort();

  const lines = [
    '# .env Key Drift Matrix (Values Masked)',
    '',
    `- **Left:** \`${leftName}\` (${left.stats.entryCount} keys, ${left.stats.secretCount} secrets)`,
    `- **Right:** \`${rightName}\` (${right.stats.entryCount} keys, ${right.stats.secretCount} secrets)`,
    '',
    '| Key | Left (Masked) | Right (Masked) | Drift Status | Secret Risk |',
    '| --- | --- | --- | --- | --- |',
  ];
  for (const k of allKeys) {
    const a = leftMap.get(k);
    const b = rightMap.get(k);
    if (!a) {
      lines.push(`| \`${k}\` | (missing) | \`${b.masked}\` | Added in Right | ${b.secretType || '-'} |`);
    } else if (!b) {
      lines.push(`| \`${k}\` | \`${a.masked}\` | (missing) | Missing in Right | ${a.secretType || '-'} |`);
    } else if (a.value !== b.value) {
      lines.push(`| \`${k}\` | \`${a.masked}\` | \`${b.masked}\` | Value Differs | ${b.secretType || a.secretType || '-'} |`);
    } else {
      lines.push(`| \`${k}\` | \`${a.masked}\` | \`${b.masked}\` | Match | ${a.secretType || '-'} |`);
    }
  }
  if (!allKeys.length) lines.push('| (none) | - | - | Empty | - |');
  lines.push('');
  return lines.join('\n');
}

function buildRedactedEnv(parsed) {
  const lines = [
    `# Redacted template generated offline from ${parsed.fileName}`,
    '# Replace placeholder values before running locally.',
    '',
  ];
  const seen = new Set();
  for (const e of parsed.entries) {
    if (seen.has(e.key)) continue;
    seen.add(e.key);
    lines.push(`${e.key}=${placeholderFor(e)}`);
  }
  return lines.join('\n') + '\n';
}

function buildInventoryCsv(parsed) {
  const rows = [['line', 'key', 'masked_value', 'length', 'entropy', 'is_secret', 'secret_type', 'status'].join(',')];
  for (const e of parsed.entries) {
    rows.push([e.line, e.key, e.masked, e.length, e.entropy, e.isSecret ? 'yes' : 'no', e.secretType, e.status].map(csvCell).join(','));
  }
  return rows.join('\n') + '\n';
}

module.exports = {
  parseEnvFile,
  shannonEntropy,
  maskValue,
  detectSecret,
  buildWorkspaceAuditMarkdown,
  buildEnvDiffMarkdown,
  buildRedactedEnv,
  buildInventoryCsv,
};
