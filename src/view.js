'use strict';
// ViewModel for Offline Secret & .env Auditor.

class EnvAuditViewModel {
  constructor(parsed, fileName, fileSize = 0) {
    this.parsed = parsed;
    this.fileName = fileName;
    this.fileSize = fileSize;
    this.filter = { text: '', status: '' };
    this.filtered = parsed.entries.slice();
  }

  summary() {
    return {
      fileName: this.fileName,
      fileSize: this.fileSize,
      lineCount: this.parsed.lineCount,
      ...this.parsed.stats,
      findings: this.parsed.findings,
    };
  }

  totalCount() {
    return this.parsed.entries.length;
  }

  count() {
    return this.filtered.length;
  }

  setFilter(f) {
    const text = String((f && f.text) || '').trim().toLowerCase();
    const status = String((f && f.status) || '').trim().toLowerCase();
    this.filter = { text, status };
    this.filtered = this.parsed.entries.filter((e) => {
      if (status === 'secret' && !e.isSecret) return false;
      if (status && status !== 'secret' && e.status !== status) return false;
      if (text) {
        const hay = `${e.key} ${e.secretType} ${e.status}`.toLowerCase();
        if (!hay.includes(text)) return false;
      }
      return true;
    });
    return this.filtered.length;
  }

  rows(from = 0, n = 100) {
    return this.filtered.slice(from, from + n).map((e) => ({
      index: e.index,
      line: e.line,
      key: e.key,
      masked: e.masked,
      value: e.value,
      length: e.length,
      entropy: e.entropy,
      isSecret: e.isSecret,
      secretType: e.secretType,
      status: e.status,
      errorCount: e.errorCount,
      warningCount: e.warningCount,
    }));
  }

  detail(index) {
    const e = this.parsed.entries.find((x) => x.index === index);
    if (!e) return null;
    return { ...e };
  }
}

module.exports = { EnvAuditViewModel };
