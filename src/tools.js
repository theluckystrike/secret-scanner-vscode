'use strict';
// Pro tools for Offline Secret & .env Auditor:
//   1. auditWorkspace: Offline workspace secret-leak Markdown audit across one file or a folder.
//   2. diffEnvFiles: Compare .env vs .env.example / .env.production drift matrix (masked).
//   3. exportRedacted: Non-destructive safe .env.example + CSV inventory export.
const vscode = require('vscode');
const fs = require('fs');
const path = require('path');
const {
  parseEnvFile,
  buildWorkspaceAuditMarkdown,
  buildEnvDiffMarkdown,
  buildRedactedEnv,
  buildInventoryCsv,
} = require('./env-audit');

const ENV_FILE_RE = /(^\.env(\..+)?$|\.env$)/i;

function uniquePath(targetPath) {
  if (!fs.existsSync(targetPath)) return targetPath;
  const dir = path.dirname(targetPath);
  const ext = path.extname(targetPath);
  const base = path.basename(targetPath, ext);
  for (let i = 1; i < 10000; i += 1) {
    const cand = path.join(dir, `${base}-${i}${ext}`);
    if (!fs.existsSync(cand)) return cand;
  }
  return path.join(dir, `${base}-${Date.now()}${ext}`);
}

async function resolveTargetUri(uri, provider, openLabel = 'Select .env file') {
  if (uri && uri.scheme) return uri;
  if (provider && provider.active && provider.active.uri) return provider.active.uri;
  const ed = vscode.window.activeTextEditor;
  if (ed && ed.document && ENV_FILE_RE.test(path.basename(ed.document.uri.fsPath || ed.document.uri.path))) {
    return ed.document.uri;
  }
  const picked = await vscode.window.showOpenDialog({
    canSelectMany: false,
    openLabel,
  });
  return picked && picked[0] ? picked[0] : null;
}

function listEnvFilesInDir(dirPath, maxDepth = 4) {
  const out = [];
  function walk(dir, depth) {
    if (depth > maxDepth) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return; }
    for (const e of entries) {
      if (e.name === 'node_modules' || e.name === '.git') continue;
      const full = path.join(dir, e.name);
      if (e.isFile() && ENV_FILE_RE.test(e.name)) out.push(full);
      else if (e.isDirectory() && depth < maxDepth) walk(full, depth + 1);
    }
  }
  walk(dirPath, 0);
  return out.sort();
}

function createTools({ provider, pro, reach }) {
  async function auditWorkspace(uri, opts = {}) {
    if (!(await pro.allowed('auditWorkspace', opts))) return undefined;
    const target = await resolveTargetUri(uri, provider);
    if (!target) return undefined;

    const targetPath = target.fsPath;
    const isDir = target.scheme === 'file' && fs.existsSync(targetPath) && fs.statSync(targetPath).isDirectory();
    const files = isDir ? listEnvFilesInDir(targetPath) : [targetPath];
    if (!files.length) {
      vscode.window.showInformationMessage('No .env files were found in this folder.');
      return undefined;
    }

    const entries = [];
    for (const f of files) {
      const buf = f === targetPath && target.scheme !== 'file'
        ? Buffer.from(await vscode.workspace.fs.readFile(target))
        : fs.readFileSync(f);
      entries.push({ fileName: path.basename(f), parsed: parseEnvFile(buf, path.basename(f)) });
    }
    const md = buildWorkspaceAuditMarkdown(entries);
    const doc = await vscode.workspace.openTextDocument({ content: md, language: 'markdown' });
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('auditWorkspace');
    if (reach) reach.refresh();
    return { files: files.length, markdown: md };
  }

  async function diffEnvFiles(uri, opts = {}) {
    if (!(await pro.allowed('diffEnvFiles', opts))) return undefined;
    const left = await resolveTargetUri(uri, provider, 'Select baseline .env file');
    if (!left) return undefined;

    let right = opts.compareUri || null;
    if (!right) {
      const picked = await vscode.window.showOpenDialog({
        canSelectMany: false,
        openLabel: 'Select second .env file to compare',
      });
      right = picked && picked[0] ? picked[0] : null;
    }
    if (!right) return undefined;

    const leftBuf = Buffer.from(await vscode.workspace.fs.readFile(left));
    const rightBuf = Buffer.from(await vscode.workspace.fs.readFile(right));
    const leftName = path.basename(left.fsPath || left.path);
    const rightName = path.basename(right.fsPath || right.path);
    const md = buildEnvDiffMarkdown(
      leftName,
      parseEnvFile(leftBuf, leftName),
      rightName,
      parseEnvFile(rightBuf, rightName),
    );
    const doc = await vscode.workspace.openTextDocument({ content: md, language: 'markdown' });
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('diffEnvFiles');
    if (reach) reach.refresh();
    return { markdown: md };
  }

  async function exportRedacted(uri, opts = {}) {
    if (!(await pro.allowed('exportRedacted', opts))) return undefined;
    const target = await resolveTargetUri(uri, provider);
    if (!target) return undefined;

    const targetPath = target.fsPath;
    const bytes = await vscode.workspace.fs.readFile(target);
    const baseName = path.basename(targetPath);
    const parsed = parseEnvFile(Buffer.from(bytes), baseName);
    const dirName = path.dirname(targetPath);
    const defaultOut = uniquePath(path.join(dirName, '.env.example'));
    const saveUri = opts.outPath
      ? vscode.Uri.file(uniquePath(opts.outPath))
      : await vscode.window.showSaveDialog({
        defaultUri: vscode.Uri.file(defaultOut),
        saveLabel: 'Save redacted .env.example template',
      });
    if (!saveUri) return undefined;

    const envPath = uniquePath(saveUri.fsPath);
    const csvPath = uniquePath(path.join(path.dirname(envPath), `${path.basename(envPath)}.inventory.csv`));

    fs.writeFileSync(envPath, buildRedactedEnv(parsed), 'utf8');
    fs.writeFileSync(csvPath, buildInventoryCsv(parsed), 'utf8');

    const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(envPath));
    await vscode.window.showTextDocument(doc, { preview: false });
    await pro.produced('exportRedacted');
    if (reach) reach.refresh();
    return { files: [envPath, csvPath], entries: parsed.stats.entryCount };
  }

  return { auditWorkspace, diffEnvFiles, exportRedacted };
}

module.exports = { createTools, uniquePath, listEnvFilesInDir };
