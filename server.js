'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFile } = require('child_process');
const { ImapFlow } = require('imapflow');
const nodemailer = require('nodemailer');
const { simpleParser } = require('mailparser');

const PORT = Number(process.env.PORT || 3010);
const HOST = process.env.HOSTNAME || '127.0.0.1';
const IMAP_HOST = process.env.IMAP_HOST || '127.0.0.1';
const IMAP_PORT = Number(process.env.IMAP_PORT || 143);
const SMTP_HOST = process.env.SMTP_HOST || '127.0.0.1';
const SMTP_PORT = Number(process.env.SMTP_PORT || 587);
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const ADMIN_EMAILS = (process.env.ADMIN_EMAILS || 'douglasmarques@portalamigo.com.br')
  .split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
const SESSION_KEY = crypto.createHash('sha256')
  .update(process.env.SESSION_SECRET || crypto.randomBytes(32)).digest();
const EMAIL_RE = /^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/i;
const loginAttempts = new Map();
const PASSWORD_SETUP_FILE = path.join(DATA_DIR, 'password-setup.json');
const passwordSetupAttempts = new Map();
let passwordSetupInProgress = false;
const EXTERNAL_SYNC_MINUTES = Math.max(1, Number(process.env.EXTERNAL_SYNC_MINUTES || 5));
const ALLOW_CUSTOM_EXTERNAL_IMAP = process.env.ALLOW_CUSTOM_EXTERNAL_IMAP === '1';
const EXTERNAL_MAX_IMPORT_PER_SYNC = Math.max(10, Number(process.env.EXTERNAL_MAX_IMPORT_PER_SYNC || 200));
// Teto de tamanho por mensagem importada (Gmail recebe ate ~50 MB; o servidor
// local precisa aceitar o mesmo: quota_mail_size/message_size_limit = 50M).
const EXTERNAL_MAX_MESSAGE_BYTES = Math.max(1024 * 1024,
  Number(process.env.EXTERNAL_MAX_MESSAGE_BYTES || 50 * 1024 * 1024));
const EXTERNAL_AUTH_BACKOFF_MS = 6 * 60 * 60 * 1000; // senha de app recusada: 6h

function json(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(body);
}
function readBody(req, limit = 20 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = []; let size = 0;
    req.on('data', c => { size += c.length; if (size > limit) { reject(Object.assign(new Error('Payload muito grande'), { status: 413 })); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); } catch { reject(Object.assign(new Error('JSON inválido'), { status: 400 })); } });
    req.on('error', reject);
  });
}
function encryptSession(data) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', SESSION_KEY, iv);
  const enc = Buffer.concat([cipher.update(JSON.stringify(data), 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), enc]).toString('base64url');
}
function decryptSession(token) {
  try {
    const buf = Buffer.from(token, 'base64url');
    const decipher = crypto.createDecipheriv('aes-256-gcm', SESSION_KEY, buf.subarray(0, 12));
    decipher.setAuthTag(buf.subarray(12, 28));
    const data = JSON.parse(Buffer.concat([decipher.update(buf.subarray(28)), decipher.final()]).toString('utf8'));
    if (!data.email || !data.password || data.exp < Date.now()) return null;
    return data;
  } catch { return null; }
}
function session(req) {
  const cookie = String(req.headers.cookie || '');
  const m = cookie.match(/(?:^|;\s*)amigo_mail=([^;]+)/);
  return m ? decryptSession(decodeURIComponent(m[1])) : null;
}
function setSessionCookie(req, res, data) {
  const secure = req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
  res.setHeader('Set-Cookie', `amigo_mail=${encodeURIComponent(encryptSession(data))}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${7 * 24 * 3600}${secure}`);
}
function userFile(email) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  return path.join(DATA_DIR, crypto.createHash('sha256').update(email.toLowerCase()).digest('hex') + '.json');
}
function loadUser(email) {
  let data;
  try { data = JSON.parse(fs.readFileSync(userFile(email), 'utf8')); }
  catch { data = {}; }
  if (!Array.isArray(data.contacts)) data.contacts = [];
  if (!data.settings) data.settings = { name: '', signature: '', forwardTo: '', forwardKeep: true, filters: [] };
  if (!Array.isArray(data.externalAccounts)) data.externalAccounts = [];
  return data;
}
function saveUser(email, data) {
  const file = userFile(email);
  fs.writeFileSync(file + '.tmp', JSON.stringify(data, null, 2), { mode: 0o600 });
  fs.renameSync(file + '.tmp', file);
}
function cleanEmail(v) { return String(v || '').trim().toLowerCase(); }
function validEmail(v) { return EMAIL_RE.test(cleanEmail(v)) && !String(v).includes('..'); }
function escSieve(v) { return String(v || '').replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/[\r\n]/g, ' '); }
function normalizeSettings(input = {}) {
  const filters = Array.isArray(input.filters) ? input.filters.slice(0, 50).map(f => ({
    field: ['from', 'subject', 'to'].includes(f.field) ? f.field : 'from',
    contains: String(f.contains || '').slice(0, 200),
    action: ['move', 'forward', 'discard', 'markread'].includes(f.action) ? f.action : 'move',
    target: String(f.target || '').slice(0, 200),
  })).filter(f => f.contains && (f.action === 'discard' || f.action === 'markread' || f.target)) : [];
  return {
    name: String(input.name || '').slice(0, 100),
    signature: String(input.signature || '').slice(0, 2000),
    forwardTo: cleanEmail(input.forwardTo),
    forwardKeep: input.forwardKeep !== false,
    filters,
  };
}
function buildSieve(settings) {
  const s = normalizeSettings(settings);
  const meta = Buffer.from(JSON.stringify(s)).toString('base64');
  const lines = [`# amigo-mail-ui settings:${meta}`, 'require ["fileinto", "imap4flags", "copy"];', ''];
  for (const f of s.filters) {
    const header = f.field === 'from' ? 'From' : f.field === 'to' ? 'To' : 'Subject';
    lines.push(`if header :contains "${header}" "${escSieve(f.contains)}" {`);
    if (f.action === 'move') lines.push(`  fileinto "${escSieve(f.target)}";`, '  stop;');
    else if (f.action === 'forward' && validEmail(f.target)) lines.push(`  redirect :copy "${escSieve(f.target)}";`);
    else if (f.action === 'discard') lines.push('  discard;', '  stop;');
    else if (f.action === 'markread') lines.push('  addflag "\\\\Seen";');
    lines.push('}', '');
  }
  if (s.forwardTo && validEmail(s.forwardTo)) {
    lines.push(s.forwardKeep ? `redirect :copy "${escSieve(s.forwardTo)}";` : `redirect "${escSieve(s.forwardTo)}";`);
    if (!s.forwardKeep) lines.push('discard;');
  }
  return lines.join('\n') + '\n';
}
function dockerExec(args, input) {
  return new Promise((resolve, reject) => {
    const child = execFile('docker', args, { timeout: 30000, maxBuffer: 1024 * 1024 }, (err, stdout, stderr) => {
      if (err) return reject(new Error(String(stderr || stdout || err.message).trim().slice(0, 500)));
      resolve(String(stdout || ''));
    });
    if (input !== undefined) child.stdin.end(input);
  });
}
async function applySieve(email, settings) {
  const script = buildSieve(settings);
  await dockerExec(['exec', '-i', 'amigo-mail', 'doveadm', 'sieve', 'put', '-u', email, 'amigo-mail-ui'], script);
  await dockerExec(['exec', 'amigo-mail', 'doveadm', 'sieve', 'activate', '-u', email, 'amigo-mail-ui']);
}
function imapClient(sess) {
  const client = new ImapFlow({ host: IMAP_HOST, port: IMAP_PORT, secure: IMAP_PORT === 993,
    auth: { user: sess.email, pass: sess.password }, logger: false,
    tls: { rejectUnauthorized: false, servername: process.env.IMAP_TLS_SERVERNAME || "mail.portalamigo.com.br" } });
  client.on("error", err => console.error("imap error", err.message));
  return client;
}
async function withImap(sess, fn) {
  let lastErr;
  for (let attempt = 0; attempt < 3; attempt++) {
    const client = imapClient(sess);
    try { await client.connect(); }
    catch (e) { lastErr = e; client.close(); await new Promise(r => setTimeout(r, 1000)); continue; }
    try { return await fn(client); }
    finally { await client.logout().catch(() => client.close()); }
  }
  throw lastErr;
}
function addr(list) {
  return (list || []).map(a => ({ name: a.name || '', address: a.address || '' }));
}
function folderLabel(p) {
  const map = { INBOX: 'Caixa de entrada', Sent: 'Enviados', 'Sent Items': 'Enviados', Drafts: 'Rascunhos', Trash: 'Lixeira', Junk: 'Spam', Spam: 'Spam', Archive: 'Arquivo' };
  return map[p] || p.replace(/^INBOX[./]/, '');
}

// Ordem da barra lateral: caixas de entrada primeiro, da primeira para a
// ultima (INBOX principal, depois as caixas do Gmail na ordem em que foram
// conectadas), e so depois Enviados/Rascunhos/Arquivo/Spam/Lixeira e as
// pastas personalizadas. Antes as caixas do Gmail caiam no fim da lista,
// depois da Lixeira ("de tras para frente", nas palavras do Douglas).
function sortFolders(folders, externalFolderOrder = []) {
  const systemOrder = ['Sent', 'Sent Items', 'Drafts', 'Archive', 'Junk', 'Spam', 'Trash'];
  const rank = f => {
    if (f.path === 'INBOX') return [0, 0];
    const ext = externalFolderOrder.indexOf(f.path);
    if (ext >= 0) return [1, ext];
    if (/^Gmail /i.test(f.path)) return [1, 1000];
    const sys = systemOrder.indexOf(f.path);
    if (sys >= 0) return [2, sys];
    return [3, 0];
  };
  return [...folders].sort((a, b) => {
    const ra = rank(a), rb = rank(b);
    return ra[0] - rb[0] || ra[1] - rb[1] || a.name.localeCompare(b.name, 'pt-BR');
  });
}
async function listFolders(sess) {
  return withImap(sess, async client => {
    const boxes = await client.list();
    const out = [];
    for (const b of boxes) {
      let messages = 0, unseen = 0;
      try { const st = await client.status(b.path, { messages: true, unseen: true }); messages = st.messages || 0; unseen = st.unseen || 0; } catch {}
      out.push({ path: b.path, name: folderLabel(b.path), specialUse: b.specialUse || '', messages, unseen });
    }
    const externalOrder = loadUser(sess.email).externalAccounts
      .map(a => a.folder).filter(Boolean);
    return sortFolders(out, externalOrder);
  });
}
// Ordenacao da lista por data (pedido do Douglas em 19/12/2026): botao no
// topo alterna crescente (mais antigos primeiro) e decrescente (mais
// recentes primeiro, padrao). A ordem vale para a pasta/busca inteira,
// nao so para a pagina aberta: primeiro le a data de todas as mensagens
// (so UID + internalDate), ordena, e so entao busca o envelope da pagina.
function normalizeSortOrder(value) {
  return String(value || '').toLowerCase() === 'asc' ? 'asc' : 'desc';
}
function messageTime(row) {
  const d = row.internalDate || (row.envelope && row.envelope.date) || row.date;
  const t = d ? new Date(d).getTime() : 0;
  return Number.isFinite(t) ? t : 0;
}
function sortMessagesByDate(rows, order) {
  const dir = normalizeSortOrder(order) === 'asc' ? 1 : -1;
  return [...rows].sort((a, b) =>
    dir * (messageTime(a) - messageTime(b)) || dir * ((a.uid || 0) - (b.uid || 0)));
}
async function listMessages(sess, folder, q, offset, limit, order) {
  const sort = normalizeSortOrder(order);
  return withImap(sess, async client => {
    const lock = await client.getMailboxLock(folder);
    try {
      const found = q
        ? await client.search({ or: [{ subject: q }, { from: q }, { body: q }] }, { uid: true })
        : await client.search({ all: true }, { uid: true });
      const uids = found || [];
      const total = uids.length;
      if (!total) return { total: 0, messages: [], sort };
      const dated = [];
      for (let i = 0; i < uids.length; i += 1000) {
        for await (const msg of client.fetch(uids.slice(i, i + 1000),
          { uid: true, internalDate: true }, { uid: true })) {
          dated.push({ uid: msg.uid, internalDate: msg.internalDate });
        }
      }
      const page = sortMessagesByDate(dated, sort)
        .slice(offset, offset + limit).map(r => r.uid);
      if (!page.length) return { total, messages: [], sort };
      const byUid = new Map();
      for await (const msg of client.fetch(page,
        { uid: true, envelope: true, flags: true, internalDate: true, size: true },
        { uid: true })) byUid.set(msg.uid, msg);
      const messages = page.map(uid => byUid.get(uid)).filter(Boolean).map(serializeMsg);
      return { total, messages, sort };
    } finally { lock.release(); }
  });
}
function serializeMsg(msg) {
  const e = msg.envelope || {};
  return { uid: msg.uid, subject: e.subject || '(sem assunto)', from: addr(e.from), to: addr(e.to),
    date: (msg.internalDate || e.date || new Date()).toISOString(), size: msg.size || 0,
    seen: msg.flags ? msg.flags.has('\\Seen') : false, flagged: msg.flags ? msg.flags.has('\\Flagged') : false,
    answered: msg.flags ? msg.flags.has('\\Answered') : false };
}
async function readMessage(sess, folder, uid) {
  return withImap(sess, async client => {
    const lock = await client.getMailboxLock(folder);
    try {
      const msg = await client.fetchOne(uid, { uid: true, source: true, envelope: true, flags: true }, { uid: true });
      if (!msg) throw Object.assign(new Error('Mensagem não encontrada'), { status: 404 });
      const parsed = await simpleParser(msg.source);
      await client.messageFlagsAdd(uid, ['\\Seen'], { uid: true }).catch(() => {});
      return { uid: msg.uid, subject: parsed.subject || '(sem assunto)',
        from: parsed.from ? parsed.from.value : [], to: parsed.to ? parsed.to.value : [],
        cc: parsed.cc ? parsed.cc.value : [], date: parsed.date ? parsed.date.toISOString() : null,
        text: parsed.text || '', html: parsed.html || '',
        attachments: (parsed.attachments || []).map((a, i) => ({ index: i, filename: a.filename || `anexo-${i + 1}`, contentType: a.contentType, size: a.size,
          content: a.size <= 5 * 1024 * 1024 ? a.content.toString('base64') : null })) };
    } finally { lock.release(); }
  });
}
async function mailAction(sess, body) {
  const folder = String(body.folder || 'INBOX');
  const uids = (Array.isArray(body.uids) ? body.uids : [body.uid]).map(Number).filter(Boolean);
  if (!uids.length) throw Object.assign(new Error('Nenhuma mensagem selecionada'), { status: 400 });
  return withImap(sess, async client => {
    const lock = await client.getMailboxLock(folder);
    try {
      const opt = { uid: true };
      switch (body.action) {
        case 'read': await client.messageFlagsAdd(uids, ['\\Seen'], opt); break;
        case 'unread': await client.messageFlagsRemove(uids, ['\\Seen'], opt); break;
        case 'star': await client.messageFlagsAdd(uids, ['\\Flagged'], opt); break;
        case 'unstar': await client.messageFlagsRemove(uids, ['\\Flagged'], opt); break;
        case 'archive': await client.messageMove(uids, 'Archive', opt); break;
        case 'trash': await client.messageMove(uids, 'Trash', opt); break;
        case 'spam': await client.messageMove(uids, 'Junk', opt); break;
        case 'move': if (!body.target) throw new Error('Pasta destino obrigatória'); await client.messageMove(uids, String(body.target), opt); break;
        case 'delete': await client.messageDelete(uids, opt); break;
        default: throw Object.assign(new Error('Ação inválida'), { status: 400 });
      }
      return { ok: true };
    } finally { lock.release(); }
  });
}
async function buildRaw(sess, body, settings) {
  const fromEmail = validEmail(body.from) ? cleanEmail(body.from) : sess.email;
  const fromName = settings.name || sess.email.split('@')[0];
  const signature = settings.signature ? `\n\n--\n${settings.signature}` : '';
  const mail = {
    from: { name: fromName, address: fromEmail },
    to: body.to, cc: body.cc || undefined, bcc: body.bcc || undefined,
    subject: String(body.subject || '(sem assunto)'),
    text: String(body.text || '') + signature,
    html: body.html ? String(body.html) + (settings.signature ? `<br><br>--<br>${settings.signature.replace(/\n/g, '<br>')}` : '') : undefined,
    inReplyTo: body.inReplyTo || undefined, references: body.references || undefined,
    attachments: (Array.isArray(body.attachments) ? body.attachments : []).slice(0, 10).map(a => ({
      filename: String(a.filename || 'anexo'), content: Buffer.from(String(a.content || ''), 'base64'), contentType: a.contentType || undefined })),
  };
  const stream = nodemailer.createTransport({ streamTransport: true, buffer: true, newline: 'unix' });
  const info = await stream.sendMail(mail);
  return { mail, raw: info.message };
}
async function sendMail(sess, body) {
  if (!body.to) throw Object.assign(new Error('Destinatário obrigatório'), { status: 400 });
  const user = loadUser(sess.email);
  const { mail, raw } = await buildRaw(sess, body, user.settings);
  const transport = nodemailer.createTransport({ host: SMTP_HOST, port: SMTP_PORT, secure: SMTP_PORT === 465,
    auth: { user: sess.email, pass: sess.password }, tls: { rejectUnauthorized: false, servername: process.env.IMAP_TLS_SERVERNAME || "mail.portalamigo.com.br" } });
  await transport.sendMail(mail);
  await withImap(sess, async client => { await client.append('Sent', raw, ['\\Seen']).catch(() => {}); }).catch(() => {});
  if (body.draftUid) await mailAction(sess, { action: 'delete', folder: 'Drafts', uids: [body.draftUid] }).catch(() => {});
  return { ok: true };
}
async function saveDraft(sess, body) {
  const user = loadUser(sess.email);
  const { raw } = await buildRaw(sess, { ...body, to: body.to || sess.email }, user.settings);
  const result = await withImap(sess, async client => client.append('Drafts', raw, ['\\Draft', '\\Seen']));
  if (body.draftUid) await mailAction(sess, { action: 'delete', folder: 'Drafts', uids: [body.draftUid] }).catch(() => {});
  return { ok: true, uid: result && result.uid ? result.uid : null };
}

// ===== Contas externas (Gmail via IMAP com senha de app) =====
// Senhas (da conta externa e da caixa local, para o worker sincronizar sem
// o usuário estar logado) ficam criptografadas AES-256-GCM no JSON do
// usuário (chmod 600), nunca são devolvidas pela API nem registradas em log.
const EXTERNAL_KEY = crypto.createHash('sha256')
  .update(Buffer.concat([SESSION_KEY, Buffer.from('amigo-mail-external-accounts')])).digest();
function encryptSecret(plain) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', EXTERNAL_KEY, iv);
  const enc = Buffer.concat([cipher.update(String(plain), 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), enc]).toString('base64url');
}
function decryptSecret(token) {
  const buf = Buffer.from(String(token || ''), 'base64url');
  const decipher = crypto.createDecipheriv('aes-256-gcm', EXTERNAL_KEY, buf.subarray(0, 12));
  decipher.setAuthTag(buf.subarray(12, 28));
  return Buffer.concat([decipher.update(buf.subarray(28)), decipher.final()]).toString('utf8');
}
function externalFolderName(email) {
  return 'Gmail ' + cleanEmail(email).replace(/[@.]/g, '-');
}
function normalizeExternalInput(body = {}) {
  const email = cleanEmail(body.email);
  if (!validEmail(email)) throw Object.assign(new Error('E-mail da conta externa inválido'), { status: 400 });
  const password = String(body.password || '').replace(/\s+/g, '');
  if (password.length < 8) throw Object.assign(new Error('Informe a senha de app do Gmail (16 caracteres, sem espaços)'), { status: 400 });
  const host = String(body.host || 'imap.gmail.com').trim().toLowerCase();
  const port = Number(body.port || 993);
  if (!/^[a-z0-9.-]+$/.test(host) || !(port >= 1 && port <= 65535)) {
    throw Object.assign(new Error('Servidor IMAP inválido'), { status: 400 });
  }
  const allowedHost = host === 'imap.gmail.com' || host.endsWith('.gmail.com') || host.endsWith('.googlemail.com');
  if (!allowedHost && !ALLOW_CUSTOM_EXTERNAL_IMAP) {
    throw Object.assign(new Error('Por segurança, só é permitido conectar contas do Gmail (imap.gmail.com)'), { status: 400 });
  }
  const secure = body.secure !== undefined ? !!body.secure : port === 993;
  return { email, password, host, port, secure };
}
function sanitizeExternalAccount(a) {
  return {
    id: a.id, email: a.email, host: a.host, port: a.port, secure: !!a.secure,
    folder: a.folder, enabled: a.enabled !== false,
    createdAt: a.createdAt || null, lastSyncAt: a.lastSyncAt || null,
    lastError: a.lastError || '', lastResult: a.lastResult || null,
    syncedCount: a.map ? Object.keys(a.map).length : 0,
    failedCount: a.failedImports ? Object.keys(a.failedImports).length : 0,
    consecutiveFailures: a.consecutiveFailures || 0,
    nextRetryAt: a.nextRetryAt || null,
  };
}

// Erro IMAP com detalhe util (responseText/code), sem vazar senha. Antes so
// e.message ("Command failed") era guardado e a causa real se perdia.
function formatImapError(e, secrets = []) {
  let msg = String((e && e.message) || e || 'erro desconhecido');
  const detail = e && (e.responseText || e.code);
  if (detail && !msg.includes(String(detail))) msg += ' (' + detail + ')';
  if (e && e.authenticationFailed) msg += ' [autenticação recusada]';
  for (const secret of secrets) if (secret) msg = msg.split(secret).join('***');
  return msg.slice(0, 300);
}
function isAuthError(e) {
  return !!(e && (e.authenticationFailed ||
    /invalid credentials|authentication failed|AUTHENTICATIONFAILED/i
      .test(String(e.responseText || e.message || ''))));
}
function isConnectionError(e) {
  return !!(e && (['ECONNRESET', 'ETIMEDOUT', 'ECONNREFUSED', 'EPIPE', 'ENOTFOUND']
    .includes(e.code) ||
    /connection not available|socket timeout|connection closed/i
      .test(String(e.message || ''))));
}
// Falha de uma mensagem: nova tentativa em 1h, depois 6h, depois a cada 24h.
function importRetryDelayMs(attempts) {
  if (attempts <= 1) return 60 * 60 * 1000;
  if (attempts === 2) return 6 * 60 * 60 * 1000;
  return 24 * 60 * 60 * 1000;
}
// Falha da conta inteira (rede/servidor): 15min, 30min, 1h... teto 6h.
function accountRetryDelayMs(consecutiveFailures) {
  return Math.min(EXTERNAL_AUTH_BACKOFF_MS,
    15 * 60 * 1000 * Math.pow(2, Math.max(0, consecutiveFailures - 1)));
}

// Adaptador IMAP mínimo usado pela sincronização (testável com fakes).
class ImapAdapter {
  constructor({ host, port, secure, user, pass, tls }) {
    this.client = new ImapFlow({
      host, port, secure, auth: { user, pass }, logger: false,
      connectionTimeout: 20000, greetingTimeout: 20000, socketTimeout: 120000,
      tls: tls || undefined,
    });
    this.client.on('error', err => console.error('imap adapter error', err.message));
  }
  async connect() { await this.client.connect(); }
  async close() { await this.client.logout().catch(() => this.client.close()); }
  async ensureFolder(folder) {
    const boxes = await this.client.list().catch(() => []);
    if (boxes.some(b => b.path === folder)) return folder;
    await this.client.mailboxCreate(folder).catch(() => {});
    return folder;
  }
  async listFolder(folder) {
    let lock;
    try { lock = await this.client.getMailboxLock(folder); }
    catch { return null; }
    try {
      const uidValidity = this.client.mailbox.uidValidity != null
        ? String(this.client.mailbox.uidValidity) : null;
      const exists = this.client.mailbox.exists || 0;
      const messages = [];
      if (exists > 0) {
        for await (const msg of this.client.fetch('1:*',
          { uid: true, envelope: true, flags: true, internalDate: true, size: true })) {
          messages.push({
            uid: msg.uid,
            size: msg.size || null,
            messageId: (msg.envelope && msg.envelope.messageId) || null,
            seen: msg.flags ? msg.flags.has('\\Seen') : false,
            internalDate: msg.internalDate || (msg.envelope && msg.envelope.date) || null,
          });
        }
      }
      return { uidValidity, messages };
    } finally { lock.release(); }
  }
  async listMessageIds(folder) {
    const listed = await this.listFolder(folder).catch(() => null);
    const ids = new Set();
    if (listed) for (const m of listed.messages) if (m.messageId) ids.add(m.messageId);
    return ids;
  }
  async fetchSource(folder, uid) {
    const lock = await this.client.getMailboxLock(folder);
    try {
      const msg = await this.client.fetchOne(uid, { uid: true, source: true }, { uid: true });
      if (!msg || !msg.source) throw new Error('Mensagem externa não encontrada');
      return msg.source;
    } finally { lock.release(); }
  }
  async append(folder, source, flags, date) {
    const result = await this.client.append(folder, source, flags || [], date || undefined);
    return result && result.uid ? result.uid : null;
  }
  async move(folder, uids, target) {
    await this.ensureFolder(target);
    const lock = await this.client.getMailboxLock(folder);
    try { await this.client.messageMove(uids, target, { uid: true }); }
    finally { lock.release(); }
  }
  async deleteMessages(folder, uids) {
    const lock = await this.client.getMailboxLock(folder);
    try { await this.client.messageDelete(uids, { uid: true }); }
    finally { lock.release(); }
  }
  async setSeen(folder, uid, seen) {
    const lock = await this.client.getMailboxLock(folder);
    try {
      if (seen) await this.client.messageFlagsAdd([uid], ['\\Seen'], { uid: true });
      else await this.client.messageFlagsRemove([uid], ['\\Seen'], { uid: true });
    } finally { lock.release(); }
  }
  async findMailbox(specialUse, names) {
    const boxes = await this.client.list().catch(() => []);
    const bySpecial = boxes.find(b => b.specialUse === specialUse);
    if (bySpecial) return bySpecial.path;
    const lower = names.map(n => n.toLowerCase());
    const byName = boxes.find(b => lower.includes(String(b.path).toLowerCase()));
    return byName ? byName.path : null;
  }
  async trashFolderPath() {
    return this.findMailbox('\\Trash', ['[Gmail]/Trash', '[Gmail]/Lixeira', 'Trash', 'Lixeira']);
  }
  async trash(folder, uids) {
    const target = await this.trashFolderPath();
    if (target && target !== folder) return this.move(folder, uids, target);
    return this.deleteMessages(folder, uids);
  }
  async archiveExternal(folder, uids) {
    const target = await this.findMailbox('\\All',
      ['[Gmail]/All Mail', '[Gmail]/Todos os e-mails', '[Gmail]/Todos']);
    if (target && target !== folder) return this.move(folder, uids, target);
    return this.deleteMessages(folder, uids); // tirar da caixa de entrada = arquivar no Gmail
  }
}

// Sincronização bidirecional caixa externa (INBOX) <-> pasta local da conta.
// - Nova no Gmail entra na pasta local (adota cópia local pelo Message-ID).
// - Apagada/arquivada no Amigo Mail propaga para o Gmail (lixeira/arquivo).
// - Apagada/arquivada no Gmail propaga para o Amigo Mail (lixeira/arquivo).
// - Lido/não lido sincroniza nos dois sentidos.
async function syncMailbox({ ext, local, account, maxImport = EXTERNAL_MAX_IMPORT_PER_SYNC,
  maxMessageBytes = EXTERNAL_MAX_MESSAGE_BYTES, now = Date.now() }) {
  const folder = account.folder;
  await local.ensureFolder(folder);
  const extList = await ext.listFolder('INBOX');
  if (!extList) throw new Error('Caixa de entrada da conta externa não encontrada');
  const localList = await local.listFolder(folder) || { uidValidity: null, messages: [] };
  if (!account.map || typeof account.map !== 'object') account.map = {};
  // UIDVALIDITY mudou: UIDs antigos não valem; recomeça o mapa adotando
  // cópias locais pelo Message-ID (nunca apaga nada por causa disso).
  if ((account.extUidValidity && account.extUidValidity !== extList.uidValidity) ||
      (account.localUidValidity && localList.uidValidity && account.localUidValidity !== localList.uidValidity)) {
    account.map = {};
    account.failedImports = {};
  }
  if (!account.failedImports || typeof account.failedImports !== 'object') account.failedImports = {};
  account.extUidValidity = extList.uidValidity;
  account.localUidValidity = localList.uidValidity;
  const extByUid = new Map(extList.messages.map(m => [m.uid, m]));
  const localByUid = new Map(localList.messages.map(m => [m.uid, m]));
  const localByMessageId = new Map();
  for (const m of localList.messages) if (m.messageId && !localByMessageId.has(m.messageId)) localByMessageId.set(m.messageId, m);
  const mappedLocalUids = new Set(Object.values(account.map).map(e => e.localUid));
  const result = { imported: 0, adopted: 0, pendingImport: 0, importFailed: 0,
    deferredImport: 0, deletedInExternal: 0,
    deletedInLocal: 0, archivedInExternal: 0, archivedInLocal: 0, seenSynced: 0 };
  // Mensagem que sumiu do Gmail nao precisa mais de nova tentativa.
  for (const uidStr of Object.keys(account.failedImports)) {
    if (!extByUid.has(Number(uidStr))) delete account.failedImports[uidStr];
  }
  const recordImportFailure = (m, errorText) => {
    const prev = account.failedImports[String(m.uid)] || {};
    const attempts = (prev.attempts || 0) + 1;
    account.failedImports[String(m.uid)] = {
      messageId: m.messageId || null, size: m.size || null, attempts,
      lastError: String(errorText).slice(0, 300),
      lastAttemptAt: new Date(now).toISOString(),
      nextRetryAt: new Date(now + importRetryDelayMs(attempts)).toISOString(),
    };
    result.importFailed++;
  };

  // Importação (mais recentes primeiro, com teto por rodada).
  const unmapped = extList.messages.filter(m => !account.map[String(m.uid)])
    .sort((a, b) => b.uid - a.uid);
  let budget = maxImport;
  for (const m of unmapped) {
    const existing = m.messageId ? localByMessageId.get(m.messageId) : null;
    if (existing && !mappedLocalUids.has(existing.uid)) {
      account.map[String(m.uid)] = { localUid: existing.uid, messageId: m.messageId, seen: m.seen };
      mappedLocalUids.add(existing.uid);
      delete account.failedImports[String(m.uid)];
      result.adopted++;
      continue;
    }
    // Mensagem que falhou antes: respeita o backoff dela e segue para as
    // outras. Sem isso, uma unica mensagem problematica (ex.: maior que o
    // limite do servidor local) travava a conta inteira a cada 5 minutos.
    // Ela NAO entra no map, entao nunca e tratada como apagada no Gmail.
    const failed = account.failedImports[String(m.uid)];
    if (failed && failed.nextRetryAt && Date.parse(failed.nextRetryAt) > now) {
      result.deferredImport++;
      continue;
    }
    if (budget <= 0) { result.pendingImport++; continue; }
    if (m.size && m.size > maxMessageBytes) {
      recordImportFailure(m, 'Mensagem de ' + (m.size / 1048576).toFixed(1) +
        ' MB acima do limite local de ' + (maxMessageBytes / 1048576).toFixed(0) +
        ' MB; mantida no Gmail');
      continue;
    }
    budget--;
    try {
      const source = await ext.fetchSource('INBOX', m.uid);
      const localUid = await local.append(folder, source, m.seen ? ['\\Seen'] : [], m.internalDate);
      let resolvedUid = localUid;
      if (!resolvedUid && m.messageId) {
        const after = await local.listFolder(folder);
        const found = after && after.messages.find(x => x.messageId === m.messageId);
        resolvedUid = found ? found.uid : null;
      }
      if (!resolvedUid) throw new Error('Não foi possível confirmar a cópia local da mensagem importada');
      account.map[String(m.uid)] = { localUid: resolvedUid, messageId: m.messageId, seen: m.seen };
      mappedLocalUids.add(resolvedUid);
      localByUid.set(resolvedUid, { uid: resolvedUid, messageId: m.messageId, seen: m.seen });
      delete account.failedImports[String(m.uid)];
      result.imported++;
    } catch (e) {
      // Autenticacao/conexao sao problema da conta, nao da mensagem: sobe
      // para o backoff da conta em vez de marcar centenas de mensagens.
      if (isAuthError(e) || isConnectionError(e)) throw e;
      recordImportFailure(m, formatImapError(e));
    }
  }

  // Classificação preguiçosa de lixeira/arquivo dos dois lados.
  let extTrashIds = null, localTrashIds = null, localArchiveIds = null;
  const getExtTrashIds = async () => {
    if (!extTrashIds) {
      const p = ext.trashFolderPath ? await ext.trashFolderPath().catch(() => null) : null;
      extTrashIds = p ? await ext.listMessageIds(p) : new Set();
    }
    return extTrashIds;
  };
  const getLocalTrashIds = async () => {
    if (!localTrashIds) localTrashIds = await local.listMessageIds('Trash');
    return localTrashIds;
  };
  const getLocalArchiveIds = async () => {
    if (!localArchiveIds) localArchiveIds = await local.listMessageIds('Archive');
    return localArchiveIds;
  };

  for (const [extUidStr, entry] of Object.entries(account.map)) {
    const extUid = Number(extUidStr);
    const extMsg = extByUid.get(extUid);
    const localMsg = localByUid.get(entry.localUid);
    if (extMsg && localMsg) {
      if (extMsg.seen !== localMsg.seen) {
        if (localMsg.seen === entry.seen) { await local.setSeen(folder, entry.localUid, extMsg.seen); entry.seen = extMsg.seen; }
        else { await ext.setSeen('INBOX', extUid, localMsg.seen); entry.seen = localMsg.seen; }
        result.seenSynced++;
      } else entry.seen = extMsg.seen;
      continue;
    }
    if (!extMsg && localMsg) {
      // Sumiu do Gmail: foi para a lixeira de lá ou foi arquivada.
      const inExtTrash = entry.messageId && (await getExtTrashIds()).has(entry.messageId);
      if (inExtTrash) { await local.move(folder, [entry.localUid], 'Trash'); result.deletedInLocal++; }
      else { await local.move(folder, [entry.localUid], 'Archive'); result.archivedInLocal++; }
      delete account.map[extUidStr];
      continue;
    }
    if (extMsg && !localMsg) {
      // Sumiu da pasta local: lixeira/exclusão definitiva apaga no Gmail;
      // arquivar aqui arquiva lá.
      const inLocalTrash = entry.messageId && (await getLocalTrashIds()).has(entry.messageId);
      const inLocalArchive = !inLocalTrash && entry.messageId && (await getLocalArchiveIds()).has(entry.messageId);
      if (inLocalArchive) { await ext.archiveExternal('INBOX', [extUid]); result.archivedInExternal++; }
      else { await ext.trash('INBOX', [extUid]); result.deletedInExternal++; }
      delete account.map[extUidStr];
      continue;
    }
    delete account.map[extUidStr]; // sumiu dos dois lados
  }
  return result;
}

const externalSyncing = new Set();
async function syncExternalAccount(userEmail, accountId, options = {}) {
  const key = userEmail + ':' + accountId;
  if (externalSyncing.has(key)) return { ok: true, alreadySyncing: true };
  externalSyncing.add(key);
  try {
    const user = loadUser(userEmail);
    const account = user.externalAccounts.find(a => a.id === accountId);
    if (!account) throw Object.assign(new Error('Conta externa não encontrada'), { status: 404 });
    // Backoff da conta: o worker nao martela o Gmail a cada 5 min quando a
    // senha de app foi recusada ou o servidor esta fora. "Sincronizar
    // agora" e reconectar a conta forçam a tentativa (options.force).
    if (!options.force && account.nextRetryAt && Date.parse(account.nextRetryAt) > Date.now()) {
      return { ok: true, deferred: true, nextRetryAt: account.nextRetryAt,
        account: sanitizeExternalAccount(account) };
    }
    if (!user.localPasswordEnc) {
      throw new Error('Entre novamente no Amigo Mail para liberar a sincronização automática');
    }
    const extPass = decryptSecret(account.passwordEnc);
    const localPass = decryptSecret(user.localPasswordEnc);
    const ext = new ImapAdapter({ host: account.host, port: account.port, secure: account.secure,
      user: account.email, pass: extPass,
      tls: account.host === 'imap.gmail.com' ? undefined
        : { rejectUnauthorized: false, servername: account.host } });
    const local = new ImapAdapter({ host: IMAP_HOST, port: IMAP_PORT, secure: IMAP_PORT === 993,
      user: userEmail, pass: localPass,
      tls: { rejectUnauthorized: false, servername: process.env.IMAP_TLS_SERVERNAME || 'mail.portalamigo.com.br' } });
    let result = null, error = '', authError = false;
    try {
      await ext.connect();
      await local.connect();
      result = await syncMailbox({ ext, local, account });
    } catch (e) {
      authError = isAuthError(e);
      error = formatImapError(e, [extPass, localPass]);
      if (authError) {
        error += ' — senha de app recusada; gere outra e recoloque em ' +
          'Configurações → Contas externas (Gmail)';
      }
    } finally {
      await ext.close().catch(() => {});
      await local.close().catch(() => {});
    }
    // Recarrega e mescla só esta conta, para não atropelar outra alteração.
    const fresh = loadUser(userEmail);
    const freshAccount = fresh.externalAccounts.find(a => a.id === accountId);
    if (freshAccount) {
      freshAccount.map = account.map;
      freshAccount.failedImports = account.failedImports || {};
      freshAccount.extUidValidity = account.extUidValidity;
      freshAccount.localUidValidity = account.localUidValidity;
      freshAccount.lastSyncAt = new Date().toISOString();
      freshAccount.lastError = error;
      if (result) freshAccount.lastResult = result;
      if (error) {
        freshAccount.consecutiveFailures = (freshAccount.consecutiveFailures || 0) + 1;
        const delay = authError ? EXTERNAL_AUTH_BACKOFF_MS
          : accountRetryDelayMs(freshAccount.consecutiveFailures);
        freshAccount.nextRetryAt = new Date(Date.now() + delay).toISOString();
      } else {
        freshAccount.consecutiveFailures = 0;
        freshAccount.nextRetryAt = null;
      }
      saveUser(userEmail, fresh);
    }
    if (error) throw Object.assign(new Error('Falha ao sincronizar ' + account.email + ': ' + error), { status: 502 });
    return { ok: true, account: sanitizeExternalAccount(freshAccount || account), result };
  } finally {
    externalSyncing.delete(key);
  }
}
async function testExternalConnection(input) {
  const ext = new ImapAdapter({ host: input.host, port: input.port, secure: input.secure,
    user: input.email, pass: input.password,
    tls: input.host === 'imap.gmail.com' ? undefined
      : { rejectUnauthorized: false, servername: input.host } });
  try {
    await ext.connect();
    const inbox = await ext.listFolder('INBOX');
    if (!inbox) throw new Error('Caixa de entrada não encontrada');
    return { messages: inbox.messages.length };
  } finally { await ext.close().catch(() => {}); }
}
function startExternalSyncWorker() {
  const run = async () => {
    let files = [];
    try { files = fs.readdirSync(DATA_DIR).filter(f => f.endsWith('.json')); } catch { return; }
    for (const file of files) {
      let data;
      try { data = JSON.parse(fs.readFileSync(path.join(DATA_DIR, file), 'utf8')); } catch { continue; }
      if (!data.email || !data.localPasswordEnc || !Array.isArray(data.externalAccounts)) continue;
      for (const account of data.externalAccounts) {
        if (account.enabled === false) continue;
        await syncExternalAccount(data.email, account.id)
          .catch(e => console.error('external sync', data.email, account.email, e.message));
      }
    }
  };
  setTimeout(run, 30000).unref();
  setInterval(run, EXTERNAL_SYNC_MINUTES * 60 * 1000).unref();
}


function setupTokenHash(token) {
  return crypto.createHash('sha256').update(String(token || '')).digest('hex');
}
function readPasswordSetup() {
  try { return JSON.parse(fs.readFileSync(PASSWORD_SETUP_FILE, 'utf8')); }
  catch { return null; }
}
function removePasswordSetup() {
  try { fs.unlinkSync(PASSWORD_SETUP_FILE); } catch {}
}
function passwordStrong(password) {
  const value = String(password || '');
  if (value.length < 10 || value.length > 200) return false;
  if (/^\s|\s$|[\r\n\0]/.test(value)) return false;
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/]
    .filter(re => re.test(value)).length;
  return classes >= 3;
}
function escHtml(v) {
  return String(v || '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function setupMode(setup) {
  return setup && setup.mode === 'reset' ? 'reset' : 'create';
}
function setupPage({ email = '', name = '', error = '', success = false, gone = false, csrf = '', mode = 'create' } = {}) {
  const reset = mode === 'reset';
  const title = success ? (reset ? 'Senha redefinida' : 'Conta criada') : gone ? 'Link expirado' : (reset ? 'Redefinir senha' : 'Definir senha');
  const body = success
    ? (reset
      ? `<h1>Senha redefinida com sucesso</h1><p>A caixa <strong>${escHtml(email)}</strong> está pronta com a nova senha. As mensagens foram mantidas.</p><p><a class="button" href="/">Abrir o Amigo Mail</a></p>`
      : `<h1>Conta criada com sucesso</h1><p>A caixa <strong>${escHtml(email)}</strong> está pronta.</p><p><a class="button" href="/">Abrir o Amigo Mail</a></p>`)
    : gone
      ? `<h1>Este link não está mais ativo</h1><p>Ele era temporário e de uso único. Peça um novo link se ainda precisar.</p>`
      : `<h1>${reset ? 'Redefinir senha' : 'Definir senha'}</h1>
         <p>Conta: <strong>${escHtml(email)}</strong>${name ? `<br>Nome de exibição: <strong>${escHtml(name)}</strong>` : ''}</p>
         ${error ? `<p class="error" role="alert">${escHtml(error)}</p>` : ''}
         <form method="post" autocomplete="off">
           <input type="hidden" name="csrf" value="${escHtml(csrf)}">
           <label>Nova senha
             <input type="password" name="password" required minlength="10" maxlength="200" autocomplete="new-password" autofocus>
           </label>
           <label>Confirmar senha
             <input type="password" name="confirm" required minlength="10" maxlength="200" autocomplete="new-password">
           </label>
           <p class="hint">Use pelo menos 10 caracteres, combinando letras maiúsculas e minúsculas, números ou símbolos. Não comece nem termine com espaço.</p>
           <button type="submit">${reset ? 'Redefinir senha' : 'Criar conta'}</button>
         </form>`;
  return `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow,noarchive">
<title>${title} — Amigo Mail</title>
<style>body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:#f6f7f9;color:#17202a;margin:0;padding:24px}main{max-width:460px;margin:8vh auto;background:#fff;border:1px solid #dfe3e8;border-radius:16px;padding:28px;box-shadow:0 10px 30px rgba(0,0,0,.08)}h1{font-size:26px;margin:0 0 16px}label{display:block;font-weight:600;margin:18px 0 6px}input{box-sizing:border-box;width:100%;padding:12px;border:1px solid #aeb8c2;border-radius:8px;font-size:16px}button,.button{display:inline-block;margin-top:20px;background:#137333;color:#fff;border:0;border-radius:8px;padding:12px 18px;font-size:16px;font-weight:700;text-decoration:none;cursor:pointer}.error{background:#fce8e6;color:#7a1f1a;padding:12px;border-radius:8px}.hint{color:#5f6b76;font-size:14px;line-height:1.45}</style>
</head><body><main>${body}</main></body></html>`;
}

function setupCsrfToken(setup) {
  return crypto.createHmac('sha256', SESSION_KEY)
    .update(`password-setup:${setupMode(setup)}:${setup.tokenHash}:${cleanEmail(setup.email)}:${setup.expiresAt}`)
    .digest('base64url');
}
function validSetupCsrf(setup, value) {
  const expected = Buffer.from(setupCsrfToken(setup));
  const actual = Buffer.from(String(value || ''));
  return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
}
function setupOriginAllowed(req) {
  const origin = String(req.headers.origin || '').trim();
  // Alguns WebViews enviam Origin: null mesmo em formulario legitimo.
  // A protecao CSRF continua obrigatoria e e validada no POST.
  if (!origin || origin === 'null') return true;
  try {
    const originUrl = new URL(origin);
    return ['http:', 'https:'].includes(originUrl.protocol)
      && originUrl.host === String(req.headers.host || '');
  } catch { return false; }
}

function sendSetupPage(res, status, options) {
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store, private',
    'Referrer-Policy': 'no-referrer',
    'X-Robots-Tag': 'noindex, nofollow, noarchive',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  });
  res.end(setupPage(options));
}
function readFormBody(req, limit = 16 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = []; let size = 0;
    req.on('data', c => { size += c.length; if (size > limit) { reject(Object.assign(new Error('Payload muito grande'), { status: 413 })); req.destroy(); } else chunks.push(c); });
    req.on('end', () => resolve(new URLSearchParams(Buffer.concat(chunks).toString('utf8'))));
    req.on('error', reject);
  });
}
async function proveNewMailbox(email, password, name) {
  await withImap({ email, password }, async () => true);
  const transporter = nodemailer.createTransport({
    host: SMTP_HOST, port: SMTP_PORT, secure: SMTP_PORT === 465,
    auth: { user: email, pass: password },
    tls: { rejectUnauthorized: false, servername: process.env.SMTP_TLS_SERVERNAME || 'mail.portalamigo.com.br' },
  });
  const subject = 'Conta do Amigo Mail criada';
  await transporter.sendMail({
    from: { name: name || email, address: email },
    to: email,
    subject,
    text: 'Sua conta do Amigo Mail foi criada e o envio/recebimento interno foi testado.',
  });
  for (let attempt = 0; attempt < 10; attempt++) {
    const found = await withImap({ email, password }, async client => {
      const lock = await client.getMailboxLock('INBOX');
      try {
        const uids = await client.search({ subject });
        return Array.isArray(uids) && uids.length > 0;
      } finally { lock.release(); }
    });
    if (found) return true;
    await new Promise(r => setTimeout(r, 1000));
  }
  throw new Error('Mensagem de prova não chegou à caixa de entrada');
}
async function handlePasswordSetup(req, res, token) {
  const setup = readPasswordSetup();
  if (!setup || !setup.tokenHash || !setup.email || !setup.expiresAt) {
    return sendSetupPage(res, 410, { gone: true });
  }
  if (Date.now() > Number(setup.expiresAt)) {
    removePasswordSetup();
    return sendSetupPage(res, 410, { gone: true });
  }
  const expected = Buffer.from(String(setup.tokenHash), 'hex');
  const actual = Buffer.from(setupTokenHash(token), 'hex');
  if (expected.length !== actual.length || !crypto.timingSafeEqual(expected, actual)) {
    return sendSetupPage(res, 410, { gone: true });
  }
  const email = cleanEmail(setup.email);
  const name = String(setup.name || '').slice(0, 100);
  const mode = setupMode(setup);
  const csrf = setupCsrfToken(setup);
  const page = (status, options = {}) => sendSetupPage(res, status, { email, name, csrf, mode, ...options });
  if (req.method === 'GET') return page(200);
  if (req.method !== 'POST') return page(405, { error: 'Método não permitido.' });

  const ip = String(req.headers['cf-connecting-ip'] || req.socket.remoteAddress || 'unknown');
  const attempts = (passwordSetupAttempts.get(ip) || []).filter(t => Date.now() - t < 15 * 60 * 1000);
  if (attempts.length >= 10) return page(429, { error: 'Muitas tentativas. Aguarde alguns minutos.' });
  if (!setupOriginAllowed(req)) {
    return page(403, { error: 'Origem não autorizada.' });
  }
  if (!String(req.headers['content-type'] || '').startsWith('application/x-www-form-urlencoded')) {
    return page(400, { error: 'Formulário inválido.' });
  }
  const form = await readFormBody(req);
  if (!validSetupCsrf(setup, form.get('csrf'))) {
    attempts.push(Date.now()); passwordSetupAttempts.set(ip, attempts);
    return page(403, { error: 'Formulário expirado. Abra o link novamente.' });
  }
  if (passwordSetupInProgress) {
    return page(409, { error: 'Já estamos processando o envio anterior. Aguarde alguns segundos e não envie de novo.' });
  }
  const password = String(form.get('password') || '');
  const confirm = String(form.get('confirm') || '');
  const fail = error => {
    attempts.push(Date.now()); passwordSetupAttempts.set(ip, attempts);
    return page(400, { error });
  };
  if (!validEmail(email)) { removePasswordSetup(); return sendSetupPage(res, 410, { gone: true }); }
  if (password !== confirm) return fail('As senhas não conferem.');
  if (!passwordStrong(password)) return fail('A senha precisa ter pelo menos 10 caracteres e combinar três tipos: maiúsculas, minúsculas, números ou símbolos.');

  passwordSetupInProgress = true;
  try {
    const list = await dockerExec(['exec', 'amigo-mail', 'setup', 'email', 'list']);
    const exists = parseAccounts(list).some(a => cleanEmail(a.email) === email);
    if (mode === 'create' && exists) {
      removePasswordSetup();
      return page(409, { error: 'Esta conta já existe. A senha não foi alterada.' });
    }
    if (mode === 'reset' && !exists) {
      removePasswordSetup();
      return page(409, { error: 'Esta conta não existe. A senha não foi alterada.' });
    }
    // Senha vai por stdin ao container; não entra em argv do processo do webmail.
    // reset usa "email update": troca só a senha, sem apagar a caixa nem as mensagens.
    await dockerExec(['exec', '-i', 'amigo-mail', 'sh', '-c',
      `IFS= read -r PW; exec setup email ${mode === 'reset' ? 'update' : 'add'} "$1" "$PW"`, 'sh', email], password + '\n');
    const user = loadUser(email);
    user.email = email;
    user.settings = normalizeSettings({ ...user.settings, ...(name ? { name } : {}) });
    saveUser(email, user);
    try {
      if (mode === 'reset') {
        // Prova de login IMAP com a nova senha, sem enviar mensagem nova.
        await withImap({ email, password }, async () => true);
      } else {
        await proveNewMailbox(email, password, name);
      }
    } finally {
      removePasswordSetup();
      passwordSetupAttempts.delete(ip);
    }
    return page(200, { success: true });
  } finally {
    passwordSetupInProgress = false;
  }
}

function parseAccounts(output) {
  const accounts = []; let current = null;
  for (const line of String(output).split('\n')) {
    const m = line.match(/^\*\s+(\S+@\S+)\s+\(([^)]*)\)/);
    if (m) { current = { email: m[1], usage: m[2].trim(), aliases: [] }; accounts.push(current); continue; }
    const a = line.match(/aliases\s*->\s*([^\]]+)\]/);
    if (a && current) current.aliases = a[1].split(',').map(s => s.trim()).filter(Boolean);
  }
  return accounts;
}
async function adminAction(sess, body) {
  if (!ADMIN_EMAILS.includes(sess.email)) throw Object.assign(new Error('Somente administrador'), { status: 403 });
  const email = cleanEmail(body.email); const target = cleanEmail(body.target);
  switch (body.action) {
    case 'list': {
      const out = await dockerExec(['exec', 'amigo-mail', 'setup', 'email', 'list']);
      const aliasOut = await dockerExec(['exec', 'amigo-mail', 'setup', 'alias', 'list']).catch(() => '');
      return { accounts: parseAccounts(out), aliasesRaw: aliasOut.trim() };
    }
    case 'create_account':
      if (!validEmail(email) || String(body.password || '').length < 8) throw Object.assign(new Error('E-mail válido e senha com 8+ caracteres'), { status: 400 });
      await dockerExec(['exec', 'amigo-mail', 'setup', 'email', 'add', email, String(body.password)]); return { ok: true };
    case 'update_password':
      if (!validEmail(email) || String(body.password || '').length < 8) throw Object.assign(new Error('E-mail válido e senha com 8+ caracteres'), { status: 400 });
      await dockerExec(['exec', 'amigo-mail', 'setup', 'email', 'update', email, String(body.password)]); return { ok: true };
    case 'delete_account':
      if (!validEmail(email) || email === sess.email) throw Object.assign(new Error('Conta inválida para exclusão'), { status: 400 });
      const [local, domain] = email.split("@");
      await dockerExec(["exec", "amigo-mail", "mkdir", "-p", "/var/mail/" + domain + "/" + local]).catch(() => {});
      try { await dockerExec(["exec", "amigo-mail", "setup", "email", "del", "-y", email]); }
      catch (e) { const list = await dockerExec(["exec", "amigo-mail", "setup", "email", "list"]);
        if (list.includes(email)) throw e; }
      return { ok: true };
    case 'add_alias':
      if (!validEmail(email) || !validEmail(target)) throw Object.assign(new Error('Alias e destino válidos obrigatórios'), { status: 400 });
      await dockerExec(['exec', 'amigo-mail', 'setup', 'alias', 'add', email, target]); return { ok: true };
    case 'delete_alias':
      if (!validEmail(email) || !validEmail(target)) throw Object.assign(new Error('Alias e destino válidos obrigatórios'), { status: 400 });
      await dockerExec(['exec', 'amigo-mail', 'setup', 'alias', 'del', email, target]); return { ok: true };
    default: throw Object.assign(new Error('Ação admin inválida'), { status: 400 });
  }
}
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json', '.png': 'image/png', '.jpg': 'image/jpeg', '.svg': 'image/svg+xml', '.ico': 'image/x-icon' };
function serveStatic(req, res, pathname) {
  const rel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
  const file = path.normalize(path.join(__dirname, 'public', rel));
  if (!file.startsWith(path.join(__dirname, 'public')) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) return false;
  res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream',
    'Cache-Control': rel === 'index.html' ? 'no-cache' : 'public, max-age=86400' });
  fs.createReadStream(file).pipe(res); return true;
}
async function handle(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;
  try {
    if (p.startsWith('/definir-senha/')) {
      return await handlePasswordSetup(req, res, decodeURIComponent(p.slice('/definir-senha/'.length)));
    }
    if (p === '/health') return json(res, 200, { ok: true, service: 'amigo-mail', version: '2.0.0' });
    if (p === '/api/login' && req.method === 'POST') {
      const body = await readBody(req, 64 * 1024);
      const email = cleanEmail(body.email); const password = String(body.password || '');
      const ip = req.socket.remoteAddress || 'unknown';
      const attempts = (loginAttempts.get(ip) || []).filter(t => Date.now() - t < 15 * 60 * 1000);
      if (attempts.length >= 20) return json(res, 429, { error: 'Muitas tentativas. Aguarde alguns minutos.' });
      if (!validEmail(email) || !password) return json(res, 400, { error: 'E-mail e senha obrigatórios' });
      try { await withImap({ email, password }, async () => true); }
      catch (e) { console.error("login imap", email, e.message); attempts.push(Date.now()); loginAttempts.set(ip, attempts); return json(res, 401, { error: 'E-mail ou senha inválidos' }); }
      setSessionCookie(req, res, { email, password, exp: Date.now() + 7 * 24 * 3600 * 1000 });
      const loginUser = loadUser(email);
      if (loginUser.externalAccounts.length) {
        loginUser.email = email;
        loginUser.localPasswordEnc = encryptSecret(password);
        saveUser(email, loginUser);
      }
      return json(res, 200, { ok: true, email, admin: ADMIN_EMAILS.includes(email) });
    }
    if (p === '/api/logout' && req.method === 'POST') {
      res.setHeader('Set-Cookie', 'amigo_mail=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0');
      return json(res, 200, { ok: true });
    }
    if (!p.startsWith('/api/')) { if (serveStatic(req, res, p)) return; return json(res, 404, { error: 'Não encontrado' }); }
    const sess = session(req);
    if (!sess) return json(res, 401, { error: 'Não autenticado' });
    if (p === '/api/me') { const u = loadUser(sess.email); return json(res, 200, { email: sess.email, admin: ADMIN_EMAILS.includes(sess.email), settings: u.settings }); }
    if (p === '/api/folders' && req.method === 'GET') return json(res, 200, { folders: await listFolders(sess) });
    if (p === '/api/folders' && req.method === 'POST') {
      const body = await readBody(req, 64 * 1024); const name = String(body.name || '').trim().slice(0, 80);
      if (!name || /[\\\/\0]/.test(name)) return json(res, 400, { error: 'Nome de pasta inválido' });
      await withImap(sess, c => c.mailboxCreate(name)); return json(res, 200, { ok: true });
    }
    if (p === '/api/folders' && req.method === 'DELETE') {
      const body = await readBody(req, 64 * 1024);
      if (['INBOX', 'Sent', 'Drafts', 'Trash', 'Junk'].includes(body.path)) return json(res, 400, { error: 'Pasta do sistema não pode ser excluída' });
      await withImap(sess, c => c.mailboxDelete(String(body.path))); return json(res, 200, { ok: true });
    }
    if (p === '/api/messages' && req.method === 'GET') {
      const folder = url.searchParams.get('folder') || 'INBOX';
      const q = (url.searchParams.get('q') || '').slice(0, 200);
      const offset = Math.max(0, Number(url.searchParams.get('offset') || 0));
      const limit = Math.min(100, Math.max(10, Number(url.searchParams.get('limit') || 50)));
      const sort = normalizeSortOrder(url.searchParams.get('sort'));
      return json(res, 200, await listMessages(sess, folder, q, offset, limit, sort));
    }
    if (p === '/api/message' && req.method === 'GET') {
      return json(res, 200, await readMessage(sess, url.searchParams.get('folder') || 'INBOX', Number(url.searchParams.get('uid'))));
    }
    if (p === '/api/action' && req.method === 'POST') return json(res, 200, await mailAction(sess, await readBody(req, 256 * 1024)));
    if (p === '/api/send' && req.method === 'POST') return json(res, 200, await sendMail(sess, await readBody(req)));
    if (p === '/api/draft' && req.method === 'POST') return json(res, 200, await saveDraft(sess, await readBody(req)));
    if (p === '/api/contacts' && req.method === 'GET') return json(res, 200, { contacts: loadUser(sess.email).contacts });
    if (p === '/api/contacts' && req.method === 'POST') {
      const body = await readBody(req, 64 * 1024);
      if (!validEmail(body.email)) return json(res, 400, { error: 'E-mail do contato inválido' });
      const user = loadUser(sess.email);
      const contact = { id: body.id || crypto.randomUUID(), name: String(body.name || '').slice(0, 100), email: cleanEmail(body.email), phone: String(body.phone || '').slice(0, 40) };
      const i = user.contacts.findIndex(c => c.id === contact.id || c.email === contact.email);
      if (i >= 0) user.contacts[i] = contact; else user.contacts.push(contact);
      saveUser(sess.email, user); return json(res, 200, { ok: true, contact });
    }
    if (p === '/api/contacts' && req.method === 'DELETE') {
      const body = await readBody(req, 64 * 1024); const user = loadUser(sess.email);
      user.contacts = user.contacts.filter(c => c.id !== body.id && c.email !== cleanEmail(body.email));
      saveUser(sess.email, user); return json(res, 200, { ok: true });
    }
    if (p === '/api/settings' && req.method === 'GET') return json(res, 200, { settings: loadUser(sess.email).settings });
    if (p === '/api/settings' && req.method === 'PUT') {
      const body = await readBody(req, 256 * 1024);
      const settings = normalizeSettings(body.settings || body);
      if (settings.forwardTo && !validEmail(settings.forwardTo)) return json(res, 400, { error: 'E-mail de encaminhamento inválido' });
      const user = loadUser(sess.email); user.settings = settings; saveUser(sess.email, user);
      let sieveApplied = true, sieveError = '';
      try { await applySieve(sess.email, settings); } catch (e) { sieveApplied = false; sieveError = e.message; }
      return json(res, 200, { ok: true, settings, sieveApplied, sieveError });
    }
    if (p === '/api/external' && req.method === 'GET') {
      return json(res, 200, { accounts: loadUser(sess.email).externalAccounts.map(sanitizeExternalAccount) });
    }
    if (p === '/api/external' && req.method === 'POST') {
      const input = normalizeExternalInput(await readBody(req, 64 * 1024));
      let tested;
      try { tested = await testExternalConnection(input); }
      catch (e) {
        return json(res, 400, { error: 'Não consegui entrar nessa conta do Gmail. Confira o e-mail, a senha de app e se o IMAP está ativado no Gmail. (' +
          formatImapError(e, [input.password]).slice(0, 200) + ')' });
      }
      const user = loadUser(sess.email);
      user.email = sess.email;
      user.localPasswordEnc = encryptSecret(sess.password);
      let account = user.externalAccounts.find(a => a.email === input.email);
      if (account) {
        account.host = input.host; account.port = input.port; account.secure = input.secure;
        account.passwordEnc = encryptSecret(input.password); account.enabled = true; account.lastError = '';
        account.consecutiveFailures = 0; account.nextRetryAt = null;
        for (const f of Object.values(account.failedImports || {})) f.nextRetryAt = null;
      } else {
        account = { id: crypto.randomUUID(), email: input.email, host: input.host, port: input.port,
          secure: input.secure, passwordEnc: encryptSecret(input.password),
          folder: externalFolderName(input.email), enabled: true, map: {},
          createdAt: new Date().toISOString(), lastSyncAt: null, lastError: '', lastResult: null };
        user.externalAccounts.push(account);
      }
      saveUser(sess.email, user);
      syncExternalAccount(sess.email, account.id, { force: true })
        .catch(e => console.error('external sync inicial', sess.email, account.email, e.message));
      return json(res, 200, { ok: true, account: sanitizeExternalAccount(account), inboxMessages: tested.messages, syncing: true });
    }
    if (p === '/api/external/sync' && req.method === 'POST') {
      const body = await readBody(req, 64 * 1024);
      const user = loadUser(sess.email);
      const ids = body.id ? [String(body.id)] : user.externalAccounts.filter(a => a.enabled !== false).map(a => a.id);
      if (!ids.length) return json(res, 400, { error: 'Nenhuma conta externa conectada' });
      const results = [];
      for (const id of ids) results.push(await syncExternalAccount(sess.email, id, { force: true }));
      return json(res, 200, { ok: true, results,
        accounts: loadUser(sess.email).externalAccounts.map(sanitizeExternalAccount) });
    }
    if (p === '/api/external' && req.method === 'PUT') {
      const body = await readBody(req, 64 * 1024);
      const user = loadUser(sess.email);
      const account = user.externalAccounts.find(a => a.id === body.id);
      if (!account) return json(res, 404, { error: 'Conta externa não encontrada' });
      if (body.enabled !== undefined) {
        account.enabled = !!body.enabled;
        if (account.enabled) account.nextRetryAt = null; // reativar tenta ja
      }
      saveUser(sess.email, user);
      return json(res, 200, { ok: true, account: sanitizeExternalAccount(account) });
    }
    if (p === '/api/external' && req.method === 'DELETE') {
      const body = await readBody(req, 64 * 1024);
      const user = loadUser(sess.email);
      const before = user.externalAccounts.length;
      user.externalAccounts = user.externalAccounts.filter(a => a.id !== body.id);
      if (user.externalAccounts.length === before) return json(res, 404, { error: 'Conta externa não encontrada' });
      saveUser(sess.email, user);
      return json(res, 200, { ok: true, note: 'Conta desconectada. As mensagens já sincronizadas continuam na pasta dela.' });
    }
    if (p === '/api/admin' && req.method === 'POST') return json(res, 200, await adminAction(sess, await readBody(req, 64 * 1024)));
    return json(res, 404, { error: 'Rota não encontrada' });
  } catch (err) {
    console.error(req.method, p.replace(/^\/definir-senha\/.*/, '/definir-senha/[redacted]'), err.message);
    return json(res, err.status || 500, { error: err.status ? err.message : 'Erro interno do Amigo Mail' });
  }
}
if (require.main === module) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  http.createServer(handle).listen(PORT, HOST, () => console.log(`amigo-mail listening on ${HOST}:${PORT}`));
  startExternalSyncWorker();
}
module.exports = { buildSieve, normalizeSettings, parseAccounts, validEmail,
  encryptSecret, decryptSecret, normalizeExternalInput, sanitizeExternalAccount,
  externalFolderName, syncMailbox, sortFolders, normalizeSortOrder, sortMessagesByDate,
  formatImapError, isAuthError, importRetryDelayMs, accountRetryDelayMs, passwordStrong, setupTokenHash,
  setupCsrfToken, validSetupCsrf, setupOriginAllowed, setupMode, setupPage };
