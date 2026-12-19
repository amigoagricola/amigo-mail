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
  try { return JSON.parse(fs.readFileSync(userFile(email), 'utf8')); }
  catch { return { contacts: [], settings: { name: '', signature: '', forwardTo: '', forwardKeep: true, filters: [] } }; }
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

async function listFolders(sess) {
  return withImap(sess, async client => {
    const boxes = await client.list();
    const out = [];
    for (const b of boxes) {
      let messages = 0, unseen = 0;
      try { const st = await client.status(b.path, { messages: true, unseen: true }); messages = st.messages || 0; unseen = st.unseen || 0; } catch {}
      out.push({ path: b.path, name: folderLabel(b.path), specialUse: b.specialUse || '', messages, unseen });
    }
    const order = ['INBOX', 'Sent', 'Drafts', 'Archive', 'Junk', 'Spam', 'Trash'];
    return out.sort((a, b) => {
      const ia = order.findIndex(x => a.path.toLowerCase().includes(x.toLowerCase()));
      const ib = order.findIndex(x => b.path.toLowerCase().includes(x.toLowerCase()));
      return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib) || a.name.localeCompare(b.name);
    });
  });
}
async function listMessages(sess, folder, q, offset, limit) {
  return withImap(sess, async client => {
    const lock = await client.getMailboxLock(folder);
    try {
      let uids;
      if (q) {
        const found = await client.search({ or: [{ subject: q }, { from: q }, { body: q }] }, { uid: true });
        uids = (found || []).sort((a, b) => b - a);
      } else {
        const total = client.mailbox.exists || 0;
        if (!total) return { total: 0, messages: [] };
        const start = Math.max(1, total - offset - limit + 1);
        const end = Math.max(1, total - offset);
        const rows = [];
        for await (const msg of client.fetch(`${start}:${end}`, { uid: true, envelope: true, flags: true, internalDate: true, size: true })) rows.push(msg);
        return { total, messages: rows.reverse().map(serializeMsg) };
      }
      const total = uids.length;
      const page = uids.slice(offset, offset + limit);
      if (!page.length) return { total, messages: [] };
      const rows = [];
      for await (const msg of client.fetch(page, { uid: true, envelope: true, flags: true, internalDate: true, size: true }, { uid: true })) rows.push(msg);
      rows.sort((a, b) => b.uid - a.uid);
      return { total, messages: rows.map(serializeMsg) };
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
      return json(res, 200, await listMessages(sess, folder, q, offset, limit));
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
    if (p === '/api/admin' && req.method === 'POST') return json(res, 200, await adminAction(sess, await readBody(req, 64 * 1024)));
    return json(res, 404, { error: 'Rota não encontrada' });
  } catch (err) {
    console.error(req.method, p, err.message);
    return json(res, err.status || 500, { error: err.status ? err.message : 'Erro interno do Amigo Mail' });
  }
}
if (require.main === module) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  http.createServer(handle).listen(PORT, HOST, () => console.log(`amigo-mail listening on ${HOST}:${PORT}`));
}
module.exports = { buildSieve, normalizeSettings, parseAccounts, validEmail };
