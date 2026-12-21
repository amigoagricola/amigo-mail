const test = require('node:test');
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
process.env.DATA_DIR = '/tmp/amigo-mail-test-data';
const { buildSieve, normalizeSettings, parseAccounts, validEmail } = require('../server');

test('sieve com encaminhamento mantendo cópia', () => {
  const s = buildSieve({ forwardTo: 'outro@example.com', forwardKeep: true, filters: [] });
  assert.match(s, /redirect :copy "outro@example.com"/);
  assert.doesNotMatch(s, /discard/);
});
test('sieve com filtro mover e escapar aspas', () => {
  const s = buildSieve({ filters: [{ field: 'subject', contains: 'nota "x"', action: 'move', target: 'Financeiro' }] });
  assert.match(s, /header :contains "Subject" "nota \\"x\\""/);
  assert.match(s, /fileinto "Financeiro"/);
});
test('normalize descarta filtro incompleto e limita campos', () => {
  const s = normalizeSettings({ forwardTo: ' A@Example.com ', filters: [{ contains: '', action: 'move', target: 'X' }] });
  assert.equal(s.forwardTo, 'a@example.com');
  assert.equal(s.filters.length, 0);
});
test('parseAccounts lê contas e aliases', () => {
  const out = '* a@example.com ( 1K / ~ ) [0%]\n    [ aliases -> b@example.com, c@example.com ]\n\n* b@example.com ( 0 / ~ ) [0%]';
  const accounts = parseAccounts(out);
  assert.equal(accounts.length, 2);
  assert.deepEqual(accounts[0].aliases, ['b@example.com', 'c@example.com']);
});
test('validEmail', () => {
  assert.equal(validEmail('a@portalamigo.com.br'), true);
  assert.equal(validEmail('a@@x'), false);
});

test('seleção em lote mostra lixeira e excluir definitivo na Lixeira', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
  assert.match(html, /onchange="updateSelection\(\)"/);
  assert.match(html, /id="bulkTrash"/);
  assert.match(html, /Mover para a lixeira/);
  assert.match(html, /Excluir definitivamente/);
  assert.match(html, /bulk\('\$\{inTrash\?'delete':'trash'\}'\)/);
  assert.match(html, /id="selectAll"/);
});

const { encryptSecret, decryptSecret, normalizeExternalInput, sanitizeExternalAccount,
  externalFolderName, syncMailbox } = require('../server');

test('senha de app fica criptografada e nao aparece na conta sanitizada', () => {
  const enc = encryptSecret('abcd efgh ijkl mnop'.replace(/\s+/g, ''));
  assert.doesNotMatch(enc, /abcdefghijklmnop/);
  assert.equal(decryptSecret(enc), 'abcdefghijklmnop');
  const pub = sanitizeExternalAccount({ id: '1', email: 'a@gmail.com', host: 'imap.gmail.com',
    port: 993, secure: true, folder: 'Gmail a-gmail-com', enabled: true,
    passwordEnc: enc, map: { 1: {}, 2: {} } });
  assert.equal(pub.passwordEnc, undefined);
  assert.equal(pub.syncedCount, 2);
  assert.doesNotMatch(JSON.stringify(pub), /abcdefghijklmnop/);
});

test('normalizeExternalInput exige Gmail e limpa espacos da senha de app', () => {
  const ok = normalizeExternalInput({ email: ' A@Gmail.com ', password: 'abcd efgh ijkl mnop' });
  assert.equal(ok.email, 'a@gmail.com');
  assert.equal(ok.password, 'abcdefghijklmnop');
  assert.equal(ok.host, 'imap.gmail.com');
  assert.equal(ok.port, 993);
  assert.throws(() => normalizeExternalInput({ email: 'a@gmail.com', password: 'abcdefghijklmnop', host: '127.0.0.1' }), /Gmail/);
  assert.throws(() => normalizeExternalInput({ email: 'a@gmail.com', password: 'curta' }), /senha de app/);
  assert.equal(externalFolderName('a.b@gmail.com'), 'Gmail a-b-gmail-com');
});

// Caixa IMAP falsa em memoria, mesma interface do ImapAdapter.
function fakeBox(folders) {
  let nextUid = 1000;
  const state = {};
  for (const [name, msgs] of Object.entries(folders)) {
    state[name] = msgs.map(m => ({ internalDate: new Date('2026-12-19T10:00:00Z'), ...m }));
  }
  const get = f => state[f] || (state[f] = []);
  return {
    state,
    async ensureFolder(f) { get(f); return f; },
    async listFolder(f) {
      if (!state[f]) return null;
      return { uidValidity: 1, messages: state[f].map(m => ({ ...m })) };
    },
    async listMessageIds(f) {
      return new Set(get(f).map(m => m.messageId).filter(Boolean));
    },
    async fetchSource(f, uid) {
      const m = get(f).find(x => x.uid === uid);
      if (!m) throw new Error('nao encontrada');
      return Buffer.from(m.source || ('Subject: x\r\nMessage-ID: ' + m.messageId + '\r\n\r\ncorpo'));
    },
    async append(f, source, flags) {
      const text = source.toString();
      const mid = (text.match(/Message-ID:\s*(<[^>]+>)/i) || [])[1] || null;
      const uid = nextUid++;
      get(f).push({ uid, messageId: mid, seen: (flags || []).includes('\\Seen'), source: text });
      return uid;
    },
    async move(f, uids, target) {
      for (const uid of uids) {
        const i = get(f).findIndex(x => x.uid === uid);
        if (i >= 0) get(target).push({ ...get(f).splice(i, 1)[0], uid: nextUid++ });
      }
    },
    async deleteMessages(f, uids) { state[f] = get(f).filter(x => !uids.includes(x.uid)); },
    async setSeen(f, uid, seen) { const m = get(f).find(x => x.uid === uid); if (m) m.seen = seen; },
    async trashFolderPath() { return 'Trash'; },
    async trash(f, uids) { return this.move(f, uids, 'Trash'); },
    async archiveExternal(f, uids) { return this.move(f, uids, 'AllMail'); },
  };
}

test('sync importa Gmail, apagar aqui apaga la e apagar la apaga aqui', async () => {
  const ext = fakeBox({ INBOX: [
    { uid: 1, messageId: '<m1@gmail>', seen: false },
    { uid: 2, messageId: '<m2@gmail>', seen: true },
    { uid: 3, messageId: '<m3@gmail>', seen: false },
  ], Trash: [], AllMail: [] });
  const local = fakeBox({ Trash: [], Archive: [] });
  const account = { email: 'a@gmail.com', folder: 'Gmail a-gmail-com', map: {} };

  let r = await syncMailbox({ ext, local, account });
  assert.equal(r.imported, 3);
  assert.equal(local.state['Gmail a-gmail-com'].length, 3);
  assert.equal(local.state['Gmail a-gmail-com'].find(m => m.messageId === '<m2@gmail>').seen, true);

  // Douglas apaga m1 no Amigo Mail (lixeirinha) e le m3 aqui.
  const m1Local = local.state['Gmail a-gmail-com'].find(m => m.messageId === '<m1@gmail>');
  await local.move('Gmail a-gmail-com', [m1Local.uid], 'Trash');
  const m3Local = local.state['Gmail a-gmail-com'].find(m => m.messageId === '<m3@gmail>');
  await local.setSeen('Gmail a-gmail-com', m3Local.uid, true);
  // No Gmail, m2 foi apagada (lixeira de la).
  await ext.move('INBOX', [2], 'Trash');

  r = await syncMailbox({ ext, local, account });
  assert.equal(r.deletedInExternal, 1);
  assert.equal(r.deletedInLocal, 1);
  assert.equal(r.seenSynced, 1);
  assert.deepEqual(ext.state.INBOX.map(m => m.messageId), ['<m3@gmail>']);
  assert.deepEqual(ext.state.Trash.map(m => m.messageId).sort(), ['<m1@gmail>', '<m2@gmail>']);
  assert.deepEqual(local.state['Gmail a-gmail-com'].map(m => m.messageId), ['<m3@gmail>']);
  assert.equal(ext.state.INBOX[0].seen, true);

  // Rodada seguinte nao duplica nem ressuscita nada.
  r = await syncMailbox({ ext, local, account });
  assert.equal(r.imported, 0);
  assert.equal(local.state['Gmail a-gmail-com'].length, 1);
});

test('sync arquivar aqui arquiva no Gmail e adota copia local existente', async () => {
  const ext = fakeBox({ INBOX: [{ uid: 7, messageId: '<m7@gmail>', seen: false }], Trash: [], AllMail: [] });
  const local = fakeBox({ 'Gmail a-gmail-com': [{ uid: 55, messageId: '<m7@gmail>', seen: false }], Trash: [], Archive: [] });
  const account = { email: 'a@gmail.com', folder: 'Gmail a-gmail-com', map: {} };
  let r = await syncMailbox({ ext, local, account });
  assert.equal(r.adopted, 1);
  assert.equal(r.imported, 0);
  await local.move('Gmail a-gmail-com', [55], 'Archive');
  r = await syncMailbox({ ext, local, account });
  assert.equal(r.archivedInExternal, 1);
  assert.equal(ext.state.INBOX.length, 0);
  assert.deepEqual(ext.state.AllMail.map(m => m.messageId), ['<m7@gmail>']);
});

test('tela de configuracao tem contas externas Gmail com senha de app', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
  assert.match(html, /Contas externas \(Gmail\)/);
  assert.match(html, /id="extEmail"/);
  assert.match(html, /id="extPass"/);
  assert.match(html, /apagar aqui apaga no Gmail, apagar no Gmail apaga aqui/);
  assert.match(html, /myaccount\.google\.com\/apppasswords/);
});

const { sortFolders } = require('../server');

test('caixas de entrada primeiro, da primeira para a ultima, sistema depois', () => {
  const folders = [
    { path: 'Trash', name: 'Lixeira' },
    { path: 'Gmail b-gmail-com', name: 'Gmail b-gmail-com' },
    { path: 'Sent', name: 'Enviados' },
    { path: 'INBOX', name: 'Caixa de entrada' },
    { path: 'Gmail a-gmail-com', name: 'Gmail a-gmail-com' },
    { path: 'Drafts', name: 'Rascunhos' },
    { path: 'Junk', name: 'Spam' },
    { path: 'Archive', name: 'Arquivo' },
    { path: 'Clientes', name: 'Clientes' },
  ];
  // Ordem de conexao: a primeiro, b depois (nao alfabetica invertida).
  const ordered = sortFolders(folders, ['Gmail a-gmail-com', 'Gmail b-gmail-com'])
    .map(f => f.path);
  assert.deepEqual(ordered, [
    'INBOX',
    'Gmail a-gmail-com',
    'Gmail b-gmail-com',
    'Sent',
    'Drafts',
    'Archive',
    'Junk',
    'Trash',
    'Clientes',
  ]);
});

test('caixa Gmail sem registro de ordem ainda fica junto das entradas', () => {
  const ordered = sortFolders([
    { path: 'Trash', name: 'Lixeira' },
    { path: 'Gmail z-gmail-com', name: 'Gmail z-gmail-com' },
    { path: 'INBOX', name: 'Caixa de entrada' },
    { path: 'Sent', name: 'Enviados' },
  ], []).map(f => f.path);
  assert.deepEqual(ordered, ['INBOX', 'Gmail z-gmail-com', 'Sent', 'Trash']);
});


const { normalizeSortOrder, sortMessagesByDate } = require('../server');

test('ordenar e-mails por data crescente e decrescente', () => {
  const rows = [
    { uid: 3, internalDate: new Date('2026-12-19T10:00:00Z') },
    { uid: 1, internalDate: new Date('2026-12-17T10:00:00Z') },
    { uid: 2, internalDate: new Date('2026-12-18T10:00:00Z') },
    { uid: 4, internalDate: new Date('2026-12-18T10:00:00Z') },
  ];
  assert.deepEqual(sortMessagesByDate(rows, 'asc').map(r => r.uid), [1, 2, 4, 3]);
  assert.deepEqual(sortMessagesByDate(rows, 'desc').map(r => r.uid), [3, 4, 2, 1]);
  // padrao e valor invalido caem em decrescente (mais recentes primeiro)
  assert.equal(normalizeSortOrder(undefined), 'desc');
  assert.equal(normalizeSortOrder('qualquer'), 'desc');
  assert.equal(normalizeSortOrder('ASC'), 'asc');
  assert.deepEqual(sortMessagesByDate(rows).map(r => r.uid), [3, 4, 2, 1]);
});

test('botao de ordenar por data no topo da lista', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
  assert.match(html, /id="sortDateBtn"/);
  assert.match(html, /onclick="toggleSort\(\)"/);
  assert.match(html, /Data \$\{asc\?'↑ mais antigos':'↓ mais recentes'\}/);
  assert.match(html, /&sort=\$\{sortOrder\}/);
  assert.match(html, /amigo-mail-sort/);
});


const { formatImapError, isAuthError, importRetryDelayMs, accountRetryDelayMs } = require('../server');

test('erro IMAP guarda responseText e nao vaza senha', () => {
  const e = Object.assign(new Error('Command failed'),
    { responseText: 'Mail size is larger than the maximum size allowed by server configuration' });
  assert.match(formatImapError(e), /Mail size is larger/);
  const auth = Object.assign(new Error('Command failed'),
    { responseText: '[AUTHENTICATIONFAILED] Invalid credentials (Failure)', authenticationFailed: true });
  assert.equal(isAuthError(auth), true);
  assert.doesNotMatch(formatImapError(new Error('falhou abcdefghijklmnop'), ['abcdefghijklmnop']),
    /abcdefghijklmnop/);
  assert.equal(importRetryDelayMs(1), 3600000);
  assert.equal(importRetryDelayMs(3), 86400000);
  assert.equal(accountRetryDelayMs(1), 900000);
  assert.equal(accountRetryDelayMs(99), 21600000);
});

test('mensagem que falha ao importar nao trava a conta nem apaga no Gmail', async () => {
  const ext = fakeBox({ INBOX: [
    { uid: 1, messageId: '<ok1@gmail>', seen: false },
    { uid: 2, messageId: '<grande@gmail>', seen: false },
    { uid: 3, messageId: '<ok3@gmail>', seen: false },
  ], Trash: [], AllMail: [] });
  const local = fakeBox({ Trash: [], Archive: [] });
  const appendOriginal = local.append.bind(local);
  let quebrar = true;
  local.append = async (f, source, flags) => {
    if (quebrar && source.toString().includes('<grande@gmail>')) {
      throw Object.assign(new Error('Command failed'),
        { responseText: 'Mail size is larger than the maximum size allowed by server configuration' });
    }
    return appendOriginal(f, source, flags);
  };
  const account = { email: 'a@gmail.com', folder: 'Gmail a-gmail-com', map: {} };
  const t0 = Date.parse('2026-12-21T10:00:00Z');

  let r = await syncMailbox({ ext, local, account, now: t0 });
  assert.equal(r.imported, 2);
  assert.equal(r.importFailed, 1);
  assert.match(account.failedImports['2'].lastError, /Mail size is larger/);
  assert.equal(account.map['2'], undefined); // fora do map: nunca vira "apagada"
  assert.equal(ext.state.INBOX.length, 3); // continua no Gmail
  assert.equal(ext.state.Trash.length, 0);

  // Rodada seguinte dentro do backoff: nao tenta de novo nem trava.
  r = await syncMailbox({ ext, local, account, now: t0 + 5 * 60 * 1000 });
  assert.equal(r.imported, 0);
  assert.equal(r.importFailed, 0);
  assert.equal(r.deferredImport, 1);
  assert.equal(ext.state.INBOX.length, 3);

  // Depois do backoff, com o servidor local corrigido, importa.
  quebrar = false;
  r = await syncMailbox({ ext, local, account, now: t0 + 2 * 60 * 60 * 1000 });
  assert.equal(r.imported, 1);
  assert.equal(account.failedImports['2'], undefined);
  assert.equal(local.state['Gmail a-gmail-com'].length, 3);
});

test('mensagem acima do limite local e adiada sem baixar e mantida no Gmail', async () => {
  const ext = fakeBox({ INBOX: [
    { uid: 9, messageId: '<enorme@gmail>', seen: false, size: 60 * 1024 * 1024 },
    { uid: 10, messageId: '<normal@gmail>', seen: false, size: 1024 },
  ], Trash: [], AllMail: [] });
  let baixouEnorme = false;
  const fetchOriginal = ext.fetchSource.bind(ext);
  ext.fetchSource = async (f, uid) => { if (uid === 9) baixouEnorme = true; return fetchOriginal(f, uid); };
  const local = fakeBox({ Trash: [], Archive: [] });
  const account = { email: 'a@gmail.com', folder: 'Gmail a-gmail-com', map: {} };
  const r = await syncMailbox({ ext, local, account });
  assert.equal(r.imported, 1);
  assert.equal(r.importFailed, 1);
  assert.equal(baixouEnorme, false);
  assert.match(account.failedImports['9'].lastError, /acima do limite local/);
  assert.equal(ext.state.INBOX.length, 2);
});

const { passwordStrong, setupTokenHash, setupCsrfToken, validSetupCsrf, setupOriginAllowed } = require('../server');
test('definicao temporaria de senha exige senha forte e guarda so hash do token', () => {
  assert.equal(passwordStrong('curta1A!'), false);
  assert.equal(passwordStrong('somenteletrasminusculas'), false);
  assert.equal(passwordStrong('SenhaForte2026!'), true);
  assert.equal(passwordStrong(' SenhaForte2026!'), false);
  const hash = setupTokenHash('token-de-teste');
  assert.match(hash, /^[a-f0-9]{64}$/);
  assert.doesNotMatch(hash, /token-de-teste/);
});


test('definicao de senha aceita Origin null de WebView somente com CSRF valido', () => {
  const setup = { tokenHash: setupTokenHash('token-descartavel'), email: 'teste@portalamigo.com.br', expiresAt: Date.now() + 60000 };
  const csrf = setupCsrfToken(setup);
  assert.equal(validSetupCsrf(setup, csrf), true);
  assert.equal(validSetupCsrf(setup, 'csrf-invalido'), false);
  const req = origin => ({ headers: { host: 'webmail.portalamigo.com.br', origin } });
  assert.equal(setupOriginAllowed(req('https://webmail.portalamigo.com.br')), true);
  assert.equal(setupOriginAllowed(req('null')), true);
  assert.equal(setupOriginAllowed(req('')), true);
  assert.equal(setupOriginAllowed(req('https://site-malicioso.example')), false);
  assert.equal(setupOriginAllowed(req('origem-invalida')), false);
});

const { setupMode, setupPage } = require("../server");
test("link temporario em modo reset redefine senha sem falar em criar conta", () => {
  assert.equal(setupMode({ mode: "reset" }), "reset");
  assert.equal(setupMode({}), "create");
  assert.equal(setupMode({ mode: "outro" }), "create");
  const form = setupPage({ email: "a@portalamigo.com.br", csrf: "x", mode: "reset" });
  assert.match(form, /<h1>Redefinir senha<\/h1>/);
  assert.match(form, />Redefinir senha<\/button>/);
  assert.doesNotMatch(form, /Criar conta/);
  const ok = setupPage({ email: "a@portalamigo.com.br", success: true, mode: "reset" });
  assert.match(ok, /Senha redefinida com sucesso/);
  assert.match(ok, /mensagens foram mantidas/);
  // CSRF do reset nao vale para o modo create com o mesmo token
  const base = { tokenHash: setupTokenHash("token-descartavel"), email: "a@portalamigo.com.br", expiresAt: Date.now() + 60000 };
  assert.notEqual(setupCsrfToken({ ...base, mode: "reset" }), setupCsrfToken(base));
});
