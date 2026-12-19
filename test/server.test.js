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
