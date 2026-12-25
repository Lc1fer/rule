'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const {
  RULE_SETS,
  normalizeConfig,
  normalizeRuleLine,
  parseRuleBytes,
  pruneRedundantRules,
  addRules,
  main,
} = require('../scripts/merge-rules.js');

const REPO_ROOT = path.resolve(__dirname, '..');

async function withTempDir(fn) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'merge-rules-test-'));
  try {
    return await fn(dir);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
}

async function withHttpServer(handler, fn) {
  const server = http.createServer(handler);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  try {
    return await fn(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
}

test('normalizeConfig accepts repo RULE_SETS and rejects invalid inputs', () => {
  const categories = normalizeConfig(RULE_SETS);
  assert.ok(categories.length >= 5);

  assert.throws(() => normalizeConfig([]), /use an object/);
  assert.throws(() => normalizeConfig({}), /No rule categories/);
  assert.throws(() => normalizeConfig({ 'bad/name': {} }), /Invalid output name/);
  assert.throws(() => normalizeConfig({ Foo: {}, foo: {} }), /Duplicate output name/);
  assert.throws(() => normalizeConfig({ a: { unknown: [] } }), /Unknown option/);
  assert.throws(() => normalizeConfig({ a: { url: ['ftp://example.com/a.list'] } }), /HTTP or HTTPS/);
  assert.throws(() => normalizeConfig({ a: { url: ['https://user:pass@example.com/a.list'] } }), /credentials/);
  assert.throws(() => normalizeConfig({ a: { file: ['https://example.com/lan.txt'] } }), /filesystem path/);
  assert.throws(() => normalizeConfig({ a: { rules: { add: ['MalformedRuleWithoutComma'] } } }), /malformed/);
  assert.throws(() => normalizeConfig({ a: { rules: { remove: ['DOMAIN-SUFFIX,.'] } } }), /Invalid DOMAIN-SUFFIX/);
});

test('normalizeRuleLine and parseRuleBytes strip trailing comments, normalize casing, and reject invalid payloads', () => {
  assert.equal(
    normalizeRuleLine('domain , Example.COM // trailing comment'),
    'DOMAIN,example.com'
  );
  assert.equal(
    normalizeRuleLine('DOMAIN-SUFFIX,Apple.COM # inline note'),
    'DOMAIN-SUFFIX,apple.com'
  );
  assert.equal(
    normalizeRuleLine('DOMAIN-KEYWORD,OpenAI ; inline note'),
    'DOMAIN-KEYWORD,openai'
  );
  assert.equal(
    normalizeRuleLine('IP-CIDR, 10.0.0.0/8 , NO-RESOLVE'),
    'IP-CIDR,10.0.0.0/8,no-resolve'
  );
  assert.equal(
    normalizeRuleLine('PROCESS-NAME,ms-teams.exe'),
    'PROCESS-NAME,ms-teams.exe'
  );
  assert.equal(
    normalizeRuleLine('USER-AGENT,SpeedTest*'),
    'USER-AGENT,SpeedTest*'
  );

  // Reject HTML/XML/JSON and single-word HTTP 200 error bodies.
  assert.throws(() => normalizeRuleLine('<html><body>Error</body></html>'), /HTML, XML or JSON/);
  assert.throws(() => normalizeRuleLine('{"error":"rate limit"}'), /HTML, XML or JSON/);
  assert.throws(() => normalizeRuleLine('Forbidden'), /malformed/);
  assert.throws(() => normalizeRuleLine('Unauthorized'), /malformed/);
  assert.throws(() => normalizeRuleLine('OK'), /malformed/);
  assert.throws(() => normalizeRuleLine('DOMAIN,has space.com'), /Whitespace/);
  assert.throws(() => normalizeRuleLine('DOMAIN-SUFFIX,..'), /Invalid DOMAIN-SUFFIX/);

  // UTF-8 BOM, CRLF, comments, and deduplication across commented/uncommented duplicates.
  const payload = Buffer.from(
    '\uFEFF# comment\r\n// comment\r\n; comment\r\n' +
    'DOMAIN,facetime.apple.com // FaceTime Links\r\n' +
    'DOMAIN,FaceTime.Apple.COM\r\n' +
    'DOMAIN-SUFFIX,example.com\r\n',
    'utf8'
  );
  const parsed = parseRuleBytes(payload);
  assert.deepEqual([...parsed].sort(), [
    'DOMAIN,facetime.apple.com',
    'DOMAIN-SUFFIX,example.com',
  ]);

  // Invalid UTF-8 bytes must fail.
  assert.throws(() => parseRuleBytes(Buffer.from([0xff, 0xfe])), /not valid UTF-8/);
});

test('pruneRedundantRules drops covered domains/suffixes and collapses adjacent CIDRs per option bucket', () => {
  const pruned = pruneRedundantRules(new Set([
    'DOMAIN,example.com',
    'DOMAIN,sub.example.com',
    'DOMAIN-SUFFIX,example.com',
    'DOMAIN-SUFFIX,a.example.com',
    'DOMAIN-SUFFIX,.example.com',
    // Leading-dot suffix only covers subdomains, not the root domain itself.
    'DOMAIN,dotonly.test',
    'DOMAIN,child.dotonly.test',
    'DOMAIN-SUFFIX,.dotonly.test',
    'DOMAIN-SUFFIX,deep.dotonly.test',
    'DOMAIN-SUFFIX,.deep.dotonly.test',
    // Collapsible IPv4 & IPv6 ranges (no-resolve) plus separate non-no-resolve bucket.
    'IP-CIDR,91.108.8.0/22,no-resolve',
    'IP-CIDR,91.108.12.0/22,no-resolve',
    'IP-CIDR,10.0.0.0/8,no-resolve',
    'IP-CIDR,10.1.0.0/16,no-resolve',
    'IP-CIDR,10.0.0.0/8',
    'IP-CIDR6,2001:b28:f23c::/48,no-resolve',
    'IP-CIDR6,2001:b28:f23d::/48,no-resolve',
    'IP-CIDR6,::1/128,no-resolve',
    'PROCESS-NAME,ms-teams.exe',
  ]));

  assert.deepEqual([...pruned].sort(), [
    'DOMAIN,dotonly.test',
    'DOMAIN-SUFFIX,.dotonly.test',
    'DOMAIN-SUFFIX,example.com',
    'IP-CIDR,10.0.0.0/8',
    'IP-CIDR,10.0.0.0/8,no-resolve',
    'IP-CIDR,91.108.8.0/21,no-resolve',
    'IP-CIDR6,2001:b28:f23c::/47,no-resolve',
    'IP-CIDR6,::1/128,no-resolve',
    'PROCESS-NAME,ms-teams.exe',
  ]);
});

test('main merges remote URL + local file, honors rules.remove on commented upstream lines, and is idempotent', async () => {
  await withTempDir(async dir => {
    const baseDir = path.join(dir, 'src');
    const outDir = path.join(dir, 'out');
    await fs.mkdir(baseDir, { recursive: true });
    await fs.writeFile(
      path.join(baseDir, 'lan.txt'),
      'IP-CIDR,192.168.0.0/16,no-resolve\nDOMAIN-SUFFIX,local\n',
      'utf8'
    );

    let flakyHits = 0;
    await withHttpServer((req, res) => {
      if (req.url === '/ok.list') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end(
          'DOMAIN,facetime.apple.com // FaceTime Links\n' +
          'DOMAIN,sub.example.com\n' +
          'DOMAIN-SUFFIX,example.com\n'
        );
      } else if (req.url === '/flaky.list') {
        flakyHits++;
        if (flakyHits === 1) {
          res.writeHead(503);
          res.end('Service Unavailable');
        } else {
          res.writeHead(200, { 'Content-Type': 'text/plain' });
          res.end('DOMAIN-KEYWORD,openai\n');
        }
      } else {
        res.writeHead(404);
        res.end('Not Found');
      }
    }, async origin => {
      const config = {
        direct: {
          url: [`${origin}/ok.list`, `${origin}/flaky.list`],
          file: ['lan.txt'],
          rules: {
            add: ['PROCESS-NAME,ms-teams.exe'],
            remove: ['DOMAIN,facetime.apple.com'],
          },
        },
      };

      const run1 = await main({
        config,
        baseDir,
        outputDir: outDir,
        options: { retryMs: 10, attempts: 2 },
      });
      assert.deepEqual(run1, { updated: 1, unchanged: 0, skipped: 0, failed: 0 });
      assert.equal(flakyHits, 2);

      const content = await fs.readFile(path.join(outDir, 'direct.txt'), 'utf8');
      const rules = [...addRules(new Set(), content)].sort();
      assert.deepEqual(rules, [
        'DOMAIN-KEYWORD,openai',
        'DOMAIN-SUFFIX,example.com',
        'DOMAIN-SUFFIX,local',
        'IP-CIDR,192.168.0.0/16,no-resolve',
        'PROCESS-NAME,ms-teams.exe',
      ]);

      // Second run should detect unchanged output without rewriting.
      const run2 = await main({
        config,
        baseDir,
        outputDir: outDir,
        options: { retryMs: 10, attempts: 2 },
      });
      assert.deepEqual(run2, { updated: 0, unchanged: 1, skipped: 0, failed: 0 });
    });
  });
});

test('main preserves existing outputs on empty/missing/malformed sources and replaces symlinks safely', async () => {
  await withTempDir(async dir => {
    const baseDir = path.join(dir, 'src');
    const outDir = path.join(dir, 'out');
    await fs.mkdir(baseDir, { recursive: true });
    await fs.mkdir(outDir, { recursive: true });
    await fs.writeFile(path.join(baseDir, 'empty.txt'), '# only comments\n', 'utf8');
    await fs.writeFile(path.join(baseDir, 'good.txt'), 'DOMAIN,good.example\n', 'utf8');
    await fs.writeFile(path.join(outDir, 'partial.txt'), 'DOMAIN,old.example\n', 'utf8');
    await fs.writeFile(path.join(outDir, 'missing.txt'), 'DOMAIN,keep.example\n', 'utf8');

    const linkTarget = path.join(dir, 'outside-target.txt');
    await fs.writeFile(linkTarget, 'DOMAIN,do-not-overwrite.example\n', 'utf8');
    await fs.symlink(linkTarget, path.join(outDir, 'symlinked.txt'));

    const summary = await main({
      config: {
        partial: { file: ['good.txt', 'empty.txt'] },
        missing: { file: ['does-not-exist.txt'] },
        symlinked: { file: ['good.txt'] },
      },
      baseDir,
      outputDir: outDir,
    });
    assert.deepEqual(summary, { updated: 1, unchanged: 0, skipped: 0, failed: 2 });

    // Failed categories keep their previous files untouched.
    assert.equal(await fs.readFile(path.join(outDir, 'partial.txt'), 'utf8'), 'DOMAIN,old.example\n');
    assert.equal(await fs.readFile(path.join(outDir, 'missing.txt'), 'utf8'), 'DOMAIN,keep.example\n');

    // Symlink output is replaced with a regular file without modifying the original link target.
    const stat = await fs.lstat(path.join(outDir, 'symlinked.txt'));
    assert.ok(stat.isFile() && !stat.isSymbolicLink());
    assert.equal(await fs.readFile(linkTarget, 'utf8'), 'DOMAIN,do-not-overwrite.example\n');
  });
});

test('convert_txt_to_json.py RULE_NAMES covers all merge-rules.js categories plus local files', async () => {
  const pySource = await fs.readFile(
    path.join(REPO_ROOT, 'scripts', 'convert_txt_to_json.py'),
    'utf8'
  );
  const match = pySource.match(/^RULE_NAMES\s*=\s*\(([^)]+)\)/m);
  assert.ok(match, 'Could not locate RULE_NAMES in scripts/convert_txt_to_json.py');
  const ruleNames = new Set(
    [...match[1].matchAll(/["']([^"']+)["']/g)].map(item => item[1])
  );
  for (const name of Object.keys(RULE_SETS)) {
    assert.ok(ruleNames.has(name), `RULE_NAMES is missing category "${name}"`);
  }
  assert.ok(ruleNames.has('lan'), 'RULE_NAMES is missing local category "lan"');
});
