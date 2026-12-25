'use strict';

const fs = require('node:fs/promises');
const net = require('node:net');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { setTimeout: sleep } = require('node:timers/promises');

// 规则配置：分类名对应输出文件名，url 为远程上游来源，file 为仓库内本地来源。
// rules.add / rules.remove 用于手动增删规则；remove 在合并后、冗余裁剪前生效。
const RULE_SETS = {
  override: {
    url: [
      'https://raw.githubusercontent.com/ConnersHua/RuleGo/master/Surge/Ruleset/Direct+.list',
    ],
    rules: { add: [], remove: [] },
  },
  reject: {
    url: [
      'https://raw.githubusercontent.com/ConnersHua/RuleGo/master/Surge/Ruleset/Extra/Reject/Advertising.list',
      'https://raw.githubusercontent.com/ConnersHua/RuleGo/master/Surge/Ruleset/Extra/Reject/Tracking.list',
    ],
    rules: { add: [], remove: [] },
  },
  us: {
    url: [
      // 'https://raw.githubusercontent.com/ConnersHua/RuleGo/master/Surge/Ruleset/Extra/PayPal.list',
      'https://raw.githubusercontent.com/ConnersHua/RuleGo/master/Surge/Ruleset/Extra/GenAI/OpenAI.list',
      'https://raw.githubusercontent.com/ConnersHua/RuleGo/master/Surge/Ruleset/Extra/GenAI/Anthropic.list',
    ],
    rules: { add: [], remove: [] },
  },
  proxy: {
    url: [
      'https://raw.githubusercontent.com/ConnersHua/RuleGo/master/Surge/Ruleset/Extra/Streaming/!CN.list',
      'https://raw.githubusercontent.com/ConnersHua/RuleGo/master/Surge/Ruleset/Proxy.list',
    ],
    rules: { add: [], remove: [] },
  },
  direct: {
    url: [
      'https://raw.githubusercontent.com/ConnersHua/RuleGo/master/Surge/Ruleset/Direct.list',
      'https://raw.githubusercontent.com/ConnersHua/RuleGo/master/Surge/Ruleset/Extra/Apple/Apple.list',
      'https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/ByteDance/ByteDance.list',
      'https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/Speedtest/Speedtest.list',
    ],
    file: ['lan.txt'],
    rules: {
      add: ['PROCESS-NAME,ms-teams.exe'],
      // 剔除与更高优先级分类冲突的上游条目（广告域名归 reject，Netflix 测速归 proxy）。
      remove: [
        'DOMAIN-SUFFIX,fast.com',
        'DOMAIN-SUFFIX,pangolin-dsp-toutiao.com',
        'DOMAIN-SUFFIX,pangolin-sdk-toutiao-b.com',
        'DOMAIN-SUFFIX,pangolin-sdk-toutiao.com',
        'DOMAIN-SUFFIX,pangolin-sdk-toutiao1.com',
      ],
    },
  },
};

const DEFAULT_OPTIONS = Object.freeze({
  concurrency: 4,
  attempts: 3,
  timeoutMs: 60_000,
  retryMs: 2_000,
});
const RETRYABLE_HTTP_STATUSES = new Set([408, 429]);
const MAX_TIMER_MS = 2 ** 31 - 1;
const DOMAIN_RULE_TYPES = new Set(['DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD']);
const OPTION_RULE_TYPES = new Set(['IP-CIDR', 'IP-CIDR6', 'GEOIP']);
const TRAILING_COMMENT_RE = /\s+(?:#|\/\/|;)/;
const RULE_LINE_RE = /^([A-Za-z][A-Za-z0-9_-]*)\s*,\s*(\S.*)$/;

const DEFAULT_OUTPUT_DIR = path.resolve(__dirname, '..');

function isCommentLine(line) {
  return /^(?:#|\/\/|;)/.test(line);
}

function stripTrailingComment(line) {
  return line.split(TRAILING_COMMENT_RE, 1)[0].trimEnd();
}

function normalizeRuleLine(raw, { ErrorType = Error } = {}) {
  const line = stripTrailingComment(raw.trim());
  if (/^[<{\[]/.test(line)) {
    throw new ErrorType('Expected plain-text rules, received HTML, XML or JSON content');
  }
  const match = RULE_LINE_RE.exec(line);
  if (!match) {
    throw new ErrorType(
      `Expected rule-set lines, received malformed plain-text content: ${JSON.stringify(line.slice(0, 80))}`
    );
  }
  const type = match[1].toUpperCase();
  const rest = match[2].trim();
  if (DOMAIN_RULE_TYPES.has(type)) {
    const value = rest.toLowerCase();
    if (/\s/.test(value)) {
      throw new ErrorType(`Whitespace inside ${type} value: ${JSON.stringify(rest.slice(0, 80))}`);
    }
    if (!value.replace(/\./g, '')) {
      throw new ErrorType(`Invalid ${type} value: ${JSON.stringify(rest.slice(0, 80))}`);
    }
    return `${type},${value}`;
  }
  if (OPTION_RULE_TYPES.has(type)) {
    const parts = rest.split(',').map(part => part.trim());
    if (!parts[0] || parts.some(part => !part)) {
      throw new ErrorType(`Invalid ${type} rule: ${JSON.stringify(line.slice(0, 80))}`);
    }
    const normalized = parts.map((part, index) => (index === 0 ? part : part.toLowerCase()));
    return `${type},${normalized.join(',')}`;
  }
  return `${type},${rest}`;
}

function normalizeList(values, label) {
  if (!Array.isArray(values)) throw new Error(`${label}: use an array`);
  return [...new Set(Array.from(values, value => {
    if (typeof value !== 'string' || /[\r\n]/.test(value) || !value.trim() || isCommentLine(value.trimStart())) {
      throw new Error(`${label}: items must be nonempty, single-line strings; use JavaScript comments`);
    }
    return value.trim();
  }))];
}

function normalizeRuleConfigList(values, label) {
  const rawItems = normalizeList(values, label);
  return [...new Set(rawItems.map(item => {
    try {
      return normalizeRuleLine(item);
    } catch (error) {
      throw new Error(`${label}: ${error.message}`, { cause: error });
    }
  }))];
}

function normalizeConfig(config) {
  if (!config || typeof config !== 'object' || Array.isArray(config)) {
    throw new Error('Invalid rule configuration: use an object');
  }
  const categories = Object.entries(config);
  if (!categories.length) throw new Error('No rule categories found');
  const names = new Set();
  return categories.map(([name, item]) => {
    if (!/^[A-Za-z0-9._+-]+$/.test(name) || name.endsWith('.') ||
        /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(name)) {
      throw new Error(`Invalid output name: ${name}`);
    }
    const key = name.toLowerCase();
    if (names.has(key)) throw new Error(`Duplicate output name: ${name}`);
    names.add(key);
    assertKnownOptions(item, ['url', 'file', 'rules'], name);
    const { url = [], file = [], rules = {} } = item;
    assertKnownOptions(rules, ['add', 'remove'], `${name}.rules`);
    const { add = [], remove = [] } = rules;
    const urls = normalizeList(url, `${name}.url`);
    for (const value of urls) {
      let parsed;
      try { parsed = new URL(value); } catch { throw new Error(`${name}: Invalid URL: ${value}`); }
      if (!['http:', 'https:'].includes(parsed.protocol)) throw new Error(`${name}: URL must use HTTP or HTTPS`);
      if (parsed.username || parsed.password) throw new Error(`${name}: URL credentials are not supported`);
    }
    const files = normalizeList(file, `${name}.file`);
    for (const value of files) {
      if (/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(value)) {
        throw new Error(`${name}: Local file source must be a filesystem path, not a URL: ${value}`);
      }
    }
    // Copy every array so repeated runs never mutate the editable configuration.
    return [name, {
      url: urls,
      file: files,
      rules: {
        add: normalizeRuleConfigList(add, `${name}.rules.add`),
        remove: normalizeRuleConfigList(remove, `${name}.rules.remove`),
      },
    }];
  });
}

function addRules(target, text) {
  for (const raw of text.split(/\r\n|\n|\r/)) {
    const line = raw.trim();
    if (line && !isCommentLine(line)) target.add(line);
  }
  return target;
}

function assertKnownOptions(options, supportedKeys, label = 'options') {
  if (!options || typeof options !== 'object' || Array.isArray(options)) {
    throw new Error(`Invalid ${label}: use an object`);
  }
  for (const key of Object.keys(options)) {
    if (!supportedKeys.includes(key)) throw new Error(`Unknown option in ${label}: ${key}`);
  }
}

function resolveOptions(options = {}) {
  assertKnownOptions(options, Object.keys(DEFAULT_OPTIONS));
  const settings = { ...DEFAULT_OPTIONS, ...options };
  for (const key of Object.keys(DEFAULT_OPTIONS)) {
    if (!Number.isSafeInteger(settings[key]) || settings[key] < 1 ||
        ((key === 'timeoutMs' || key === 'retryMs') && settings[key] > MAX_TIMER_MS)) {
      throw new Error(`Invalid option: ${key}`);
    }
  }
  return settings;
}

class DownloadError extends Error {
  constructor(message, { retryable = false, cause } = {}) {
    super(message, { cause });
    this.name = 'DownloadError';
    this.retryable = retryable;
  }
}

function parseRuleBytes(bytes, { ErrorType = DownloadError } = {}) {
  let text;
  try { text = new TextDecoder('utf-8', { fatal: true }).decode(bytes); }
  catch (cause) { throw new ErrorType('Response is not valid UTF-8', { cause }); }
  const rules = new Set();
  for (const raw of text.split(/\r\n|\n|\r/)) {
    const line = raw.trim();
    if (!line || isCommentLine(line)) continue;
    // Strip trailing comments and validate structure so deduplication and rules.remove stay consistent.
    rules.add(normalizeRuleLine(line, { ErrorType }));
  }
  return rules;
}

function ipv4ToBigInt(address) {
  const parts = address.split('.');
  let result = 0n;
  for (const part of parts) result = (result << 8n) | BigInt(Number(part));
  return result;
}

function ipv6ToBigInt(address) {
  const halves = address.split('::');
  if (halves.length > 2) return null;
  const parseSide = side => {
    if (!side) return [];
    const tokens = side.split(':');
    const groups = [];
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i];
      if (token.includes('.')) {
        if (i !== tokens.length - 1 || !net.isIPv4(token)) return null;
        const v4 = ipv4ToBigInt(token);
        groups.push(Number((v4 >> 16n) & 0xffffn), Number(v4 & 0xffffn));
      } else {
        groups.push(parseInt(token, 16));
      }
    }
    return groups;
  };
  const left = parseSide(halves[0]);
  const right = halves.length === 2 ? parseSide(halves[1]) : [];
  if (!left || !right) return null;
  const missing = 8 - left.length - right.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const groups = [...left, ...Array(missing).fill(0), ...right];
  let result = 0n;
  for (const group of groups) result = (result << 16n) | BigInt(group);
  return result;
}

function formatIpv4(value) {
  return [24n, 16n, 8n, 0n].map(shift => Number((value >> shift) & 0xffn)).join('.');
}

function formatIpv6(value) {
  const groups = [];
  for (let shift = 112n; shift >= 0n; shift -= 16n) {
    groups.push(Number((value >> shift) & 0xffffn));
  }
  // RFC 5952: compress the longest run of at least two zero groups (leftmost on ties).
  let bestStart = -1;
  let bestLen = 1;
  let runStart = -1;
  for (let i = 0; i <= groups.length; i++) {
    if (i < groups.length && groups[i] === 0) {
      if (runStart === -1) runStart = i;
    } else if (runStart !== -1) {
      const len = i - runStart;
      if (len > bestLen) {
        bestStart = runStart;
        bestLen = len;
      }
      runStart = -1;
    }
  }
  if (bestStart === -1) return groups.map(group => group.toString(16)).join(':');
  const head = groups.slice(0, bestStart).map(group => group.toString(16)).join(':');
  const tail = groups.slice(bestStart + bestLen).map(group => group.toString(16)).join(':');
  return `${head}::${tail}`;
}

function parseCidrRange(cidr, expectedVersion) {
  if (cidr.includes('%')) return null;
  const slash = cidr.indexOf('/');
  if (slash === -1 || cidr.indexOf('/', slash + 1) !== -1) return null;
  const address = cidr.slice(0, slash);
  const prefixText = cidr.slice(slash + 1);
  if (!/^\d+$/.test(prefixText)) return null;
  const bits = expectedVersion === 4 ? 32 : 128;
  const prefix = Number(prefixText);
  if (prefix > bits) return null;
  if (expectedVersion === 4 ? !net.isIPv4(address) : !net.isIPv6(address)) return null;
  const addrInt = expectedVersion === 4 ? ipv4ToBigInt(address) : ipv6ToBigInt(address);
  if (addrInt === null) return null;
  const hostBits = BigInt(bits - prefix);
  const fullMask = (1n << BigInt(bits)) - 1n;
  const netMask = fullMask ^ ((1n << hostBits) - 1n);
  const start = addrInt & netMask;
  const end = start | ((1n << hostBits) - 1n);
  return { start, end };
}

function collapseCidrRanges(ranges, version) {
  if (!ranges.length) return [];
  const bits = version === 4 ? 32 : 128;
  const format = version === 4 ? formatIpv4 : formatIpv6;
  const sorted = [...ranges].sort((a, b) => (a.start < b.start ? -1 : a.start > b.start ? 1 : a.end < b.end ? -1 : a.end > b.end ? 1 : 0));
  const merged = [sorted[0]];
  for (let i = 1; i < sorted.length; i++) {
    const current = sorted[i];
    const previous = merged[merged.length - 1];
    if (current.start <= previous.end + 1n) {
      if (current.end > previous.end) previous.end = current.end;
    } else {
      merged.push({ ...current });
    }
  }
  const result = [];
  for (const { start, end } of merged) {
    let cursor = start;
    while (cursor <= end) {
      let hostBits = 0;
      if (cursor === 0n) {
        hostBits = bits;
      } else {
        while (hostBits < bits && ((cursor >> BigInt(hostBits)) & 1n) === 0n) hostBits++;
      }
      while (hostBits > 0 && cursor + (1n << BigInt(hostBits)) - 1n > end) hostBits--;
      result.push(`${format(cursor)}/${bits - hostBits}`);
      cursor += 1n << BigInt(hostBits);
    }
  }
  return result;
}

function pruneRedundantRules(rules) {
  const rootSuffixes = new Set();
  const dotSuffixes = new Set();
  for (const rule of rules) {
    if (!rule.startsWith('DOMAIN-SUFFIX,')) continue;
    const value = rule.slice('DOMAIN-SUFFIX,'.length);
    if (value.startsWith('.')) dotSuffixes.add(value);
    else rootSuffixes.add(value);
  }

  const coveredBySuffix = (host, allowExact) => {
    if (allowExact && rootSuffixes.has(host)) return true;
    let index = host.indexOf('.');
    while (index !== -1) {
      const parent = host.slice(index + 1);
      if (rootSuffixes.has(parent) || dotSuffixes.has(`.${parent}`)) return true;
      index = host.indexOf('.', index + 1);
    }
    return false;
  };

  const pruned = new Set();
  const cidrBuckets = new Map();
  for (const rule of rules) {
    if (rule.startsWith('DOMAIN,')) {
      const host = rule.slice('DOMAIN,'.length);
      if (!coveredBySuffix(host, true)) pruned.add(rule);
      continue;
    }
    if (rule.startsWith('DOMAIN-SUFFIX,')) {
      const value = rule.slice('DOMAIN-SUFFIX,'.length);
      if (value.startsWith('.')) {
        const bare = value.slice(1);
        if (!rootSuffixes.has(bare) && !coveredBySuffix(bare, false)) pruned.add(rule);
      } else if (!coveredBySuffix(value, false)) {
        pruned.add(rule);
      }
      continue;
    }
    if (rule.startsWith('IP-CIDR,') || rule.startsWith('IP-CIDR6,')) {
      const parts = rule.split(',');
      const type = parts[0];
      const version = type === 'IP-CIDR6' ? 6 : 4;
      const range = parseCidrRange(parts[1], version);
      if (!range) {
        pruned.add(rule);
        continue;
      }
      const optionsKey = parts.slice(2).join(',');
      const bucketKey = `${type}|${optionsKey}`;
      let bucket = cidrBuckets.get(bucketKey);
      if (!bucket) {
        bucket = { type, version, optionsKey, ranges: [] };
        cidrBuckets.set(bucketKey, bucket);
      }
      bucket.ranges.push(range);
      continue;
    }
    pruned.add(rule);
  }

  for (const { type, version, optionsKey, ranges } of cidrBuckets.values()) {
    const suffix = optionsKey ? `,${optionsKey}` : '';
    for (const cidr of collapseCidrRanges(ranges, version)) {
      pruned.add(`${type},${cidr}${suffix}`);
    }
  }
  return pruned;
}

// Keep the timeout active until the body has been fully read, not just the headers.
async function fetchRules(url, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, {
      redirect: 'follow', signal: controller.signal,
      headers: { 'User-Agent': 'GitHub-Actions-Rule-Merger' },
    });
    // No Range header was sent: a partial response cannot replace a complete rule set.
    if (!response.ok || response.status === 206) {
      // A stalled cancellation must not block this worker or the next retry.
      try { response.body?.cancel().catch(() => {}); } catch {}
      controller.abort();
      throw new DownloadError(`HTTP ${response.status} ${response.statusText}`, {
        retryable: RETRYABLE_HTTP_STATUSES.has(response.status) || response.status >= 500,
      });
    }
    return parseRuleBytes(await response.arrayBuffer());
  } catch (cause) {
    // HTTP errors abort their response body too; keep their original status/retry policy.
    if (controller.signal.aborted && !(cause instanceof DownloadError)) {
      throw new DownloadError(`Request timed out after ${timeoutMs} ms`, { retryable: true, cause });
    }
    throw cause;
  } finally {
    clearTimeout(timer);
  }
}

async function download(url, options = {}) {
  const settings = resolveOptions(options);
  for (let attempt = 1; attempt <= settings.attempts; attempt++) {
    try { return await fetchRules(url, settings.timeoutMs); }
    catch (error) {
      if (attempt === settings.attempts || (error instanceof DownloadError && !error.retryable)) throw error;
      console.warn(`Retry ${attempt}/${settings.attempts - 1}: ${url} (${error.message})`);
      // Node.js otherwise turns overflowing delays into a 1 ms timer.
      await sleep(Math.min(settings.retryMs * 2 ** (attempt - 1), MAX_TIMER_MS));
    }
  }
}

async function readLocalRules(filePath) {
  const info = await fs.stat(filePath);
  if (!info.isFile()) {
    throw new Error(`Local rule source is not a regular file: ${filePath}`);
  }
  const bytes = await fs.readFile(filePath);
  return parseRuleBytes(bytes, { ErrorType: Error });
}

async function mapLimit(items, limit, action) {
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const index = next++;
      await action(items[index]);
    }
  }));
}

const timeFormatter = new Intl.DateTimeFormat('sv-SE', {
  timeZone: 'Asia/Shanghai', year: 'numeric', month: '2-digit', day: '2-digit',
  hour: '2-digit', minute: '2-digit', hourCycle: 'h23',
});

async function atomicWrite(output, content) {
  // A fixed-length basename also supports output names near the filesystem limit.
  const temporary = path.join(path.dirname(output), `.merge-rules-${randomUUID()}.tmp`);
  // Only clean up a temporary file after this call has created it exclusively.
  let handle = await fs.open(temporary, 'wx');
  try {
    await handle.writeFile(content, 'utf8');
    await handle.close();
    handle = null;
    await fs.rename(temporary, output);
  } catch (error) {
    if (handle) await handle.close().catch(() => {});
    try { await fs.rm(temporary, { force: true }); }
    catch (cleanupError) {
      console.warn(`Could not remove temporary file ${temporary}: ${cleanupError.message}`);
    }
    throw error;
  }
}

function collectRules(config, sourcesCache, resolveFileKey) {
  const descriptors = [
    ...config.url.map(url => ({ label: url, key: `url:${url}` })),
    ...config.file.map(file => ({ label: file, key: resolveFileKey(file) })),
  ];
  const sources = descriptors.map(({ label, key }) => {
    const result = sourcesCache.get(key);
    if (result.error) {
      throw new Error(`${label}: ${result.error.message}`, { cause: result.error });
    }
    return { label, result };
  });
  // Preserve the old category if only some sources have gone empty. Entirely empty
  // categories are still skipped by generateRule; explicit removals can clear a set.
  if (config.rules.add.length || sources.some(({ result }) => result.rules.size)) {
    const emptySource = sources.find(({ result }) => result.rules.size === 0);
    if (emptySource) {
      throw new Error(`Empty rule source: ${emptySource.label}`);
    }
  }
  let rules = new Set();
  // Reuse the largest exclusively owned set to minimize copying; shared sources stay intact.
  for (const { result } of sources) {
    if (result.remainingUsers === 1 && result.rules.size > rules.size) rules = result.rules;
  }
  for (const { result } of sources) {
    if (result.rules !== rules) for (const rule of result.rules) rules.add(rule);
  }
  // Configuration values are already single-line, normalized rules from normalizeConfig.
  for (const rule of config.rules.add) rules.add(rule);
  return rules;
}

async function outputMatchesRules(output, rules) {
  let info;
  try { info = await fs.lstat(output); }
  catch (error) {
    if (error.code === 'ENOENT') return false;
    throw error;
  }
  // A link can point to another output that changes later in this run. Replace the link itself.
  if (info.isSymbolicLink()) return false;
  if (!info.isFile()) throw new Error(`Output must be a regular file or symbolic link: ${output}`);
  const bytes = await fs.readFile(output);
  let text;
  // Repair invalid UTF-8 instead of treating decoding replacement characters as rules.
  try { text = new TextDecoder('utf-8', { fatal: true }).decode(bytes); }
  catch { return false; }
  const oldRules = addRules(new Set(), text);
  return oldRules.size === rules.size && oldRules.isSupersetOf(rules);
}

async function generateRule(name, config, sourcesCache, outputDir, resolveFileKey) {
  if (!config.url.length && !config.file.length && !config.rules.add.length) return 'skipped';
  const output = path.join(outputDir, `${name}.txt`);
  const rules = collectRules(config, sourcesCache, resolveFileKey);
  if (!rules.size) {
    console.warn(`SKIP: ${name} generated no rules; original file preserved`);
    return 'skipped';
  }
  // Apply removals before pruning so explicit removals work on exact rules even if covered by suffixes.
  for (const rule of config.rules.remove) rules.delete(rule);
  const finalRules = pruneRedundantRules(rules);
  if (await outputMatchesRules(output, finalRules)) {
    console.log(`UNCHANGED: ${output}`);
    return 'unchanged';
  }
  // Allocate and sort only when the output actually needs to change.
  const sorted = [...finalRules].sort();
  await atomicWrite(output, `# 更新时间：${timeFormatter.format(new Date())}\n\n${sorted.join('\n')}\n`);
  console.log(`UPDATED: ${output} (${finalRules.size} unique rules)`);
  return 'updated';
}

// Count category users so shared sources load once and are released after last use.
function createSourceCache(categories, resolveFileKey) {
  const sources = new Map();
  const track = (key, entry) => {
    const cached = sources.get(key);
    if (cached) cached.remainingUsers++;
    else sources.set(key, { ...entry, remainingUsers: 1 });
  };
  for (const [, config] of categories) {
    for (const url of config.url) track(`url:${url}`, { kind: 'url', target: url });
    for (const file of config.file) {
      const key = resolveFileKey(file);
      track(key, { kind: 'file', target: key.slice('file:'.length), label: file });
    }
  }
  return sources;
}

async function loadSources(sources, settings) {
  const remoteEntries = [];
  const localEntries = [];
  for (const entry of sources.values()) {
    if (entry.kind === 'url') remoteEntries.push(entry);
    else localEntries.push(entry);
  }
  await Promise.all([
    mapLimit(remoteEntries, settings.concurrency, async entry => {
      console.log(`Downloading: ${entry.target}`);
      try { entry.rules = await download(entry.target, settings); }
      catch (error) { entry.error = error; }
    }),
    Promise.all(localEntries.map(async entry => {
      console.log(`Reading local file: ${entry.label}`);
      try { entry.rules = await readLocalRules(entry.target); }
      catch (error) { entry.error = error; }
    })),
  ]);
}

function releaseSources(config, sources, resolveFileKey) {
  const keys = [
    ...config.url.map(url => `url:${url}`),
    ...config.file.map(resolveFileKey),
  ];
  for (const key of keys) {
    const cached = sources.get(key);
    if (--cached.remainingUsers === 0) sources.delete(key);
  }
}

async function main(runOptions = {}) {
  assertKnownOptions(runOptions, ['config', 'outputDir', 'baseDir', 'options']);
  const {
    config = RULE_SETS,
    outputDir = DEFAULT_OUTPUT_DIR,
    baseDir = DEFAULT_OUTPUT_DIR,
    options = {},
  } = runOptions;
  const settings = resolveOptions(options);
  const categories = normalizeConfig(config);
  await fs.mkdir(outputDir, { recursive: true });
  const realOutputDir = await fs.realpath(outputDir);
  const resolvedBaseDir = path.resolve(baseDir);
  const resolveFileKey = file => `file:${path.resolve(resolvedBaseDir, file)}`;

  const sources = createSourceCache(categories, resolveFileKey);
  await loadSources(sources, settings);

  const summary = { updated: 0, unchanged: 0, skipped: 0, failed: 0 };
  for (const [name, item] of categories) {
    try { summary[await generateRule(name, item, sources, realOutputDir, resolveFileKey)]++; }
    catch (error) {
      summary.failed++;
      console.error(`FAILED: ${name}: ${error.message}; original file preserved`);
    } finally {
      releaseSources(item, sources, resolveFileKey);
    }
  }
  console.log('Summary:', summary);
  return summary;
}

if (require.main === module) {
  main().then(summary => {
    if (summary.failed) process.exitCode = 1;
  }).catch(error => {
    console.error(`ERROR: ${error.message}`);
    process.exitCode = 1;
  });
}

module.exports = {
  RULE_SETS,
  normalizeConfig,
  normalizeRuleLine,
  parseRuleBytes,
  pruneRedundantRules,
  addRules,
  download,
  main,
};
