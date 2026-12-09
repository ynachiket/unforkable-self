'use strict';
// Licence check: the repo ships the Apache License 2.0 and package.json declares it.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..');

test('LICENSE file exists and contains the full Apache License 2.0 text', () => {
  const licensePath = path.join(root, 'LICENSE');
  assert.ok(fs.existsSync(licensePath), 'LICENSE file is missing');
  const text = fs.readFileSync(licensePath, 'utf8');
  assert.match(text, /Copyright 2026 Nachiket Torwekar/);
  assert.match(text, /Apache License\s+Version 2\.0, January 2004/);
  assert.match(text, /TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION/);
  assert.match(text, /END OF TERMS AND CONDITIONS/);
  assert.match(text, /APPENDIX: How to apply the Apache License to your work/);
});

test('package.json declares Apache-2.0', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  assert.equal(pkg.license, 'Apache-2.0');
});

test('README License section says Apache 2.0, not MIT', () => {
  const readme = fs.readFileSync(path.join(root, 'README.md'), 'utf8');
  const section = readme.split(/^## License\s*$/m)[1];
  assert.ok(section, 'README has no "## License" section');
  assert.match(section, /Apache License 2\.0/);
  assert.doesNotMatch(section, /\bMIT\b/);
});
