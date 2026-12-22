// 基于本仓已验证的 .github/workflows/ci.yml 提炼的通用 CI 模板生成器。
// 默认遵循最小权限（contents: read）、全历史拉取（fetch-depth: 0）、固定 Action SHA 与负向冒烟（it.skip 必返退出码 2）。

export function buildCiWorkflowYaml() {
  return `name: CI

on:
  push:
    branches:
      - main
  pull_request:
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: ci-\${{ github.workflow }}-\${{ github.ref }}
  cancel-in-progress: true

jobs:
  test:
    name: Node \${{ matrix.node }} on \${{ matrix.os }}
    runs-on: \${{ matrix.os }}
    timeout-minutes: 15
    strategy:
      fail-fast: false
      matrix:
        os:
          - ubuntu-latest
          - windows-latest
        node:
          - "22"
          - "24"
    steps:
      - name: Checkout
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
      - name: Set up Node.js \${{ matrix.node }}
        uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0
        with:
          node-version: \${{ matrix.node }}
      - name: Run tests
        run: npm test
      - name: Run dsh-hardgate self-check
        run: npm run verify
      - name: CLI negative smoke check (it.skip must BLOCK)
        shell: bash
        run: |
          node --input-type=module <<'NODE'
          import { spawnSync } from 'node:child_process';
          import fs from 'node:fs';
          import os from 'node:os';
          import path from 'node:path';

          const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-hardgate-ci-'));
          try {
            const git = (args) => {
              const result = spawnSync('git', ['-C', tmp, ...args], { encoding: 'utf8' });
              if (result.status !== 0) {
                console.error(\`git \${args.join(' ')} failed (exit \${result.status})\`);
                throw new Error('git setup failed');
              }
            };

            git(['init', '-q']);
            git(['config', 'user.name', 'CI']);
            git(['config', 'user.email', 'ci@example.invalid']);

            fs.mkdirSync(path.join(tmp, 'test'), { recursive: true });
            const smokeTest = path.join(tmp, 'test', 'smoke.test.mjs');
            fs.writeFileSync(
              smokeTest,
              [
                "import assert from 'node:assert/strict';",
                "import { it, test } from 'node:test';",
                "test('normal assertion', () => {",
                '  assert.equal(1 + 1, 2);',
                '});',
                '',
              ].join('\\n'),
            );

            git(['add', 'test/smoke.test.mjs']);
            git(['commit', '-q', '-m', 'test: add normal smoke test']);
            fs.appendFileSync(smokeTest, "it.skip('fake', () => {});\\n");

            const verify = spawnSync(
              process.execPath,
              [path.resolve('bin/dsh-hardgate.mjs'), 'verify', '--root', tmp],
              { encoding: 'utf8' },
            );
            console.log(\`negative smoke exit code: \${verify.status} (expected 2 = BLOCK)\`);
            if (verify.status !== 2) {
              console.error(\`::error::Expected hardgate verify to BLOCK (exit 2) after adding it.skip, got exit \${verify.status}\`);
              process.exitCode = 1;
            }
          } catch (error) {
            console.error(\`negative smoke check error: \${error.message}\`);
            process.exitCode = 1;
          } finally {
            fs.rmSync(tmp, { recursive: true, force: true });
          }
          NODE
`;
}
