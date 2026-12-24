## [0.2.3] - 2026-12-23

- 配置基线只收紧不放宽，运行期校验配置完整性，阻止静默降级。
- 密钥扫描遇到符号链接、超大/二进制或不可读等跳过项时 fail-closed（返回 BLOCK），降低敏感信息泄漏和误放行风险；审计哈希链异常等提醒项仍按 WARN 处理。
- 发包链路增加文件白名单、真实 tarball 解包与 LICENSE/内容校验，并接入 `prepublishOnly`。
- CI 覆盖 Ubuntu/Windows × Node 22/24 四腿矩阵，新增测试防篡改检查与唯一必需聚合检查 `ci`，四腿均执行 `npm run pack-check`。
