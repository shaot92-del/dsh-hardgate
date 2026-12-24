## [0.2.3] - 2026-12-23

- 配置基线只收紧不放宽，运行期校验配置完整性，阻止静默降级。
- 兼容 v0.2.0 `init` 生成的旧配置：仅对可识别的旧形状自动补齐 `package.json` 保护/审批基线并标记 `configVersion: 2`，保留用户自定义收紧字段；新版配置显式删除基线或非旧形状缺项仍拒绝并回落安全默认。
- 明确 `schemas/gates.schema.json` 仅作编辑器辅助/结构约束，非 loader 运行时完全等价校验，最终以运行时校验为准。
- 密钥扫描遇到符号链接、超大/二进制或不可读等跳过项时 fail-closed（返回 BLOCK），降低敏感信息泄漏和误放行风险；审计哈希链异常等提醒项仍按 WARN 处理。
- 发包链路增加文件白名单、真实 tarball 解包与 LICENSE/内容校验，并接入 `prepublishOnly`。
- `check-pack` 的 `gitTagChecked` 仅在成功读取 HEAD 实际 git tag 时为 `true`；git 失败/超时或非仓库为 `false` 且 `headTags` 为 `null`，版本未确认仍按 WARN 提示。
- CI 覆盖 Ubuntu/Windows × Node 22/24 四腿矩阵，新增测试防篡改检查与唯一必需聚合检查 `ci`，四腿均执行 `npm run pack-check`。
