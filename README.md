# 4znotify

IM 通知与报告发布模块。渠道适配（钉钉 / 飞书 / 企业微信 / Telegram / 邮件 / 通用 Webhook）、投递引擎（实时 / 汇总、退避、限流）、凭据掩码契约、出网守卫，以及飞书知识库（wiki/docx）文档发布与自动报告编排。

被 [4zrcin](../4zrcin) 经 `go.mod replace => ../4znotify` 组合使用；设计底线见 [AGENTS.md](AGENTS.md)，机制文档见外壳仓的 [docs/notify.md](../4zrcin/docs/notify.md)。

## 包结构

| 包 | 内容 |
| --- | --- |
| `notify` | 渠道实现、投递引擎、notify.json 存储、掩码/过滤/渲染/签名、出网守卫；自动报告的渠道侧也在本包（`notify/autoreport.go`：`AutoReporter` 能力接口与拆条投递），报告落盘后的编排（选通道、退避、兜底事件）在外壳的 `cmd/zrcin/feishu_report.go` |
| `feishudoc` | 飞书知识库：空间解析、项目节点 ensure、docx 写入（markdown→block）、协作者授权、保存时活体校验 |

> 代码源自 4zrcin 仓 `internal/notify`、`internal/feishudoc` 与 `cmd/zrcin/feishu_report.go` 的通用部分（2026-12 抽出）。

## 模型异常暂停事件

`model_fault_pause`（模型异常暂停）由宿主（外壳 4zrcin）在模型服务异常、项目被自动暂停时触发，本仓只定义事件与投递，不负责触发。载荷约定：标题带项目名与「模型异常暂停」字样；摘要只带项目入口与恢复建议，**不带模型服务返回的原始错误文本**——错误原文里可能混有端点与密钥等敏感信息，对操作员的恢复操作也没有帮助，进了群消息只剩风险。这类事件属于「即时事件」：即使在 digest 汇总模式的通道上也绕过汇总窗口、单条即发，同一通道上其余事件的攒批节奏不受影响；未勾选该事件的通道则完全感知不到它。
