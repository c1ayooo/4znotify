# 4znotify

IM 通知与报告发布模块。渠道适配（钉钉 / 飞书 / 企业微信 / Telegram / 邮件 / 通用 Webhook）、投递引擎（实时 / 汇总、退避、限流）、凭据掩码契约、出网守卫，以及飞书知识库（wiki/docx）文档发布与自动报告编排。

被 [4zrcin](../4zrcin) 经 `go.mod replace => ../4znotify` 组合使用；设计底线见 [AGENTS.md](AGENTS.md)，机制文档见 [docs/notify.md](docs/notify.md)。

## 包结构

| 包 | 内容 |
| --- | --- |
| `notify` | 渠道实现、投递引擎、notify.json 存储、掩码/过滤/渲染/签名、出网守卫 |
| `feishudoc` | 飞书知识库：空间解析、项目节点 ensure、docx 写入（markdown→block）、协作者授权、保存时活体校验 |
| `autoreport` | 自动报告编排：报告落盘后选通道 → 投递（知识库+卡片 或 正文拆条）→ 失败退避 → 兜底事件 |

> 代码源自 4zrcin 仓 `internal/notify`、`internal/feishudoc` 与 `cmd/zrcin/feishu_report.go` 的通用部分（2026-12 抽出）。
