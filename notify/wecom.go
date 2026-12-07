package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

// weComMarkdownLimit 是企微群机器人 markdown content 的硬上限（字节，非字符）。
// 这是全部六个渠道里最紧的限制，也是 TruncateBytes 存在的主要原因。
const weComMarkdownLimit = 4096

// weComChannel 实现企业微信群机器人。
//
// 平台特性：
//   - 唯一通过 URL 上的 key 鉴权，不支持加签——所以 webhook 地址本身就是全部凭据。
//   - markdown content 上限 4096 **字节**，超长整条被拒（不是截断）。中文 3 字节/字，
//     意味着正文只有一千多字可写，必须客户端截断。
//   - 限流 20 条/分钟，同样靠客户端限流兜住。
type weComChannel struct{}

func (weComChannel) Kind() string { return KindWeCom }

func (weComChannel) DefaultRatePerMin() int { return 20 }

// 企业微信只有 Webhook 一处凭据（URL 上的 key），且它不支持加签——
// 整个地址就是全部凭据，没有别的字段需要掩码。
func (weComChannel) SecretKeys() []string { return []string{"webhook"} }

// 企微只有 Webhook 一处字段，它既是目的地也是凭据，因此没有「改地址后残留的凭据」可言。
func (weComChannel) DestinationKeys() []string { return []string{"webhook"} }

func (weComChannel) Validate(cfg map[string]any) error {
	hook := cfgString(cfg, "webhook")
	if hook == "" {
		return errors.New("缺少 Webhook 地址")
	}
	if err := validateHTTPURL(hook); err != nil {
		return fmt.Errorf("Webhook 地址无效: %w", err)
	}
	return nil
}

func (c weComChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	// 汇总批可能很长（50 条 × 每条一行 + 前缀），4096 字节很容易超。
	// 截断在这里做而不是靠平台报错：被拒意味着这一批全丢，而截断至少送达前若干条。
	content, kept := markdownBody(m, weComMarkdownLimit)
	if err := weComPost(ctx, cfgString(cfg, "webhook"), map[string]any{
		"msgtype":  "markdown",
		"markdown": map[string]any{"content": content},
	}); err != nil {
		return 0, err
	}
	return kept, nil
}

// PublishReport 实现 AutoReporter：报告全文按行拆成 ≤4096 字节的段直投群。
// 企微的上限是六个渠道里最紧的，长报告会拆成多条——每条都带段号，收件人
// 能看出还没收完。
func (weComChannel) PublishReport(ctx context.Context, cfg map[string]any, project, title, markdown string) error {
	if err := (weComChannel{}).Validate(cfg); err != nil {
		return Permanent(err)
	}
	return publishReportChunks(ctx, project, title, markdown, weComMarkdownLimit, func(ctx context.Context, text string) error {
		return weComPost(ctx, cfgString(cfg, "webhook"), map[string]any{
			"msgtype":  "markdown",
			"markdown": map[string]any{"content": text},
		})
	})
}

// CheckAutoReport 实现 AutoReporter：同钉钉，webhook 地址已由 Validate 覆盖。
func (weComChannel) CheckAutoReport(context.Context, map[string]any) error { return nil }

// weComPost 发一次请求并翻译企微的 200-body 业务错误：45009 限流可退避重试，
// 93000 key 无效是永久失败。
func weComPost(ctx context.Context, webhook string, payload any) error {
	raw, err := DoJSON(ctx, "POST", webhook, nil, payload)
	if err != nil {
		return err
	}
	var res struct {
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return fmt.Errorf("解析企业微信响应失败: %w (%s)", err, snippet(raw))
	}
	if res.ErrCode != 0 {
		if res.ErrCode == 45009 {
			return fmt.Errorf("企业微信限流 %d: %s", res.ErrCode, res.ErrMsg)
		}
		return Permanent(fmt.Errorf("企业微信返回错误 %d: %s", res.ErrCode, res.ErrMsg))
	}
	return nil
}
