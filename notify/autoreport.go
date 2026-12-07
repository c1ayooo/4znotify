package notify

import (
	"context"
	"strings"
)

// AutoReporter 是渠道的**可选**能力：把一份完整的报告投递到该渠道收件端。
// 实现者决定投递形态——群机器人把正文按各自长度上限拆条直投（钉钉/企微），
// 知识库类渠道写文档后推链接卡片（飞书应用模式走 feishudoc，不经本接口）。
// 没有实现本接口的渠道不支持自动报告：配置里开了 auto_report 会被保存路径
// 拒绝，而不是静默不生效。
type AutoReporter interface {
	// PublishReport 投递一份报告。markdown 是报告全文；超限必须拆条送达，
	// 截断等于把没送达的部分变成「报告看起来完整但内容缺失」。
	PublishReport(ctx context.Context, cfg map[string]any, project, title, markdown string) error
	// CheckAutoReport 在保存配置时做活体校验。没有可联网探测的目标
	// （群机器人只认 webhook 地址，Validate 已覆盖）返回 nil。
	CheckAutoReport(ctx context.Context, cfg map[string]any) error
}

// AutoReportEnabled 报告通道配置是否开启自动报告。键口径的唯一出处：
// 渠道 Validate、宿主触发点与保存路径的活体校验都以它为准。
func AutoReportEnabled(cfg map[string]any) bool { return cfgBool(cfg, "auto_report") }

// splitMarkdown 把长 markdown 按行拆成不超过 budget 字节的段。按行切天然
// UTF-8 安全；单行超过 budget 时该行独占一段（交给上层按平台行为处理——
// 拒收比截断诚实）。
func splitMarkdown(text string, budget int) []string {
	if budget <= 0 {
		return []string{text}
	}
	var chunks []string
	var cur strings.Builder
	curLen := 0
	flush := func() {
		if cur.Len() > 0 {
			chunks = append(chunks, strings.TrimRight(cur.String(), "\n"))
			cur.Reset()
			curLen = 0
		}
	}
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		n := len(line) + 1 // 换行
		if curLen > 0 && curLen+n > budget {
			flush()
		}
		cur.WriteString(line)
		cur.WriteByte('\n')
		curLen += n
	}
	flush()
	if len(chunks) == 0 {
		chunks = []string{""}
	}
	return chunks
}

// publishReportChunks 是钉钉/企微共用的拆条投递：每段前缀标题与段号，
// 标题行与段号后缀都计入该渠道的长度预算（后缀最多 16 字节，先预留）。
func publishReportChunks(ctx context.Context, project, title, markdown string,
	budget int, send func(ctx context.Context, text string) error) error {
	head := title
	if project != "" {
		head = project + " · " + title
	}
	reserved := len([]byte(head)) + len("\n\n") + 16 // 「（续 N/M）」的最坏长度
	chunks := splitMarkdown(markdown, budget-reserved)
	if len(chunks) == 0 {
		chunks = []string{""}
	}
	for i, chunk := range chunks {
		text := head + "\n\n" + chunk
		if len(chunks) > 1 {
			text = head + "（续 " + itoa2(i+1) + "/" + itoa2(len(chunks)) + "）\n\n" + chunk
		}
		if err := send(ctx, text); err != nil {
			return err
		}
	}
	return nil
}

func itoa2(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
