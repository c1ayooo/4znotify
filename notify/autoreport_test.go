package notify

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// TestSplitMarkdownRespectsByteBudgetAndKeepsLinesWhole 锁住拆条的两个不变量：
// 每段不超过预算（标题行之后），且永远在行边界切（UTF-8 不会碎）。
func TestSplitMarkdownRespectsByteBudgetAndKeepsLinesWhole(t *testing.T) {
	// 中文 3 字节/字：一行约 30 字节，预算 100 字节应切成多段。
	var lines []string
	for i := 0; i < 20; i++ {
		lines = append(lines, "漏洞描述第"+itoa2(i+1)+"行，反射型跨站脚本存在会话劫持风险需要尽快修复复查")
	}
	text := strings.Join(lines, "\n")
	chunks := splitMarkdown(text, 100)
	if len(chunks) < 2 {
		t.Fatalf("应切成多段，得到 %d 段", len(chunks))
	}
	for i, c := range chunks {
		if len(c) > 100 {
			t.Fatalf("第 %d 段 %d 字节超出预算 100", i+1, len(c))
		}
		if !strings.Contains(text, c) && c != "" {
			// 行边界切分意味着每段原样出现在原文里（跨行拼接也成立）。
			if !isSubstring(text, c) {
				t.Fatalf("第 %d 段不是原文的连续片段，行被切碎: %q", i+1, c)
			}
		}
	}
	joined := strings.Join(chunks, "\n")
	if stripNL(joined) != stripNL(text) {
		t.Fatal("拼回的文本与原文不一致，内容丢失")
	}
}

func isSubstring(s, sub string) bool { return strings.Contains(stripNL(s), stripNL(sub)) }
func stripNL(s string) string        { return strings.ReplaceAll(strings.ReplaceAll(s, "\n", ""), "\r", "") }

// TestDingTalkPublishReportSplitsLongReport 用假接收端验证：长报告拆成多条
// markdown 消息，每条正文在预算内且带段号；业务错误（errcode 非 0）标永久失败。
func TestDingTalkPublishReportSplitsLongReport(t *testing.T) {
	var texts []string
	srv := capturePost(t, `{"errcode":0,"errmsg":"ok"}`, func(t *testing.T, body map[string]any, _ *http.Request) {
		if body["msgtype"] != "markdown" {
			t.Fatalf("报告拆条应发 markdown，得到 %v", body["msgtype"])
		}
		md, _ := body["markdown"].(map[string]any)
		texts = append(texts, md["text"].(string))
	})
	var b strings.Builder
	for i := 0; i < 2000; i++ {
		b.WriteString("步骤若干：复现请求与响应证据，内容足够长以触发拆条行为验证。\n")
	}
	cfg := map[string]any{"webhook": srv.URL, "secret": "SECtest123"}
	if err := (dingTalkChannel{}).PublishReport(context.Background(), cfg, "项目甲", "漏洞报告 · 越权", b.String()); err != nil {
		t.Fatalf("投递失败: %v", err)
	}
	if len(texts) < 2 {
		t.Fatalf("长报告应拆成多条，实际 %d 条", len(texts))
	}
	for i, txt := range texts {
		if len(txt) > 21000 {
			t.Errorf("第 %d 条正文 %d 字节超出预算", i+1, len(txt))
		}
	}
	if !strings.Contains(texts[1], "2/") {
		t.Errorf("续段应带段号，得到 %q", texts[1][:60])
	}

	// errcode 非 0：配置错误，永久失败。
	bad := capturePost(t, `{"errcode":310000,"errmsg":"keywords"}`, nil)
	if err := (dingTalkChannel{}).PublishReport(context.Background(),
		map[string]any{"webhook": bad.URL}, "p", "t", "正文"); err == nil || !IsPermanent(err) {
		t.Fatalf("errcode 非 0 应报永久失败，得到 %v", err)
	}
}

// TestWeComPublishReportSplitsWithinHardLimit 企微的 4096 字节硬上限拆条：
// 每条 content 都在限内，否则整条被平台拒收。
func TestWeComPublishReportSplitsWithinHardLimit(t *testing.T) {
	var contents []string
	srv := capturePost(t, `{"errcode":0,"errmsg":"ok"}`, func(t *testing.T, body map[string]any, _ *http.Request) {
		md, _ := body["markdown"].(map[string]any)
		contents = append(contents, md["content"].(string))
	})
	var b strings.Builder
	for i := 0; i < 400; i++ {
		b.WriteString("复现细节段落，包含中文与标点以贴近真实字节密度，验证拆条正确性。\n")
	}
	if err := (weComChannel{}).PublishReport(context.Background(),
		map[string]any{"webhook": srv.URL}, "p", "报告标题", b.String()); err != nil {
		t.Fatalf("投递失败: %v", err)
	}
	if len(contents) < 2 {
		t.Fatalf("长报告应拆成多条，实际 %d 条", len(contents))
	}
	for i, c := range contents {
		if len(c) > weComMarkdownLimit {
			t.Errorf("第 %d 条 content %d 字节超出硬上限 %d", i+1, len(c), weComMarkdownLimit)
		}
	}
}

// TestAutoReportRejectedOnUnsupportedChannel 锁住「能力必须声明」：Telegram
// 没实现 AutoReporter，开了 auto_report 的配置要被 Validate 语义拒绝——
// 保存路径用接口断言拦，这里保证它确实没实现（防止误加能力后校验放行）。
func TestAutoReportRejectedOnUnsupportedChannel(t *testing.T) {
	if _, ok := any(telegramChannel{}).(AutoReporter); ok {
		t.Fatal("telegram 未声明自动报告能力，不应实现 AutoReporter")
	}
	if _, ok := any(dingTalkChannel{}).(AutoReporter); !ok {
		t.Fatal("dingTalk 应实现 AutoReporter")
	}
	if _, ok := any(weComChannel{}).(AutoReporter); !ok {
		t.Fatal("weCom 应实现 AutoReporter")
	}
}
