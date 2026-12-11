package notify

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// engineFixture 起一个假接收端与临时配置，返回可直接 step 的引擎。
func engineFixture(t *testing.T, events []string, minSeverity string) (*Engine, *syncBuffer) {
	t.Helper()
	buf := &syncBuffer{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		buf.Append(raw)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(srv.Close)
	st, err := OpenStore(filepath.Join(t.TempDir(), "notify.json"))
	if err != nil {
		t.Fatal(err)
	}
	st.Save(File{
		Enabled:       true,
		DigestMinutes: DefaultDigestMinutes,
		Channels: []ChannelConfig{{
			ID: "c1", Name: "测试通道", Kind: KindWebhook, Enabled: true,
			Config: map[string]any{"url": srv.URL},
			Events: events, MinSeverity: minSeverity, Mode: ModeRealtime,
		}},
	})
	e := NewEngine(st, func(id string) string { return "项目" + id }, func(s Snapshot) string { return "link://" + s.RefID })
	return e, buf
}

type syncBuffer struct {
	mu   sync.Mutex
	data []map[string]any
}

func (b *syncBuffer) Append(raw []byte) {
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	b.mu.Lock()
	b.data = append(b.data, m)
	b.mu.Unlock()
}

func (b *syncBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.data)
}

// msg 返回第 i 条收到的请求体（按发送序），供逐条断言载荷形状。
func (b *syncBuffer) msg(i int) map[string]any {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.data[i]
}

func TestEngineFanOutRespectsEventSelection(t *testing.T) {
	e, buf := engineFixture(t, []string{EventVulnRecorded}, "")
	now := time.Now()
	e.Emit(EventVulnRecorded, "1", "p1", "漏洞一", "", "high")
	e.Emit(EventIntentFailed, "2", "p1", "意图失败", "", "")
	e.step(now)
	if buf.Len() != 1 {
		t.Fatalf("只勾选 vuln_recorded，应只投递 1 条，得到 %d", buf.Len())
	}
	ds := e.Deliveries()
	if len(ds) != 1 || ds[0].State != StateSent {
		t.Fatalf("投递应已送达，得到 %+v", ds)
	}
	if ds[0].Project != "项目p1" {
		t.Fatalf("项目名应由注入的 names 生成，得到 %q", ds[0].Project)
	}
	if ds[0].EventLabel != "漏洞入库" {
		t.Fatalf("事件标签错误: %q", ds[0].EventLabel)
	}
}

func TestEngineFanOutRespectsSeverityGate(t *testing.T) {
	e, buf := engineFixture(t, nil, "critical")
	now := time.Now()
	e.Emit(EventVulnRecorded, "1", "", "中危漏洞", "", "medium")
	e.Emit(EventVulnRecorded, "2", "", "严重漏洞", "", "critical")
	e.step(now)
	if buf.Len() != 1 {
		t.Fatalf("min_severity=critical 应只投递 1 条，得到 %d", buf.Len())
	}
}

func TestEngineRetryFailedDelivery(t *testing.T) {
	e, _ := engineFixture(t, nil, "")
	now := time.Now()
	e.Emit(EventRunFailed, "1", "", "运行失败", "", "")
	e.step(now)
	ds := e.Deliveries()
	if len(ds) != 1 || ds[0].State != StateSent {
		t.Fatalf("webhook 正常时投递应 sent，得到 %+v", ds)
	}
	// 手动重试只对失败记录有效。
	if e.Retry(ds[0].ID) {
		t.Fatal("sent 记录不应可重试")
	}
}

func TestEngineDigestWaitsForWindow(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "notify.json"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(srv.Close)
	st.Save(File{
		Enabled: true, DigestMinutes: 30,
		Channels: []ChannelConfig{{
			ID: "d1", Name: "汇总", Kind: KindWebhook, Enabled: true,
			Config: map[string]any{"url": srv.URL}, Mode: ModeDigest,
		}},
	})
	e := NewEngine(st, nil, nil)
	now := time.Now()
	e.Emit(EventVulnRecorded, "1", "", "a", "", "high")
	e.Emit(EventVulnRecorded, "2", "", "b", "", "high")
	// 周期未到：不投递。
	e.step(now)
	for _, d := range e.Deliveries() {
		if d.State != StatePending {
			t.Fatalf("周期未到应保持 pending，得到 %s", d.State)
		}
	}
	// 周期到了：两条合成一条发出。
	e.step(now.Add(31 * time.Minute))
	sent := 0
	for _, d := range e.Deliveries() {
		if d.State == StateSent {
			sent++
		}
	}
	if sent != 2 {
		t.Fatalf("周期到期后 2 条都应 sent，得到 %d", sent)
	}
}

func TestEngineDisabledGlobalSwitch(t *testing.T) {
	e, buf := engineFixture(t, nil, "")
	e.store.Save(File{Enabled: false, DigestMinutes: DefaultDigestMinutes,
		Channels: e.store.View().Channels})
	e.Emit(EventVulnRecorded, "1", "", "a", "", "high")
	e.step(time.Now())
	if buf.Len() != 0 {
		t.Fatal("全局开关关闭时不应投递")
	}
}

// TestSinkRecordsTransitions 锁住持久化挂点的语义：fan-out 落 pending、
// 成功落 sent、手动重试落复位后的 pending——宿主按这些变化折叠出最终状态。
// 投递历史曾是纯内存态，重启即清空，操作员看到的历史是断的；落库是宿主
// 侧（4zrcin deliveryLog）按本契约实现的。
func TestSinkRecordsTransitions(t *testing.T) {
	var got []Delivery
	st, err := OpenStore(filepath.Join(t.TempDir(), "notify.json"))
	if err != nil {
		t.Fatal(err)
	}
	// fan-out 只对启用通道产出投递记录；地址指向必拒端口，发送失败属于
	// 该记录自己的状态变化，不影响「先 pending、后 sent」的断言。
	if err := st.Save(File{Enabled: true, DigestMinutes: 30, Channels: []ChannelConfig{{
		ID: "c1", Name: "测试通道", Kind: KindWebhook, Enabled: true,
		Config: map[string]any{"url": "http://127.0.0.1:1/hook"}, Mode: ModeRealtime,
	}}}); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(st, func(string) string { return "" }, nil)
	e.Sink = sinkFunc(func(d Delivery) { got = append(got, d) })
	e.Emit(EventVulnRecorded, "42", "p1", "标题", "摘要", "high")
	e.step(time.Now())
	if len(got) == 0 || got[0].State != StatePending {
		t.Fatalf("fan-out 应先落一条 pending，得到 %v", got)
	}
	id := got[0].ID
	e.finish(id, nil, 1, time.Now())
	if last := got[len(got)-1]; last.ID != id || last.State != StateSent {
		t.Fatalf("成功后应落 sent，得到 %v", last)
	}
	if e.Retry(id) {
		t.Fatal("sent 不可重试")
	}

	// 永久失败 → failed → 手动重试应复位成 pending 并落一条状态。
	e.Emit(EventVulnRecorded, "43", "p1", "标题2", "摘要", "high")
	e.step(time.Now())
	id2 := ""
	for _, d := range got {
		if d.Title == "标题2" {
			id2 = d.ID
		}
	}
	e.finish(id2, Permanent(errString2("配置错误")), 0, time.Now())
	if last := got[len(got)-1]; last.ID != id2 || last.State != StateFailed {
		t.Fatalf("永久失败应落 failed，得到 %v", last)
	}
	n := len(got)
	if !e.Retry(id2) {
		t.Fatal("failed 应可重试")
	}
	if last := got[len(got)-1]; last.ID != id2 || last.State != StatePending || last.Attempts != 0 {
		t.Fatalf("重试应落复位后的 pending，得到 %v", last)
	}
	if len(got) != n+1 {
		t.Fatalf("重试应恰好多落一条，得到 %d -> %d", n, len(got))
	}
}

// digestFixture 起一个假接收端与临时配置，通道固定为汇总模式。
func digestFixture(t *testing.T, events []string) (*Engine, *syncBuffer) {
	t.Helper()
	buf := &syncBuffer{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		buf.Append(raw)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(srv.Close)
	st, err := OpenStore(filepath.Join(t.TempDir(), "notify.json"))
	if err != nil {
		t.Fatal(err)
	}
	st.Save(File{
		Enabled:       true,
		DigestMinutes: 30,
		Channels: []ChannelConfig{{
			ID: "d1", Name: "汇总通道", Kind: KindWebhook, Enabled: true,
			Config: map[string]any{"url": srv.URL},
			Events: events, Mode: ModeDigest,
		}},
	})
	return NewEngine(st, nil, nil), buf
}

// TestEngineDigestImmediateEventBypassesWindow 锁住即时事件语义：汇总通道上
// model_fault_pause 不等汇总窗口、以单条非汇总消息即发；同一通道上其余事件
// 仍按周期攒批，且窗口从普通记录自身创建时刻起算，不被即时事件干扰。
func TestEngineDigestImmediateEventBypassesWindow(t *testing.T) {
	e, buf := digestFixture(t, nil)
	now := time.Now()
	e.Emit(EventVulnRecorded, "1", "p1", "漏洞", "", "high")
	e.Emit(EventModelFaultPause, "2", "p1", "项目p1 模型异常暂停", "入口与恢复建议", "")
	e.step(now)

	if buf.Len() != 1 {
		t.Fatalf("汇总通道上即时事件应立刻发出 1 条，得到 %d", buf.Len())
	}
	m := buf.msg(0)
	if v, ok := m["batch"].(bool); ok && v {
		t.Fatal("即时事件应以单条（非汇总）消息发出")
	}
	items, ok := m["items"].([]any)
	if !ok || len(items) != 1 {
		t.Fatalf("即时消息应恰好含 1 条条目，得到 %v", m["items"])
	}
	first, _ := items[0].(map[string]any)
	if first["kind"] != EventModelFaultPause {
		t.Fatalf("即时消息应为 model_fault_pause，得到 %v", first["kind"])
	}
	for _, d := range e.Deliveries() {
		if d.EventKind == EventVulnRecorded && d.State != StatePending {
			t.Fatalf("其余事件应保持 pending 等窗口，得到 %s", d.State)
		}
		if d.EventKind == EventModelFaultPause && d.State != StateSent {
			t.Fatalf("即时事件应已 sent，得到 %s", d.State)
		}
	}

	// 窗口到期：普通事件照旧合成一条汇总消息发出，只含它自己。
	e.step(now.Add(31 * time.Minute))
	if buf.Len() != 2 {
		t.Fatalf("窗口到期后普通事件应再发 1 条汇总，收到总数 %d", buf.Len())
	}
	mm := buf.msg(1)
	if v, ok := mm["batch"].(bool); !ok || !v {
		t.Fatalf("普通事件应按汇总消息发出，得到 batch=%v", mm["batch"])
	}
	if n := len(mm["items"].([]any)); n != 1 {
		t.Fatalf("汇总消息应只含积压的 1 条普通事件，得到 %d", n)
	}
	for _, d := range e.Deliveries() {
		if d.State != StateSent {
			t.Fatalf("窗口到期后所有投递都应 sent，得到 %s (%s)", d.State, d.EventKind)
		}
	}
}

// TestEngineDigestImmediateEventNotSubscribed 锁住边界：未勾选 model_fault_pause
// 的汇总通道对这类事件视而不见——不产生投递记录、不提前触发发送，
// 其余事件的攒批节奏与从前完全一致。
func TestEngineDigestImmediateEventNotSubscribed(t *testing.T) {
	e, buf := digestFixture(t, []string{EventVulnRecorded})
	now := time.Now()
	e.Emit(EventVulnRecorded, "1", "p1", "漏洞", "", "high")
	e.Emit(EventModelFaultPause, "2", "p1", "项目p1 模型异常暂停", "", "")
	e.step(now)
	if buf.Len() != 0 {
		t.Fatalf("未勾选即时事件的汇总通道在窗口内不应有任何发送，得到 %d", buf.Len())
	}
	e.step(now.Add(31 * time.Minute))
	if buf.Len() != 1 {
		t.Fatalf("窗口到期后应照常发出 1 条汇总，得到 %d", buf.Len())
	}
	for _, d := range e.Deliveries() {
		if d.EventKind == EventModelFaultPause {
			t.Fatal("未勾选该事件的通道不应产生投递记录")
		}
	}
}

type errString2 string

func (e errString2) Error() string { return string(e) }

type sinkFunc func(d Delivery)

func (f sinkFunc) Record(d Delivery) { f(d) }

// detailsFixture 起一个假接收端，通道的 details 选择与投递模式按用例配置。
func detailsFixture(t *testing.T, details []string, mode string) (*Engine, *syncBuffer) {
	t.Helper()
	buf := &syncBuffer{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		buf.Append(raw)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(srv.Close)
	st, err := OpenStore(filepath.Join(t.TempDir(), "notify.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Save(File{
		Enabled: true, DigestMinutes: 30,
		Channels: []ChannelConfig{{
			ID: "c1", Name: "测试通道", Kind: KindWebhook, Enabled: true,
			Config: map[string]any{"url": srv.URL}, Details: details, Mode: mode,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	return NewEngine(st, nil, nil), buf
}

// findingSnapshot 构造一条带结构化字段的 github_finding 事件。
func findingSnapshot() Snapshot {
	return Snapshot{
		Kind: EventGitHubFinding, RefID: "f1", Title: "GitHub 敏感信息",
		Severity: "high",
		Details: []Detail{
			{Key: "repo", Label: "仓库", Value: "acme/repo"},
			{Key: "path", Label: "路径", Value: "src/config.go"},
			{Key: "snippet", Label: "命中片段", Value: "AKIA...\nsecond line"},
		},
	}
}

// firstItemSummary 取第 i 条请求体里第一条条目的 summary（默认模板会输出它）。
func firstItemSummary(t *testing.T, b *syncBuffer, i int) string {
	t.Helper()
	items, ok := b.msg(i)["items"].([]any)
	if !ok || len(items) == 0 {
		t.Fatalf("消息里没有 items：%v", b.msg(i))
	}
	first, _ := items[0].(map[string]any)
	s, _ := first["summary"].(string)
	return s
}

// TestDetailsAllWhenChannelEmpty 锁住默认语义：通道 details 为空=全部带上。
func TestDetailsAllWhenChannelEmpty(t *testing.T) {
	e, buf := detailsFixture(t, nil, ModeRealtime)
	e.EmitSnapshot(findingSnapshot())
	e.step(time.Now())
	if buf.Len() != 1 {
		t.Fatalf("应投递 1 条，得到 %d", buf.Len())
	}
	s := firstItemSummary(t, buf, 0)
	for _, want := range []string{"仓库：acme/repo", "路径：src/config.go", "命中片段：AKIA... second line"} {
		if !strings.Contains(s, want) {
			t.Fatalf("摘要应含 %q，得到 %q", want, s)
		}
	}
}

// TestDetailsSubset 锁住子集语义：只带勾选的 key。
func TestDetailsSubset(t *testing.T) {
	e, buf := detailsFixture(t, []string{"repo"}, ModeRealtime)
	e.EmitSnapshot(findingSnapshot())
	e.step(time.Now())
	if buf.Len() != 1 {
		t.Fatalf("应投递 1 条，得到 %d", buf.Len())
	}
	s := firstItemSummary(t, buf, 0)
	if !strings.Contains(s, "仓库：acme/repo") {
		t.Fatalf("应带勾选的 repo，得到 %q", s)
	}
	if strings.Contains(s, "路径：") {
		t.Fatalf("未勾选的 path 不应出现，得到 %q", s)
	}
}

// TestDetailsUnknownKeySkipped 锁住宽容语义：未知 key 在投递时直接跳过，
// 不产生错误、不影响其余字段与投递本身。
func TestDetailsUnknownKeySkipped(t *testing.T) {
	e, buf := detailsFixture(t, []string{"repo", "bogus"}, ModeRealtime)
	e.EmitSnapshot(findingSnapshot())
	e.step(time.Now())
	if buf.Len() != 1 || len(e.Deliveries()) != 1 {
		t.Fatalf("未知 key 不应阻断投递，得到发送 %d 条、记录 %d 条", buf.Len(), len(e.Deliveries()))
	}
	s := firstItemSummary(t, buf, 0)
	if !strings.Contains(s, "仓库：acme/repo") || strings.Contains(s, "路径：") {
		t.Fatalf("未知 key 应只被跳过，得到 %q", s)
	}
}

// TestEmitSnapshotRejectsInvalidEvent 锁住 EmitSnapshot 仍走 ValidEvent 校验。
func TestEmitSnapshotRejectsInvalidEvent(t *testing.T) {
	e, buf := detailsFixture(t, nil, ModeRealtime)
	e.EmitSnapshot(Snapshot{Kind: "nope", Title: "非法事件"})
	e.step(time.Now())
	if buf.Len() != 0 || len(e.Deliveries()) != 0 {
		t.Fatalf("非法事件类型不应投递，得到发送 %d 条、记录 %d 条", buf.Len(), len(e.Deliveries()))
	}
}

// TestDetailsSurviveDigest 锁住汇总路径：details 随条目一起进入汇总消息。
func TestDetailsSurviveDigest(t *testing.T) {
	e, buf := detailsFixture(t, []string{"repo"}, ModeDigest)
	now := time.Now()
	e.EmitSnapshot(findingSnapshot())
	e.step(now)
	if buf.Len() != 0 {
		t.Fatalf("汇总窗口未到不应发送，得到 %d", buf.Len())
	}
	e.step(now.Add(31 * time.Minute))
	if buf.Len() != 1 {
		t.Fatalf("窗口到期应发 1 条汇总，得到 %d", buf.Len())
	}
	if v, _ := buf.msg(0)["batch"].(bool); !v {
		t.Fatal("应为汇总消息")
	}
	if s := firstItemSummary(t, buf, 0); !strings.Contains(s, "仓库：acme/repo") {
		t.Fatalf("汇总条目仍应带 details，得到 %q", s)
	}
}

// TestAppendDetailsTruncatesAndCaps 锁住长度上限：单值 300 字节、整段 2000 字节。
func TestAppendDetailsTruncatesAndCaps(t *testing.T) {
	// 单值 600 字节（200 个中文），截断后应不超过 300 字节。
	value := strings.Repeat("中", 200)
	got := appendDetails("", []Detail{{Key: "k", Label: "片段", Value: value}})
	if v := strings.TrimPrefix(got, "片段："); len(v) > detailValueMaxBytes {
		t.Fatalf("单值应截断到 %d 字节，得到 %d", detailValueMaxBytes, len(v))
	}

	// 20 个 300 字节字段必然超过 2000 字节，整段应封顶。
	var many []Detail
	for i := 0; i < 20; i++ {
		many = append(many, Detail{Key: "k", Label: "字段", Value: strings.Repeat("a", 300)})
	}
	block := appendDetails("", many)
	if len(block) > detailsBlockMaxBytes {
		t.Fatalf("details 整段应封顶 %d 字节，得到 %d", detailsBlockMaxBytes, len(block))
	}
	if block == "" {
		t.Fatal("封顶不应退化为空，应保留能放下的部分")
	}
}
