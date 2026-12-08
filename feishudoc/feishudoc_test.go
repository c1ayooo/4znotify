package feishudoc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/c1ayooo/4znotify/notify"
)

// fakeFeishu 起一个假飞书开放平台，覆盖 token / 应用信息 / wiki / docx / 权限
// 端点。每个测试用独立的 app_id，避免命中 notify 包里按 app_id 缓存的
// token 与负责人（那是包内状态，测试无法清理）。
type fakeFeishu struct {
	t       *testing.T
	spaceID string
	// nodes 记录已建节点，parentOf 记录归属；created 计数用于幂等断言。
	nodes      map[string]nodeItem
	parentOf   map[string]string
	created    int
	blocks     []map[string]any
	grants     []string // "type:member_id"
	failGrant  bool
	failBlocks bool
	echoPad    int // children 响应的回显 padding 字节数（验证不按 8KiB 截断）
	trashed    []string
}

func newFakeFeishu(t *testing.T, spaces []spaceItem, rootNodes []nodeItem, ownerType int) *fakeFeishu {
	t.Helper()
	f := &fakeFeishu{
		t: t, spaceID: "spc1",
		nodes: map[string]nodeItem{}, parentOf: map[string]string{},
	}
	for _, n := range rootNodes {
		f.nodes[n.NodeToken] = n
		f.parentOf[n.NodeToken] = ""
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/open-apis/auth/v3/tenant_access_token/internal":
			var req struct {
				AppID     string `json:"app_id"`
				AppSecret string `json:"app_secret"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.AppID == "" || req.AppSecret == "" {
				_, _ = w.Write([]byte(`{"code":10003,"msg":"bad credentials"}`))
				return
			}
			_, _ = w.Write([]byte(`{"code":0,"tenant_access_token":"t-fake","expire":7200}`))
		case strings.HasPrefix(r.URL.Path, "/open-apis/application/v6/applications/"):
			_, _ = w.Write([]byte(`{"code":0,"data":{"app":{"owner":{"type":` + itoa(ownerType) + `,"owner_id":"ou_operator"}}}}`))
		case r.URL.Path == "/open-apis/wiki/v2/spaces":
			b, _ := json.Marshal(map[string]any{"code": 0, "data": map[string]any{"items": spaces, "has_more": false}})
			_, _ = w.Write(b)
		case r.URL.Path == "/open-apis/wiki/v2/spaces/spc1/nodes" && r.Method == http.MethodGet:
			items := f.children(r.URL.Query().Get("parent_node_token"))
			b, _ := json.Marshal(map[string]any{"code": 0, "data": map[string]any{"items": items, "has_more": false}})
			_, _ = w.Write(b)
		case r.URL.Path == "/open-apis/wiki/v2/spaces/spc1/nodes" && r.Method == http.MethodPost:
			var body struct {
				Title           string `json:"title"`
				ParentNodeToken string `json:"parent_node_token"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.created++
			tok := "n_new" + itoa(f.created)
			n := nodeItem{NodeToken: tok, ObjToken: "doc_new" + itoa(f.created), ObjType: "docx", Title: body.Title}
			f.add(body.ParentNodeToken, n)
			b, _ := json.Marshal(map[string]any{"code": 0, "data": map[string]any{"node": n}})
			_, _ = w.Write(b)
		case r.URL.Path == "/open-apis/drive/v1/files/delete": // 不存在；DELETE 走下面的通用分支
			f.t.Errorf("unreachable")
		case strings.HasPrefix(r.URL.Path, "/open-apis/drive/v1/files/") && r.Method == http.MethodDelete:
			f.trashed = append(f.trashed, r.URL.Path)
			_, _ = w.Write([]byte(`{"code":0,"data":{}}`))
		case strings.HasPrefix(r.URL.Path, "/open-apis/docx/v1/documents/") && strings.HasSuffix(r.URL.Path, "/children") && strings.Contains(r.URL.Path, "/blocks/") && r.Method == http.MethodPost:
			// 路径形如 /documents/<doc>/blocks/<doc>/children（根块 id = 文档 id）。
			parts := strings.Split(r.URL.Path, "/")
			if len(parts) < 9 || parts[7] != parts[5] {
				f.t.Errorf("blocks 路径的根块 id 应与文档 id 一致: %s", r.URL.Path)
			}
			var body struct {
				Children []map[string]any `json:"children"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if f.failBlocks {
				_, _ = w.Write([]byte(`{"code":1770006,"msg":"schema mismatch"}`))
				return
			}
			f.blocks = append(f.blocks, body.Children...)
			resp := `{"code":0,"data":{}}`
			if f.echoPad > 0 {
				resp = `{"code":0,"data":{"pad":"` + strings.Repeat("x", f.echoPad) + `"}}`
			}
			_, _ = w.Write([]byte(resp))
		case strings.HasPrefix(r.URL.Path, "/open-apis/drive/v1/permissions/"):
			if f.failGrant {
				_, _ = w.Write([]byte(`{"code":1063,"msg":"no perm"}`))
				return
			}
			var body struct {
				MemberID string `json:"member_id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.grants = append(f.grants, r.URL.Query().Get("type")+":"+body.MemberID)
			_, _ = w.Write([]byte(`{"code":0,"data":{}}`))
		default:
			f.t.Errorf("未预期的请求 %s %s", r.Method, r.URL.Path)
			_, _ = w.Write([]byte(`{"code":230001,"msg":"not found"}`))
		}
	}))
	t.Cleanup(srv.Close)

	// 假服务在 127.0.0.1 上，打开 notify 出网守卫的显式逃生口（同 notify 包测试）。
	t.Setenv(notify.AllowLocalTargetsEnv, "1")
	prev := notify.FeishuAPIBase
	notify.FeishuAPIBase = srv.URL
	t.Cleanup(func() { notify.FeishuAPIBase = prev })
	return f
}

func (f *fakeFeishu) add(parent string, n nodeItem) {
	f.t.Helper()
	f.nodes[n.NodeToken] = n
	f.parentOf[n.NodeToken] = parent
}

// children 返回 parent（"" 表示空间根）下的直接子节点。
func (f *fakeFeishu) children(parent string) []nodeItem {
	f.t.Helper()
	var out []nodeItem
	for _, n := range f.nodes {
		if f.parentOf[n.NodeToken] == parent {
			out = append(out, n)
		}
	}
	return out
}

func TestCheckAccessResolvesSpaceAndParent(t *testing.T) {
	newFakeFeishu(t, []spaceItem{{SpaceID: "spc1", Name: "安全报告库"}},
		[]nodeItem{{NodeToken: "n_root", Title: "报告"}}, 2)
	cfg := map[string]any{"app_id": "cli_a1", "app_secret": "s", "wiki_space": "安全报告库", "wiki_node": "报告"}
	if err := CheckAccess(context.Background(), cfg); err != nil {
		t.Fatalf("权限校验应通过: %v", err)
	}
}

func TestCheckAccessReportsMissingSpace(t *testing.T) {
	newFakeFeishu(t, nil, nil, 2)
	cfg := map[string]any{"app_id": "cli_a2", "app_secret": "s", "wiki_space": "不存在的库"}
	err := CheckAccess(context.Background(), cfg)
	if err == nil {
		t.Fatal("空间不存在应报错")
	}
	if !notify.IsPermanent(err) {
		t.Fatalf("空间不存在是配置问题，应为永久失败: %v", err)
	}
	if !strings.Contains(err.Error(), "不存在的库") {
		t.Errorf("错误信息应点名知识库名称: %v", err)
	}
}

func TestCheckAccessRejectsMissingParentNode(t *testing.T) {
	newFakeFeishu(t, []spaceItem{{SpaceID: "spc1", Name: "库"}}, nil, 2)
	cfg := map[string]any{"app_id": "cli_a3", "app_secret": "s", "wiki_space": "库", "wiki_node": "没有的节点"}
	if err := CheckAccess(context.Background(), cfg); err == nil {
		t.Fatal("父节点不存在应报错")
	}
}

func TestPublishCreatesProjectNodeDocAndGrantsOwner(t *testing.T) {
	f := newFakeFeishu(t, []spaceItem{{SpaceID: "spc1", Name: "库"}}, nil, 2)
	cfg := map[string]any{"app_id": "cli_a4", "app_secret": "s", "wiki_space": "库"}
	link, err := Publish(context.Background(), cfg, "项目甲", "漏洞报告", "# 标题\n正文", "")
	if err != nil {
		t.Fatalf("发布失败: %v", err)
	}
	if f.created != 2 {
		t.Fatalf("应建 2 个节点（项目节点+文档），实际 %d", f.created)
	}
	if !strings.Contains(link, "/wiki/n_new1") {
		t.Errorf("链接应指向项目节点下新文档的 node_token，得到 %s", link)
	}
	if len(f.blocks) == 0 {
		t.Fatal("文档内容没有写入")
	}
	if f.blocks[0]["block_type"] != 3.0 && f.blocks[0]["block_type"] != 3 {
		t.Errorf("第一块应是 heading1（block_type=3），得到 %v", f.blocks[0]["block_type"])
	}
	if len(f.grants) == 0 || f.grants[0] != "wiki:ou_operator" {
		t.Errorf("应把应用负责人加为 wiki 可编辑，得到 %v", f.grants)
	}
}

func TestPublishExplicitCollaboratorSkipsOwnerLookup(t *testing.T) {
	f := newFakeFeishu(t, []spaceItem{{SpaceID: "spc1", Name: "库"}}, nil, 1)
	cfg := map[string]any{"app_id": "cli_a5", "app_secret": "s", "wiki_space": "库"}
	if _, err := Publish(context.Background(), cfg, "p", "t", "正文", "ou_explicit"); err != nil {
		t.Fatalf("发布失败: %v", err)
	}
	for _, g := range f.grants {
		if g != "wiki:ou_explicit" && g != "docx:ou_explicit" {
			t.Fatalf("授权对象应为显式协作者，得到 %v", f.grants)
		}
	}
}

func TestMarkdownToBlocksCoversReportElements(t *testing.T) {
	md := "# 标题\n\n普通段落 **加粗** `代码` [链接](https://x.cn/a)\n- 列表项\n1. 步骤\n> 引用\n```\nGET /a\n```"
	blocks := markdownToBlocks(md)
	if len(blocks) != 6 {
		t.Fatalf("应有 6 个 block，得到 %d: %#v", len(blocks), blocks)
	}
	types := []int{}
	for _, b := range blocks {
		types = append(types, b["block_type"].(int))
	}
	if types[0] != 3 || types[1] != 2 || types[2] != 12 || types[3] != 13 || types[4] != 15 || types[5] != 14 {
		t.Errorf("block 类型序列错误: %v", types)
	}
	// 空行不产生 block 已隐含在数量断言里；行内样式至少各出现一次。
	enc, _ := json.Marshal(blocks)
	if !strings.Contains(string(enc), `"bold":true`) || !strings.Contains(string(enc), `"inline_code":true`) || !strings.Contains(string(enc), `"link"`) {
		t.Errorf("行内样式丢失: %s", enc)
	}
}

func itoa(n int) string { return fmtInt(n) }

func fmtInt(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// TestPublishSurvivesLargeChildrenEcho：children 写入的响应回显整个 block
// 内容，天然超过投递口径的 8KiB 截断——必须走全量读取，否则 code=0 的成功
// 响应被判成解析失败（真实事故：报告正文写入三连败）。
func TestPublishSurvivesLargeChildrenEcho(t *testing.T) {
	f := newFakeFeishu(t, []spaceItem{{SpaceID: "spc1", Name: "库"}}, nil, 2)
	f.echoPad = 10 << 10
	cfg := map[string]any{"app_id": "cli_pad", "app_secret": "s", "wiki_space": "库"}
	if _, err := Publish(context.Background(), cfg, "p", "t", "正文", ""); err != nil {
		t.Fatalf("大回显不应导致失败: %v", err)
	}
	if len(f.blocks) == 0 {
		t.Fatal("内容没有写入")
	}
	if len(f.trashed) != 0 {
		t.Fatalf("成功发布不应回收文档: %v", f.trashed)
	}
}

// TestPublishTrashesDocOnWriteFailure：写入失败时把刚建的 docx 打进回收站，
// 宿主的退避重试才不会在知识库里堆重复文档。
func TestPublishTrashesDocOnWriteFailure(t *testing.T) {
	f := newFakeFeishu(t, []spaceItem{{SpaceID: "spc1", Name: "库"}}, nil, 2)
	f.failBlocks = true
	cfg := map[string]any{"app_id": "cli_trash", "app_secret": "s", "wiki_space": "库"}
	if _, err := Publish(context.Background(), cfg, "p", "t", "正文", ""); err == nil {
		t.Fatal("写入失败应报错")
	}
	if len(f.trashed) == 0 {
		t.Fatal("失败后应回收刚建的文档")
	}
}
