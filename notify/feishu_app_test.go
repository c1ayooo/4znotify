package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// feishuAppFake 起一个假飞书开放平台，覆盖 token / 应用信息 / IM 消息三个端点，
// 返回消息端点收到的 receive_id 与 receive_id_type。行为修复（receive_id 留空
// 默认发给自己）此前无法测试，因为三个端点都硬编码指向 open.feishu.cn；
// 它们统一走 FeishuAPIBase 变量后才能在本地拦截。
func feishuAppFake(t *testing.T, ownerType int, ownerID string) (receive, rtype *string) {
	t.Helper()
	receive, rtype = new(string), new(string)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/open-apis/auth/v3/tenant_access_token/internal":
			var req struct {
				AppID     string `json:"app_id"`
				AppSecret string `json:"app_secret"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("token 请求体不是合法 JSON: %v", err)
			}
			if req.AppID == "" || req.AppSecret == "" {
				_, _ = w.Write([]byte(`{"code":10003,"msg":"invalid app_id or app_secret"}`))
				return
			}
			_, _ = w.Write([]byte(`{"code":0,"tenant_access_token":"t-fake","expire":7200}`))
		case strings.HasPrefix(r.URL.Path, "/open-apis/application/v6/applications/"):
			_, _ = w.Write([]byte(`{"code":0,"data":{"app":{"owner":{"type":` + itoa(ownerType) + `,"owner_id":"` + ownerID + `"}}}}`))
		case r.URL.Path == "/open-apis/im/v1/messages":
			typ := r.URL.Query().Get("receive_id_type")
			var body struct {
				ReceiveID string `json:"receive_id"`
				Content   string `json:"content"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("消息请求体不是合法 JSON: %v", err)
			}
			var card map[string]any
			if err := json.Unmarshal([]byte(body.Content), &card); err != nil {
				t.Errorf("content 应是卡片 JSON 的字符串: %v", err)
			}
			*rtype, *receive = typ, body.ReceiveID
			_, _ = w.Write([]byte(`{"code":0,"msg":"success"}`))
		default:
			t.Errorf("未预期的请求路径 %s", r.URL.Path)
			_, _ = w.Write([]byte(`{"code":230001,"msg":"not found"}`))
		}
	}))
	t.Cleanup(srv.Close)

	prevBase := FeishuAPIBase
	FeishuAPIBase = srv.URL
	t.Cleanup(func() {
		FeishuAPIBase = prevBase
		feishuTokenMu.Lock()
		feishuTokenCache = map[string]feishuTokenEntry{}
		feishuTokenMu.Unlock()
		feishuOwnerMu.Lock()
		feishuOwnerCache = map[string]feishuOwnerEntry{}
		feishuOwnerMu.Unlock()
	})
	return receive, rtype
}

func TestFeishuAppModeEmptyReceiveIDDefaultsToOwner(t *testing.T) {
	// 空配置 + 个人负责人：应解析出 owner open_id 并以 open_id 类型单聊投递。
	receive, rtype := feishuAppFake(t, 2, "ou_owner_self")
	cfg := map[string]any{"mode": "app", "app_id": "cli_owner", "app_secret": "s3cret"}
	if _, err := (feishuChannel{}).Send(context.Background(), cfg, singleMsg()); err != nil {
		t.Fatalf("投递失败: %v", err)
	}
	if receive == nil || *receive != "ou_owner_self" {
		t.Fatalf("receive_id 留空应默认发给应用负责人，得到 %v", receive)
	}
	if rtype == nil || *rtype != "open_id" {
		t.Fatalf("默认收件人应以 open_id 类型投递，得到 %v", rtype)
	}
}

func TestFeishuAppModeNonPersonalOwnerIsPermanent(t *testing.T) {
	// 负责人不是个人用户（type=1）时拿不到 open_id：这属于配置问题，
	// 重试不会变好，应报永久失败并提示显式填写 receive_id。
	feishuAppFake(t, 1, "ag_1234")
	cfg := map[string]any{"mode": "app", "app_id": "cli_agent", "app_secret": "s3cret"}
	_, err := (feishuChannel{}).Send(context.Background(), cfg, singleMsg())
	if err == nil {
		t.Fatal("负责人不可发时应报错")
	}
	if !IsPermanent(err) {
		t.Fatalf("负责人不可发是配置问题，应为永久失败，得到 %v", err)
	}
	if !strings.Contains(err.Error(), "receive_id") {
		t.Errorf("错误信息应提示显式填写 receive_id，得到 %q", err.Error())
	}
}

func TestFeishuAppModeExplicitReceiveIDSkipsOwnerLookup(t *testing.T) {
	// 显式填了 receive_id：直接按 receive_id_type 定向，不该去查负责人
	// （owner 端点故意返回会导致误发的非个人形态，若被查到测试会失败）。
	receive, rtype := feishuAppFake(t, 1, "ag_never")
	cfg := map[string]any{
		"mode": "app", "app_id": "cli_direct", "app_secret": "s3cret",
		"receive_id_type": "chat_id", "receive_id": "oc_group",
	}
	if _, err := (feishuChannel{}).Send(context.Background(), cfg, singleMsg()); err != nil {
		t.Fatalf("投递失败: %v", err)
	}
	if receive == nil || *receive != "oc_group" || rtype == nil || *rtype != "chat_id" {
		t.Fatalf("显式 receive_id 应原样定向，得到 %v (%v)", receive, rtype)
	}
}

func TestFeishuAppModeValidateDoesNotRequireReceiveID(t *testing.T) {
	// receive_id 留空是合法配置（默认发给自己）：校验放行，错误信息里不再要求它。
	if err := (feishuChannel{}).Validate(map[string]any{"mode": "app", "app_id": "cli_x", "app_secret": "s"}); err != nil {
		t.Fatalf("app 模式不应强制要求 receive_id，得到 %v", err)
	}
	if err := (feishuChannel{}).Validate(map[string]any{"mode": "app", "app_id": "cli_x", "app_secret": "s", "receive_id_type": "bad"}); err == nil {
		t.Fatal("receive_id_type 非法时应报错")
	}
}
