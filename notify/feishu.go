package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// feishuChannel 实现飞书（含 Lark）自定义机器人，走交互式卡片。
//
// 平台特性：
//   - 加签算法与钉钉**不同**，且极易写错，见 feishuSign 注释。
//   - 与钉钉一样把业务错误塞在 HTTP 200 的 body 里（code != 0）。
//   - 卡片 header 支持颜色模板，用级别映射配色，让人在消息列表里一眼看出严重程度。
type feishuChannel struct{}

func (feishuChannel) Kind() string { return KindFeishu }

// 飞书自定义机器人约 5 次/秒，折合 100 次/分钟。
func (feishuChannel) DefaultRatePerMin() int { return 100 }

// Webhook 地址末段即机器人唯一标识，属凭据；app_secret 同理。
func (feishuChannel) SecretKeys() []string { return []string{"webhook", "secret", "app_secret"} }

// 同理：改 Webhook 地址/接收者/知识库目标必须对新目标重新表态签名密钥。
// receive_id 可留空（默认发给自己=应用负责人），但显式填了它就是目的地，照常参与核对。
// wiki_space 决定自动报告写到哪个知识库，同属目的地。
func (feishuChannel) DestinationKeys() []string {
	return []string{"webhook", "receive_id", "wiki_space"}
}

// feishuAppMode 报告配置是否为应用机器人形态。缺省 mode 视为 webhook，
// 兼容只有 webhook 字段的存量配置。
func feishuAppMode(cfg map[string]any) bool { return cfgString(cfg, "mode") == "app" }

// FeishuAPIBase 是飞书开放平台地址。抽成变量只为让测试能把 token / 应用信息 /
// IM 消息三个端点一并指到本地假服务，别无他用。
var FeishuAPIBase = "https://open.feishu.cn"

var feishuReceiveIDTypes = map[string]bool{
	"open_id": true, "user_id": true, "union_id": true, "email": true, "chat_id": true,
}

// feishuTokenStaleCodes 是「token 失效需重取」的飞书错误码。命中后强制刷新
// 重试一次——缓存提前 5 分钟过期，正常不会走到，这是双机时钟漂移等的兜底。
var feishuTokenStaleCodes = map[int]bool{99991663: true, 99991661: true, 99991679: true}

func (feishuChannel) Validate(cfg map[string]any) error {
	if feishuAppMode(cfg) {
		for key, label := range map[string]string{
			"app_id":     "App ID",
			"app_secret": "App Secret",
		} {
			if cfgString(cfg, key) == "" {
				return errors.New("应用机器人模式缺少 " + label)
			}
		}
		typ := cfgString(cfg, "receive_id_type")
		if typ == "" {
			typ = "open_id"
		}
		if !feishuReceiveIDTypes[typ] {
			return fmt.Errorf("接收者 ID 类型无效: %s（可用 open_id/user_id/union_id/email/chat_id）", typ)
		}
		if cfgBool(cfg, "auto_report") && cfgString(cfg, "wiki_space") == "" {
			return errors.New("开启自动报告需要填写知识库名称（wiki_space）")
		}
		return nil
	}
	if cfgBool(cfg, "auto_report") {
		return errors.New("自动报告只在应用机器人模式下可用，请把接入方式改为「自建应用」")
	}
	hook := cfgString(cfg, "webhook")
	if hook == "" {
		return errors.New("缺少 Webhook 地址")
	}
	if err := validateHTTPURL(hook); err != nil {
		return fmt.Errorf("Webhook 地址无效: %w", err)
	}
	return nil
}

func FeishuAutoReport(cfg map[string]any) bool {
	return feishuAppMode(cfg) && cfgBool(cfg, "auto_report")
}

func (c feishuChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	if feishuAppMode(cfg) {
		return c.sendApp(ctx, cfg, m)
	}
	return c.sendWebhook(ctx, cfg, m)
}

// sendApp 是自建应用形态：换 token 后走 IM 消息 API。receive_id 留空表示
// 发给自己（应用负责人，open_id 单聊）；填了 receive_id 才按 receive_id_type 定向。
func (c feishuChannel) sendApp(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	card, kept := feishuCard(m)
	content, err := json.Marshal(card)
	if err != nil {
		return 0, Permanent(fmt.Errorf("构造飞书卡片失败: %w", err))
	}
	receiveID := cfgString(cfg, "receive_id")
	typ := cfgString(cfg, "receive_id_type")
	if receiveID == "" {
		// 默认收件人：应用负责人。负责人是个人（type=2）才有 open_id 可发。
		ownerID, aerr := feishuAppOwnerOpenID(ctx, cfgString(cfg, "app_id"), cfgString(cfg, "app_secret"))
		if aerr != nil {
			return 0, aerr
		}
		if ownerID == "" {
			return 0, Permanent(errors.New("receive_id 留空时默认发给自己，但该应用的负责人不是个人用户，无法确定收件人；请显式填写 receive_id"))
		}
		receiveID, typ = ownerID, "open_id"
	}
	if typ == "" {
		typ = "open_id"
	}
	appID, appSecret := cfgString(cfg, "app_id"), cfgString(cfg, "app_secret")
	url := FeishuAPIBase + "/open-apis/im/v1/messages?receive_id_type=" + typ
	body := map[string]any{
		"receive_id": receiveID,
		"msg_type":   "interactive",
		// IM API 的 content 是「卡片 JSON 的字符串」，不是嵌套对象。
		"content": string(content),
	}
	send := func(token string) (int, []byte, error) {
		raw, serr := DoJSON(ctx, "POST", url, map[string]string{"Authorization": "Bearer " + token}, body)
		if serr != nil {
			return 0, nil, serr
		}
		var res struct {
			Code int    `json:"code"`
			Msg  string `json:"msg"`
		}
		if uerr := json.Unmarshal(raw, &res); uerr != nil {
			return 0, raw, fmt.Errorf("解析飞书响应失败: %w (%s)", uerr, snippet(raw))
		}
		return res.Code, raw, nil
	}
	token, err := feishuTenantToken(ctx, appID, appSecret, false)
	if err != nil {
		return 0, err
	}
	code, raw, err := send(token)
	if err != nil {
		return 0, err
	}
	if feishuTokenStaleCodes[code] {
		// token 意外失效：强制刷新后整条重发一次（卡片渲染无副作用）。
		if token, err = feishuTenantToken(ctx, appID, appSecret, true); err != nil {
			return 0, err
		}
		if code, raw, err = send(token); err != nil {
			return 0, err
		}
	}
	if code != 0 {
		// 凭据/参数/权限类错误重试无意义；频率限制（9499/230020）交由上层退避。
		return 0, Permanent(fmt.Errorf("飞书应用消息发送失败（%d）: %s", code, snippet(raw)))
	}
	return kept, nil
}

// sendWebhook 是群自定义机器人形态：卡片 + 可选签名直投 Webhook。
func (c feishuChannel) sendWebhook(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	card, kept := feishuCard(m)
	payload := map[string]any{
		"msg_type": "interactive",
		"card":     card,
	}
	// 加签参数与消息同层，且只在配置了 secret 时出现。
	if secret := cfgString(cfg, "secret"); secret != "" {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		payload["timestamp"] = ts
		payload["sign"] = feishuSign(ts, secret)
	}
	raw, err := DoJSON(ctx, "POST", cfgString(cfg, "webhook"), nil, payload)
	if err != nil {
		return 0, err
	}
	var res struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
		// 部分版本的飞书 hook 用这套字段名，一并兼容。
		StatusCode    int    `json:"StatusCode"`
		StatusMessage string `json:"StatusMessage"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return 0, fmt.Errorf("解析飞书响应失败: %w (%s)", err, snippet(raw))
	}
	if res.Code != 0 {
		return 0, Permanent(fmt.Errorf("飞书返回错误 %d: %s", res.Code, res.Msg))
	}
	if res.StatusCode != 0 {
		return 0, Permanent(fmt.Errorf("飞书返回错误 %d: %s", res.StatusCode, res.StatusMessage))
	}
	return kept, nil
}

// feishuSign 按飞书官方规则计算签名。
//
// 这里特别容易踩坑：官方样例是
//
//	hmac.new(string_to_sign.encode(), digestmod=sha256)
//
// 也就是 **key = timestamp + "\n" + secret，message 为空**，而不是直觉上的
// 「key=secret, message=stringToSign」——那正是钉钉的算法。两边算法刚好反过来，
// 照着另一家的实现写必然签名校验失败（报 19021）。
func feishuSign(timestamp, secret string) string {
	stringToSign := timestamp + "\n" + secret
	mac := hmac.New(sha256.New, []byte(stringToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// feishuSeverityTemplate 把漏洞级别映射到卡片 header 配色模板。
// 未知级别用 grey——不用 blue，免得和 low 混淆。
func feishuSeverityTemplate(severity string) string {
	switch severity {
	case "critical":
		return "red"
	case "high":
		return "orange"
	case "medium":
		return "yellow"
	case "low":
		return "blue"
	default:
		return "grey"
	}
}

// feishuMaxCardBytes 是卡片内容的保守上限。飞书对卡片有体积限制，超了整条被拒；
// 取一个明显低于官方上限的值，把 JSON 包装开销也算进来。
const feishuMaxCardBytes = 24000

// feishuCard 构造交互式卡片，返回卡片与**实际写入的条目数**。
// kept 的用途同 markdownBody：只有真正进了卡片的条目才该被标记为已送达。
func feishuCard(m Message) (map[string]any, int) {
	elements := []any{}
	kept := 0
	if m.Batch {
		// 先按整条打包再拼头部：头部要写「其余 N 条将在下一条消息继续」，
		// N 必须来自实际装下的条数。
		kept = packItemCount(m.Items, feishuMaxCardBytes, markdownReservedBytes, "", byteSize, func(it Item, idx int) string {
			return feishuBatchLine(it, idx+1)
		})
		items := m.Items[:kept]
		elements = append(elements, feishuMarkdownDiv(markdownBatchIntro(m, items, len(m.Items))))
		for i, it := range items {
			elements = append(elements, feishuMarkdownDiv(feishuBatchLine(it, i+1)))
		}
		if m.HomeURL != "" {
			elements = append(elements, feishuButton("在平台中查看全部", m.HomeURL))
		}
	} else if len(m.Items) > 0 {
		kept = 1
		it := m.Items[0]
		elements = append(elements, feishuMarkdownDiv(feishuItemLines(it)))
		if it.DetailURL != "" {
			elements = append(elements, feishuButton("查看详情", it.DetailURL))
		}
	}

	card := map[string]any{
		"config":   map[string]any{"wide_screen_mode": true},
		"header":   map[string]any{"title": map[string]any{"tag": "plain_text", "content": markdownTitle(m)}},
		"elements": elements,
	}
	if len(m.Items) > 0 {
		card["header"].(map[string]any)["template"] = feishuSeverityTemplate(m.Items[0].Severity)
	}
	return card, kept
}

func feishuMarkdownDiv(content string) map[string]any {
	return map[string]any{"tag": "div", "text": map[string]any{"tag": "lark_md", "content": content}}
}

func feishuButton(label, url string) map[string]any {
	return map[string]any{
		"tag": "action",
		"actions": []any{map[string]any{
			"tag":  "button",
			"text": map[string]any{"tag": "lark_md", "content": label},
			"url":  url,
			"type": "primary",
		}},
	}
}

// ---- tenant_access_token（自建应用形态，IM 接入网关等外部模块复用）----

// feishuTokenEntry 缓存 tenant_access_token。token 按 app_id 缓存、进程内共享：
// 通知渠道实现本身无状态（凭据从 cfg 传入），但 token 是派生凭据，逐条消息
// 重取会把凭据校验接口打成热点，且该接口有频率限制。
type feishuTokenEntry struct {
	token    string
	expireAt time.Time
}

var (
	feishuTokenMu    sync.Mutex
	feishuTokenCache = map[string]feishuTokenEntry{}
)

func feishuTenantToken(ctx context.Context, appID, appSecret string, force bool) (string, error) {
	feishuTokenMu.Lock()
	defer feishuTokenMu.Unlock()
	if e, ok := feishuTokenCache[appID]; ok && !force && time.Now().Before(e.expireAt) {
		return e.token, nil
	}
	raw, err := DoJSON(ctx, "POST", FeishuAPIBase+"/open-apis/auth/v3/tenant_access_token/internal",
		nil, map[string]string{"app_id": appID, "app_secret": appSecret})
	if err != nil {
		return "", err
	}
	var res struct {
		Code              int    `json:"code"`
		Msg               string `json:"msg"`
		TenantAccessToken string `json:"tenant_access_token"`
		Expire            int64  `json:"expire"` // 秒
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return "", fmt.Errorf("解析飞书 token 响应失败: %w (%s)", err, snippet(raw))
	}
	if res.Code != 0 {
		return "", Permanent(fmt.Errorf("飞书应用凭据无效（%d）: %s", res.Code, res.Msg))
	}
	if res.TenantAccessToken == "" {
		return "", Permanent(errors.New("飞书 token 响应缺少 tenant_access_token"))
	}
	// 提前 5 分钟视为过期，避免边界上的在途请求被拒。
	feishuTokenCache[appID] = feishuTokenEntry{
		token:    res.TenantAccessToken,
		expireAt: time.Now().Add(time.Duration(res.Expire)*time.Second - 5*time.Minute),
	}
	return res.TenantAccessToken, nil
}

// FeishuTenantToken 为需要直接调飞书开放平台 API 的模块（如 IM 接入网关）导出
// 租户 token；缓存与失效语义同通知渠道内部实现。
func FeishuTenantToken(ctx context.Context, appID, appSecret string, force bool) (string, error) {
	return feishuTenantToken(ctx, appID, appSecret, force)
}

// ---- 默认收件人（应用负责人）----

// feishuOwnerEntry 缓存应用的负责人 open_id。负责人几乎不变，取一次按应用缓存
// 到进程退出；发送路径是高频路径，每条消息都去查应用信息会把低频接口打成热点。
type feishuOwnerEntry struct {
	openID   string
	resolved bool // 区分「负责人查过但不可发」与「还没查过」
}

var (
	feishuOwnerMu    sync.Mutex
	feishuOwnerCache = map[string]feishuOwnerEntry{}
)

// feishuAppOwnerOpenID 返回应用负责人的 open_id（个人负责人才有）。
// 查不到或负责人不是个人用户时返回空串且不报错——由调用方决定如何向配置者解释。
func feishuAppOwnerOpenID(ctx context.Context, appID, appSecret string) (string, error) {
	feishuOwnerMu.Lock()
	e, ok := feishuOwnerCache[appID]
	feishuOwnerMu.Unlock()
	if ok && e.resolved {
		return e.openID, nil
	}
	token, err := feishuTenantToken(ctx, appID, appSecret, false)
	if err != nil {
		return "", err
	}
	raw, err := DoJSONFull(ctx, "GET", FeishuAPIBase+"/open-apis/application/v6/applications/"+url.PathEscape(appID)+"?lang=zh_cn",
		map[string]string{"Authorization": "Bearer " + token}, nil)
	if err != nil {
		return "", err
	}
	var res struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
		Data struct {
			App struct {
				Owner struct {
					Type    int    `json:"type"`
					OwnerID string `json:"owner_id"`
				} `json:"owner"`
			} `json:"app"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return "", fmt.Errorf("解析飞书应用信息失败: %w (%s)", err, snippet(raw))
	}
	if res.Code != 0 {
		return "", Permanent(fmt.Errorf("查询飞书应用负责人失败（%d）: %s", res.Code, res.Msg))
	}
	owner := ""
	if res.Data.App.Owner.Type == 2 && res.Data.App.Owner.OwnerID != "" {
		owner = res.Data.App.Owner.OwnerID
	}
	feishuOwnerMu.Lock()
	feishuOwnerCache[appID] = feishuOwnerEntry{openID: owner, resolved: true}
	feishuOwnerMu.Unlock()
	return owner, nil
}

// FeishuAppOwnerOpenID 为需要确定「发给自己」收件人的外部模块（如飞书文档集成）
// 导出应用负责人的 open_id；缓存与不可发（空串）语义同内部实现。
func FeishuAppOwnerOpenID(ctx context.Context, appID, appSecret string) (string, error) {
	return feishuAppOwnerOpenID(ctx, appID, appSecret)
}

// feishuItemLines 渲染单条通知的 lark_md 正文。
//
// lark_md 与 markdown 是同族的文本格式，同样会解析链接与强调，所以来自外部
// 的字段一律过 markdownText（单行化 + 转义）——否则一条标题就能在
// 飞书里变成可点击的外链。
func feishuItemLines(it Item) string {
	out := fmt.Sprintf("**%s · %s**", it.Tag(), markdownText(it.Title(), 0))
	if it.Project != "" {
		out += fmt.Sprintf("\n**项目**：%s", markdownText(it.Project, 0))
	}
	if it.Summary != "" {
		if s := markdownText(it.Summary, maxSummaryRunes); s != "" {
			out += fmt.Sprintf("\n**摘要**：%s", s)
		}
	}
	return out
}

// feishuBatchLine 渲染汇总卡片里的一条。
func feishuBatchLine(it Item, index int) string {
	line := fmt.Sprintf("**%d. %s · %s**", index, it.Tag(), markdownText(it.Title(), 0))
	if it.Project != "" {
		line += " — " + markdownText(it.Project, 0)
	}
	return line
}
