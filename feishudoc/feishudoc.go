// Package feishudoc 把平台报告发布到飞书知识库（wiki）。
//
// 发布 = 确保项目节点存在（在配置的父节点下按项目名找/建一级节点）→ 建一篇
// docx 并写入 markdown 转换出的 block → 把操作员加为可编辑协作者 → 返回 wiki
// 链接。凭据来自飞书应用模式通道的 config（app_id / app_secret / wiki_space /
// wiki_node / wiki_base_url），token 复用 notify 包的租户 token 缓存，出网走
// notify.DoJSON（同一套拨号守卫与错误脱敏）。
//
// 本包不做准入：能否发布由调用方（notify 通道勾选 auto_report）决定，这里只
// 提供能力与保存时的只读权限检查（CheckAccess）。
package feishudoc

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/c1ayooo/4znotify/notify"
)

// Publish 把一份 markdown 报告发布到知识库，返回 wiki 链接。
// project 是节点归属的项目名；title 是文档标题；collaborator 为空时授权给
// 应用负责人（负责人不可发时跳过授权，只返回链接——链接能否打开由知识库
// 空间的成员可见性决定，这不是发布失败）。
func Publish(ctx context.Context, cfg map[string]any, project, title, markdown, collaborator string) (string, error) {
	c, err := parseConfig(cfg)
	if err != nil {
		return "", notify.Permanent(err)
	}
	spaceID, err := resolveSpace(ctx, c, c.Space)
	if err != nil {
		return "", err
	}
	parent, err := resolveParent(ctx, c, spaceID, c.Node)
	if err != nil {
		return "", err
	}
	node, err := ensureChildNode(ctx, c, spaceID, parent, project)
	if err != nil {
		return "", err
	}
	doc, err := createDoc(ctx, c, spaceID, node, title)
	if err != nil {
		return "", err
	}
	if err := c.writeBlocks(ctx, doc.ObjToken, markdownToBlocks(markdown)); err != nil {
		c.trashDoc(ctx, doc.ObjToken) // 半成品不留给重试堆重复
		return "", err
	}
	if collaborator == "" {
		collaborator, err = notify.FeishuAppOwnerOpenID(ctx, c.AppID, c.AppSecret)
		if err != nil {
			c.trashDoc(ctx, doc.ObjToken)
			return "", err
		}
	}
	if collaborator != "" {
		if err := grantEdit(ctx, c, node.NodeToken, doc.ObjToken, collaborator); err != nil {
			c.trashDoc(ctx, doc.ObjToken)
			return "", err
		}
	}
	if doc.URL != "" {
		return doc.URL, nil
	}
	return docLink(c, node.NodeToken), nil
}

// CheckAccess 是保存配置时的只读权限校验：能解析到知识库空间、父节点存在。
// 不做任何写操作——真正的建节点/建文档在发布时发生。
func CheckAccess(ctx context.Context, cfg map[string]any) error {
	c, err := parseConfig(cfg)
	if err != nil {
		return err
	}
	spaceID, err := resolveSpace(ctx, c, c.Space)
	if err != nil {
		return err
	}
	if _, err := resolveParent(ctx, c, spaceID, c.Node); err != nil {
		return err
	}
	return nil
}

// ---- 配置 ----

type config struct {
	AppID, AppSecret string
	Space            string // 知识库名称
	Node             string // 父节点标题，空=空间根
	BaseURL          string // wiki 链接域名兜底
}

func parseConfig(cfg map[string]any) (config, error) {
	c := config{
		AppID:     str(cfg, "app_id"),
		AppSecret: str(cfg, "app_secret"),
		Space:     str(cfg, "wiki_space"),
		Node:      str(cfg, "wiki_node"),
		BaseURL:   strings.TrimRight(str(cfg, "wiki_base_url"), "/"),
	}
	if c.AppID == "" || c.AppSecret == "" {
		return c, fmt.Errorf("自动报告依赖飞书应用模式：缺 App ID 或 App Secret")
	}
	if c.Space == "" {
		return c, fmt.Errorf("缺少知识库名称（wiki_space）")
	}
	return c, nil
}

func str(cfg map[string]any, key string) string {
	s, _ := cfg[key].(string)
	return strings.TrimSpace(s)
}

func docLink(c config, nodeToken string) string {
	base := c.BaseURL
	if base == "" {
		// 飞书的通用链接域，未配置租户域名时的兜底；飞书会按租户跳转。
		base = "https://feishu.cn"
	}
	return base + "/wiki/" + nodeToken
}

// ---- 飞书开放平台调用 ----

// api 一次带 token 的 GET/POST。飞书把业务错误放在 HTTP 200 的 body 里
// （code != 0），统一在这里翻译。
func (c config) api(ctx context.Context, method, path string, query map[string]string, payload any, out any) error {
	return c.apiWith(ctx, notify.DoJSON, method, path, query, payload, out)
}

func (c config) apiWith(ctx context.Context, do func(context.Context, string, string, map[string]string, any) ([]byte, error), method, path string, query map[string]string, payload any, out any) error {
	full := notify.FeishuAPIBase + path
	if len(query) > 0 {
		q := url.Values{}
		for k, v := range query {
			q.Set(k, v)
		}
		full += "?" + q.Encode()
	}
	token, err := notify.FeishuTenantToken(ctx, c.AppID, c.AppSecret, false)
	if err != nil {
		return err
	}
	raw, err := do(ctx, method, full, map[string]string{"Authorization": "Bearer " + token}, payload)
	if err != nil {
		return err
	}
	var res struct {
		Code int             `json:"code"`
		Msg  string          `json:"msg"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return fmt.Errorf("解析飞书响应失败: %w (%s)", err, oneline(raw))
	}
	if res.Code != 0 {
		// 凭据/参数/权限类错误重试无意义；频率限制交由上层退避（同通知渠道语义）。
		return notify.Permanent(fmt.Errorf("飞书 API %s 失败（%d）: %s", path, res.Code, res.Msg))
	}
	if out != nil && len(res.Data) > 0 {
		return json.Unmarshal(res.Data, out)
	}
	return nil
}

func (c config) get(ctx context.Context, path string, query map[string]string, out any) error {
	return c.api(ctx, "GET", path, query, nil, out)
}

func (c config) post(ctx context.Context, path string, query map[string]string, payload, out any) error {
	return c.api(ctx, "POST", path, query, payload, out)
}

// postFull 同 post，但不按投递口径截断响应。children 写入会把写入的 block
// 原样回显，轻松超过 8KiB——截断的 JSON 解析到一半就断，明明 code=0 也被
// 判成失败。
func (c config) postFull(ctx context.Context, path string, query map[string]string, payload, out any) error {
	return c.apiWith(ctx, notify.DoJSONFull, "POST", path, query, payload, out)
}

type spaceItem struct {
	SpaceID string `json:"space_id"`
	Name    string `json:"name"`
}

// resolveSpace 按名称解析知识库 space_id。名称在应用可见范围内应唯一；
// 重名取第一个并在错误里提示。
func resolveSpace(ctx context.Context, c config, name string) (string, error) {
	var found string
	pageToken := ""
	for {
		var out struct {
			Items     []spaceItem `json:"items"`
			PageToken string      `json:"page_token"`
			HasMore   bool        `json:"has_more"`
		}
		q := map[string]string{"page_size": "50"}
		if pageToken != "" {
			q["page_token"] = pageToken
		}
		if err := c.get(ctx, "/open-apis/wiki/v2/spaces", q, &out); err != nil {
			return "", fmt.Errorf("读取知识库列表失败（应用可能未被加入任何知识库空间）: %w", err)
		}
		for _, s := range out.Items {
			if s.Name == name {
				if found != "" && found != s.SpaceID {
					return "", notify.Permanent(fmt.Errorf("知识库名称 %q 不唯一，请在 wiki_space 里改用可区分的名称", name))
				}
				found = s.SpaceID
			}
		}
		if !out.HasMore || out.PageToken == "" {
			break
		}
		pageToken = out.PageToken
	}
	if found == "" {
		return "", notify.Permanent(fmt.Errorf("找不到知识库 %q：请确认应用已被加入该知识库空间，且名称逐字一致", name))
	}
	return found, nil
}

type nodeItem struct {
	NodeToken string `json:"node_token"`
	ObjToken  string `json:"obj_token"`
	ObjType   string `json:"obj_type"`
	Title     string `json:"title"`
	HasChild  bool   `json:"has_child"`
	// URL 是飞书回传的该节点完整链接（含租户域名）。发布链接优先用它，
	// 配置的 wiki_base_url 只做没有 url 时的兜底。
	URL string `json:"url"`
}

// listNodes 列出某父节点（空=空间根）下的直接子节点。
func (c config) listNodes(ctx context.Context, spaceID, parent string) ([]nodeItem, error) {
	var out []nodeItem
	pageToken := ""
	for {
		var page struct {
			Items     []nodeItem `json:"items"`
			PageToken string     `json:"page_token"`
			HasMore   bool       `json:"has_more"`
		}
		q := map[string]string{"page_size": "50"}
		if parent != "" {
			q["parent_node_token"] = parent
		}
		if pageToken != "" {
			q["page_token"] = pageToken
		}
		if err := c.get(ctx, "/open-apis/wiki/v2/spaces/"+url.PathEscape(spaceID)+"/nodes", q, &page); err != nil {
			return nil, fmt.Errorf("读取知识库节点失败: %w", err)
		}
		out = append(out, page.Items...)
		if !page.HasMore || page.PageToken == "" {
			break
		}
		pageToken = page.PageToken
	}
	return out, nil
}

// resolveParent 返回父节点的 node_token；父节点留空表示空间根（返回空串）。
func resolveParent(ctx context.Context, c config, spaceID, title string) (string, error) {
	if title == "" {
		return "", nil
	}
	nodes, err := c.listNodes(ctx, spaceID, "")
	if err != nil {
		return "", err
	}
	for _, n := range nodes {
		if n.Title == title {
			return n.NodeToken, nil
		}
	}
	return "", notify.Permanent(fmt.Errorf("找不到父节点 %q：请确认名称逐字一致，或留空写到知识库根", title))
}

// ensureChildNode 在 parent 下按标题找子节点，找不到就建一个。项目节点是
// 纯组织节点，obj_type 用 docx（飞书要求节点必须挂一种对象）；
// node_type=origin 表示这是原始节点而非知识库间迁移的引用。
func ensureChildNode(ctx context.Context, c config, spaceID, parent, title string) (nodeItem, error) {
	nodes, err := c.listNodes(ctx, spaceID, parent)
	if err != nil {
		return nodeItem{}, err
	}
	for _, n := range nodes {
		if n.Title == title {
			return n, nil
		}
	}
	body := map[string]any{"title": title, "obj_type": "docx", "node_type": "origin"}
	if parent != "" {
		body["parent_node_token"] = parent
	}
	var out struct {
		Node nodeItem `json:"node"`
	}
	if err := c.post(ctx, "/open-apis/wiki/v2/spaces/"+url.PathEscape(spaceID)+"/nodes", nil, body, &out); err != nil {
		return nodeItem{}, fmt.Errorf("创建项目节点 %q 失败: %w", title, err)
	}
	return out.Node, nil
}

type createdDoc struct {
	NodeToken string `json:"node_token"`
	ObjToken  string `json:"obj_token"` // docx document_id
	URL       string `json:"url"`
}

// createDoc 在项目节点下新建一篇 docx。
func createDoc(ctx context.Context, c config, spaceID string, parent nodeItem, title string) (createdDoc, error) {
	body := map[string]any{"title": title, "obj_type": "docx", "node_type": "origin", "parent_node_token": parent.NodeToken}
	var out struct {
		Node createdDoc `json:"node"`
	}
	if err := c.post(ctx, "/open-apis/wiki/v2/spaces/"+url.PathEscape(spaceID)+"/nodes", nil, body, &out); err != nil {
		return createdDoc{}, fmt.Errorf("创建文档 %q 失败: %w", title, err)
	}
	return out.Node, nil
}

// writeBlocks 把 block 批量追加到文档末尾。走「根块 children」端点
// （blocks/{block_id}/children，根块 id = 文档 id）：单次上限 50 个 block，
// 超出分批；document_revision_id=-1 表示无并发写时的最新版。
func (c config) writeBlocks(ctx context.Context, documentID string, blocks []map[string]any) error {
	escaped := url.PathEscape(documentID)
	path := "/open-apis/docx/v1/documents/" + escaped + "/blocks/" + escaped + "/children"
	for start := 0; start < len(blocks); start += 50 {
		end := start + 50
		if end > len(blocks) {
			end = len(blocks)
		}
		body := map[string]any{"index": -1, "children": blocks[start:end]}
		if err := c.postFull(ctx, path, map[string]string{"document_revision_id": "-1"}, body, nil); err != nil {
			return fmt.Errorf("写入文档内容失败: %w", err)
		}
	}
	return nil
}

// grantEdit 把协作者加为可编辑。wiki 文档的可见性挂在 wiki 节点上
// （type=wiki）；对底层 docx 授权（type=docx）作为兜底——不同租户的权限
// 继承配置不同，只挂一处可能依然看不到。
func grantEdit(ctx context.Context, c config, nodeToken, objToken, openID string) error {
	body := map[string]any{"member_type": "openid", "member_id": openID, "perm": "edit"}
	for _, target := range []struct{ token, typ string }{{nodeToken, "wiki"}, {objToken, "docx"}} {
		q := map[string]string{"type": target.typ, "need_notification": "false"}
		path := "/open-apis/drive/v1/permissions/" + url.PathEscape(target.token) + "/members"
		if err := c.post(ctx, path, q, body, nil); err == nil {
			return nil
		}
	}
	// 两个目标都失败时重试一次 wiki 目标拿原始错误。
	q := map[string]string{"type": "wiki", "need_notification": "false"}
	return c.post(ctx, "/open-apis/drive/v1/permissions/"+url.PathEscape(nodeToken)+"/members", q, body, nil)
}

// trashDoc 把刚创建、尚未发布成功的文档打进回收站（尽力而为，失败不掩盖
// 原始错误）。wiki 空壳节点没有删除 API，但底层文档进回收站后壳就无害了。
func (c config) trashDoc(ctx context.Context, objToken string) {
	_ = c.api(ctx, "DELETE", "/open-apis/drive/v1/files/"+url.PathEscape(objToken), map[string]string{"type": "docx"}, nil, nil)
}

func oneline(b []byte) string {
	s := strings.ReplaceAll(string(b), "\n", " ")
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// ---- markdown → 飞书 block ----

// markdownToBlocks 做受限的 markdown 转换：标题、段落、无序/有序列表、
// 代码块、引用。报告正文由 skill 约束在这套元素内（见 zrcin-vuln-report），
// 不追求覆盖整个 markdown 语法——图片与表格不转换（原样当段落文本，
// 报告里的证据引用是文件名，不是可渲染对象）。
func markdownToBlocks(md string) []map[string]any {
	var blocks []map[string]any
	lines := strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		switch {
		case strings.HasPrefix(line, "```"):
			var code []string
			for i++; i < len(lines) && !strings.HasPrefix(lines[i], "```"); i++ {
				code = append(code, lines[i])
			}
			blocks = append(blocks, codeBlock(strings.Join(code, "\n")))
		case strings.HasPrefix(line, "#"):
			level := 0
			for level < len(line) && line[level] == '#' {
				level++
			}
			if level > 8 {
				level = 8
			}
			blocks = append(blocks, headingBlock(level, line[level:]))
		case strings.HasPrefix(line, "> "):
			blocks = append(blocks, simpleBlock(15, "quote", line[2:]))
		case strings.HasPrefix(line, "- "):
			blocks = append(blocks, simpleBlock(12, "bullet", line[2:]))
		case orderedPrefix(line):
			blocks = append(blocks, simpleBlock(13, "ordered", line[orderedPrefixLen(line):]))
		case strings.TrimSpace(line) == "":
			// 空行不产生 block：飞书段落自带间距。
		default:
			blocks = append(blocks, simpleBlock(2, "text", line))
		}
	}
	return blocks
}

func orderedPrefix(line string) bool {
	for i := 0; i < len(line); i++ {
		if line[i] < '0' || line[i] > '9' {
			return i > 0 && i+1 < len(line) && line[i] == '.' && line[i+1] == ' '
		}
	}
	return false
}

func orderedPrefixLen(line string) int {
	for i := 0; i < len(line); i++ {
		if line[i] == '.' {
			return i + 2
		}
	}
	return 0
}

func headingBlock(level int, content string) map[string]any {
	inner := fmt.Sprintf("heading%d", level)
	return map[string]any{
		"block_type": level + 2,
		inner:        map[string]any{"elements": inlineElements(content), "style": map[string]any{}},
	}
}

func simpleBlock(blockType int, field, content string) map[string]any {
	return map[string]any{
		"block_type": blockType,
		field:        map[string]any{"elements": inlineElements(content), "style": map[string]any{}},
	}
}

func codeBlock(content string) map[string]any {
	return map[string]any{
		"block_type": 14,
		"code": map[string]any{
			// language=1（PLAINTEXT）。报告里的请求/响应片段不需要语法高亮。
			"elements": []any{run(content, nil)},
			"style":    map[string]any{"language": 1},
		},
	}
}

// inlineElements 解析行内 **加粗**、`代码`、[文本](链接)。解析不出来就当
// 纯文本——宁可损失样式也不能丢字。
func inlineElements(s string) []any {
	var out []any
	var buf strings.Builder
	style := map[string]any{}
	flush := func() {
		if buf.Len() > 0 {
			out = append(out, run(buf.String(), style))
			buf.Reset()
			style = map[string]any{}
		}
	}
	for i := 0; i < len(s); {
		switch {
		case strings.HasPrefix(s[i:], "**"):
			j := strings.Index(s[i+2:], "**")
			if j < 0 {
				buf.WriteString("**")
				i += 2
				continue
			}
			flush()
			out = append(out, run(s[i+2:i+2+j], map[string]any{"bold": true}))
			i += 2 + j + 2
		case s[i] == '`':
			j := strings.IndexByte(s[i+1:], '`')
			if j < 0 {
				buf.WriteByte('`')
				i++
				continue
			}
			flush()
			out = append(out, run(s[i+1:i+1+j], map[string]any{"inline_code": true}))
			i += j + 2
		case strings.HasPrefix(s[i:], "["):
			j := strings.Index(s[i:], "](")
			if j < 0 {
				buf.WriteByte('[')
				i++
				continue
			}
			k := strings.IndexByte(s[i+j+2:], ')')
			if k < 0 {
				buf.WriteByte('[')
				i++
				continue
			}
			flush()
			text, link := s[i+1:i+j], s[i+j+2:i+j+2+k]
			// 飞书的 link.url 只收绝对 http(s) 地址，塞相对路径整个文档
			// 被拒（1770006 schema mismatch）。报告里的证据相对链接在 wiki
			// 里本来也点不开，降级成纯文本，一字不丢。
			style := map[string]any{}
			if strings.HasPrefix(link, "http://") || strings.HasPrefix(link, "https://") {
				style["link"] = map[string]any{"url": link}
			}
			out = append(out, run(text, style))
			i += j + 2 + k + 1
		default:
			buf.WriteByte(s[i])
			i++
		}
	}
	flush()
	if len(out) == 0 {
		out = append(out, run("", nil))
	}
	return out
}

func run(content string, style map[string]any) map[string]any {
	e := map[string]any{"text_run": map[string]any{"content": content}}
	if len(style) > 0 {
		e["text_run"].(map[string]any)["text_element_style"] = style
	}
	return e
}
