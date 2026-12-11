package notify

import (
	"context"
	"strings"
	"sync"
	"time"
)

// 投递状态机：pending → sent | failed（failed 可经 API 手动重试回 pending）。
const (
	StatePending = "pending"
	StateSent    = "sent"
	StateFailed  = "failed"
)

// maxDeliveries 是投递历史的环形上限。投递记录是运维观察用的易失数据，
// 存内存即可，重启清空——不为此引入实例级数据库。
const maxDeliveries = 500

// maxQueue 是事件队列上限：超出即丢弃最旧并计数，防止故障风暴把内存打爆。
const maxQueue = 1024

// realtimeBatchPerTick 限制单通道每轮 tick 的即时投递次数。
const realtimeBatchPerTick = 5

// attemptDelays 是瞬时失败的退避序列；耗尽（3 次）即标 failed。
var attemptDelays = []time.Duration{time.Second, 5 * time.Second, 30 * time.Second}

// immediateEvents 是「即时事件」集合：这些事件在汇总（digest）通道上也绕过
// 汇总窗口、单条即发——模型异常暂停意味着宿主已经停住，等一个汇总周期再报，
// 操作员面对的就是一段无人推进的静默。判定只发生在 fan-out（投递展开）层：
// 逐条事件 × 通道时查一次集合，把结果记进投递记录；投递阶段只认记录标志，
// 不再回查事件类型，普通事件的攒批路径不感知这个集合。
var immediateEvents = map[string]bool{
	EventModelFaultPause: true,
}

// Delivery 是一次「事件 × 通道」的投递记录。
type Delivery struct {
	ID          string    `json:"id"`
	ChannelID   string    `json:"channel_id"`
	ChannelName string    `json:"channel_name"`
	Mode        string    `json:"mode"`
	EventKind   string    `json:"event_kind"`
	EventLabel  string    `json:"event_label"`
	Title       string    `json:"title"`
	Project     string    `json:"project,omitempty"`
	Severity    string    `json:"severity,omitempty"`
	State       string    `json:"state"`
	Attempts    int       `json:"attempts"`
	LastError   string    `json:"last_error,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	BatchID     string    `json:"batch_id,omitempty"`

	// snapshot 不参与 JSON 序列化，仅供引擎渲染 Item。
	snapshot Snapshot
	// details 是已经按通道勾选过滤过的结构化字段，同样不参与 JSON 序列化。
	// 在 fan-out 时定格，投递阶段（含汇总）只按这份集合渲染。
	details []Detail
	// immediate 是 fan-out 时的判定结果：事件属于即时事件集合且通道为汇总
	// 模式。投递阶段据此让这条记录绕过汇总窗口单条即发。
	immediate bool
}

// DeliverySink 接收投递记录的每次状态变化（创建 pending、每次 finish 的
// 结果、手动重试复位）。宿主决定落盘形态与保留策略；nil 时不落，引擎内存
// 态语义不变。Record 必须快速返回且**不得回调引擎**（调用点在引擎锁内）。
type DeliverySink interface {
	Record(d Delivery)
}

// Engine 是投递引擎：消费 Emit 的事件，按通道勾选的内容 fan-out 成投递记录，
// 再按模式（realtime/digest）与限流节奏发送。单 goroutine 驱动。
type Engine struct {
	store *Store
	// Sink 是投递历史的持久化挂点。引擎内存态只为当前进程的调度服务
	// （队列、退避、限流时刻表），历史的真值归宿主管。
	Sink DeliverySink
	// names 把 projectID 翻译成展示名；links 把事件翻译成详情回链。
	// 两者由 hub 注入，本包不认识项目存储与前端路由。
	names func(projectID string) string
	links func(s Snapshot) string

	mu         sync.Mutex
	events     []Snapshot
	dropped    int
	deliveries []Delivery // 追加序；超过 maxDeliveries 从头部裁剪
	nextAt     map[string]time.Time
	lastSend   map[string]time.Time
}

// NewEngine 创建引擎。names/links 可为 nil。
func NewEngine(store *Store, names func(string) string, links func(Snapshot) string) *Engine {
	if names == nil {
		names = func(string) string { return "" }
	}
	if links == nil {
		links = func(Snapshot) string { return "" }
	}
	return &Engine{
		store:    store,
		names:    names,
		links:    links,
		nextAt:   map[string]time.Time{},
		lastSend: map[string]time.Time{},
	}
}

// Emit 记录一条待通知事件。**盲插**：不做任何过滤匹配——过滤发生在 fan-out，
// 这样事件写入端不依赖通道配置的存在与正确性。任何地方都可以放心调用。
func (e *Engine) Emit(kind, ref, projectID, title, summary, severity string) {
	e.EmitSnapshot(Snapshot{
		Kind: kind, RefID: ref, ProjectID: projectID,
		Title: title, Summary: summary, Severity: severity,
	})
}

// EmitSnapshot 记录一条完整快照（可携带 Details）。供宿主发送带结构化字段的
// 事件；仍然要求事件类型合法，非法类型静默丢弃，与 Emit 一致。
func (e *Engine) EmitSnapshot(s Snapshot) {
	if !ValidEvent(s.Kind) {
		return
	}
	// 事件在队列里异步等待 fan-out；复制 Details，避免调用方复用切片后
	// 通知内容在投递前被悄悄改写。
	if len(s.Details) > 0 {
		s.Details = append([]Detail(nil), s.Details...)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.events) >= maxQueue {
		e.events = e.events[1:]
		e.dropped++
	}
	e.events = append(e.events, s)
}

// DroppedEvents 返回因队列满而丢弃的事件数（运维观察用）。
func (e *Engine) DroppedEvents() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.dropped
}

// Deliveries 返回投递历史的拷贝（旧→新）。
func (e *Engine) Deliveries() []Delivery {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]Delivery, len(e.deliveries))
	copy(out, e.deliveries)
	return out
}

// Retry 把失败投递放回待发队列。
func (e *Engine) Retry(id string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.nextAt, id)
	for i := range e.deliveries {
		d := &e.deliveries[i]
		if d.ID == id && d.State == StateFailed {
			d.State = StatePending
			d.Attempts = 0
			d.LastError = ""
			d.UpdatedAt = time.Now()
			e.recordSync(*d)
			return true
		}
	}
	return false
}

// Run 驱动引擎，直到 ctx 取消。每 tickSec 一轮：fan-out → 投递。
func (e *Engine) Run(ctx context.Context, tickSec int) {
	if tickSec <= 0 {
		tickSec = 3
	}
	t := time.NewTicker(time.Duration(tickSec) * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			e.step(time.Now())
		}
	}
}

type channelUnavailableError struct{ kind string }

func (e *channelUnavailableError) Error() string { return "不支持的通道类型 " + e.kind }

// TestChannel 同步发一条测试消息，返回渠道的原始错误（API 层 502 透传）。
func (e *Engine) TestChannel(ctx context.Context, c ChannelConfig) error {
	ch, ok := Get(c.Kind)
	if !ok {
		return Permanent(&channelUnavailableError{kind: c.Kind})
	}
	base := e.store.View().BaseURL
	m := Message{Items: []Item{{
		Kind: "test", KindLabel: "测试",
		Name:    "4zrcin 测试通知",
		Project: e.names(""),
		Summary: "这是一条来自通知中心的测试消息，收到即表示通道配置有效。",
	}}}
	if base != "" {
		m.HomeURL = base
	}
	_, err := ch.Send(ctx, c.Config, m)
	return err
}

// step 是一轮：fan-out → 投递。
func (e *Engine) step(now time.Time) {
	e.fanOut(now)
	e.deliver(now)
}

// fanOut 取出积压事件，为每个启用通道生成投递记录。
// 事件写入端盲插，过滤在这里做：通道未勾选该事件类型 → 跳过；
// MinSeverity 门槛只对携带级别的事件生效。
func (e *Engine) fanOut(now time.Time) {
	e.mu.Lock()
	events := e.events
	e.events = nil
	e.mu.Unlock()
	if len(events) == 0 {
		return
	}
	cfg := e.store.View()
	if !cfg.Enabled {
		return
	}
	chans := e.store.EnabledChannels()
	if len(chans) == 0 {
		return
	}
	// names() 可能持有 hub 侧锁，必须在 e.mu 之外调用，避免锁序颠倒。
	var fresh []Delivery
	for _, s := range events {
		for _, c := range chans {
			if !Match(c.Filter(), s) {
				continue
			}
			fresh = append(fresh, Delivery{
				ID: NewID(), ChannelID: c.ID, ChannelName: c.Name, Mode: c.Mode,
				EventKind: s.Kind, EventLabel: EventLabel(s.Kind),
				Title: s.Title, Project: e.names(s.ProjectID), Severity: s.Severity,
				State: StatePending, CreatedAt: now, UpdatedAt: now,
				snapshot:  s,
				details:   selectDetails(c.Filter().Details, s.Details),
				immediate: c.Mode == ModeDigest && immediateEvents[s.Kind],
			})
		}
	}
	if len(fresh) == 0 {
		return
	}
	e.mu.Lock()
	e.deliveries = append(e.deliveries, fresh...)
	if len(e.deliveries) > maxDeliveries {
		e.deliveries = e.deliveries[len(e.deliveries)-maxDeliveries:]
	}
	e.mu.Unlock()
	if e.Sink != nil {
		for _, d := range fresh {
			e.Sink.Record(d)
		}
	}
}

// recordSync 在已持有引擎锁的路径（finish/Retry）里落一条状态变化。
// Sink 契约要求不得回调引擎，所以允许在锁内调用。
func (e *Engine) recordSync(d Delivery) {
	if e.Sink != nil {
		e.Sink.Record(d)
	}
}

// deliver 按通道投递到期的记录。realtime 逐条发；digest 等最老普通记录攒够
// 周期后合成一条，展开层标记为即时的记录不进窗口、单条先发。每通道每轮先取
// 令牌，限流时不投（记录留在队列里，下轮再试）——即时事件同样守通道限流，
// 这是操作员对整条通道的保护，不因事件紧急而绕开。
func (e *Engine) deliver(now time.Time) {
	cfg := e.store.View()
	if !cfg.Enabled {
		return
	}
	for _, c := range e.store.EnabledChannels() {
		ch, ok := Get(c.Kind)
		if !ok {
			continue
		}
		due := e.pendingDue(c.ID, now)
		if len(due) == 0 || !e.takeToken(c.ID, c.RatePerMin, now) {
			continue
		}
		if c.Mode == ModeDigest {
			// 展开层已逐条判定是否绕过汇总窗口：即时记录单条先发，其余事件
			// 照旧攒批——窗口仍从最老一条普通记录起算，不被即时事件干扰。
			var flash, batch []Delivery
			for _, d := range due {
				if d.immediate {
					flash = append(flash, d)
				} else {
					batch = append(batch, d)
				}
			}
			n := len(flash)
			if n > realtimeBatchPerTick {
				n = realtimeBatchPerTick
			}
			for _, d := range flash[:n] {
				e.sendOne(ch, c, d, cfg, now)
			}
			if len(batch) == 0 {
				continue
			}
			oldest := batch[0].CreatedAt
			if now.Sub(oldest) < time.Duration(cfg.DigestMinutes)*time.Minute {
				continue
			}
			e.sendBatch(ch, c, batch, cfg, now)
			continue
		}
		n := len(due)
		if n > realtimeBatchPerTick {
			n = realtimeBatchPerTick
		}
		for _, d := range due[:n] {
			e.sendOne(ch, c, d, cfg, now)
		}
	}
}

// pendingDue 返回某通道到期可发的 pending 投递（按创建序）。
func (e *Engine) pendingDue(channelID string, now time.Time) []Delivery {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []Delivery
	for _, d := range e.deliveries {
		if d.ChannelID != channelID || d.State != StatePending {
			continue
		}
		if at, ok := e.nextAt[d.ID]; ok && now.Before(at) {
			continue
		}
		out = append(out, d)
	}
	return out
}

// takeToken 是简化令牌桶：rate>0 时两次发送至少间隔 1 分钟/rate 次。
// 返回 false 表示本轮没额度，投递记录原样留队。
func (e *Engine) takeToken(channelID string, rate int, now time.Time) bool {
	if rate <= 0 {
		return true
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	interval := time.Minute / time.Duration(rate)
	if last, ok := e.lastSend[channelID]; ok && now.Sub(last) < interval {
		return false
	}
	e.lastSend[channelID] = now
	return true
}

// sendOne 投递单条（realtime）。
func (e *Engine) sendOne(ch Channel, c ChannelConfig, d Delivery, cfg File, now time.Time) {
	m := Message{Items: []Item{e.itemFor(d)}, HomeURL: cfg.BaseURL}
	_, err := ch.Send(context.Background(), c.Config, m)
	e.finish(d.ID, err, 1, now)
}

// sendBatch 投递一批（digest）。kept 精确落账：前 kept 条 sent，其余留在
// 队列里参与下一批——被长度上限截掉的内容不能跟着标记成功。
func (e *Engine) sendBatch(ch Channel, c ChannelConfig, due []Delivery, cfg File, now time.Time) {
	if len(due) > maxDigestBatch {
		due = due[:maxDigestBatch]
	}
	items := make([]Item, 0, len(due))
	for _, d := range due {
		items = append(items, e.itemFor(d))
	}
	m := Message{Items: items, Batch: true, WindowMinutes: cfg.DigestMinutes, HomeURL: cfg.BaseURL}
	kept, err := ch.Send(context.Background(), c.Config, m)
	if err != nil {
		for _, d := range due {
			e.finish(d.ID, err, 0, now)
		}
		return
	}
	for i, d := range due {
		if i < kept {
			e.finish(d.ID, nil, 1, now)
		} else {
			// 装不下的条目不耗重试预算，直接回到待发状态。
			e.mu.Lock()
			delete(e.nextAt, d.ID)
			e.mu.Unlock()
		}
	}
}

// maxDigestBatch 是单次汇总消息的最大条数，防止极端积压撑爆一次请求。
const maxDigestBatch = 500

// finish 落投递结果。err 非 nil 时：永久失败直接 failed；瞬时失败按退避
// 序列重排，耗尽 3 次也标 failed。
func (e *Engine) finish(id string, err error, kept int, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range e.deliveries {
		d := &e.deliveries[i]
		if d.ID != id {
			continue
		}
		d.UpdatedAt = now
		if err != nil {
			d.Attempts++
			d.LastError = err.Error()
			if IsPermanent(err) || d.Attempts >= len(attemptDelays) {
				d.State = StateFailed
			} else {
				d.State = StatePending
				e.nextAt[id] = now.Add(attemptDelays[d.Attempts-1])
			}
			e.recordSync(*d)
			return
		}
		if kept <= 0 {
			return
		}
		d.State = StateSent
		d.LastError = ""
		delete(e.nextAt, id)
		e.recordSync(*d)
		return
	}
}

// itemFor 把投递记录还原成渠道渲染用的条目。回链由 hub 注入的 links 生成。
func (e *Engine) itemFor(d Delivery) Item {
	return Item{
		Kind: d.EventKind, KindLabel: d.EventLabel,
		RefID: d.snapshot.RefID, Project: d.Project,
		Name: d.Title, Severity: d.Severity,
		Summary: appendDetails(d.snapshot.Summary, d.details), DetailURL: e.links(d.snapshot),
	}
}

// detailsBlockMaxBytes 是一整段结构化字段的上限；超出后不再追加，避免详情
// 把通知正文撑爆（各渠道还有自己的正文上限）。
const detailsBlockMaxBytes = 2000

// detailValueMaxBytes 是单个字段值的字节上限。
const detailValueMaxBytes = 300

// selectDetails 按通道勾选把事件携带的 details 收窄成实际投递的集合。
// 通道未勾选（空）表示全部带上；非空时只保留命中的 key，未知 key 自然跳过
// ——这里不报错，保存时的合法性由宿主校验。
func selectDetails(selected []string, all []Detail) []Detail {
	if len(selected) == 0 {
		return all
	}
	want := make(map[string]struct{}, len(selected))
	for _, k := range selected {
		want[k] = struct{}{}
	}
	var out []Detail
	for _, d := range all {
		if _, ok := want[d.Key]; ok {
			out = append(out, d)
		}
	}
	return out
}

// appendDetails 把结构化字段按「标签：值」逐行追加到摘要之后。每个值先压成
// 单行再截断到 300 字节；整段超过 2000 字节即停止追加，保留已写入的部分。
func appendDetails(summary string, details []Detail) string {
	if len(details) == 0 {
		return summary
	}
	var b strings.Builder
	b.WriteString(summary)
	used := 0
	for _, d := range details {
		label := d.Label
		if label == "" {
			label = d.Key
		}
		line := label + "：" + TruncateBytes(OneLine(d.Value, 0), detailValueMaxBytes)
		sep := 0
		if b.Len() > 0 {
			sep = 1 // 换行分隔，摘要为空时首行不加前导换行
		}
		if used+sep+len(line) > detailsBlockMaxBytes {
			break
		}
		if sep == 1 {
			b.WriteByte('\n')
		}
		b.WriteString(line)
		used += sep + len(line)
	}
	return b.String()
}

// Stats 返回引擎概况，供 /api/notify/meta 展示。
func (e *Engine) Stats() map[string]int {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := map[string]int{"pending": 0, "sent": 0, "failed": 0, "dropped": e.dropped}
	for _, d := range e.deliveries {
		out[d.State]++
	}
	return out
}
