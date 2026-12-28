package assetintel

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	Concurrency = envInt("SISRC_ASSETINTEL_CONCURRENCY", defaultProbeConcurrency())

	SubdomainEnumConcurrency = envInt("SISRC_ASSETINTEL_DNS_CONCURRENCY", defaultDNSConcurrency())

	// 外部数据源并发：源数量扩展后（6 搜索引擎 + 6 测绘 + 被动 DNS + 代码托管…），
	// 适度提高到 8 让多源多根域并行铺开；对限流敏感源（GitHub/GitLab）各有独立 sem 兜底。
	ExtConcurrency = envInt("SISRC_ASSETINTEL_EXT_CONCURRENCY", 8)

	ProgressFlushMS = envInt("SISRC_ASSETINTEL_PROGRESS_FLUSH_MS", 150)
)

func defaultProbeConcurrency() int {
	n := runtime.GOMAXPROCS(0) * 2
	if n < 12 {
		n = 12
	}
	// 探测并发上限 40 → 64：资产发现阶段判活/取标题都是短 RTT 小包，
	// 机器跑得动就该让它们并行铺，而不是排队等。
	if n > 64 {
		n = 64
	}
	return n
}

func defaultDNSConcurrency() int {
	n := runtime.GOMAXPROCS(0) * 8
	if n < 64 {
		n = 64
	}
	// 子域名枚举是纯 DNS 查询，256 → 512 让大字典目标少等几轮。
	if n > 512 {
		n = 512
	}
	return n
}

// familyBudget 估算一个被动源家族的总时间预算：按 (任务数/并发) × 单任务超时，
// 再夹在 [minBudget, maxBudget] 区间。任务排队过多时到点即停，避免源数量扩展后
// 被动阶段墙钟时间失控。
func familyBudget(tasks, perTaskTimeoutMS int, concurrency int) time.Duration {
	if concurrency <= 0 {
		concurrency = 4
	}
	rounds := (tasks + concurrency - 1) / concurrency
	if rounds < 1 {
		rounds = 1
	}
	ms := rounds * perTaskTimeoutMS
	const minMS = 8000
	const maxMS = 30000
	if ms < minMS {
		ms = minMS
	}
	if ms > maxMS {
		ms = maxMS
	}
	return time.Duration(ms) * time.Millisecond
}

func envInt(key string, def int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v <= 0 {
		return def
	}
	return v
}

func envStr(key string, def string) string {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	return raw
}

func envBool(key string, def bool) bool {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	switch strings.ToLower(raw) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return def
}

type progressCounter struct {
	done     atomic.Int64
	resolved atomic.Int64
	alive    atomic.Int64
	dead     atomic.Int64
	extra    atomic.Int64
}

func (p *progressCounter) flush(jobID string) int64 {
	if p == nil {
		return 0
	}
	done := p.done.Load()
	p.resolved.Swap(0)
	return done
}

func (p *progressCounter) flusher(jobID string) (stop func()) {
	if p == nil {
		return func() {}
	}
	done := make(chan struct{})
	var once sync.Once
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		ticker := time.NewTicker(time.Duration(ProgressFlushMS) * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				p.flush(jobID)
			}
		}
	}()
	return func() {
		once.Do(func() {
			close(done)
			<-finished
			p.flush(jobID)
		})
	}
}
