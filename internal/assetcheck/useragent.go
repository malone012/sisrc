package assetcheck

// Adaptation of aisrc/internal/useragent.Current. Reads the UA dictionary from
// settings (same keys), rotates by time slice.

import (
	"context"
	"strconv"
	"strings"
	"time"
)

const defaultUADict = `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36
Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36 Edg/122.0.0.0
Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:123.0) Gecko/20100101 Firefox/123.0
Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36
Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15
Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1
Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Mobile Safari/537.36`

func parseUAList(raw string) []string {
	out := []string{}
	for _, ln := range strings.Split(raw, "\n") {
		if ln = strings.TrimSpace(ln); ln != "" && !strings.HasPrefix(ln, "#") {
			out = append(out, ln)
		}
	}
	return out
}

func currentUA(ctx context.Context, db Store) string {
	var raw string
	if db != nil {
		s := db.Settings(ctx)
		raw = strings.TrimSpace(s["user_agent_dict"])
		if raw == "" {
			raw = strings.TrimSpace(s["scan_user_agent"])
		}
	}
	list := parseUAList(raw)
	if len(list) == 0 {
		list = parseUAList(defaultUADict)
	}
	rotateSec := int64(10 * 60)
	if db != nil {
		if n, err := strconv.Atoi(strings.TrimSpace(db.Settings(ctx)["ua_rotate_min"])); err == nil && n >= 1 && n <= 1440 {
			rotateSec = int64(n) * 60
		}
	}
	slot := time.Now().Unix() / rotateSec
	idx := int(slot % int64(len(list)))
	if idx < 0 {
		idx += len(list)
	}
	return list[idx]
}
