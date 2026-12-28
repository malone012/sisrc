package honeypot

import (
	"net"
	"strings"

	"github.com/dukeimp/sisrc/internal/db"
)

// publicServiceCollectionAuthorities are third-party endpoints commonly used by
// decoy pages to collect visitor network or identity signals. A redirect to one
// of them is behavioral evidence, not an automatic target verdict, and the list
// does not by itself authorize blocking ordinary requests.
var publicServiceCollectionAuthorities = []string{
	"api.fpjs.io",
	"api.ip.sb",
	"api.sjpf.io",
	"baidu.com",
	"cmpassport.com",
	"enrichgw.10010.com",
	"hmrz.wo.cn",
	"i.qr.weibo.cn",
	"id.mail.wo.cn",
	"id6.me",
	"ipip.iask.cn",
	"mdn.open.wo.cn",
	"m.game.weibo.cn",
	"nishub1.10010.com",
	"nisportal.10010.com",
	"open.e.189.cn",
	"wostore.cn",
	"weibo.com",
	"xiaohongshu.com",
	"yy.com",
	"zzx9.cn",
}

// PublicServiceCollectionDestination reports whether host is a public-service
// collection authority or one of its subdomains.
func PublicServiceCollectionDestination(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if db.DomainKey(host) == "" {
		return false
	}
	for _, authority := range publicServiceCollectionAuthorities {
		if host == authority || strings.HasSuffix(host, "."+authority) {
			return true
		}
	}
	return false
}

func parseIP(host string) net.IP {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	return net.ParseIP(host)
}

// IsPrivateOrReservedAddress reports non-public destinations (loopback, RFC1918,
// link-local, CGNAT, multicast, etc.) used by target-induced access decisions.
func IsPrivateOrReservedAddress(host string) bool {
	ip := parseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	// CGNAT 100.64.0.0/10
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
	}
	return false
}
