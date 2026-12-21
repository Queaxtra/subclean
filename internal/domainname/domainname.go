// Package domainname contains small, dependency-free helpers for working with
// DNS names across subclean checkers.
package domainname

import (
	"net"
	"strings"
)

// multiLabelSuffixes lists common public-suffix registry boundaries that need
// three labels for a registrable domain. It intentionally covers the frequent
// ccTLD second-level registries rather than shipping the full Public Suffix
// List.
var multiLabelSuffixes = map[string]bool{
	"ac.uk": true, "co.uk": true, "gov.uk": true, "ltd.uk": true, "me.uk": true, "net.uk": true, "org.uk": true, "plc.uk": true, "sch.uk": true,
	"com.tr": true, "net.tr": true, "org.tr": true, "gen.tr": true, "biz.tr": true, "info.tr": true, "web.tr": true,
	"com.au": true, "net.au": true, "org.au": true, "edu.au": true, "gov.au": true, "id.au": true,
	"co.jp": true, "ne.jp": true, "or.jp": true, "ac.jp": true, "go.jp": true, "ed.jp": true,
	"com.br": true, "net.br": true, "org.br": true, "gov.br": true, "edu.br": true,
	"com.cn": true, "net.cn": true, "org.cn": true, "gov.cn": true, "edu.cn": true,
	"com.mx": true, "org.mx": true, "gob.mx": true, "edu.mx": true,
	"co.in": true, "net.in": true, "org.in": true, "gov.in": true, "ac.in": true, "edu.in": true,
	"co.nz": true, "net.nz": true, "org.nz": true, "govt.nz": true, "ac.nz": true,
	"co.za": true, "org.za": true, "gov.za": true, "ac.za": true, "net.za": true,
	"com.sg": true, "net.sg": true, "org.sg": true, "gov.sg": true, "edu.sg": true,
	"com.hk": true, "net.hk": true, "org.hk": true, "gov.hk": true, "edu.hk": true,
	"co.kr": true, "or.kr": true, "go.kr": true, "ac.kr": true, "ne.kr": true,
	"com.ar": true, "net.ar": true, "org.ar": true, "gov.ar": true, "edu.ar": true,
	"com.tw": true, "net.tw": true, "org.tw": true, "gov.tw": true, "edu.tw": true,
	"co.id": true, "or.id": true, "ac.id": true, "go.id": true, "web.id": true,
	"com.my": true, "net.my": true, "org.my": true, "gov.my": true, "edu.my": true,
	"co.il": true, "org.il": true, "ac.il": true, "gov.il": true, "net.il": true,
	"com.ua": true, "net.ua": true, "org.ua": true, "gov.ua": true, "edu.ua": true,
	"com.pl": true, "net.pl": true, "org.pl": true, "gov.pl": true, "edu.pl": true,
	"com.co": true, "net.co": true, "org.co": true, "gov.co": true, "edu.co": true,
	"com.vn": true, "net.vn": true, "org.vn": true, "gov.vn": true, "edu.vn": true,
	"com.ph": true, "net.ph": true, "org.ph": true, "gov.ph": true, "edu.ph": true,
	"com.pk": true, "net.pk": true, "org.pk": true, "gov.pk": true, "edu.pk": true,
	"com.eg": true, "net.eg": true, "org.eg": true, "gov.eg": true, "edu.eg": true,
	"com.sa": true, "net.sa": true, "org.sa": true, "gov.sa": true, "edu.sa": true,
	"co.th": true, "or.th": true, "ac.th": true, "go.th": true, "in.th": true,
}

// BaseDomain returns the registrable ("eTLD+1") portion of host. It uses a
// compact list of multi-label public suffixes and falls back to the last two
// labels, which is enough to decide which domain registration a host or a
// dangling CNAME destination depends on.
func BaseDomain(host string) string {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return ""
	}
	if net.ParseIP(host) != nil {
		return host
	}
	labels := strings.Split(host, ".")
	if len(labels) <= 2 {
		return host
	}
	lastTwo := labels[len(labels)-2] + "." + labels[len(labels)-1]
	if multiLabelSuffixes[lastTwo] && len(labels) >= 3 {
		return labels[len(labels)-3] + "." + lastTwo
	}
	return lastTwo
}
