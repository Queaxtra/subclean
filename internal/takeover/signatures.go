package takeover

import (
	"net/http"
	"path"
	"strings"
)

// Fingerprint describes what an unclaimed resource looks like over HTTP. All
// non-zero fields must match for the fingerprint to fire.
type Fingerprint struct {
	// Status is the expected HTTP status code; 0 matches any status.
	Status int `json:"status,omitempty"`
	// BodyContains is a case-insensitive substring of the response body.
	BodyContains string `json:"body_contains,omitempty"`
	// Header names a response header that must be present.
	Header string `json:"header,omitempty"`
	// HeaderContains is a case-insensitive substring of the header value.
	// When empty, the header only has to exist.
	HeaderContains string `json:"header_contains,omitempty"`
}

// Matches reports whether the fingerprint describes the given HTTP response.
// body must already be lowercased by the caller to keep repeated checks cheap.
func (f Fingerprint) Matches(status int, header http.Header, lowerBody string) bool {
	if f.Status != 0 && f.Status != status {
		return false
	}
	if f.Header != "" {
		values := header.Values(f.Header)
		if len(values) == 0 {
			return false
		}
		if f.HeaderContains != "" {
			joined := strings.ToLower(strings.Join(values, " "))
			if !strings.Contains(joined, strings.ToLower(f.HeaderContains)) {
				return false
			}
		}
	}
	if f.BodyContains != "" && !strings.Contains(lowerBody, strings.ToLower(f.BodyContains)) {
		return false
	}
	return f.Status != 0 || f.Header != "" || f.BodyContains != ""
}

// Signature is one cloud provider's takeover profile: the CNAME patterns that
// point at it and the HTTP responses that reveal an unclaimed resource.
type Signature struct {
	Provider string `json:"provider"`
	// Patterns are CNAME target patterns. A pattern without a wildcard is a
	// plain suffix match; "*" inside a label matches any characters except a
	// dot (for example "*.s3-website-*.amazonaws.com").
	Patterns []string `json:"cname_patterns"`
	// Scheme overrides the probe scheme (default "https").
	Scheme string `json:"scheme,omitempty"`
	// Fingerprints are the HTTP GET responses that prove the resource is
	// unclaimed.
	Fingerprints []Fingerprint `json:"fingerprints,omitempty"`
	// NXDomainUnclaimed is true when the provider removes DNS for unclaimed
	// resources, making NXDOMAIN on the CNAME target proof of takeover.
	NXDomainUnclaimed bool `json:"nxdomain_unclaimed,omitempty"`
}

// MatchHost reports whether host points at this provider.
func (s Signature) MatchHost(host string) bool {
	for _, pattern := range s.Patterns {
		if matchPattern(host, pattern) {
			return true
		}
	}
	return false
}

// ProbeScheme returns the scheme used for HTTP fingerprint probes.
func (s Signature) ProbeScheme() string {
	if s.Scheme == "" {
		return "https"
	}
	return s.Scheme
}

// matchPattern matches host against pattern label by label, anchored at the
// rightmost label. Without wildcards the pattern is a subdomain suffix match.
func matchPattern(host, pattern string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	pattern = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(pattern)), ".")
	if host == "" || pattern == "" {
		return false
	}
	hostLabels := strings.Split(host, ".")
	patternLabels := strings.Split(pattern, ".")
	if len(hostLabels) < len(patternLabels) {
		return false
	}
	offset := len(hostLabels) - len(patternLabels)
	for i, want := range patternLabels {
		if want == "*" {
			continue
		}
		ok, err := path.Match(want, hostLabels[offset+i])
		if err != nil || !ok {
			return false
		}
	}
	return true
}

// DefaultSignatures is the embedded takeover signature table. Fingerprints are
// drawn from public provider responses for unclaimed sites, buckets, apps and
// distributions; they are matched only after the CNAME target already matches
// the provider's host pattern.
var DefaultSignatures = []Signature{
	{
		Provider: "Vercel",
		Patterns: []string{"*.vercel-dns.com", "*.vercel.app"},
		Fingerprints: []Fingerprint{
			{Status: 404, BodyContains: "DEPLOYMENT_NOT_FOUND"},
			{Header: "X-Vercel-Error", HeaderContains: "DEPLOYMENT_NOT_FOUND"},
			{Status: 404, BodyContains: "The deployment could not be found"},
		},
	},
	{
		Provider: "AWS S3",
		Patterns: []string{
			"*.s3.amazonaws.com",
			"s3.amazonaws.com",
			"*.s3-website-*.amazonaws.com",
			"*.s3-website.*.amazonaws.com",
			"*.s3.*.amazonaws.com",
		},
		Fingerprints: []Fingerprint{
			{Status: 404, BodyContains: "NoSuchBucket"},
			{Status: 404, BodyContains: "The specified bucket does not exist"},
			{Status: 403, BodyContains: "NoSuchBucket"},
		},
	},
	{
		Provider: "GitHub Pages",
		Patterns: []string{"*.github.io"},
		Fingerprints: []Fingerprint{
			{BodyContains: "There isn't a GitHub Pages site here"},
		},
	},
	{
		Provider: "Netlify",
		Patterns: []string{"*.netlify.app", "*.netlify.com"},
		Fingerprints: []Fingerprint{
			{Status: 404, BodyContains: "Not Found - Request ID"},
			{Status: 404, BodyContains: "Looking for your Netlify site?"},
		},
	},
	{
		Provider: "Heroku",
		Patterns: []string{"*.herokuapp.com", "*.herokudns.com", "*.herokussl.com"},
		Fingerprints: []Fingerprint{
			{Status: 404, BodyContains: "No such app"},
			{Status: 404, BodyContains: "There's nothing here, yet"},
		},
	},
	{
		Provider: "CloudFront",
		Patterns: []string{"*.cloudfront.net"},
		Fingerprints: []Fingerprint{
			{Status: 403, BodyContains: "The request could not be satisfied"},
		},
	},
	{
		Provider: "Azure App Service",
		Patterns: []string{
			"*.azurewebsites.net",
			"*.azurefd.net",
			"*.trafficmanager.net",
			"*.cloudapp.azure.com",
			"*.cloudapp.net",
		},
		Fingerprints: []Fingerprint{
			{Status: 404, BodyContains: "Error 404 - Web app not found"},
			{BodyContains: "404 Web Site not found"},
		},
	},
	{
		Provider: "Google Cloud Storage",
		Patterns: []string{"c.storage.googleapis.com", "storage.googleapis.com"},
		Fingerprints: []Fingerprint{
			{Status: 404, BodyContains: "NoSuchBucket"},
			{Status: 404, BodyContains: "The specified bucket does not exist"},
		},
	},
	{
		Provider:          "AWS Elastic Beanstalk",
		Patterns:          []string{"*.elasticbeanstalk.com"},
		NXDomainUnclaimed: true,
	},
	{
		Provider: "Shopify",
		Patterns: []string{"*.myshopify.com"},
		Fingerprints: []Fingerprint{
			{Status: 404, BodyContains: "Sorry, this shop is currently unavailable"},
		},
	},
	{
		Provider: "Surge.sh",
		Patterns: []string{"*.surge.sh"},
		Fingerprints: []Fingerprint{
			{Status: 404, BodyContains: "project not found"},
		},
	},
	{
		Provider: "Fly.io",
		Patterns: []string{"*.fly.dev"},
		Fingerprints: []Fingerprint{
			{Status: 404, BodyContains: "could not find app"},
		},
	},
	{
		Provider: "Pantheon",
		Patterns: []string{"*.pantheonsite.io"},
		Fingerprints: []Fingerprint{
			{Status: 404, BodyContains: "The gods are wise, but do not know of the site which you seek"},
		},
	},
	{
		Provider: "GitLab Pages",
		Patterns: []string{"*.gitlab.io"},
		Fingerprints: []Fingerprint{
			{Status: 404, BodyContains: "There isn't a GitLab Pages site here"},
		},
	},
	{
		Provider: "Zendesk",
		Patterns: []string{"*.zendesk.com"},
		Fingerprints: []Fingerprint{
			{Status: 404, BodyContains: "this help center no longer exists"},
			{Status: 404, BodyContains: "Help Center Closed"},
		},
	},
	{
		Provider: "WordPress.com",
		Patterns: []string{"*.wordpress.com", "wordpress.com"},
		Fingerprints: []Fingerprint{
			{Status: 404, BodyContains: "Do you want to register"},
		},
	},
	// The providers below come from the community can-i-take-over-xyz list
	// entries currently marked vulnerable, with their published CNAME patterns
	// and unclaimed-resource fingerprints.
	{
		Provider: "Bitbucket",
		Patterns: []string{"*.bitbucket.io", "bitbucket.io"},
		Fingerprints: []Fingerprint{
			{BodyContains: "Repository not found"},
		},
	},
	{
		Provider: "Ghost",
		Patterns: []string{"*.ghost.io", "ghost.io"},
		Fingerprints: []Fingerprint{
			{BodyContains: "Site unavailable"},
			{BodyContains: "Failed to resolve DNS path for this host"},
		},
	},
	{
		Provider: "Ngrok",
		Patterns: []string{"*.ngrok.io", "ngrok.io"},
		Fingerprints: []Fingerprint{
			{BodyContains: "ngrok.io not found"},
		},
	},
	{
		Provider: "Readme.io",
		Patterns: []string{"readme.io"},
		Fingerprints: []Fingerprint{
			{BodyContains: "The creators of this project are still working on making everything perfect!"},
		},
	},
	{
		Provider: "JetBrains YouTrack",
		Patterns: []string{"*.youtrack.cloud", "youtrack.cloud"},
		Fingerprints: []Fingerprint{
			{BodyContains: "is not a registered InCloud YouTrack"},
		},
	},
	{
		Provider: "Help Scout",
		Patterns: []string{"*.helpscoutdocs.com", "helpscoutdocs.com"},
		Fingerprints: []Fingerprint{
			{BodyContains: "No settings were found for this company:"},
		},
	},
	{
		Provider: "Help Juice",
		Patterns: []string{"*.helpjuice.com", "helpjuice.com"},
		Fingerprints: []Fingerprint{
			{BodyContains: "We could not find what you're looking for."},
		},
	},
	{
		Provider: "UptimeRobot",
		Patterns: []string{"*.stats.uptimerobot.com", "stats.uptimerobot.com"},
		Fingerprints: []Fingerprint{
			{BodyContains: "page not found"},
		},
	},
	{
		Provider: "Strikingly",
		Patterns: []string{"*.strikinglydns.com", "strikinglydns.com"},
		Fingerprints: []Fingerprint{
			{BodyContains: "PAGE NOT FOUND."},
		},
	},
	{
		Provider:          "Discourse",
		Patterns:          []string{"*.trydiscourse.com", "trydiscourse.com"},
		NXDomainUnclaimed: true,
	},
	{
		Provider: "Agile CRM",
		Patterns: []string{"*.agilecrm.com", "agilecrm.com"},
		Fingerprints: []Fingerprint{
			{BodyContains: "Sorry, this page is no longer available."},
		},
	},
	{
		Provider: "Gemfury",
		Patterns: []string{"*.furyns.com", "furyns.com"},
		Fingerprints: []Fingerprint{
			{BodyContains: "404: This page could not be found."},
		},
	},
	{
		Provider: "SurveySparrow",
		Patterns: []string{"*.surveysparrow.com", "surveysparrow.com"},
		Fingerprints: []Fingerprint{
			{BodyContains: "Account not found."},
		},
	},
	{
		Provider: "HatenaBlog",
		Patterns: []string{"*.hatenablog.com", "hatenablog.com"},
		Fingerprints: []Fingerprint{
			{BodyContains: "404 Blog is not found"},
		},
	},
	{
		Provider: "Worksites",
		Patterns: []string{"*.worksites.net", "worksites.net"},
		Fingerprints: []Fingerprint{
			{BodyContains: "Hello! Sorry, but the website you"},
		},
	},
}
