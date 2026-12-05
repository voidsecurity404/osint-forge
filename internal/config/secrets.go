package config

import "strings"

// MaskPrefix starts every masked secret returned to the browser. A value sent
// back unchanged (still starting with it) means "keep the stored secret".
const MaskPrefix = "••••"

// secrets lists every credential-bearing field. The webhook URL is included
// because Slack/Discord-style webhooks embed their secret in the URL.
func (c *Config) secrets() []*string {
	return []*string{
		&c.SecurityTrailsKey, &c.VirusTotalKey, &c.NVDKey, &c.ShodanKey,
		&c.CensysID, &c.CensysSecret, &c.HIBPKey, &c.GitHubToken, &c.URLScanKey, &c.OTXKey,
		&c.TelegramToken, &c.WebhookURL,
	}
}

func mask(s string) string {
	if s == "" {
		return ""
	}
	r := []rune(s)
	if len(r) <= 8 {
		return MaskPrefix
	}
	return MaskPrefix + string(r[len(r)-4:])
}

// Masked returns a copy safe to hand to the UI: every secret is replaced by
// "••••" plus at most its last 4 characters, so the user can tell which key is
// set without the server ever echoing the key itself.
func (c Config) Masked() Config {
	for _, p := range c.secrets() {
		*p = mask(*p)
	}
	return c
}

// KeepSecrets restores, from prev, every secret the UI sent back still masked.
// An empty value clears the secret; any other value replaces it.
func (c *Config) KeepSecrets(prev Config) {
	cur, old := c.secrets(), prev.secrets()
	for i, p := range cur {
		if strings.HasPrefix(*p, MaskPrefix) {
			*p = *old[i]
		}
	}
}
