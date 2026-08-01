package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/dlclark/regexp2"

	"cfa/native/common"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

var processors = []processor{
	patchExternalController, // must before patchOverride, so we only apply ExternalController in Override settings
	patchOverride,
	patchTailscale, // expand override `tailscale` (single node + routing) into proxies/groups/rules
	patchGeneral,
	patchProfile,
	patchDns,
	patchTun,
	patchListeners,
	patchProviders,
	validConfig,
}

type processor func(cfg *config.RawConfig, profileDir string) error

func patchOverride(cfg *config.RawConfig, _ string) error {
	if err := json.NewDecoder(strings.NewReader(ReadOverride(OverrideSlotPersist))).Decode(cfg); err != nil {
		log.Warnln("Apply persist override: %s", err.Error())
	}
	if err := json.NewDecoder(strings.NewReader(ReadOverride(OverrideSlotSession))).Decode(cfg); err != nil {
		log.Warnln("Apply session override: %s", err.Error())
	}

	return nil
}

// tailscaleOverride mirrors the flat `tailscale` object the Kotlin app writes
// into the override JSON. json tags match the kotlinx serialization output
// (property names, since the Kotlin data class has no @SerialName annotations).
type tailscaleOverride struct {
	Name           string   `json:"name,omitempty"`
	Hostname       string   `json:"hostname,omitempty"`
	AuthKey        string   `json:"authKey,omitempty"`
	ControlURL     string   `json:"controlUrl,omitempty"`
	StateDir       string   `json:"stateDir,omitempty"`
	ExitNode       string   `json:"exitNode,omitempty"`
	RoutingEnabled bool     `json:"routingEnabled"`
	Domains        []string `json:"domains"`
	IpCidrs        []string `json:"ipCidrs"`
}

type tailscaleOverrideEnvelope struct {
	Tailscale tailscaleOverride `json:"tailscale"`
}

// patchTailscale expands the override `tailscale` block into a proxy node, an
// optional select group and prepend rules, all appended/prepended on top of the
// subscription config. Keeping the expansion on the Go side lets the Kotlin
// model stay a plain flat object (no custom serializer), which is safe for the
// Android Parcel IPC path.
func patchTailscale(cfg *config.RawConfig, _ string) error {
	var envelope tailscaleOverrideEnvelope
	if err := json.Unmarshal([]byte(ReadOverride(OverrideSlotPersist)), &envelope); err != nil {
		log.Warnln("Apply tailscale override: %s", err.Error())
		return nil
	}
	ts := envelope.Tailscale
	if ts.Name == "" {
		return nil
	}

	// 1. append the tailscale proxy node. Only non-empty option fields are set
	// so mihomo applies its own defaults for the rest.
	proxy := map[string]any{
		"name": ts.Name,
		"type": "tailscale",
	}
	if ts.Hostname != "" {
		proxy["hostname"] = ts.Hostname
	}
	if ts.AuthKey != "" {
		proxy["auth-key"] = ts.AuthKey
	}
	if ts.ControlURL != "" {
		proxy["control-url"] = ts.ControlURL
	}
	if ts.StateDir != "" {
		proxy["state-dir"] = ts.StateDir
	}
	if ts.ExitNode != "" {
		proxy["exit-node"] = ts.ExitNode
	}
	cfg.Proxy = append(cfg.Proxy, proxy)
	log.Infoln("Append tailscale proxy: %s", ts.Name)

	// 2. optional select group + prepend rules routing tailnet traffic to it.
	// The group name is fixed to "Tailscale" so the appended group, the rules
	// and what the user sees in the proxy page always line up.
	if ts.RoutingEnabled {
		const groupName = "Tailscale"
		cfg.ProxyGroup = append(cfg.ProxyGroup, map[string]any{
			"name":   groupName,
			"type":   "select",
			"proxies": []string{ts.Name},
		})

		// Build the routing rules. They are prepended (highest priority) so
		// tailnet traffic reaches the Tailscale group before the subscription's
		// own rules or its MATCH fallback.
		//
		// Why three kinds of rules are needed:
		//
		// CMFA forces fake-ip mode. When an app resolves a name, mihomo returns
		// a synthetic IP, then on the connection it maps that IP back to the
		// original host (metadata.Host). Rules then match on that host. Tailscale
		// short names (e.g. "nas") and FQDNs (e.g. "nas.tailxxxx.ts.net") need a
		// matching rule to be routed to the Tailscale group at all; once the
		// traffic enters the tailscale outbound, its built-in MagicDNS resolver
		// resolves the name (see WithResolver(t.dnsResolver) in tailscale.go).
		// Without a matching rule, short names fall through to the subscription's
		// MATCH rule and go to a normal proxy, which cannot resolve them.
		//
		// mihomo has no "match all single-label names" rule, so short names must
		// be listed explicitly (DOMAIN), while *.ts.net can be covered wholesale
		// (DOMAIN-SUFFIX). IP connections are covered by the CGNAT CIDR.

		// Default IP range: Tailscale allocates node IPs from the CGNAT block
		// 100.64.0.0/10, which is identical for every tailnet.
		ips := ts.IpCidrs
		if len(ips) == 0 {
			ips = []string{"100.64.0.0/10"}
		}
		rules := make([]string, 0, len(ts.Domains)+len(ips)+2)

		// (a) Cover all tailnet FQDNs (*.ts.net) automatically. Every tailnet
		// domain is of the form tail<hex>.ts.net, so this one suffix makes full
		// names like nas.tailxxxx.ts.net work with no user configuration.
		rules = append(rules, "DOMAIN-SUFFIX,ts.net,"+groupName)

		// (b) User-supplied custom domains (e.g. a headscale domain). A dotted
		// entry becomes a DOMAIN-SUFFIX; a bare label becomes an exact DOMAIN
		// rule. Note: tailscale short names (e.g. "nas") are NOT resolved by the
		// tsnet QueryDNS path (it does not append the MagicDNS search suffix),
		// so listing them here routes the traffic but resolution still fails.
		// Users should use full *.ts.net names (auto-routed above) or IPs.
		for _, d := range ts.Domains {
			if strings.Contains(d, ".") {
				rules = append(rules, "DOMAIN-SUFFIX,"+d+","+groupName)
			} else {
				rules = append(rules, "DOMAIN,"+d+","+groupName)
			}
		}
		// (c) Direct IP access into the tailnet.
		for _, c := range ips {
			rules = append(rules, "IP-CIDR,"+c+","+groupName+",no-resolve")
		}
		if len(rules) > 0 {
			merged := make([]string, 0, len(rules)+len(cfg.Rule))
			merged = append(merged, rules...)
			merged = append(merged, cfg.Rule...)
			cfg.Rule = merged
		}

		// Note: the +.ts.net fake-ip filter is added in patchDns (below), not
		// here, because patchDns runs AFTER patchTailscale and would otherwise
		// reset cfg.DNS (including FakeIPFilter) for subscriptions that don't
		// enable their own DNS.

		log.Infoln("Apply tailscale routing: group=%s rules=%d", groupName, len(rules))
	}

	return nil
}

// containsString reports whether s is in list.
func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func patchExternalController(cfg *config.RawConfig, _ string) error {
	cfg.ExternalController = ""
	cfg.ExternalControllerTLS = ""

	return nil
}

func patchGeneral(cfg *config.RawConfig, profileDir string) error {
	cfg.Interface = ""
	cfg.RoutingMark = 0
	if cfg.ExternalController != "" || cfg.ExternalControllerTLS != "" {
		cfg.ExternalUI = profileDir + "/ui"
	}

	return nil
}

func patchProfile(cfg *config.RawConfig, _ string) error {
	cfg.Profile.StoreSelected = false
	cfg.Profile.StoreFakeIP = true

	return nil
}

func patchDns(cfg *config.RawConfig, _ string) error {
	if !cfg.DNS.Enable {
		cfg.DNS = config.DefaultRawConfig().DNS
		cfg.DNS.Enable = true
		cfg.DNS.NameServer = defaultNameServers
		cfg.DNS.EnhancedMode = C.DNSFakeIP
		cfg.DNS.FakeIPRange = defaultFakeIPRange
		cfg.DNS.FakeIPFilter = defaultFakeIPFilter

		cfg.ClashForAndroid.AppendSystemDNS = true
	}

	if cfg.ClashForAndroid.AppendSystemDNS {
		cfg.DNS.NameServer = append(cfg.DNS.NameServer, "system://")
	}

	// Ensure *.ts.net stays on real DNS when tailscale routing is enabled, so
	// tailnet FQDNs can be resolved by the registered tailscale:// DNS transport
	// instead of getting a fake-ip. This runs after the default/reset block above
	// so it survives the DNS replacement for subscriptions without their own DNS.
	var tsEnvelope tailscaleOverrideEnvelope
	if json.Unmarshal([]byte(ReadOverride(OverrideSlotPersist)), &tsEnvelope) == nil {
		if tsEnvelope.Tailscale.Name != "" && tsEnvelope.Tailscale.RoutingEnabled {
			const tsFilter = "+.ts.net"
			if !containsString(cfg.DNS.FakeIPFilter, tsFilter) {
				cfg.DNS.FakeIPFilter = append(cfg.DNS.FakeIPFilter, tsFilter)
			}
		}
	}

	return nil
}

func patchTun(cfg *config.RawConfig, _ string) error {
	cfg.Tun.Enable = false
	cfg.Tun.AutoRoute = false
	cfg.Tun.AutoDetectInterface = false
	return nil
}

func patchListeners(cfg *config.RawConfig, _ string) error {
	newListeners := make([]map[string]any, 0, len(cfg.Listeners))
	for _, mapping := range cfg.Listeners {
		if proxyType, existType := mapping["type"].(string); existType {
			switch proxyType {
			case "tproxy", "redir", "tun":
				continue // remove those listeners which is not supported
			}
		}
		newListeners = append(newListeners, mapping)
	}
	cfg.Listeners = newListeners
	return nil
}

func patchProviders(cfg *config.RawConfig, profileDir string) error {
	forEachProviders(cfg, func(index int, total int, key string, provider map[string]any, prefix string) {
		path, _ := provider["path"].(string)
		if len(path) > 0 {
			path = common.ResolveAsRoot(path)
		} else if url, ok := provider["url"].(string); ok {
			path = prefix + "/" + utils.MakeHash([]byte(url)).String() // same as C.GetPathByHash
		} else {
			return // both path and url are empty, maybe inline provider
		}
		provider["path"] = profileDir + "/providers/" + path
	})

	return nil
}

func validConfig(cfg *config.RawConfig, _ string) error {
	if len(cfg.Proxy) == 0 && len(cfg.ProxyProvider) == 0 {
		return errors.New("profile does not contain `proxies` or `proxy-providers`")
	}

	if _, err := regexp2.Compile(cfg.ClashForAndroid.UiSubtitlePattern, 0); err != nil {
		return fmt.Errorf("compile ui-subtitle-pattern: %s", err.Error())
	}

	return nil
}

func process(cfg *config.RawConfig, profileDir string) error {
	for _, p := range processors {
		if err := p(cfg, profileDir); err != nil {
			return err
		}
	}

	return nil
}
