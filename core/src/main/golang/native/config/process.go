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
	patchAppendProxies,      // append override `append-proxies` after subscription proxies (not replace)
	patchAppendProxyGroups,  // append override `append-proxy-groups` after subscription proxy-groups
	patchPrependRules,       // prepend override `prepend-rules` before subscription rules (highest priority)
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

// overrideAppendProxies is the subset of the override JSON that carries
// extra proxies to append (instead of replace) the subscription proxies.
type overrideAppendProxies struct {
	AppendProxies []map[string]any `json:"append-proxies"`
}

// patchAppendProxies appends the override `append-proxies` to the existing
// subscription proxies. Unlike `proxies` in the override (which replaces the
// whole list via json.Decode), `append-proxies` keeps the subscription nodes
// intact and only adds new ones. This lets users inject local proxies (e.g. a
// tailscale outbound) on top of a read-only URL subscription.
func patchAppendProxies(cfg *config.RawConfig, _ string) error {
	var persist overrideAppendProxies
	if err := json.Unmarshal([]byte(ReadOverride(OverrideSlotPersist)), &persist); err != nil {
		log.Warnln("Apply append-proxies override: %s", err.Error())
		return nil
	}
	if len(persist.AppendProxies) > 0 {
		cfg.Proxy = append(cfg.Proxy, persist.AppendProxies...)
		log.Infoln("Append %d override proxies", len(persist.AppendProxies))
	}

	return nil
}

// overrideAppendProxies is the subset of the override JSON that carries extra
// proxy-groups to append and rules to prepend.
type overrideAppendGroupsRules struct {
	AppendProxyGroups []map[string]any `json:"append-proxy-groups"`
	PrependRules      []string         `json:"prepend-rules"`
}

// patchAppendProxyGroups appends the override `append-proxy-groups` after the
// subscription proxy-groups. This lets users add a new group (e.g. a Tailscale
// select group) that references override-appended proxies, without touching the
// subscription's existing groups.
func patchAppendProxyGroups(cfg *config.RawConfig, _ string) error {
	var persist overrideAppendGroupsRules
	if err := json.Unmarshal([]byte(ReadOverride(OverrideSlotPersist)), &persist); err != nil {
		log.Warnln("Apply append-proxy-groups override: %s", err.Error())
		return nil
	}
	if len(persist.AppendProxyGroups) > 0 {
		cfg.ProxyGroup = append(cfg.ProxyGroup, persist.AppendProxyGroups...)
		log.Infoln("Append %d override proxy-groups", len(persist.AppendProxyGroups))
	}

	return nil
}

// patchPrependRules prepends the override `prepend-rules` before the
// subscription rules. Rules are matched top-to-bottom, so prepending gives the
// override rules the highest priority (e.g. routing tailnet domains to a
// Tailscale group) while leaving the subscription's own rules intact below.
func patchPrependRules(cfg *config.RawConfig, _ string) error {
	var persist overrideAppendGroupsRules
	if err := json.Unmarshal([]byte(ReadOverride(OverrideSlotPersist)), &persist); err != nil {
		log.Warnln("Apply prepend-rules override: %s", err.Error())
		return nil
	}
	if len(persist.PrependRules) > 0 {
		// prepend without mutating the backing array of the original slice
		merged := make([]string, 0, len(persist.PrependRules)+len(cfg.Rule))
		merged = append(merged, persist.PrependRules...)
		merged = append(merged, cfg.Rule...)
		cfg.Rule = merged
		log.Infoln("Prepend %d override rules", len(persist.PrependRules))
	}

	return nil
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
