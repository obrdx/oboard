package ruleset

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/OboardProject/oboard/internal/model"
)

const MaxContentSize = 8 << 20

type sourceDocument struct {
	Version int              `json:"version"`
	Rules   []map[string]any `json:"rules"`
}

func Convert(format string, content []byte) ([]byte, error) {
	if len(content) == 0 {
		return nil, errors.New("rule set is empty")
	}
	if len(content) > MaxContentSize {
		return nil, errors.New("rule set exceeds the 8 MiB limit")
	}
	switch format {
	case model.RoutingRuleSetFormatSingBoxSource:
		return canonicalSource(content)
	case model.RoutingRuleSetFormatSingBoxBinary:
		return append([]byte(nil), content...), nil
	case model.RoutingRuleSetFormatMihomoDomain, model.RoutingRuleSetFormatMihomoIPCIDR, model.RoutingRuleSetFormatMihomoClassical, model.RoutingRuleSetFormatBlackmatrixClassical:
		return convertMihomo(format, content)
	default:
		return nil, fmt.Errorf("unsupported rule set format %q", format)
	}
}

func canonicalSource(content []byte) ([]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.UseNumber()
	var document sourceDocument
	if err := decoder.Decode(&document); err != nil {
		return nil, fmt.Errorf("invalid sing-box source JSON: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("invalid sing-box source JSON: multiple documents")
		}
		return nil, fmt.Errorf("invalid sing-box source JSON: %w", err)
	}
	if document.Version != 1 {
		return nil, errors.New("sing-box source JSON version must be 1")
	}
	if len(document.Rules) == 0 {
		return nil, errors.New("sing-box source JSON must contain at least one rule")
	}
	for index, rule := range document.Rules {
		if len(rule) == 0 {
			return nil, fmt.Errorf("sing-box source JSON rule %d is empty", index+1)
		}
	}
	return json.Marshal(document)
}

type groupedRuleCollector struct {
	order   []string
	strings map[string][]string
	ports   []int
	hasPort bool
}

func (g *groupedRuleCollector) addString(field, value string) {
	if g.strings == nil {
		g.strings = make(map[string][]string, 4)
	}
	if _, exists := g.strings[field]; !exists {
		g.order = append(g.order, field)
	}
	g.strings[field] = append(g.strings[field], value)
}

func (g *groupedRuleCollector) addPort(port int) {
	if !g.hasPort {
		g.hasPort = true
		g.order = append(g.order, "port")
	}
	g.ports = append(g.ports, port)
}

func (g *groupedRuleCollector) build() []map[string]any {
	if len(g.order) == 0 {
		return nil
	}
	rules := make([]map[string]any, 0, len(g.order))
	for _, field := range g.order {
		if field == "port" {
			rules = append(rules, map[string]any{"port": g.ports})
			continue
		}
		rules = append(rules, map[string]any{field: g.strings[field]})
	}
	return rules
}

func convertMihomo(format string, content []byte) ([]byte, error) {
	var collector groupedRuleCollector
	handle := func(line int, value string) error {
		var err error
		switch format {
		case model.RoutingRuleSetFormatMihomoDomain:
			err = collectDomain(&collector, value)
		case model.RoutingRuleSetFormatMihomoIPCIDR:
			err = collectIPCIDR(&collector, value)
		default:
			err = collectClassical(&collector, value)
		}
		if err != nil {
			if format == model.RoutingRuleSetFormatBlackmatrixClassical && (strings.Contains(err.Error(), "not a domain rule") || strings.Contains(err.Error(), "not supported for domain routing")) {
				return nil
			}
			return fmt.Errorf("line %d: %w", line, err)
		}
		return nil
	}
	if ok, err := scanSimpleMihomoEntries(content, handle); ok {
		if err != nil {
			return nil, err
		}
	} else {
		entries, err := mihomoEntries(content)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if err := handle(entry.line, entry.value); err != nil {
				return nil, err
			}
		}
	}
	rules := collector.build()
	if len(rules) == 0 {
		return nil, errors.New("Mihomo rule set contains no rules")
	}
	return json.Marshal(sourceDocument{Version: 1, Rules: rules})
}

// scanSimpleMihomoEntries fast-paths standard line-oriented Mihomo/Clash rule
// lists ("payload:\n  - item" or plain newline-separated entries) without
// allocating a full yaml.Node DOM. Returns ok=false whenever non-trivial YAML
// syntax is encountered so the full YAML parser handles edge cases identically.
func scanSimpleMihomoEntries(content []byte, visit func(line int, value string) error) (bool, error) {
	sawPayload := false
	sawSequence := false
	sawPlain := false
	lineNo := 0
	// First validate structure with zero extra allocations before invoking
	// visit, so any fallback to YAML never sees partial collector state.
	rest := content
	for len(rest) > 0 {
		var rawLine []byte
		if nl := bytes.IndexByte(rest, '\n'); nl >= 0 {
			rawLine = rest[:nl]
			rest = rest[nl+1:]
		} else {
			rawLine = rest
			rest = nil
		}
		line := strings.TrimSpace(string(rawLine))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line == "---" || line == "..." || strings.ContainsAny(line, "[]{}&*|>") {
			return false, nil
		}
		if strings.HasPrefix(line, "- ") || line == "-" {
			if sawPlain {
				return false, nil
			}
			sawSequence = true
			item := strings.TrimSpace(line[1:])
			if _, ok := unquoteSimpleYAMLScalar(item); !ok {
				return false, nil
			}
			continue
		}
		if !sawPayload && !sawSequence && !sawPlain && strings.EqualFold(line, "payload:") {
			sawPayload = true
			continue
		}
		if strings.Contains(line, ": ") || strings.HasSuffix(line, ":") {
			return false, nil
		}
		if sawPayload || sawSequence {
			return false, nil
		}
		sawPlain = true
	}
	if sawPayload && !sawSequence {
		return false, nil
	}
	rest = content
	for len(rest) > 0 {
		lineNo++
		var rawLine []byte
		if nl := bytes.IndexByte(rest, '\n'); nl >= 0 {
			rawLine = rest[:nl]
			rest = rest[nl+1:]
		} else {
			rawLine = rest
			rest = nil
		}
		line := strings.TrimSpace(string(rawLine))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if sawPayload && strings.EqualFold(line, "payload:") {
			continue
		}
		value := line
		if sawSequence {
			item := strings.TrimSpace(line[1:])
			unquoted, ok := unquoteSimpleYAMLScalar(item)
			if !ok {
				return false, nil
			}
			value = unquoted
		}
		if value == "" {
			return true, fmt.Errorf("line %d: payload entries must be non-empty strings", lineNo)
		}
		if err := visit(lineNo, value); err != nil {
			return true, err
		}
	}
	return true, nil
}

func unquoteSimpleYAMLScalar(item string) (string, bool) {
	if item == "" {
		return "", true
	}
	if item[0] == '\'' {
		if len(item) < 2 || item[len(item)-1] != '\'' {
			return "", false
		}
		inner := item[1 : len(item)-1]
		if strings.ContainsRune(inner, '\'') {
			return "", false
		}
		return strings.TrimSpace(inner), true
	}
	if item[0] == '"' {
		if len(item) < 2 || item[len(item)-1] != '"' {
			return "", false
		}
		inner := item[1 : len(item)-1]
		if strings.ContainsAny(inner, `\"`) {
			return "", false
		}
		return strings.TrimSpace(inner), true
	}
	if strings.Contains(item, " #") || strings.Contains(item, "\t#") {
		return "", false
	}
	return strings.TrimSpace(item), true
}

type mihomoEntry struct {
	line  int
	value string
}

func mihomoEntries(content []byte) ([]mihomoEntry, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(content, &root); err == nil && len(root.Content) > 0 {
		node := root.Content[0]
		if node.Kind == yaml.MappingNode {
			for index := 0; index+1 < len(node.Content); index += 2 {
				if strings.EqualFold(strings.TrimSpace(node.Content[index].Value), "payload") {
					return yamlSequenceEntries(node.Content[index+1])
				}
			}
			return nil, errors.New("Mihomo YAML requires a payload sequence")
		}
		if node.Kind == yaml.SequenceNode {
			return yamlSequenceEntries(node)
		}
	}
	entries := make([]mihomoEntry, 0)
	for index, raw := range strings.Split(string(content), "\n") {
		value := strings.TrimSpace(raw)
		if value == "" || strings.HasPrefix(value, "#") {
			continue
		}
		value = strings.TrimSpace(strings.TrimPrefix(value, "-"))
		if value != "" {
			entries = append(entries, mihomoEntry{line: index + 1, value: value})
		}
	}
	return entries, nil
}

func yamlSequenceEntries(node *yaml.Node) ([]mihomoEntry, error) {
	if node.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("line %d: payload must be a sequence", node.Line)
	}
	entries := make([]mihomoEntry, 0, len(node.Content))
	for _, child := range node.Content {
		if child.Kind != yaml.ScalarNode || strings.TrimSpace(child.Value) == "" {
			return nil, fmt.Errorf("line %d: payload entries must be non-empty strings", child.Line)
		}
		entries = append(entries, mihomoEntry{line: child.Line, value: strings.TrimSpace(child.Value)})
	}
	return entries, nil
}

func collectDomain(c *groupedRuleCollector, value string) error {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "+.") {
		value = strings.TrimPrefix(value, "+.")
		if err := validateDomain(value); err != nil {
			return err
		}
		c.addString("domain_suffix", "."+value)
		return nil
	}
	if strings.HasPrefix(value, ".") {
		domain := strings.TrimPrefix(value, ".")
		if err := validateDomain(domain); err != nil {
			return err
		}
		c.addString("domain_suffix", "."+domain)
		return nil
	}
	if err := validateDomain(value); err != nil {
		return err
	}
	c.addString("domain", value)
	return nil
}

func collectIPCIDR(c *groupedRuleCollector, value string) error {
	if idx := strings.IndexByte(value, ','); idx >= 0 {
		value = value[:idx]
	}
	value = strings.TrimSpace(value)
	if _, err := netip.ParsePrefix(value); err != nil {
		return fmt.Errorf("invalid IP CIDR %q", value)
	}
	c.addString("ip_cidr", value)
	return nil
}

func collectClassical(c *groupedRuleCollector, value string) error {
	kindRaw, rest, ok := strings.Cut(value, ",")
	if !ok {
		return errors.New("classical rule requires TYPE,VALUE")
	}
	target, _, _ := strings.Cut(rest, ",")
	kind := strings.ToUpper(strings.TrimSpace(kindRaw))
	target = strings.TrimSpace(target)
	switch kind {
	case "DOMAIN":
		if err := validateDomain(target); err != nil {
			return err
		}
		c.addString("domain", target)
		return nil
	case "DOMAIN-SUFFIX":
		if err := validateDomain(target); err != nil {
			return err
		}
		c.addString("domain_suffix", "."+target)
		return nil
	case "DOMAIN-KEYWORD":
		if target == "" {
			return errors.New("domain keyword is empty")
		}
		c.addString("domain_keyword", target)
		return nil
	case "URL-REGEX":
		return errors.New("URL-REGEX is not a domain rule")
	case "USER-AGENT", "PROCESS-NAME", "IP-ASN":
		return fmt.Errorf("rule type %q is not supported for domain routing", kind)
	case "IP-CIDR", "IP-CIDR6":
		return collectIPCIDR(c, target)
	case "GEOIP":
		if target == "" {
			return errors.New("GeoIP code is empty")
		}
		c.addString("geoip", strings.ToLower(target))
		return nil
	case "GEOSITE":
		if target == "" {
			return errors.New("Geosite code is empty")
		}
		c.addString("geosite", strings.ToLower(target))
		return nil
	case "DST-PORT":
		port, err := strconv.Atoi(target)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("invalid destination port %q", target)
		}
		c.addPort(port)
		return nil
	default:
		return fmt.Errorf("unsupported Mihomo rule type %q", kind)
	}
}

func validateDomain(value string) error {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 253 || strings.ContainsAny(value, " /\\:*?\"") {
		return fmt.Errorf("invalid domain %q", value)
	}
	for _, label := range strings.Split(value, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return fmt.Errorf("invalid domain %q", value)
		}
	}
	return nil
}
