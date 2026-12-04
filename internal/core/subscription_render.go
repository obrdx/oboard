package core

import (
	"encoding/base64"
	"strings"

	"github.com/OboardProject/oboard/internal/model"
)

func renderSubscriptionTarget(nodes []SubscriptionNode, format model.SubscriptionFormat) (string, error) {
	return renderSubscriptionDocument(nodes, format, SubscriptionRenderOptions{})
}

// renderSubscriptionDocument encodes protocol fragments first, then injects
// them into the client template. Templates never see raw proxy fields.
func renderSubscriptionDocument(nodes []SubscriptionNode, format model.SubscriptionFormat, opts SubscriptionRenderOptions) (string, error) {
	format = normalizeSubscriptionFormat(format)
	if err := assertConcreteSubscriptionFormat(format); err != nil {
		return "", err
	}
	proxies, err := normalizeSubscriptionNodes(nodes)
	if err != nil {
		return "", err
	}
	compatible := filterCompatibleSubscriptionProxies(proxies, format, opts)
	fragments, err := buildSubscriptionTemplateFragments(compatible, format, opts)
	if err != nil {
		return "", err
	}
	template := opts.Template
	builtinTemplate, builtinErr := BuiltinSubscriptionTemplate(format)
	isBuiltin := false
	if strings.TrimSpace(template) == "" {
		if builtinErr != nil {
			return "", builtinErr
		}
		template = builtinTemplate
		isBuiltin = true
	} else if builtinErr == nil && template == builtinTemplate {
		isBuiltin = true
	}
	rendered, err := renderClientTemplate(format, template, fragments)
	if err != nil {
		return "", err
	}
	if isURISubscriptionFormat(format) && strings.TrimSpace(rendered) == "" {
		rendered = ""
	}
	if format == model.SubscriptionFormatV2Ray {
		rendered = base64.StdEncoding.EncodeToString([]byte(strings.TrimSuffix(rendered, "\n")))
	}
	// Built-in templates inject fragments just produced by yaml.Marshal /
	// json.Marshal / base64.EncodeToString; skip the redundant full-document
	// YAML/base64 round-trip parse on built-in templates while still validating
	// custom operator templates and sing-box JSON structure.
	if !isBuiltin || format == model.SubscriptionFormatSingBox {
		if err := validateRenderedSubscription(format, rendered); err != nil {
			return "", err
		}
	}
	return rendered, nil
}

func EffectiveSubscriptionTemplate(format model.SubscriptionFormat, override string) (string, string, error) {
	format = normalizeSubscriptionFormat(format)
	if strings.TrimSpace(override) != "" {
		if err := ValidateSubscriptionTemplate(format, override); err != nil {
			return "", "", err
		}
		return override, subscriptionTemplateDigest(override), nil
	}
	builtin, err := BuiltinSubscriptionTemplate(format)
	if err != nil {
		return "", "", err
	}
	return builtin, subscriptionTemplateDigest(builtin), nil
}

func isURISubscriptionFormat(format model.SubscriptionFormat) bool {
	switch normalizeSubscriptionFormat(format) {
	case model.SubscriptionFormatShadowrocket, model.SubscriptionFormatV2Ray, model.SubscriptionFormatV2RayURI:
		return true
	default:
		return false
	}
}
