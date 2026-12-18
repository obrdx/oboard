package controller

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/model"
)

type proxyPathNamingGetInput struct {
	PathID int64 `json:"path_id"`
}

type proxyPathNamingUpdateOperation struct {
	PathID       int64                     `json:"path_id"`
	NameMode     model.ProxyPathNameMode   `json:"name_mode"`
	NameTemplate []model.ProxyPathNamePart `json:"name_template,omitempty"`
	Separator    string                    `json:"separator,omitempty"`
}

func (s *Server) queryProxyPathNaming(ctx context.Context, principal application.Principal, input json.RawMessage) (any, error) {
	var request proxyPathNamingGetInput
	if err := strictAutomationInput(input, &request); err != nil {
		return nil, err
	}
	if request.PathID <= 0 {
		return nil, errors.New("path_id must be a positive integer")
	}
	data, err := s.store.FullRoutingConfigData(ctx)
	if err != nil {
		return nil, err
	}
	var target *model.ProxyPath
	for index := range data.ProxyPaths {
		if data.ProxyPaths[index].ID == request.PathID {
			copyPath := data.ProxyPaths[index]
			target = &copyPath
			break
		}
	}
	if target == nil {
		return nil, sql.ErrNoRows
	}
	if core.IsFamilyBranch(*target) {
		return nil, errors.New("family_branch paths are not named individually")
	}
	if err := s.authorizeProxyPathNamingAccess(ctx, principal, *target); err != nil {
		return nil, err
	}
	resolvedPaths := core.ResolveProxyPathNames(data.ProxyPaths, data.ProxyPathSteps, data.Servers, data.Inbounds, data.ExternalOutbounds)
	resolved, _ := proxyPathByID(resolvedPaths, target.ID)

	autoPaths := append([]model.ProxyPath(nil), data.ProxyPaths...)
	for index := range autoPaths {
		if autoPaths[index].ID == target.ID {
			autoPaths[index].NameMode = model.ProxyPathNameAuto
			autoPaths[index].NameTemplate = []model.ProxyPathNamePart{}
			break
		}
	}
	autoResolved, _ := proxyPathByID(core.ResolveProxyPathNames(autoPaths, data.ProxyPathSteps, data.Servers, data.Inbounds, data.ExternalOutbounds), target.ID)
	references := core.ProxyPathAvailableNameReferences(*target, data.ProxyPathSteps, data.Servers, data.Inbounds, data.ExternalOutbounds)
	return map[string]any{
		"path_id":              resolved.ID,
		"revision":             resolved.UpdatedAt.UTC().Format(time.RFC3339Nano),
		"kind":                 resolved.Kind,
		"name":                 resolved.Name,
		"auto_name":            autoResolved.Name,
		"name_mode":            resolved.NameMode,
		"name_template":        nonNilProxyPathNameTemplate(resolved.NameTemplate),
		"default_separator":    core.DefaultProxyPathNameSeparator,
		"available_references": references,
	}, nil
}

func (s *Server) authorizeProxyPathNamingAccess(ctx context.Context, principal application.Principal, path model.ProxyPath) error {
	if !principal.AllowsInt64("proxy_path_ids", path.ID) {
		return errors.New("proxy path is outside the authorized resource boundary")
	}
	root, err := s.store.GetInbound(ctx, path.InboundID)
	if err != nil {
		return err
	}
	if !principal.AllowsInt64("server_ids", root.ServerID) {
		return errors.New("proxy path is outside the authorized resource boundary")
	}
	return nil
}

func (s *Server) registerProxyPathNamingAutomationOperations() {
	const capabilityName = "proxy_paths.naming.update"
	s.automation.RegisterValidator(capabilityName, func(ctx context.Context, principal application.Principal, input json.RawMessage) (any, error) {
		_, candidate, resolvedName, err := s.prepareProxyPathNamingUpdate(ctx, principal, input)
		if err != nil {
			return nil, err
		}
		candidate.Name = resolvedName
		return map[string]any{
			"proxy_path":          automationProxyPathView(candidate),
			"resolved_name":       resolvedName,
			"requires_deployment": false,
		}, nil
	})
	s.automation.RegisterRevisionResolver(capabilityName, func(ctx context.Context, principal application.Principal, input json.RawMessage) (map[string]string, error) {
		if _, _, _, err := s.prepareProxyPathNamingUpdate(ctx, principal, input); err != nil {
			return nil, err
		}
		return s.routingTopologyAutomationRevision(ctx)
	})
	s.automation.Register(capabilityName, func(ctx context.Context, principal application.Principal, input json.RawMessage) (any, error) {
		_, candidate, _, err := s.prepareProxyPathNamingUpdate(ctx, principal, input)
		if err != nil {
			return nil, err
		}
		if err := s.store.UpdateProxyPath(ctx, &candidate); err != nil {
			return nil, err
		}
		if stored, getErr := s.store.GetProxyPath(ctx, candidate.ID); getErr == nil {
			candidate = *stored
		}
		resolved := s.resolvedProxyPath(ctx, candidate)
		return map[string]any{
			"proxy_path":          automationProxyPathView(resolved),
			"resolved_name":       resolved.Name,
			"requires_deployment": false,
		}, nil
	})
}

func (s *Server) prepareProxyPathNamingUpdate(ctx context.Context, principal application.Principal, input json.RawMessage) (*model.ProxyPath, model.ProxyPath, string, error) {
	var request proxyPathNamingUpdateOperation
	if err := strictAutomationInput(input, &request); err != nil {
		return nil, model.ProxyPath{}, "", err
	}
	if request.PathID <= 0 {
		return nil, model.ProxyPath{}, "", errors.New("path_id must be a positive integer")
	}
	if request.NameMode != model.ProxyPathNameAuto && request.NameMode != model.ProxyPathNameCustom {
		return nil, model.ProxyPath{}, "", fmt.Errorf("unsupported name_mode %q", request.NameMode)
	}
	data, err := s.store.FullRoutingConfigData(ctx)
	if err != nil {
		return nil, model.ProxyPath{}, "", err
	}
	var current *model.ProxyPath
	targetIndex := -1
	for index := range data.ProxyPaths {
		if data.ProxyPaths[index].ID == request.PathID {
			copyPath := data.ProxyPaths[index]
			current = &copyPath
			targetIndex = index
			break
		}
	}
	if current == nil {
		return nil, model.ProxyPath{}, "", sql.ErrNoRows
	}
	if core.IsFamilyBranch(*current) {
		return nil, model.ProxyPath{}, "", errors.New("family_branch paths cannot be renamed directly")
	}
	if err := s.authorizeProxyPathNamingAccess(ctx, principal, *current); err != nil {
		return nil, model.ProxyPath{}, "", err
	}

	candidate := *current
	candidate.NameMode = request.NameMode
	if request.NameMode == model.ProxyPathNameAuto {
		candidate.NameTemplate = []model.ProxyPathNamePart{}
	} else {
		expanded, expandErr := core.ExpandProxyPathNameTemplateWithSeparator(request.NameTemplate, request.Separator)
		if expandErr != nil {
			return nil, model.ProxyPath{}, "", expandErr
		}
		candidate.NameTemplate = expanded
	}
	pathSteps := proxyPathStepsForPath(data.ProxyPathSteps, candidate.ID)
	if err := core.NormalizeProxyPathName(&candidate, pathSteps, data.Servers, data.Inbounds, data.ExternalOutbounds); err != nil {
		return nil, model.ProxyPath{}, "", err
	}

	previewPaths := append([]model.ProxyPath(nil), data.ProxyPaths...)
	previewPaths[targetIndex] = candidate
	resolved, _ := proxyPathByID(core.ResolveProxyPathNames(previewPaths, data.ProxyPathSteps, data.Servers, data.Inbounds, data.ExternalOutbounds), candidate.ID)
	return current, candidate, resolved.Name, nil
}

func nonNilProxyPathNameTemplate(parts []model.ProxyPathNamePart) []model.ProxyPathNamePart {
	if parts == nil {
		return []model.ProxyPathNamePart{}
	}
	return parts
}

func (s *Server) prepareProxyPathNamingRecipe(ctx context.Context, principal application.Principal, input mcpTaskInput) (*mcpPreparedRecipe, error) {
	pathTarget := firstTaskRef(input, "proxy_path", "proxy_path", "target_proxy_path", "path", "path_id")
	var pathResolution mcpResourceResolution
	var err error
	if pathTarget != "" {
		pathResolution, err = s.resolveProxyPathRef(ctx, principal, pathTarget)
		if err != nil {
			return nil, err
		}
	} else {
		pathResolution, err = s.inferProxyPathFromGoal(ctx, principal, input.Goal)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	if pathResolution.Value == nil {
		if len(pathResolution.Candidates) > 0 {
			return &mcpPreparedRecipe{Status: "choose_candidate", Intent: "proxy_path.naming.manage", Field: "proxy_path", Candidates: pathResolution.Candidates}, nil
		}
		return &mcpPreparedRecipe{Status: "needs_input", Intent: "proxy_path.naming.manage", Questions: []map[string]any{{"field": "proxy_path", "type": "resource_ref", "reason": "需要指定要查看或修改命名的代理链路（例如 proxy_path:1）"}}}, nil
	}

	action := strings.ToLower(taskStringParam(input.Params, "action", "op"))
	hasWriteParam := hasProxyPathNamingWriteParams(input.Params)
	if action == "get" || action == "read" || action == "view" || (!hasWriteParam && isReadGoal(input.Goal) && !containsAnyFold(input.Goal, "修改", "重命名", "改为", "设为", "恢复", "切换", "rename", "set", "update", "reset")) {
		payload, queryErr := s.queryProxyPathNaming(ctx, principal, json.RawMessage(fmt.Sprintf(`{"path_id":%d}`, pathResolution.Value.ID)))
		if queryErr != nil {
			return nil, queryErr
		}
		return &mcpPreparedRecipe{Status: "query_ready", Intent: "proxy_path.naming.manage", DirectResult: payload}, nil
	}

	nameMode := strings.ToLower(taskStringParam(input.Params, "name_mode", "mode"))
	separator := ""
	if rawSep, ok := input.Params["separator"].(string); ok {
		separator = rawSep
	}
	template, err := proxyPathNamePartsFromTaskParams(input.Params)
	if err != nil {
		return nil, err
	}
	if len(template) == 0 {
		if name := taskStringParam(input.Params, "name", "custom_name", "literal"); name != "" {
			template = []model.ProxyPathNamePart{{Kind: model.ProxyPathNameLiteral, Value: name}}
		}
	}
	if nameMode == "" {
		switch {
		case len(template) > 0:
			nameMode = string(model.ProxyPathNameCustom)
		case containsAnyFold(input.Goal, "自动命名", "恢复自动", "auto naming", "auto name"):
			nameMode = string(model.ProxyPathNameAuto)
		}
	}
	if nameMode == "" || (nameMode == string(model.ProxyPathNameCustom) && len(template) == 0) {
		currentInfo, _ := s.queryProxyPathNaming(ctx, principal, json.RawMessage(fmt.Sprintf(`{"path_id":%d}`, pathResolution.Value.ID)))
		question := map[string]any{
			"field":  "name_mode",
			"type":   "object",
			"reason": "请指定 name_mode（auto 或 custom）；custom 模式需提供 name_template（支持 literal、separator、server、external_outbound）或 name，可选 separator 自动添加分隔符",
		}
		if currentInfo != nil {
			question["current"] = currentInfo
		}
		return &mcpPreparedRecipe{Status: "needs_input", Intent: "proxy_path.naming.manage", Questions: []map[string]any{question}}, nil
	}

	opInput := map[string]any{
		"path_id":   pathResolution.Value.ID,
		"name_mode": nameMode,
	}
	if nameMode == string(model.ProxyPathNameCustom) {
		opInput["name_template"] = template
		if separator != "" {
			opInput["separator"] = separator
		}
	}
	encodedInput, err := json.Marshal(opInput)
	if err != nil {
		return nil, err
	}
	canonicalInput := map[string]any{}
	if err := json.Unmarshal(encodedInput, &canonicalInput); err != nil {
		return nil, err
	}
	_, candidate, resolvedName, err := s.prepareProxyPathNamingUpdate(ctx, principal, encodedInput)
	if err != nil {
		return nil, err
	}
	return &mcpPreparedRecipe{
		Status:     "ready",
		Intent:     "proxy_path.naming.manage",
		Operations: []mcpOperationRef{{Capability: "proxy_paths.naming.update", Input: canonicalInput}},
		Summary: map[string]any{
			"action":        "update_proxy_path_naming",
			"proxy_path":    pathResolution.Value.Label,
			"name_mode":     candidate.NameMode,
			"resolved_name": resolvedName,
			"will_deploy":   false,
		},
		Verification: map[string]any{"after_commit": []string{"workflow_terminal"}},
	}, nil
}

func (s *Server) inferProxyPathFromGoal(ctx context.Context, principal application.Principal, goal string) (mcpResourceResolution, error) {
	data, err := s.store.FullRoutingConfigData(ctx)
	if err != nil {
		return mcpResourceResolution{}, err
	}
	paths := core.ResolveProxyPathNames(data.ProxyPaths, data.ProxyPathSteps, data.Servers, data.Inbounds, data.ExternalOutbounds)
	allowedInbound := map[int64]bool{}
	for _, inbound := range data.Inbounds {
		allowedInbound[inbound.ID] = principal.AllowsInt64("server_ids", inbound.ServerID)
	}
	matches := []MCPResourceRef{}
	for _, item := range paths {
		if core.IsFamilyBranch(item) || !allowedInbound[item.InboundID] || !principal.AllowsInt64("proxy_path_ids", item.ID) {
			continue
		}
		if strings.TrimSpace(item.Name) != "" && containsAnyFold(goal, item.Name) {
			matches = append(matches, MCPResourceRef{Type: "proxy_path", ID: item.ID, Name: item.Name, Ref: fmt.Sprintf("proxy_path:%d", item.ID), Label: item.Name})
		}
	}
	if len(matches) == 0 {
		return mcpResourceResolution{}, sql.ErrNoRows
	}
	return finishMCPResourceResolution(matches)
}

func hasProxyPathNamingParams(params map[string]any) bool {
	for _, key := range []string{"name_mode", "name_template", "parts", "separator", "custom_name"} {
		if _, ok := params[key]; ok {
			return true
		}
	}
	return false
}

func hasProxyPathNamingWriteParams(params map[string]any) bool {
	for _, key := range []string{"name_mode", "mode", "name_template", "parts", "separator", "name", "custom_name", "literal"} {
		if _, ok := params[key]; ok {
			return true
		}
	}
	return false
}

func proxyPathNamePartsFromTaskParams(params map[string]any) ([]model.ProxyPathNamePart, error) {
	raw, ok := params["name_template"]
	if !ok {
		raw, ok = params["parts"]
	}
	if !ok || raw == nil {
		return nil, nil
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}
	var parts []model.ProxyPathNamePart
	if err := json.Unmarshal(encoded, &parts); err != nil {
		return nil, fmt.Errorf("name_template must be an array of name parts: %w", err)
	}
	return parts, nil
}
