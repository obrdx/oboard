package core

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

func ValidateForwardProtocol(v model.ForwardProtocol) error {
	switch v {
	case model.ForwardProtocolTCP, model.ForwardProtocolUDP, model.ForwardProtocolTCPUDP:
		return nil
	default:
		return fmt.Errorf("unsupported forward protocol %q", v)
	}
}

func ValidateForwardBackend(v model.ForwardBackend) error {
	switch v {
	case "", model.ForwardBackendRealm:
		return nil
	default:
		return fmt.Errorf("unsupported forward backend %q", v)
	}
}

func ValidateForwardProbeMode(v string) error {
	switch v {
	case "", "never", "apply", "periodic":
		return nil
	default:
		return fmt.Errorf("unsupported forward probe_mode %q", v)
	}
}

func resolveForwardTargetAddress(forwardName string, server model.Server, byID map[int64]model.Server, targetServerID int64, targetAddress string) (string, error) {
	addr := strings.TrimSpace(targetAddress)
	if addr == "" {
		if targetServerID == 0 {
			return "", fmt.Errorf("port forward %q target_address is required when target_server_id is omitted", forwardName)
		}
		target, ok := byID[targetServerID]
		if !ok {
			return "", fmt.Errorf("target server %d does not exist", targetServerID)
		}
		resolved, err := proxyPathReachableServerAddress(server, target)
		if err != nil {
			return "", fmt.Errorf("port forward %q: %w", forwardName, err)
		}
		addr = resolved
	}
	if err := ValidateAddressForIPStack(EffectiveIPStack(server), addr); err != nil {
		if targetServerID == 0 {
			return "", markInvalidDesiredState(fmt.Errorf("port forward %q: %w", forwardName, err))
		}
		target := byID[targetServerID]
		if _, reachableErr := validateReachableServerAddress(server, target, addr); reachableErr != nil {
			return "", fmt.Errorf("port forward %q: %w", forwardName, reachableErr)
		}
	}
	if strings.TrimSpace(addr) == "" {
		return "", fmt.Errorf("port forward %q target_address is empty", forwardName)
	}
	return addr, nil
}

func BuildPortForwardPlan(version int64, server model.Server, servers []model.Server, forwards []model.PortForward) (model.PortForwardPlan, error) {
	return BuildPortForwardPlanAt(version, server, servers, forwards, time.Now().UTC())
}

func BuildPortForwardPlanAt(version int64, server model.Server, servers []model.Server, forwards []model.PortForward, now time.Time) (model.PortForwardPlan, error) {
	byID := map[int64]model.Server{}
	for _, item := range servers {
		byID[item.ID] = item
	}
	rules := make([]model.PortForward, 0)
	for _, f := range forwards {
		if !f.Enabled || f.SourceServerID != server.ID {
			continue
		}
		if err := ValidateForwardProtocol(f.Protocol); err != nil {
			return model.PortForwardPlan{}, err
		}
		if err := ValidateForwardBackend(f.Backend); err != nil {
			return model.PortForwardPlan{}, err
		}
		f.Backend = model.ForwardBackendRealm
		if err := ValidateListenIP(f.ListenIP); err != nil {
			return model.PortForwardPlan{}, err
		}
		f.ListenIP = EffectiveListenIP(server, f.ListenIP)
		if err := ValidatePort(f.ListenPort); err != nil {
			return model.PortForwardPlan{}, fmt.Errorf("listen_port: %w", err)
		}

		if IsPortForwardCluster(f) {
			NormalizePortForwardCluster(&f)
			if err := ValidatePortForwardCluster(f); err != nil {
				return model.PortForwardPlan{}, fmt.Errorf("port forward %q: %w", f.Name, err)
			}
			eval := EvaluateForwardCluster(f, byID, now)
			if eval.Paused || len(eval.ActiveTargets) == 0 {
				continue
			}
			resolvedTargets := make([]model.ForwardBalanceTarget, 0, len(eval.ActiveTargets))
			for _, member := range eval.ActiveTargets {
				addr, err := resolveForwardTargetAddress(f.Name, server, byID, member.TargetServerID, member.TargetAddress)
				if err != nil {
					return model.PortForwardPlan{}, err
				}
				weight := member.Weight
				if weight <= 0 {
					weight = 1
				}
				resolvedTargets = append(resolvedTargets, model.ForwardBalanceTarget{
					ID:            member.ID,
					TargetAddress: addr,
					TargetPort:    member.TargetPort,
					Weight:        weight,
				})
			}
			f.TargetServerID = eval.ActiveTargets[0].TargetServerID
			f.TargetAddress = resolvedTargets[0].TargetAddress
			f.TargetPort = resolvedTargets[0].TargetPort
			f.BalanceStrategy = eval.BalanceStrategy
			f.Targets = resolvedTargets
			// Strip mutable controller metadata from the wire plan so Agent
			// desired-state digests reflect pure data-plane endpoints.
			f.ClusterMode = ""
			f.ClusterConfig = nil
			f.ClusterState = nil
			f.ClusterStatus = nil
			rules = append(rules, f)
			continue
		}

		if err := ValidatePort(f.TargetPort); err != nil {
			return model.PortForwardPlan{}, fmt.Errorf("target_port: %w", err)
		}
		addr, err := resolveForwardTargetAddress(f.Name, server, byID, f.TargetServerID, f.TargetAddress)
		if err != nil {
			return model.PortForwardPlan{}, err
		}
		f.TargetAddress = addr
		f.ClusterMode = ""
		f.ClusterConfig = nil
		f.ClusterState = nil
		f.ClusterStatus = nil
		f.BalanceStrategy = ""
		f.Targets = nil
		rules = append(rules, f)
	}
	sort.SliceStable(rules, func(i, j int) bool {
		if rules[i].Priority == rules[j].Priority {
			return rules[i].ID < rules[j].ID
		}
		return rules[i].Priority < rules[j].Priority
	})
	return model.PortForwardPlan{Version: version, Rules: rules}, nil
}

func ValidatePortForwards(servers []model.Server, forwards []model.PortForward) error {
	known := map[int64]bool{}
	for _, s := range servers {
		known[s.ID] = true
	}
	for _, f := range forwards {
		if !f.Enabled {
			continue
		}
		if f.SourceServerID == 0 {
			return errors.New("source_server_id required")
		}
		if !known[f.SourceServerID] {
			return fmt.Errorf("source server %d does not exist", f.SourceServerID)
		}
		if err := ValidateForwardProtocol(f.Protocol); err != nil {
			return err
		}
		if err := ValidateForwardBackend(f.Backend); err != nil {
			return err
		}
		if err := ValidateForwardProbeMode(f.ProbeMode); err != nil {
			return err
		}
		if err := ValidateListenIP(f.ListenIP); err != nil {
			return err
		}
		if err := ValidatePort(f.ListenPort); err != nil {
			return fmt.Errorf("listen_port: %w", err)
		}
		if IsPortForwardCluster(f) {
			NormalizePortForwardCluster(&f)
			if err := ValidatePortForwardCluster(f); err != nil {
				return err
			}
			for _, target := range f.ClusterConfig.Targets {
				if target.TargetServerID != 0 && !known[target.TargetServerID] {
					return fmt.Errorf("target server %d does not exist", target.TargetServerID)
				}
			}
			continue
		}
		if f.TargetServerID == 0 && strings.TrimSpace(f.TargetAddress) == "" {
			return errors.New("target_address required when target_server_id is omitted")
		}
		if f.TargetServerID != 0 && f.SourceServerID == f.TargetServerID {
			return errors.New("port forward source and target must be different")
		}
		if f.TargetServerID != 0 && !known[f.TargetServerID] {
			return fmt.Errorf("target server %d does not exist", f.TargetServerID)
		}
		if err := ValidatePort(f.TargetPort); err != nil {
			return fmt.Errorf("target_port: %w", err)
		}
	}
	return validateListenResources(portForwardListenResources(forwards))
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
