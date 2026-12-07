package controller

import "strings"

func buildNeedsUpdate(current, target string) bool {
	current = strings.TrimSpace(current)
	target = strings.TrimSpace(target)
	if current == "" || target == "" {
		return current == "" && target != ""
	}
	if len(current) == len(target) && isDigits(current) && isDigits(target) {
		return current < target
	}
	return current != target
}
