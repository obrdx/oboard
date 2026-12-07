package controller

import (
	"errors"
	"net/http"
	"strings"
)

func (s *Server) selfUserDevices(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	if user == nil {
		fail(w, errors.New("invalid session"), http.StatusUnauthorized)
		return
	}
	parts := pathParts(r.URL.Path, "/api/v1/me/devices/")
	if r.URL.Path == "/api/v1/me/devices" {
		parts = nil
	}
	s.userDevices(w, r, user.ID, parts)
}

func (s *Server) userDevices(w http.ResponseWriter, r *http.Request, userID int64, parts []string) {
	if userID <= 0 {
		fail(w, errors.New("invalid user"), http.StatusBadRequest)
		return
	}
	user, err := s.store.GetUser(r.Context(), userID)
	if err != nil {
		fail(w, err, http.StatusNotFound)
		return
	}
	if len(parts) == 0 {
		switch r.Method {
		case http.MethodGet:
			devices, err := s.store.ListUserDevices(r.Context(), userID)
			if err != nil {
				fail(w, err, http.StatusInternalServerError)
				return
			}
			write(w, http.StatusOK, map[string]any{"devices": devices, "device_limit": user.DeviceLimit, "legacy_proxy_enabled": user.LegacyProxyEnabled})
		case http.MethodPost:
			fail(w, errors.New("device-specific subscriptions are no longer supported"), http.StatusGone)
		default:
			method(w)
		}
		return
	}
	deviceID := strings.TrimSpace(parts[0])
	if deviceID == "" || len(parts) > 2 {
		fail(w, errors.New("invalid device route"), http.StatusNotFound)
		return
	}
	if len(parts) == 2 {
		s.userDeviceAction(w, r, userID, deviceID, parts[1])
		return
	}
	switch r.Method {
	case http.MethodPatch, http.MethodDelete:
		fail(w, errors.New("device-specific subscriptions are no longer supported"), http.StatusGone)
	default:
		method(w)
	}
}

func (s *Server) userDeviceAction(w http.ResponseWriter, r *http.Request, userID int64, deviceID, action string) {
	if r.Method != http.MethodPost {
		method(w)
		return
	}
	switch action {
	case "rotate", "suspend-subscription", "resume-subscription":
		fail(w, errors.New("device-specific subscriptions are no longer supported"), http.StatusGone)
	default:
		fail(w, errors.New("unsupported device action"), http.StatusNotFound)
	}
}
