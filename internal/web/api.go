package web

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

// apiDevice is one device in the read-only status API. Keys and rules are
// left out: the API is for monitoring, not for managing devices.
type apiDevice struct {
	Name          string     `json:"name"`
	IP            string     `json:"ip"`
	Enabled       bool       `json:"enabled"`
	Online        bool       `json:"online"`
	LastHandshake *time.Time `json:"lastHandshake"` // null if never
	ReceiveBytes  int64      `json:"receiveBytes"`  // from the device, since the interface came up
	TransmitBytes int64      `json:"transmitBytes"` // to the device
	Profiles      []string   `json:"profiles"`
}

// apiDevices serves GET /api/v1/devices: every device with its live status,
// for monitoring tools. It needs the token from TW_API_TOKEN as a bearer
// token, and doesn't exist when no token is set.
func (s *Server) apiDevices(w http.ResponseWriter, r *http.Request) {
	if s.apiToken == "" {
		http.NotFound(w, r)
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || subtle.ConstantTimeCompare([]byte(token), []byte(s.apiToken)) != 1 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="tunnelward"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	snap, err := s.store.Snapshot(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	statuses := s.peerStatuses()
	out := struct {
		Devices []apiDevice `json:"devices"`
	}{Devices: make([]apiDevice, 0, len(snap.Devices))}
	for _, d := range snap.Devices {
		st := statuses[d.PublicKey]
		dev := apiDevice{Name: d.Name, IP: d.IP.String(), Enabled: d.Enabled, Online: online(st), Profiles: []string{}}
		if st != nil {
			if !st.LastHandshake.IsZero() {
				t := st.LastHandshake.UTC()
				dev.LastHandshake = &t
			}
			dev.ReceiveBytes, dev.TransmitBytes = st.ReceiveBytes, st.TransmitBytes
		}
		for _, id := range d.ProfileIDs {
			dev.Profiles = append(dev.Profiles, snap.Profiles[id].Name)
		}
		out.Devices = append(out.Devices, dev)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(out)
}
