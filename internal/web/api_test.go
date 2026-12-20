package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/ap-andersson/tunnelward/internal/wg"
)

const testToken = "0123456789abcdef0123"

func TestAPIDisabledWithoutToken(t *testing.T) {
	e := newEnv(t)
	e.setUp()
	resp, body := e.do("GET", "/api/v1/devices", nil, "Authorization", "Bearer anything")
	wantStatus(t, resp, body, http.StatusNotFound)
}

func TestAPIDevices(t *testing.T) {
	var statuses atomic.Pointer[map[wgtypes.Key]wg.PeerStatus]
	e := newEnv(t, func(c *Config) {
		c.APIToken = testToken
		c.Statuses = func() (map[wgtypes.Key]wg.PeerStatus, error) {
			if p := statuses.Load(); p != nil {
				return *p, nil
			}
			return nil, nil
		}
	})
	e.setUp()
	e.setEndpoint()
	resp, body := e.post("/devices", url.Values{"name": {"phone"}, "profile": {"1"}})
	wantStatus(t, resp, body, http.StatusOK)
	devices, _ := e.store.ListDevices(t.Context())
	key, err := wgtypes.ParseKey(devices[0].PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	handshake := time.Now().Add(-30 * time.Second).UTC().Truncate(time.Second)
	statuses.Store(&map[wgtypes.Key]wg.PeerStatus{key: {LastHandshake: handshake, ReceiveBytes: 1000, TransmitBytes: 5000}})

	// The API doesn't use the session: a logged-in browser without the token gets nothing.
	resp, body = e.do("GET", "/api/v1/devices", nil)
	wantStatus(t, resp, body, http.StatusUnauthorized)
	resp, body = e.do("GET", "/api/v1/devices", nil, "Authorization", "Bearer wrong-token-wrong-token")
	wantStatus(t, resp, body, http.StatusUnauthorized)

	resp, body = e.do("GET", "/api/v1/devices", nil, "Authorization", "Bearer "+testToken)
	wantStatus(t, resp, body, http.StatusOK)
	var got struct {
		Devices []apiDevice `json:"devices"`
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, body)
	}
	if len(got.Devices) != 1 {
		t.Fatalf("want one device, got %+v", got.Devices)
	}
	d := got.Devices[0]
	if d.Name != "phone" || !d.Enabled || !d.Online || d.ReceiveBytes != 1000 || d.TransmitBytes != 5000 ||
		d.LastHandshake == nil || !d.LastHandshake.Equal(handshake) || len(d.Profiles) != 1 || d.IP == "" {
		t.Errorf("unexpected device: %+v", d)
	}
}
