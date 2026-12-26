package syncclient

import (
	"context"
	"crypto/ecdh"
	"encoding/json"
	"ffsyncclient/cli"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func unb64(t *testing.T, v string) []byte {
	t.Helper()
	b, err := b64url.DecodeString(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Test vector from RFC 8291, appendix A.
func TestWebPushRFC8291(t *testing.T) {
	plain := "When I grow up, I want to be a watermelon"
	asPrivate, err := ecdh.P256().NewPrivateKey(unb64(t, "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"))
	if err != nil {
		t.Fatal(err)
	}
	uaPrivate, err := ecdh.P256().NewPrivateKey(unb64(t, "q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94"))
	if err != nil {
		t.Fatal(err)
	}
	uaPublic := unb64(t, "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4")
	auth := unb64(t, "BTBZMqHH6r4Tts7J_aSIgg")
	salt := unb64(t, "DGv6ra1nlYgDCS1FRnbzlw")
	expected := "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"

	got, err := webPushEncryptWith([]byte(plain), uaPublic, auth, asPrivate, salt)
	if err != nil {
		t.Fatal(err)
	}
	if b64url.EncodeToString(got) != expected {
		t.Fatalf("ciphertext mismatch: %s", b64url.EncodeToString(got))
	}
	back, err := webPushDecrypt(got, uaPrivate, auth)
	if err != nil || string(back) != plain {
		t.Fatal(string(back), err)
	}
}

type fakeFxA struct {
	commands map[string]string
	queue    []map[string]any
}

func (s *fakeFxA) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var req map[string]any
	_ = json.Unmarshal(body, &req)

	switch r.URL.Path {
	case "/account/devices":
		_ = json.NewEncoder(w).Encode([]map[string]any{{"id": "me", "name": "me", "type": "cli", "isCurrentDevice": true, "availableCommands": s.commands}})
	case "/account/device":
		s.commands = map[string]string{}
		for k, v := range req["availableCommands"].(map[string]any) {
			s.commands[k] = v.(string)
		}
		_, _ = w.Write([]byte("{}"))
	case "/account/devices/invoke_command":
		s.queue = append(s.queue, map[string]any{"index": len(s.queue) + 1, "data": map[string]any{"command": req["command"], "payload": req["payload"], "sender": "other"}})
		_, _ = w.Write([]byte("{}"))
	case "/account/device/commands":
		index, _ := strconv.Atoi(r.URL.Query().Get("index"))
		page := make([]map[string]any, 0)
		last := 0
		for _, m := range s.queue {
			if m["index"].(int) >= index && len(page) == 0 {
				page = append(page, m)
				last = m["index"].(int)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"index": last, "last": last == len(s.queue), "messages": page})
	default:
		w.WriteHeader(404)
	}
}

func TestRegisterSendReceive(t *testing.T) {
	fake := &fakeFxA{}
	srv := httptest.NewServer(fake)
	defer srv.Close()

	ctx := &cli.FFSContext{Context: context.Background(), Opt: cli.Options{MaxRequestRetries: 1}}
	client := NewFxAClient(ctx, srv.URL)
	session := FFSyncSession{SessionToken: randBytes(32), KeyB: randBytes(32)}
	statePath := t.TempDir() + "/state"
	state := DeviceState{}

	ensure := func() bool {
		devices, err := client.ListDevices(ctx, session)
		if err != nil {
			t.Fatal(err)
		}
		registered, err := client.EnsureReceiver(ctx, session, devices, &state, statePath)
		if err != nil {
			t.Fatal(err)
		}
		return registered
	}

	if !ensure() || ensure() {
		t.Fatal("expected exactly one registration")
	}

	devices, err := client.ListDevices(ctx, session)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"https://example.com/a", "https://example.com/b"} {
		if err := client.SendTab(ctx, session, devices[0], u, "title"); err != nil {
			t.Fatal(err)
		}
	}

	tabs, last, failed, err := client.ReceiveTabs(ctx, session, state, 1)
	if err != nil || failed != 0 || last != 2 || len(tabs) != 2 || tabs[1].URL != "https://example.com/b" || tabs[0].SenderID != "other" {
		t.Fatal(tabs, last, failed, err)
	}

	state.LastIndex = last
	tabs, last, _, err = client.ReceiveTabs(ctx, session, state, last+1)
	if err != nil || len(tabs) != 0 || last != 2 {
		t.Fatal(tabs, last, err)
	}

	other := session
	other.KeyB = randBytes(32)
	if err := client.SendTab(ctx, other, devices[0], "https://example.com", "t"); err == nil {
		t.Fatal("expected a key mismatch error")
	}
}
