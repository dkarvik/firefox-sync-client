package syncclient

import (
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"ffsyncclient/cli"
	"fmt"
	"os"
	"strings"

	"github.com/joomcode/errorx"
)

const (
	CommandOpenURI  = "https://identity.mozilla.com/cmd/open-uri"
	CommandCloseURI = "https://identity.mozilla.com/cmd/close-uri/v1"

	closeURITTL = 2 * 24 * 3600
)

var b64url = base64.RawURLEncoding

type Device struct {
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	Type              string            `json:"type"`
	IsCurrentDevice   bool              `json:"isCurrentDevice"`
	LastAccessTime    int64             `json:"lastAccessTime"`
	AvailableCommands map[string]string `json:"availableCommands"`
}

func (d Device) Supports(command string) bool {
	return d.AvailableCommands[command] != ""
}

type ReceivedTab struct {
	Title    string `json:"title"`
	URL      string `json:"url"`
	Private  bool   `json:"private"`
	SenderID string `json:"senderID"`
}

type DeviceState struct {
	DeviceID   string `json:"deviceID"`
	PrivateKey string `json:"privateKey"`
	AuthSecret string `json:"authSecret"`
	LastIndex  int64  `json:"lastIndex"`
}

type commandKeys struct {
	PublicKey  string `json:"publicKey"`
	AuthSecret string `json:"authSecret"`
}

type commandKeyBundle struct {
	KeyID      string `json:"kid"`
	IV         string `json:"IV"`
	HMAC       string `json:"hmac"`
	Ciphertext string `json:"ciphertext"`
}

type tabEntry struct {
	Title   string `json:"title"`
	URL     string `json:"url"`
	Private bool   `json:"private"`
}

type openURIPayload struct {
	Entries  []tabEntry `json:"entries"`
	Current  *int       `json:"current,omitempty"`
	FlowID   string     `json:"flowID"`
	StreamID string     `json:"streamID"`
}

type closeURIPayload struct {
	URLs     []string `json:"urls"`
	FlowID   string   `json:"flowID"`
	StreamID string   `json:"streamID"`
}

type encryptedCommand struct {
	Encrypted string `json:"encrypted"`
}

type invokeCommandRequest struct {
	Target  string           `json:"target"`
	Command string           `json:"command"`
	Payload encryptedCommand `json:"payload"`
	TTL     int              `json:"ttl,omitempty"`
}

type pendingCommands struct {
	Index    int64 `json:"index"`
	Last     bool  `json:"last"`
	Messages []struct {
		Index int64 `json:"index"`
		Data  struct {
			Command string           `json:"command"`
			Payload encryptedCommand `json:"payload"`
			Sender  string           `json:"sender"`
		} `json:"data"`
	} `json:"messages"`
}

// syncKeyBundle returns kSync and the hex key id that other clients expect in command key bundles.
func syncKeyBundle(session FFSyncSession) (KeyBundle, string, error) {
	bundle, err := keyBundleFromMasterKey(session.KeyB, "identity.mozilla.com/picl/v1/oldsync")
	if err != nil {
		return KeyBundle{}, "", err
	}
	hash := sha256.Sum256(session.KeyB)
	return bundle, hex.EncodeToString(hash[:16]), nil
}

func (f FxAClient) deviceRequest(ctx *cli.FFSContext, session FFSyncSession, method string, relurl string, body any, result any) error {
	res, _, err := f.requestWithHawkToken(ctx, method, relurl, body, session.SessionToken, "sessionToken")
	if err != nil {
		return err
	}
	if result == nil {
		return nil
	}
	if err := json.Unmarshal(res, result); err != nil {
		return errorx.Decorate(err, "failed to unmarshal response of "+strings.SplitN(relurl, "?", 2)[0])
	}
	return nil
}

func (f FxAClient) ListDevices(ctx *cli.FFSContext, session FFSyncSession) ([]Device, error) {
	var devices []Device
	if err := f.deviceRequest(ctx, session, "GET", "/account/devices", nil, &devices); err != nil {
		return nil, errorx.Decorate(err, "failed to list devices")
	}
	return devices, nil
}

func decryptCommandKeys(ctx *cli.FFSContext, session FFSyncSession, data string) ([]byte, []byte, error) {
	key, keyID, err := syncKeyBundle(session)
	if err != nil {
		return nil, nil, err
	}

	var bundle commandKeyBundle
	if err := json.Unmarshal([]byte(data), &bundle); err != nil {
		return nil, nil, errorx.Decorate(err, "failed to parse device keys")
	}
	if bundle.KeyID != keyID {
		return nil, nil, errorx.InternalError.New("the device keys were created with a different sync key, open Firefox on that device to refresh them")
	}

	plain, err := decryptPayload(ctx, bundle.Ciphertext, bundle.IV, bundle.HMAC, key)
	if err != nil {
		return nil, nil, errorx.Decorate(err, "failed to decrypt device keys")
	}
	var keys commandKeys
	if err := json.Unmarshal(plain, &keys); err != nil {
		return nil, nil, errorx.Decorate(err, "failed to parse decrypted device keys")
	}

	publicKey, err := b64url.DecodeString(strings.TrimRight(keys.PublicKey, "="))
	if err != nil {
		return nil, nil, errorx.Decorate(err, "invalid device public key")
	}
	authSecret, err := b64url.DecodeString(strings.TrimRight(keys.AuthSecret, "="))
	if err != nil {
		return nil, nil, errorx.Decorate(err, "invalid device auth secret")
	}
	return publicKey, authSecret, nil
}

func (f FxAClient) invokeCommand(ctx *cli.FFSContext, session FFSyncSession, target Device, command string, payload any, ttl int) error {
	data, ok := target.AvailableCommands[command]
	if !ok {
		return errorx.InternalError.New("device does not support this command")
	}
	publicKey, authSecret, err := decryptCommandKeys(ctx, session, data)
	if err != nil {
		return err
	}
	plain, err := json.Marshal(payload)
	if err != nil {
		return errorx.Decorate(err, "failed to marshal command")
	}
	encrypted, err := webPushEncrypt(plain, publicKey, authSecret)
	if err != nil {
		return err
	}
	return f.deviceRequest(ctx, session, "POST", "/account/devices/invoke_command", invokeCommandRequest{
		Target:  target.ID,
		Command: command,
		Payload: encryptedCommand{Encrypted: b64url.EncodeToString(encrypted)},
		TTL:     ttl,
	}, nil)
}

func flowID() string {
	return b64url.EncodeToString(randBytes(9))
}

func (f FxAClient) SendTab(ctx *cli.FFSContext, session FFSyncSession, target Device, url string, title string) error {
	return f.invokeCommand(ctx, session, target, CommandOpenURI, openURIPayload{
		Entries:  []tabEntry{{Title: title, URL: url}},
		FlowID:   flowID(),
		StreamID: flowID(),
	}, 0)
}

func (f FxAClient) CloseTabs(ctx *cli.FFSContext, session FFSyncSession, target Device, urls []string) error {
	return f.invokeCommand(ctx, session, target, CommandCloseURI, closeURIPayload{
		URLs:     urls,
		FlowID:   flowID(),
		StreamID: flowID(),
	}, closeURITTL)
}

func LoadDeviceState(path string) (DeviceState, error) {
	var state DeviceState
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return state, nil
	}
	if err != nil {
		return state, errorx.Decorate(err, "failed to read device state")
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return state, errorx.Decorate(err, "failed to parse device state")
	}
	return state, nil
}

func (s DeviceState) Save(path string) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return errorx.Decorate(err, "failed to marshal device state")
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		return errorx.Decorate(err, "failed to write device state")
	}
	return nil
}

func (s DeviceState) keys() (*ecdh.PrivateKey, []byte, error) {
	raw, err := b64url.DecodeString(s.PrivateKey)
	if err != nil {
		return nil, nil, errorx.Decorate(err, "invalid private key in device state")
	}
	privateKey, err := ecdh.P256().NewPrivateKey(raw)
	if err != nil {
		return nil, nil, errorx.Decorate(err, "invalid private key in device state")
	}
	authSecret, err := b64url.DecodeString(s.AuthSecret)
	if err != nil {
		return nil, nil, errorx.Decorate(err, "invalid auth secret in device state")
	}
	return privateKey, authSecret, nil
}

// EnsureReceiver makes the current device accept open-uri commands. It returns true if it had to register.
func (f FxAClient) EnsureReceiver(ctx *cli.FFSContext, session FFSyncSession, devices []Device, state *DeviceState, statePath string) (bool, error) {
	var current *Device
	for i := range devices {
		if devices[i].IsCurrentDevice {
			current = &devices[i]
		}
	}
	if current == nil {
		return false, errorx.InternalError.New("this session has no device record, run `ffsclient login` again")
	}

	if state.PrivateKey == "" {
		privateKey, err := ecdh.P256().GenerateKey(randReader{})
		if err != nil {
			return false, errorx.Decorate(err, "failed to generate key")
		}
		state.PrivateKey = b64url.EncodeToString(privateKey.Bytes())
		state.AuthSecret = b64url.EncodeToString(randBytes(16))
	}
	if state.DeviceID != current.ID {
		state.DeviceID = current.ID
		state.LastIndex = 0
	}
	if err := state.Save(statePath); err != nil {
		return false, err
	}

	privateKey, authSecret, err := state.keys()
	if err != nil {
		return false, err
	}

	if current.Supports(CommandOpenURI) {
		publicKey, remoteSecret, err := decryptCommandKeys(ctx, session, current.AvailableCommands[CommandOpenURI])
		if err == nil && string(publicKey) == string(privateKey.PublicKey().Bytes()) && string(remoteSecret) == string(authSecret) {
			return false, nil
		}
	}

	key, keyID, err := syncKeyBundle(session)
	if err != nil {
		return false, err
	}
	plain, err := json.Marshal(commandKeys{
		PublicKey:  b64url.EncodeToString(privateKey.PublicKey().Bytes()),
		AuthSecret: state.AuthSecret,
	})
	if err != nil {
		return false, errorx.Decorate(err, "failed to marshal device keys")
	}
	ciphertext, iv, hmac, err := encryptPayload(ctx, string(plain), key)
	if err != nil {
		return false, errorx.Decorate(err, "failed to encrypt device keys")
	}
	bundle, err := json.Marshal(commandKeyBundle{KeyID: keyID, IV: iv, HMAC: hmac, Ciphertext: ciphertext})
	if err != nil {
		return false, errorx.Decorate(err, "failed to marshal device keys")
	}

	body := map[string]any{"availableCommands": map[string]string{CommandOpenURI: string(bundle)}}
	if err := f.deviceRequest(ctx, session, "POST", "/account/device", body, nil); err != nil {
		return false, errorx.Decorate(err, "failed to register this device for receiving tabs")
	}
	return true, nil
}

// ReceiveTabs returns the tabs sent to this device after index, and the index of the last command seen.
func (f FxAClient) ReceiveTabs(ctx *cli.FFSContext, session FFSyncSession, state DeviceState, index int64) ([]ReceivedTab, int64, int, error) {
	privateKey, authSecret, err := state.keys()
	if err != nil {
		return nil, 0, 0, err
	}

	tabs := make([]ReceivedTab, 0)
	lastIndex := state.LastIndex
	failed := 0

	for {
		var page pendingCommands
		if err := f.deviceRequest(ctx, session, "GET", fmt.Sprintf("/account/device/commands?index=%d", index), nil, &page); err != nil {
			return nil, 0, 0, errorx.Decorate(err, "failed to fetch commands")
		}

		for _, msg := range page.Messages {
			if msg.Data.Command != CommandOpenURI {
				continue
			}
			tab, err := decryptTab(msg.Data.Payload, privateKey, authSecret)
			if err != nil {
				ctx.PrintVerbose(fmt.Sprintf("Failed to decrypt command %d: %s", msg.Index, err.Error()))
				failed++
				continue
			}
			tab.SenderID = msg.Data.Sender
			tabs = append(tabs, tab)
		}

		if len(page.Messages) > 0 {
			lastIndex = max(lastIndex, page.Index)
		}
		if page.Last || len(page.Messages) == 0 || page.Index < index {
			return tabs, lastIndex, failed, nil
		}
		index = page.Index + 1
	}
}

func decryptTab(payload encryptedCommand, privateKey *ecdh.PrivateKey, authSecret []byte) (ReceivedTab, error) {
	message, err := b64url.DecodeString(strings.TrimRight(payload.Encrypted, "="))
	if err != nil {
		return ReceivedTab{}, errorx.Decorate(err, "invalid payload")
	}
	plain, err := webPushDecrypt(message, privateKey, authSecret)
	if err != nil {
		return ReceivedTab{}, err
	}
	var data openURIPayload
	if err := json.Unmarshal(plain, &data); err != nil {
		return ReceivedTab{}, errorx.Decorate(err, "invalid tab data")
	}
	current := len(data.Entries) - 1
	if data.Current != nil {
		current = *data.Current
	}
	if current < 0 || current >= len(data.Entries) {
		return ReceivedTab{}, errorx.InternalError.New("tab data has no entry")
	}
	entry := data.Entries[current]
	return ReceivedTab{Title: entry.Title, URL: entry.URL, Private: entry.Private}, nil
}
