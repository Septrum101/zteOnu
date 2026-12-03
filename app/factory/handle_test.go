package factory

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/go-resty/resty/v2"

	"github.com/septrum101/zteOnu/app/crypto"
)

// fakeONUMAC is the device MAC the fake ONU announces in a re_rand reply.
var fakeONUMAC = [6]byte{0xF8, 0x79, 0x28, 0x45, 0xE2, 0xF8}

// startFakeONU serves the webFac endpoints the way an ONU does and returns the
// server to point the client at together with the log of webFacEntry commands
// it received, decrypted. sqReply is the body it gives SendSq.gch; version and
// serverRand are what the fake assumes was negotiated, so that it derives the
// session key the way the tool does. authRejects is the number of
// CheckLoginAuth requests it answers with 401 before accepting one.
func startFakeONU(t *testing.T, version uint8, serverRand int, sqReply []byte, authRejects int) (*httptest.Server, *[]string) {
	t.Helper()

	var clientRand int
	cmds := &[]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case r.Method == http.MethodGet:
			// The wake-up request of reset.
		case bytes.Equal(body, []byte("SendSq.gch")):
			w.WriteHeader(http.StatusBadRequest) // reset drops the stale session
		case bytes.HasPrefix(body, []byte("RequestFactoryMode.gch")):
		case bytes.HasPrefix(body, []byte("SendSq.gch?rand=")):
			clientRand, _ = strconv.Atoi(strings.TrimSpace(string(bytes.TrimPrefix(body, []byte("SendSq.gch?rand=")))))
			_, _ = w.Write(sqReply)
		default:
			key, err := getKeyPool(version, clientRand, serverRand)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			dec, err := crypto.ECBDecrypt(body, key)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			*cmds = append(*cmds, string(dec))
			cmd := string(dec)
			switch {
			case strings.HasPrefix(cmd, "SendInfo.gch"):
				// Accepted; a device answers 200 with an empty body.
			case strings.HasPrefix(cmd, "CheckLoginAuth.gch") && authRejects > 0:
				authRejects--
				w.WriteHeader(http.StatusUnauthorized)
			case strings.HasPrefix(cmd, "FactoryMode.gch"):
				writeEncrypted(w, "FactoryModeAuth.gch?user=telecom&pass=temp1234", key)
			default:
				writeEncrypted(w, "ok", key)
			}
		}
	}))
	t.Cleanup(srv.Close)
	return srv, cmds
}

// writeEncrypted answers a webFacEntry request the way a device does: the
// plaintext encrypted with the session key.
func writeEncrypted(w http.ResponseWriter, plain string, key []byte) {
	enc, err := crypto.ECBEncrypt([]byte(plain), key)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(enc)
}

// TestHandleMalformedReRand tests that a re_rand reply the tool cannot use
// stops the flow at SendSq with a readable error, instead of being reported
// as a successful negotiation and failing later on an empty key.
func TestHandleMalformedReRand(t *testing.T) {
	cases := []struct {
		name    string
		sqReply []byte
		wantErr string
	}{
		{"truncated MAC", append([]byte("re_rand=42&30&"), fakeONUMAC[:4]...), "malformed re_rand response"},
		{"rand out of range", append([]byte("re_rand=99&30&"), fakeONUMAC[:]...), "out of range"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, cmds := startFakeONU(t, VersionV3, 42, tc.sqReply, 0)
			f := &Factory{user: "telecomadmin", passwd: "nE7jA%5m", cli: resty.New().SetBaseURL(srv.URL)}
			mac := [6]byte{0x00, 0x07, 0x29, 0x55, 0x35, 0x57}

			_, _, err := f.handle(&mac)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("handle error = %v, want it to mention %q", err, tc.wantErr)
			}
			if len(*cmds) != 0 {
				t.Errorf("the flow went past SendSq and sent %q", *cmds)
			}
		})
	}
}
