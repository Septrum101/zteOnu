package factory

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/go-resty/resty/v2"

	"github.com/septrum101/zteOnu/app/crypto"
)

// fakeONUMAC is the device MAC the fake ONU announces in a re_rand reply.
var fakeONUMAC = [6]byte{0xF8, 0x79, 0x28, 0x45, 0xE2, 0xF8}

const (
	// legacyAuthCommand is the CheckLoginAuth request the tool has always
	// sent to V1 and V2 devices.
	legacyAuthCommand  = "CheckLoginAuth.gch?&version61&user=telecomadmin&pass=nE7jA%5m"
	factoryModeCommand = "FactoryMode.gch?mode=2&user=notused"

	testUser = "telecomadmin"
	testPass = "nE7jA%5m"
)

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

// runFlow points a Factory at the fake ONU and runs the full webFac flow.
func runFlow(t *testing.T, srv *httptest.Server, clientMac [6]byte) (user string, pass string, err error) {
	t.Helper()

	f := &Factory{user: testUser, passwd: testPass, cli: resty.New().SetBaseURL(srv.URL)}
	return f.handle(&clientMac)
}

// checkLoginAuthCommand is the CheckLoginAuth request checkLoginAuthVersion
// builds for the given version string.
func checkLoginAuthCommand(version string) string {
	return fmt.Sprintf("CheckLoginAuth.gch?version%s&user=%s&pass=%s", version, testUser, testPass)
}

// TestHandleLegacyCommands runs the flow against a V1 and a V2 device and
// checks every command that reaches it, so that a change meant for newer
// firmware cannot alter what the legacy versions send.
func TestHandleLegacyCommands(t *testing.T) {
	clientMac := [6]byte{0x00, 0x07, 0x29, 0x55, 0x35, 0x57}
	// The device sees the payload after decrypting and stripping the zero
	// padding.
	v2SendInfo := "SendInfo.gch?info=12|" + string(bytes.TrimRight(MacToMagicBytes(clientMac), "\x00"))

	cases := []struct {
		name       string
		version    uint8
		serverRand int
		sqReply    []byte
		want       []string
	}{
		{
			name:    "V1",
			version: VersionV1,
			want:    []string{legacyAuthCommand, factoryModeCommand},
		},
		{
			name:       "V2",
			version:    VersionV2,
			serverRand: 42,
			sqReply:    []byte("newrand=42"),
			want:       []string{v2SendInfo, legacyAuthCommand, factoryModeCommand},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, cmds := startFakeONU(t, tc.version, tc.serverRand, tc.sqReply, 0)

			user, pass, err := runFlow(t, srv, clientMac)
			if err != nil {
				t.Fatalf("handle: %v", err)
			}
			if user != "telecom" || pass != "temp1234" {
				t.Errorf("credentials = %q/%q, want telecom/temp1234", user, pass)
			}
			if !slices.Equal(*cmds, tc.want) {
				t.Errorf("commands sent to the device:\n got  %q\n want %q", *cmds, tc.want)
			}
		})
	}
}

// TestHandleV3 runs the flow against a V3 device: the re_rand reply yields
// the key and the device MAC, SendInfo goes out in the 2024-2026 format and
// CheckLoginAuth is tried with version50 first, falling back to version61
// when the device refuses the first form.
func TestHandleV3(t *testing.T) {
	clientMac := [6]byte{0x00, 0x07, 0x29, 0x55, 0x35, 0x57}
	payload := buildProof22(fakeONUMAC, clientMac)
	v3SendInfo := fmt.Sprintf("SendInfo.gch?info=%d|%s", len(payload), wordsToLE(payload))
	sqReply := append([]byte("re_rand=42&30&"), fakeONUMAC[:]...)

	cases := []struct {
		name        string
		authRejects int
		wantErr     bool
		want        []string
	}{
		{
			name: "version50 accepted",
			want: []string{v3SendInfo, checkLoginAuthCommand("50"), factoryModeCommand},
		},
		{
			name:        "falls back to version61",
			authRejects: 1,
			want:        []string{v3SendInfo, checkLoginAuthCommand("50"), checkLoginAuthCommand("61"), factoryModeCommand},
		},
		{
			name:        "both refused",
			authRejects: 2,
			wantErr:     true,
			want:        []string{v3SendInfo, checkLoginAuthCommand("50"), checkLoginAuthCommand("61")},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, cmds := startFakeONU(t, VersionV3, 42, sqReply, tc.authRejects)

			_, _, err := runFlow(t, srv, clientMac)
			if (err != nil) != tc.wantErr {
				t.Fatalf("handle error = %v, wantErr %v", err, tc.wantErr)
			}
			if !slices.Equal(*cmds, tc.want) {
				t.Errorf("commands sent to the device:\n got  %q\n want %q", *cmds, tc.want)
			}
		})
	}
}

// runFlowProof is runFlow with an explicit V3 proof profile.
func runFlowProof(t *testing.T, srv *httptest.Server, clientMac [6]byte, proof string) (user string, pass string, err error) {
	t.Helper()

	f := &Factory{user: testUser, passwd: testPass, cli: resty.New().SetBaseURL(srv.URL)}
	f.SetProofProfile(proof)
	return f.handle(&clientMac)
}

// TestHandleV3ProofProfiles runs the V3 flow with each proof profile and checks
// that the exact SendInfo payload for that layout reaches the device. The
// default profile must behave as rerand22.
func TestHandleV3ProofProfiles(t *testing.T) {
	clientMac := [6]byte{0x00, 0x07, 0x29, 0x55, 0x35, 0x57}
	sqReply := append([]byte("re_rand=42&30&"), fakeONUMAC[:]...)

	cases := []struct {
		name  string
		proof string
		words []uint32
	}{
		{"default", "", buildProof22(fakeONUMAC, clientMac)},
		{ProofRerand22, ProofRerand22, buildProof22(fakeONUMAC, clientMac)},
		{ProofRerand34, ProofRerand34, buildProof34(fakeONUMAC, clientMac)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, cmds := startFakeONU(t, VersionV3, 42, sqReply, 0)

			user, pass, err := runFlowProof(t, srv, clientMac, tc.proof)
			if err != nil {
				t.Fatalf("handle: %v", err)
			}
			if user != "telecom" || pass != "temp1234" {
				t.Errorf("credentials = %q/%q, want telecom/temp1234", user, pass)
			}
			// The device-side decryption trims the zero padding (including
			// the trailing zero bytes of the last 34-word payload word).
			sendInfo := fmt.Sprintf("SendInfo.gch?info=%d|%s", len(tc.words), bytes.TrimRight(wordsToLE(tc.words), "\x00"))
			want := []string{sendInfo, checkLoginAuthCommand("50"), factoryModeCommand}
			if !slices.Equal(*cmds, want) {
				t.Errorf("commands sent to the device:\n got  %q\n want %q", *cmds, want)
			}
		})
	}
}

// TestHandleV3UnknownProof checks that an unsupported proof profile fails the
// flow at SendInfo with a clear error, before any credential or factory-mode
// command is sent.
func TestHandleV3UnknownProof(t *testing.T) {
	clientMac := [6]byte{0x00, 0x07, 0x29, 0x55, 0x35, 0x57}
	sqReply := append([]byte("re_rand=42&30&"), fakeONUMAC[:]...)
	srv, cmds := startFakeONU(t, VersionV3, 42, sqReply, 0)

	_, _, err := runFlowProof(t, srv, clientMac, "bogus")
	if err == nil || !strings.Contains(err.Error(), "unknown proof profile") {
		t.Fatalf("handle error = %v, want it to mention the unknown proof profile", err)
	}
	for _, cmd := range *cmds {
		if strings.HasPrefix(cmd, "SendInfo.gch") || strings.HasPrefix(cmd, "CheckLoginAuth.gch") || strings.HasPrefix(cmd, "FactoryMode.gch") {
			t.Errorf("flow continued after the invalid profile and sent %q", cmd)
		}
	}
}

// TestHandleM runs the flow against an M branch ("mipsrand=") device: the
// kgB pool supplies the key, SendInfo uses the 24-word fixed-exponent layout,
// and CheckLoginAuth/FactoryMode carry the reference time parameter and
// version 76.
func TestHandleM(t *testing.T) {
	clientMac := [6]byte{0x00, 0x07, 0x29, 0x55, 0x35, 0x57}
	sqReply := []byte("mipsrand=42")

	srv, cmds := startFakeONU(t, VersionM, 42, sqReply, 0)
	user, pass, err := runFlow(t, srv, clientMac)
	if err != nil {
		t.Fatalf("handle: %v", err)
	}
	if user != "telecom" || pass != "temp1234" {
		t.Errorf("credentials = %q/%q, want telecom/temp1234", user, pass)
	}
	got := *cmds
	if len(got) != 3 {
		t.Fatalf("got %d commands, want 3: %q", len(got), got)
	}
	if !strings.HasPrefix(got[0], "SendInfo.gch?info=24|") {
		t.Errorf("M SendInfo command = %q, want info=24 prefix", got[0])
	}
	authRe := regexp.MustCompile(`^CheckLoginAuth\.gch\?time\d+&version76&user=` + regexp.QuoteMeta(testUser) + `&pass=` + regexp.QuoteMeta(testPass) + `$`)
	if !authRe.MatchString(got[1]) {
		t.Errorf("M CheckLoginAuth command = %q, want time+version76 format", got[1])
	}
	modeRe := regexp.MustCompile(`^FactoryMode\.gch\?time\d+&mode=2&user=notused$`)
	if !modeRe.MatchString(got[2]) {
		t.Errorf("M FactoryMode command = %q, want time+mode format", got[2])
	}
}

// TestHandleMalformedReRand tests that a re_rand reply the tool cannot use
// stops the flow at SendSq with a readable error, instead of being reported
// as a successful negotiation and failing later on an empty key.
func TestHandleMalformedReRand(t *testing.T) {
	clientMac := [6]byte{0x00, 0x07, 0x29, 0x55, 0x35, 0x57}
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

			_, _, err := runFlow(t, srv, clientMac)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("handle error = %v, want it to mention %q", err, tc.wantErr)
			}
			if len(*cmds) != 0 {
				t.Errorf("the flow went past SendSq and sent %q", *cmds)
			}
		})
	}
}

// TestHandleMalformedNewRand tests the error paths of the newrand branch.
func TestHandleMalformedNewRand(t *testing.T) {
	clientMac := [6]byte{0x00, 0x07, 0x29, 0x55, 0x35, 0x57}
	cases := []struct {
		name    string
		sqReply []byte
		wantErr string
	}{
		{"empty value", []byte("newrand="), "malformed newrand response"},
		{"non-numeric rand", []byte("newrand=abc"), "malformed newrand response"},
		{"rand above 59", []byte("newrand=99"), "out of range"},
		{"negative rand", []byte("newrand=-1"), "out of range"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, cmds := startFakeONU(t, VersionV2, 0, tc.sqReply, 0)

			_, _, err := runFlow(t, srv, clientMac)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("handle error = %v, want it to mention %q", err, tc.wantErr)
			}
			if len(*cmds) != 0 {
				t.Errorf("the flow went past SendSq and sent %q", *cmds)
			}
		})
	}
}

// TestHandleMalformedMipsRand tests the error paths of the mipsrand branch.
func TestHandleMalformedMipsRand(t *testing.T) {
	clientMac := [6]byte{0x00, 0x07, 0x29, 0x55, 0x35, 0x57}
	cases := []struct {
		name    string
		sqReply []byte
		wantErr string
	}{
		{"non-numeric rand", []byte("mipsrand=abc"), "malformed mipsrand response"},
		{"rand out of range", []byte("mipsrand=99"), "out of range"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, cmds := startFakeONU(t, VersionM, 0, tc.sqReply, 0)

			_, _, err := runFlow(t, srv, clientMac)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("handle error = %v, want it to mention %q", err, tc.wantErr)
			}
			if len(*cmds) != 0 {
				t.Errorf("the flow went past SendSq and sent %q", *cmds)
			}
		})
	}
}
