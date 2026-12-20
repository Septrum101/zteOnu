package onu

import (
	"slices"
	"strings"
	"testing"

	"github.com/septrum101/zteOnu/app/factory"
	"github.com/septrum101/zteOnu/app/telnet"
	"github.com/septrum101/zteOnu/internal/fakeonu"
)

const (
	testUser      = "user"
	testPass      = "pass"
	testClientMAC = "00:07:29:55:35:57"
)

var testServerMAC = [6]byte{0xF8, 0x79, 0x28, 0x45, 0xE2, 0xF8}

func v3Reply() []byte {
	return append([]byte("re_rand=42&30&"), testServerMAC[:]...)
}

func startFake(t *testing.T, opts fakeonu.Options) *fakeonu.Device {
	t.Helper()
	dev, err := fakeonu.Start(opts)
	if err != nil {
		t.Fatalf("fakeonu.Start: %v", err)
	}
	t.Cleanup(dev.Close)
	return dev
}

// openTemp runs OpenTempTelnet against dev with the given proof profile.
func openTemp(dev *fakeonu.Device, proof string) (*telnet.Telnet, string, string, error) {
	return OpenTempTelnet(Options{
		User:       testUser,
		Pass:       testPass,
		IP:         "127.0.0.1",
		HTTPPort:   dev.HTTPPort(),
		TelnetPort: dev.TelnetPort(),
		Mac:        testClientMAC,
		Proof:      proof,
	})
}

// TestOpenTempTelnetProfiles runs the whole HTTP + telnet flow against a fake
// ONU for V1, V2, M and both V3 proof profiles, checking the credentials, the
// layout selected for SendInfo and that the factory mode command is reached.
func TestOpenTempTelnetProfiles(t *testing.T) {
	cases := []struct {
		name     string
		opts     fakeonu.Options
		proof    string
		sendInfo string // required SendInfo prefix, "" when no SendInfo is sent
	}{
		{"V1 legacy", fakeonu.Options{Version: factory.VersionV1}, "", ""},
		{"V2", fakeonu.Options{Version: factory.VersionV2, ServerRand: 42, SqReply: []byte("newrand=42")}, "", "SendInfo.gch?info=12|"},
		{"M", fakeonu.Options{Version: factory.VersionM, ServerRand: 42, SqReply: []byte("mipsrand=42")}, "", "SendInfo.gch?info=24|"},
		{"V3 default proof", fakeonu.Options{Version: factory.VersionV3, ServerRand: 42, SqReply: v3Reply()}, "", "SendInfo.gch?info=22|"},
		{"V3 rerand22", fakeonu.Options{Version: factory.VersionV3, ServerRand: 42, SqReply: v3Reply()}, factory.ProofRerand22, "SendInfo.gch?info=22|"},
		{"V3 rerand34", fakeonu.Options{Version: factory.VersionV3, ServerRand: 42, SqReply: v3Reply()}, factory.ProofRerand34, "SendInfo.gch?info=34|"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dev := startFake(t, tc.opts)
			tl, user, pass, err := openTemp(dev, tc.proof)
			if err != nil {
				t.Fatalf("OpenTempTelnet: %v", err)
			}
			if tl != nil {
				defer tl.Conn.Close()
			}
			if user != fakeonu.DefaultTelnetUser || pass != fakeonu.DefaultTelnetPass {
				t.Errorf("credentials = %q/%q, want %q/%q", user, pass, fakeonu.DefaultTelnetUser, fakeonu.DefaultTelnetPass)
			}

			cmds := dev.Commands()
			var sendInfo string
			for _, cmd := range cmds {
				if strings.HasPrefix(cmd, "SendInfo.gch") {
					sendInfo = cmd
				}
			}
			if tc.sendInfo == "" {
				if sendInfo != "" {
					t.Errorf("unexpected SendInfo command %q", sendInfo)
				}
			} else if !strings.HasPrefix(sendInfo, tc.sendInfo) {
				t.Errorf("SendInfo command = %q, want prefix %q", sendInfo, tc.sendInfo)
			}
			if !slices.ContainsFunc(cmds, func(cmd string) bool { return strings.HasPrefix(cmd, "FactoryMode.gch") }) {
				t.Errorf("FactoryMode was not reached; commands = %q", cmds)
			}
		})
	}
}

// TestOpenTempTelnetUnknownProof checks that an invalid profile fails before
// SendInfo with the validation error and does not advance to later steps.
func TestOpenTempTelnetUnknownProof(t *testing.T) {
	dev := startFake(t, fakeonu.Options{Version: factory.VersionV3, ServerRand: 42, SqReply: v3Reply()})

	_, _, _, err := openTemp(dev, "bogus")
	if err == nil || !strings.Contains(err.Error(), "unknown proof profile") {
		t.Fatalf("OpenTempTelnet error = %v, want it to mention the unknown proof profile", err)
	}
	for _, cmd := range dev.Commands() {
		for _, prefix := range []string{"SendInfo.gch", "CheckLoginAuth.gch", "FactoryMode.gch"} {
			if strings.HasPrefix(cmd, prefix) {
				t.Errorf("flow continued after the invalid profile and sent %q", cmd)
			}
		}
	}
}

// TestOpenTempTelnetPropagatesAuthError checks that a device refusing all
// CheckLoginAuth attempts surfaces as an error from OpenTempTelnet.
func TestOpenTempTelnetPropagatesAuthError(t *testing.T) {
	dev := startFake(t, fakeonu.Options{
		Version:     factory.VersionV3,
		ServerRand:  42,
		SqReply:     v3Reply(),
		AuthRejects: 2,
	})

	_, _, _, err := openTemp(dev, factory.ProofRerand34)
	if err == nil || !strings.Contains(err.Error(), "errors user or password") {
		t.Fatalf("OpenTempTelnet error = %v, want an auth error", err)
	}
	for _, cmd := range dev.Commands() {
		if strings.HasPrefix(cmd, "FactoryMode.gch") {
			t.Errorf("FactoryMode was reached after both auth attempts were rejected")
		}
	}
}

// TestOpenTempTelnetPropagatesTelnetError checks that credentials the device
// granted but then rejects at telnet login make OpenTempTelnet fail instead of
// reporting success for the HTTP flow alone.
func TestOpenTempTelnetPropagatesTelnetError(t *testing.T) {
	dev := startFake(t, fakeonu.Options{
		Version:      factory.VersionV3,
		ServerRand:   42,
		SqReply:      v3Reply(),
		TelnetReject: true,
	})

	_, _, _, err := openTemp(dev, factory.ProofRerand22)
	if err == nil || !strings.Contains(err.Error(), "telnet verification failed") {
		t.Fatalf("OpenTempTelnet error = %v, want a telnet verification error", err)
	}
	if !slices.ContainsFunc(dev.Commands(), func(cmd string) bool { return strings.HasPrefix(cmd, "FactoryMode.gch") }) {
		t.Errorf("FactoryMode was not reached before the telnet rejection")
	}
}
