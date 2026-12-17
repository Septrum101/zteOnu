package factory

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"testing"
)

// deviceCheckV3 replicates do_check_client, the check the 2024-2026 firmware
// runs on a V3 SendInfo payload (reversed in zte_modem_tools#20). Each of the
// four header values w is taken to w^5767 mod 30049; the results are combined
// with the key index into an exponent and a modulus, and every later value is
// taken to that power modulo that modulus, keeping the low byte. The first six
// bytes must be the device MAC and a later six-byte group the client MAC.
func deviceCheckV3(payload []byte, serverMac, clientMac [6]byte, idx int) bool {
	if len(payload) < 40 || len(payload)%4 != 0 {
		return false
	}
	word := func(i int) *big.Int {
		return new(big.Int).SetUint64(uint64(binary.LittleEndian.Uint32(payload[4*i:])))
	}
	const selectExp, selectMod = 0x1687, 0x7561 // a header value is taken to w^selectExp mod selectMod
	selected := func(i int) *big.Int {
		return new(big.Int).Exp(word(i), big.NewInt(selectExp), big.NewInt(selectMod))
	}
	scaled := func(i int) *big.Int {
		p := selected(i)
		return p.Mul(p, big.NewInt(int64(idx)))
	}
	// exponent = selected(0)*idx + selected(1); modulus = selected(2)*idx + selected(3)
	exponent := scaled(0)
	exponent.Add(exponent, selected(1))
	modulus := scaled(2)
	modulus.Add(modulus, selected(3))

	decoded := make([]byte, len(payload)/4-4)
	for i := range decoded {
		r := new(big.Int).Exp(word(4+i), exponent, modulus)
		decoded[i] = byte(r.Uint64() & 0xff)
	}
	if !bytes.Equal(decoded[:6], serverMac[:]) {
		return false
	}
	for i := 6; i < len(decoded); i++ {
		if (i+1)%6 == 0 && bytes.Equal(decoded[i-5:i+1], clientMac[:]) {
			return true
		}
	}
	return false
}

// validateProofLayout strictly validates the complete payload layout for
// profile: word count, header, MAC groups and the 34-word trailer. The
// faithful deviceCheckV3 models the firmware's decoded-MAC check, which is
// lenient about trailing fields; these tests additionally require the layout
// to be complete, so a truncated or mutated payload cannot pass unnoticed.
func validateProofLayout(profile string, words []uint32, serverMac, clientMac [6]byte) error {
	switch profile {
	case ProofRerand22:
		if len(words) != 22 {
			return fmt.Errorf("rerand22: %d words, want 22", len(words))
		}
		for i, want := range []uint32{0, 1, 0, 5767} {
			if got := powMod(words[i], 0x1687, 0x7561); got != want {
				return fmt.Errorf("rerand22: header word %d decodes to %d, want %d", i, got, want)
			}
		}
		want := make([]byte, 0, 18)
		want = append(want, serverMac[:]...)
		want = append(want, clientMac[:]...)
		want = append(want, clientMac[:]...)
		for i, b := range want {
			if got := byte(powMod(words[4+i], 1, 5767)); got != b {
				return fmt.Errorf("rerand22: MAC byte %d decodes to %#x, want %#x", i, got, b)
			}
		}
		return nil
	case ProofRerand34:
		want := make([]uint32, 0, 34)
		want = append(want, 0, 1, 0, 9893)
		for _, b := range serverMac {
			want = append(want, uint32(b))
		}
		for _, mac := range [][6]byte{clientMac, clientMac} {
			for _, b := range mac {
				want = append(want, uint32(b))
			}
		}
		want = append(want, 0x00, 0xFF, 0x72, 0x46, 0x34, 0x11, 0x00, 0xFF, 0x72, 0x46, 0x34, 0x11)
		if len(words) != len(want) {
			return fmt.Errorf("rerand34: %d words, want %d", len(words), len(want))
		}
		for i := range want {
			if words[i] != want[i] {
				return fmt.Errorf("rerand34: word %d = %#x, want %#x", i, words[i], want[i])
			}
		}
		return nil
	default:
		return fmt.Errorf("unknown proof profile %q", profile)
	}
}

var proofTestMACs = [][6]byte{
	{0x00, 0x07, 0x29, 0x55, 0x35, 0x57},
	{0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
	{0xF8, 0x79, 0x28, 0x45, 0xE2, 0xF8},
	{0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01},
}

// TestProof22MatchesReferencePayload fixes the payload to the vector published
// with the reference generator (rss.py, zte_modem_tools#20) for the same MACs.
func TestProof22MatchesReferencePayload(t *testing.T) {
	serverMac := [6]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66}
	clientMac := [6]byte{0x54, 0x32, 0x21, 0x12, 0x34, 0x45}
	const want = "apjdapalapjdafpemlbolledllsfmlelllfdllzsllqfmlbllltvllqallltllzkllqfmlbllltvllqallltllzk"
	if got := string(wordsToLE(buildProof22(serverMac, clientMac))); got != want {
		t.Errorf("payload =\n %q\nwant\n %q", got, want)
	}
}

// TestProof22MatchesRealDeviceCaptures pins the rerand22 payload to vectors
// logged by real devices in zte_modem_tools#20 (the "local" MAC is the device
// MAC from re_rand, the "remote" MAC is the client MAC).
func TestProof22MatchesRealDeviceCaptures(t *testing.T) {
	cases := []struct {
		name      string
		serverMac [6]byte
		clientMac [6]byte
		want      string
	}{
		{
			name:      "voz188 log",
			serverMac: [6]byte{0xE8, 0x43, 0x68, 0x1B, 0xF7, 0xE8},
			clientMac: [6]byte{0x00, 0x07, 0x29, 0x55, 0x35, 0x57},
			want:      "apjdapalapjdafpellanllelllbrllbnmlehllanlltnlluglllullfdllarllyflltnlluglllullfdllarllyf",
		},
		{
			name:      "tamata50yahoo log",
			serverMac: [6]byte{0xF8, 0x79, 0x28, 0x45, 0xE2, 0xF8},
			clientMac: [6]byte{0xF8, 0x79, 0x28, 0x45, 0xE2, 0xF8},
			want:      "apjdapalapjdafpellzgllldllsgllzkllzillzgllzgllldllsgllzkllzillzgllzgllldllsgllzkllzillzg",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(wordsToLE(buildProof22(tc.serverMac, tc.clientMac))); got != tc.want {
				t.Errorf("payload =\n %q\nwant\n %q", got, tc.want)
			}
		})
	}
}

// TestProof34MatchesGoldenVector fixes the 34-word payload to its byte-for-byte
// golden vector for the same MACs as the 22-word reference vector: header
// [0, 1, 0, 9893], the raw device MAC, the client MAC twice and the fixed
// 12-byte trailer.
func TestProof34MatchesGoldenVector(t *testing.T) {
	serverMac := [6]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66}
	clientMac := [6]byte{0x54, 0x32, 0x21, 0x12, 0x34, 0x45}
	const wantHex = "000000000100000000000000a526000011000000220000003300000044000000550000006600000054000000320000002100000012000000340000004500000054000000320000002100000012000000340000004500000000000000ff0000007200000046000000340000001100000000000000ff00000072000000460000003400000011000000"
	if got := hex.EncodeToString(wordsToLE(buildProof34(serverMac, clientMac))); got != wantHex {
		t.Errorf("payload hex =\n %s\nwant\n %s", got, wantHex)
	}
}

// TestProofWordMaps checks the two lookup tables directly: every header word
// must decode to the value it was found for, and every MAC byte must have a
// word that decodes back to that byte.
func TestProofWordMaps(t *testing.T) {
	header, macWords := proofTables()
	for want, word := range map[uint32]uint32{0: header[0], 1: header[1], 5767: header[2]} {
		if got := powMod(word, 0x1687, 0x7561); got != want {
			t.Errorf("header word %#x decodes to %d, want %d", word, got, want)
		}
	}
	for b := 0; b < 256; b++ {
		if got := byte(powMod(macWords[b], 1, 5767)); got != byte(b) {
			t.Errorf("MAC word for byte %#x decodes to %#x", b, got)
		}
	}
}

// TestProofLayouts checks the complete layout (length, header, MAC groups and
// trailer) of both profiles, in addition to the faithful device check in the
// tests below.
func TestProofLayouts(t *testing.T) {
	builders := []struct {
		profile string
		build   func(server, client [6]byte) []uint32
	}{
		{ProofRerand22, buildProof22},
		{ProofRerand34, buildProof34},
	}
	for _, b := range builders {
		for _, serverMac := range proofTestMACs {
			for _, clientMac := range proofTestMACs {
				words := b.build(serverMac, clientMac)
				if err := validateProofLayout(b.profile, words, serverMac, clientMac); err != nil {
					t.Errorf("%s: %v", b.profile, err)
				}
			}
		}
	}
}

// TestProof22DeviceCheck feeds the rerand22 payload to the replicated
// device-side check for every key index the handshake can pick and a range of
// device/client MACs.
func TestProof22DeviceCheck(t *testing.T) {
	for _, serverMac := range proofTestMACs {
		for _, clientMac := range proofTestMACs {
			words := buildProof22(serverMac, clientMac)
			if len(words) != 22 {
				t.Fatalf("buildProof22 = %d words, want 22", len(words))
			}
			payload := wordsToLE(words)
			for idx := 0; idx < 60; idx++ {
				if !deviceCheckV3(payload, serverMac, clientMac, idx) {
					t.Errorf("22-word payload for device %x and client %x rejected at key index %d", serverMac, clientMac, idx)
				}
			}
		}
	}
}

// TestProof34DeviceCheck feeds the rerand34 payload to the replicated
// device-side check the same way.
func TestProof34DeviceCheck(t *testing.T) {
	for _, serverMac := range proofTestMACs {
		for _, clientMac := range proofTestMACs {
			words := buildProof34(serverMac, clientMac)
			if len(words) != 34 {
				t.Fatalf("buildProof34 = %d words, want 34", len(words))
			}
			payload := wordsToLE(words)
			for idx := 0; idx < 60; idx++ {
				if !deviceCheckV3(payload, serverMac, clientMac, idx) {
					t.Errorf("34-word payload for device %x and client %x rejected at key index %d", serverMac, clientMac, idx)
				}
			}
		}
	}
}

// TestProofRejectsWrongMACs checks the replicated check is not trivially
// satisfied: a payload built for one set of MACs must not pass for another.
func TestProofRejectsWrongMACs(t *testing.T) {
	serverMac, clientMac := proofTestMACs[0], proofTestMACs[1]
	otherClient := [6]byte{0x00, 0x07, 0x29, 0x55, 0x35, 0x58}
	otherServer := [6]byte{0x00, 0x07, 0x29, 0x55, 0x35, 0x56}
	for _, build := range []struct {
		name string
		gen  func(server, client [6]byte) []uint32
	}{
		{ProofRerand22, buildProof22},
		{ProofRerand34, buildProof34},
	} {
		payload := wordsToLE(build.gen(serverMac, clientMac))
		if deviceCheckV3(payload, serverMac, otherClient, 28) {
			t.Errorf("%s: accepted a payload for another client MAC", build.name)
		}
		if deviceCheckV3(payload, otherServer, clientMac, 28) {
			t.Errorf("%s: accepted a payload for another device MAC", build.name)
		}
	}
}

// TestProofRejectsTamperedHeader checks that a payload whose header no longer
// selects exponent 1 is rejected, which is what makes the MAC bytes travel as
// they are.
func TestProofRejectsTamperedHeader(t *testing.T) {
	serverMac, clientMac := proofTestMACs[0], proofTestMACs[1]
	header, _ := proofTables()

	// 22-word layout: a header word that decodes to 0 in place of the one
	// that decodes to 1 makes the exponent 0*idx + 0 = 0.
	words := buildProof22(serverMac, clientMac)
	words[1] = header[0]
	payload := wordsToLE(words)
	for idx := 0; idx < 60; idx++ {
		if deviceCheckV3(payload, serverMac, clientMac, idx) {
			t.Errorf("22-word payload with exponent 0 accepted at key index %d", idx)
		}
	}

	// 34-word layout: [1, 1, 0, 9893] selects exponent idx+1 instead of 1.
	words = buildProof34(serverMac, clientMac)
	words[0] = 1
	payload = wordsToLE(words)
	for idx := 1; idx < 60; idx++ {
		if deviceCheckV3(payload, serverMac, clientMac, idx) {
			t.Errorf("34-word payload with exponent %d accepted at key index %d", idx+1, idx)
		}
	}
}

// TestProofRejectsMalformedPayloads covers empty, short, odd-length, truncated
// and extended payloads. The lenient device model can still accept a truncated
// rerand22 payload because it only looks for a later client-MAC group, which
// is why the complete-layout validation is asserted here as well.
func TestProofRejectsMalformedPayloads(t *testing.T) {
	serverMac, clientMac := proofTestMACs[0], proofTestMACs[1]
	valid22 := wordsToLE(buildProof22(serverMac, clientMac))
	valid34 := wordsToLE(buildProof34(serverMac, clientMac))

	rawCases := []struct {
		name    string
		payload []byte
	}{
		{"empty", nil},
		{"one byte", []byte{0x01}},
		{"short header", []byte{0, 1, 0, 0}},
		{"odd byte length", valid22[:len(valid22)-1]},
		{"truncated 22 header", valid22[:8]},
		{"truncated 22 to 10 words", valid22[:40]},
		{"truncated 34 header", valid34[:8]},
		{"truncated 34 to 10 words", valid34[:40]},
		{"22 with extra byte", append(append([]byte{}, valid22...), 0x00)},
	}
	for _, tc := range rawCases {
		if deviceCheckV3(tc.payload, serverMac, clientMac, 28) {
			t.Errorf("%s: accepted by deviceCheckV3", tc.name)
		}
	}

	// Complete-layout validation rejects payloads that are shorter or longer
	// than the documented layout, independently of the lenient firmware model.
	layoutCases := []struct {
		name    string
		profile string
		words   []uint32
	}{
		{"22 missing last word", ProofRerand22, buildProof22(serverMac, clientMac)[:21]},
		{"22 with extra word", ProofRerand22, append(buildProof22(serverMac, clientMac), 0)},
		{"34 missing trailer word", ProofRerand34, buildProof34(serverMac, clientMac)[:33]},
		{"34 with extra word", ProofRerand34, append(buildProof34(serverMac, clientMac), 0)},
	}
	for _, tc := range layoutCases {
		if err := validateProofLayout(tc.profile, tc.words, serverMac, clientMac); err == nil {
			t.Errorf("%s: accepted by validateProofLayout", tc.name)
		}
	}

	// A truncated 22-word payload still passes the faithful firmware model
	// (the first client-MAC copy is complete), demonstrating why the layout
	// check above is needed.
	truncated22 := buildProof22(serverMac, clientMac)[:21]
	if !deviceCheckV3(wordsToLE(truncated22), serverMac, clientMac, 28) {
		t.Log("note: truncated 22-word payload is already rejected by deviceCheckV3")
	}
}

// TestPowMod checks powMod against math/big for ordinary and boundary inputs.
func TestPowMod(t *testing.T) {
	cases := []struct {
		base, exp, mod uint32
	}{
		{0, 0, 1},
		{0, 0, 2},
		{0, 5, 7},
		{2, 10, 1000},
		{9, 5, 7},
		{0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF},
		{0xFFFFFFFF, 2, 0xFFFFFFFE},
		{123456789, 987654321, 0x80000001},
		{0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFF},
	}
	for _, tc := range cases {
		want := new(big.Int).Exp(new(big.Int).SetUint64(uint64(tc.base)), new(big.Int).SetUint64(uint64(tc.exp)), new(big.Int).SetUint64(uint64(tc.mod)))
		if got := powMod(tc.base, tc.exp, tc.mod); uint64(got) != want.Uint64() {
			t.Errorf("powMod(%d, %d, %d) = %d, want %d", tc.base, tc.exp, tc.mod, got, want.Uint64())
		}
	}
}

// TestPowModPanicsOnZeroModulus documents the non-zero modulus constraint.
func TestPowModPanicsOnZeroModulus(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("powMod with a zero modulus did not panic")
		}
	}()
	_ = powMod(2, 3, 0)
}
