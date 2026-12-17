package factory

import "testing"

// Results on Apple M5 Pro (Go 1.26.0, -benchmem):
//
//	BenchmarkBuildProofMaps   ~1.3 ms/op   (one-time cost skipped by V1/V2 runs)
//	BenchmarkProofTables      ~37 ns/op    (warm sync.Once fast path)
//	BenchmarkBuildProof22     ~135 ns/op   (96 B, 1 alloc)
//	BenchmarkBuildProof34     ~19 ns/op
//	BenchmarkPowMod           ~7 ns/op

var (
	benchServerMAC = [6]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66}
	benchClientMAC = [6]byte{0x54, 0x32, 0x21, 0x12, 0x34, 0x45}
)

// BenchmarkBuildProofMaps measures the one-time alphabet search that lazy
// initialization skips for V1/V2 runs.
func BenchmarkBuildProofMaps(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		_, _ = buildProofMaps()
	}
}

// BenchmarkProofTables measures the sync.Once fast path used by every V3
// SendInfo construction after the first.
func BenchmarkProofTables(b *testing.B) {
	proofTables() // warm up
	b.ReportAllocs()
	for b.Loop() {
		_, _ = proofTables()
	}
}

// BenchmarkBuildProof22 measures the per-call cost of the default layout with
// the lookup tables already built.
func BenchmarkBuildProof22(b *testing.B) {
	proofTables() // warm up
	b.ReportAllocs()
	for b.Loop() {
		_ = buildProof22(benchServerMAC, benchClientMAC)
	}
}

// BenchmarkBuildProof34 measures the per-call cost of the 34-word layout with
// the lookup tables already built.
func BenchmarkBuildProof34(b *testing.B) {
	proofTables() // warm up
	b.ReportAllocs()
	for b.Loop() {
		_ = buildProof34(benchServerMAC, benchClientMAC)
	}
}

// BenchmarkPowMod measures the modular exponentiation used by the header-word
// selection and the MAC-word preimage search.
func BenchmarkPowMod(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		_ = powMod(0xdeadbeef, 0x1687, 0x7561)
	}
}
