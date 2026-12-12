package factory

import (
	"fmt"
	"time"

	"github.com/go-resty/resty/v2"
)

// Factory drives the reverse-engineered webFac HTTP flow of the ONU.
type Factory struct {
	user       string
	passwd     string
	ip         string
	port       int
	iface      string
	mac        string
	cli        *resty.Client
	key        []byte
	clientRand int     // rand sent by client in SendSq
	serverMac  [6]byte // MAC the device announced in its re_rand reply (V3)
	proof      string  // V3 SendInfo MAC-proof layout (see proof.go); "" means ProofRerand22
}

// SetProofProfile selects the V3 SendInfo MAC-proof layout: ProofRerand22
// (default) or ProofRerand34. The zero value is treated as ProofRerand22.
func (f *Factory) SetProofProfile(profile string) { f.proof = profile }

// New builds a Factory for the given device and client settings. A non-empty
// mac is the only candidate used for the SendInfo payload (see ClientMAC).
func New(user string, passwd string, ip string, port int, iface string, mac string) *Factory {
	return &Factory{
		user:   user,
		passwd: passwd,
		ip:     ip,
		port:   port,
		iface:  iface,
		mac:    mac,
		cli: resty.New().SetHeader("User-Agent", "curl/8.8.0-DEV").
			SetTimeout(10 * time.Second).
			SetBaseURL(fmt.Sprintf("http://%s:%d", ip, port)),
	}
}
