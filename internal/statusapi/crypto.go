package statusapi

import (
	"time"

	"patchsight/internal/store"
)

// cryptoObject is the crypto inventory (docs/CRYPTO-EXPOSURE.md): numbers only, never a host name,
// an algorithm or a key. It is present only when [crypto] is on. The *_hosts numbers count hosts,
// assets and targets by their worst finding (once per host, not per scan or endpoint).
// unknown_hosts are NOT clean: no port answered, no address, public and not opted in, excluded, or
// not probed yet. These item keys feed the Zabbix template and must not change.
type cryptoObject struct {
	HighHosts    int `json:"high_hosts"`
	MediumHosts  int `json:"medium_hosts"`
	LowHosts     int `json:"low_hosts"`
	UnknownHosts int `json:"unknown_hosts"`
	// QuantumNoPQEndpoints counts endpoints with a quantum-vulnerable key, signature or key
	// exchange and no post-quantum hybrid key exchange. Trend only, no trigger.
	QuantumNoPQEndpoints int     `json:"quantum_no_pq_endpoints"`
	LastRunAt            *string `json:"last_run_at"`   // end of the last finished run, null = never
	AgeSeconds           *int64  `json:"age_seconds"`   // since last_run_at, null = never
	RunFailed            bool    `json:"run_failed"`    // the last run could not store all results
	RSAEndpoints         int     `json:"rsa_endpoints"` // endpoints that still offer an RSA key
}

func convertCrypto(f store.CryptoFleet, run store.CryptoRunInfo, now time.Time) *cryptoObject {
	o := &cryptoObject{
		HighHosts: f.Hosts["HIGH"], MediumHosts: f.Hosts["MEDIUM"], LowHosts: f.Hosts["LOW"],
		UnknownHosts: f.UnknownTotal, QuantumNoPQEndpoints: f.QVNoPQ, RSAEndpoints: f.RSAEndpoints,
		RunFailed: run.Error != "",
	}
	if t, err := time.Parse(time.RFC3339, run.End); err == nil {
		s := t.UTC().Format(time.RFC3339)
		age := max(int64(now.Sub(t).Seconds()), 0)
		o.LastRunAt, o.AgeSeconds = &s, &age
	}
	return o
}
