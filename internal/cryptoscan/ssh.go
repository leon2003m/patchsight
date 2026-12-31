package cryptoscan

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"patchsight/internal/cryptopolicy"
	"patchsight/internal/store"
)

// sshProber probes one SSH endpoint. It reads the unencrypted KEXINIT the server sends right
// after the banner (RFC 4253, 7.1) and then fetches each host key type with a handshake that is
// aborted in the host key callback: no authentication is ever started.
type sshProber struct {
	addr    string
	timeout time.Duration
	dial    dialFunc
}

var errHostKeySeen = errors.New("host key captured")

// kexInit holds the name lists of an SSH_MSG_KEXINIT.
type kexInit struct {
	Kex, HostKey, EncC2S, EncS2C, MacC2S, MacS2C, CompC2S, CompS2C []string
}

// readBanner reads the server identification line.
func readBanner(r *bufio.Reader) (string, error) {
	for i := 0; i < 20; i++ {
		line, err := r.ReadString('\n')
		if err != nil {
			return "", err
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "SSH-") {
			if len(line) > 255 {
				line = line[:255]
			}
			return line, nil
		}
	}
	return "", errors.New("no SSH banner")
}

// parseKexInit parses a KEXINIT payload (message type byte first).
func parseKexInit(p []byte) (kexInit, error) {
	var k kexInit
	if len(p) < 17 || p[0] != 20 {
		return k, errors.New("not a KEXINIT packet")
	}
	p = p[17:]
	lists := []*[]string{&k.Kex, &k.HostKey, &k.EncC2S, &k.EncS2C, &k.MacC2S, &k.MacS2C, &k.CompC2S, &k.CompS2C}
	for _, l := range lists {
		if len(p) < 4 {
			return k, errors.New("KEXINIT is truncated")
		}
		n := binary.BigEndian.Uint32(p)
		p = p[4:]
		if uint64(n) > uint64(len(p)) {
			return k, errors.New("KEXINIT list is truncated")
		}
		if n > 0 {
			*l = strings.Split(string(p[:n]), ",")
		}
		p = p[n:]
	}
	return k, nil
}

func readPacket(r io.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:4])
	pad := int(hdr[4])
	if n < 2 || n > 35000 || int(n) < pad+1 {
		return nil, errors.New("bad SSH packet length")
	}
	body := make([]byte, n-1)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return body[:len(body)-pad], nil
}

func (p *sshProber) probe(ctx context.Context) (outcome, store.CryptoEndpointIn) {
	ep := store.CryptoEndpointIn{Protocol: "ssh"}
	c, err := p.dial(ctx, "tcp", p.addr)
	if err != nil {
		return classifyDial(err), ep
	}
	defer func() {
		// the probe, the handshake or the context may have closed it already
		if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			slog.Warn("SSH probe: close connection", "addr", p.addr, "err", err)
		}
	}()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	_ = c.SetDeadline(time.Now().Add(p.timeout))
	br := bufio.NewReader(c)
	banner, err := readBanner(br)
	if err != nil {
		ep.Status, ep.Error = store.CryptoStatusError, "no SSH banner: "+shortErr(err)
		return outOpen, ep
	}
	if _, err := io.WriteString(c, "SSH-2.0-PatchSight\r\n"); err != nil {
		ep.Status, ep.Error = store.CryptoStatusError, shortErr(err)
		return outOpen, ep
	}
	payload, err := readPacket(br)
	if err != nil {
		ep.Status, ep.Error = store.CryptoStatusError, "no KEXINIT: "+shortErr(err)
		return outOpen, ep
	}
	ki, err := parseKexInit(payload)
	if err != nil {
		ep.Status, ep.Error = store.CryptoStatusError, shortErr(err)
		return outOpen, ep
	}
	_ = c.Close()

	var set obsSet
	proto := strings.SplitN(strings.TrimPrefix(banner, "SSH-"), "-", 2)[0]
	switch proto {
	case "2.0":
		set.add(obs(cryptopolicy.CatProtocol, "ssh2", "", 0, "", banner))
	case "1.99":
		set.add(obs(cryptopolicy.CatProtocol, "ssh2", "", 0, "", banner))
		set.add(obs(cryptopolicy.CatProtocol, "ssh1", "", 0, "", "banner 1.99: the server accepts SSH protocol 1 too: "+banner))
	default:
		set.add(obs(cryptopolicy.CatProtocol, "ssh1", "", 0, "", banner))
	}
	for _, k := range ki.Kex {
		if o, ok := sshKexObs(k); ok {
			set.add(o)
		}
	}
	for _, a := range ki.HostKey {
		set.add(obs(cryptopolicy.CatSignature, sshSigAlg(a), "", 0, "", a))
	}
	for _, l := range [][]string{ki.EncC2S, ki.EncS2C} {
		for _, e := range l {
			set.add(sshCipherObs(e))
		}
	}
	for _, l := range [][]string{ki.MacC2S, ki.MacS2C} {
		for _, m := range l {
			set.add(sshMACObs(m))
		}
	}
	for _, l := range [][]string{ki.CompC2S, ki.CompS2C} {
		for _, m := range l {
			if m != "none" {
				set.add(obs(cryptopolicy.CatCompression, strings.SplitN(strings.ToLower(m), "@", 2)[0], "", 0, "", m))
			}
		}
	}
	notes := p.hostKeys(ctx, ki.HostKey, &set)
	ep.Status = store.CryptoStatusOK
	ep.Obs = set.list
	ep.Notes = strings.Join(notes, "; ")
	return outOpen, ep
}

// hostKeyFamilies groups the host key algorithms of one key type: one connection per family is
// enough to read the key. The first accepted algorithm of a family wins.
var hostKeyFamilies = []struct {
	name string
	algs []string
}{
	{"rsa", []string{"rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"}},
	{"ecdsa-p256", []string{"ecdsa-sha2-nistp256"}},
	{"ecdsa-p384", []string{"ecdsa-sha2-nistp384"}},
	{"ecdsa-p521", []string{"ecdsa-sha2-nistp521"}},
	{"ed25519", []string{"ssh-ed25519"}},
}

// hostKeys fetches the host key of each family the server offers. A family that is offered but
// cannot be read is recorded with an unknown size (never clean) and a note.
func (p *sshProber) hostKeys(ctx context.Context, offered []string, set *obsSet) []string {
	has := map[string]bool{}
	for _, a := range offered {
		has[sshSigAlg(a)] = true
	}
	var notes []string
	for _, fam := range hostKeyFamilies {
		var try []string
		for _, a := range fam.algs {
			if has[a] {
				try = append(try, a)
			}
		}
		if len(try) == 0 || ctx.Err() != nil {
			continue
		}
		var key ssh.PublicKey
		var lastErr error
		var usedAlg string
		for _, a := range try {
			key, lastErr = p.fetchKey(ctx, a)
			if key != nil {
				usedAlg = a
				break
			}
		}
		if key == nil {
			alg := strings.SplitN(fam.name, "-", 2)[0]
			set.add(obs(cryptopolicy.CatPubkey, alg, "", 0, "", jsonOf(map[string]string{"role": "hostkey", "note": "key not read"})))
			notes = append(notes, fmt.Sprintf("%s host key not read (%s)", fam.name, shortErr(lastErr)))
			continue
		}
		alg, param, bits := "unknown", "", 0
		if cpk, ok := key.(ssh.CryptoPublicKey); ok {
			alg, param, bits = pubkeyOf(cpk.CryptoPublicKey())
		}
		sum := sha256.Sum256(key.Marshal())
		set.add(obs(cryptopolicy.CatPubkey, alg, param, bits, hex.EncodeToString(sum[:]),
			jsonOf(map[string]string{"role": "hostkey", "type": key.Type(), "read_with": usedAlg})))
	}
	for _, a := range offered {
		if n := sshSigAlg(a); n == "ssh-dss" {
			set.add(obs(cryptopolicy.CatPubkey, "dsa", "", 0, "", jsonOf(map[string]string{"role": "hostkey", "note": "offered; key not read"})))
			break
		}
	}
	return notes
}

// fetchKey runs a client handshake that offers only alg and stops in the host key callback.
func (p *sshProber) fetchKey(ctx context.Context, alg string) (ssh.PublicKey, error) {
	c, err := p.dial(ctx, "tcp", p.addr)
	if err != nil {
		return nil, err
	}
	defer func() {
		// the probe, the handshake or the context may have closed it already
		if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			slog.Warn("SSH key probe: close connection", "addr", p.addr, "err", err)
		}
	}()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	_ = c.SetDeadline(time.Now().Add(p.timeout))
	var got ssh.PublicKey
	cfg := &ssh.ClientConfig{
		User:              "patchsight-probe",
		ClientVersion:     "SSH-2.0-PatchSight",
		HostKeyAlgorithms: []string{alg},
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			got = k
			return errHostKeySeen // stop here: before any authentication
		},
	}
	_, _, _, err = ssh.NewClientConn(c, p.addr, cfg)
	if got != nil {
		return got, nil
	}
	if err == nil {
		err = errors.New("no host key")
	}
	return nil, err
}
