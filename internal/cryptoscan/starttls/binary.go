package starttls

import (
	"encoding/binary"
	"errors"
)

// pgSSLRequestCode is the PostgreSQL SSLRequest code (1234 in the high and 5679 in the low 16 bits).
const pgSSLRequestCode = 80877103

func postgresUpgrade(s *session) error {
	var req [8]byte
	binary.BigEndian.PutUint32(req[:4], 8)
	binary.BigEndian.PutUint32(req[4:], pgSSLRequestCode)
	if err := s.write(req[:]); err != nil {
		return err
	}
	b, err := s.readN(1)
	if err != nil {
		return err
	}
	switch b[0] {
	case 'S':
		return nil
	case 'N', 'E': // 'E': an old server that does not know SSLRequest
		return ErrNoTLS
	}
	return protoErr("SSLRequest reply", b)
}

// ldapStartTLSOID is the OID of the StartTLS extended operation (RFC 4511, section 4.14).
const ldapStartTLSOID = "1.3.6.1.4.1.1466.20037"

// berTLV encodes one BER element with a definite length (short form below 128, else long form).
func berTLV(tag byte, body []byte) []byte {
	out := []byte{tag}
	switch n := len(body); {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8&0xff), byte(n&0xff))
	}
	return append(out, body...)
}

// ldapStartTLSRequest builds LDAPMessage{ messageID 1, ExtendedRequest{ requestName [0] OID } }.
func ldapStartTLSRequest() []byte {
	ext := berTLV(0x77, berTLV(0x80, []byte(ldapStartTLSOID)))
	return berTLV(0x30, append([]byte{0x02, 0x01, 0x01}, ext...))
}

// berLength reads a BER length from the session (short form, or long form up to two bytes).
func (s *session) berLength() (int, error) {
	b, err := s.readN(1)
	if err != nil {
		return 0, err
	}
	if b[0] < 0x80 {
		return int(b[0]), nil
	}
	n := int(b[0] & 0x7f)
	if n == 0 || n > 2 {
		return 0, errors.New("unsupported BER length")
	}
	lb, err := s.readN(n)
	if err != nil {
		return 0, err
	}
	l := 0
	for _, c := range lb {
		l = l<<8 | int(c)
	}
	return l, nil
}

func ldapUpgrade(s *session) error {
	if err := s.write(ldapStartTLSRequest()); err != nil {
		return err
	}
	tag, err := s.readN(1)
	if err != nil {
		return err
	}
	if tag[0] != 0x30 {
		return protoErr("LDAP message", tag)
	}
	n, err := s.berLength()
	if err != nil {
		return err
	}
	body, err := s.readN(n)
	if err != nil {
		return err
	}
	return parseLDAPExtendedResponse(body)
}

// parseLDAPExtendedResponse takes the body of an LDAPMessage: messageID, then a response with the
// resultCode first. Code 0 (success) means TLS may start; any other code is a refusal.
func parseLDAPExtendedResponse(body []byte) error {
	// messageID: INTEGER of 1 to 4 bytes.
	if len(body) < 2 || body[0] != 0x02 || body[1] < 1 || body[1] > 4 || len(body) < 2+int(body[1])+2 {
		return protoErr("LDAP message", body)
	}
	rest := body[2+int(body[1]):]
	if rest[0] != 0x78 { // [APPLICATION 24] ExtendedResponse
		return protoErr("LDAP response tag", rest)
	}
	// Skip the length of the response, then read the resultCode ENUMERATED.
	i := 2
	if rest[1] >= 0x80 {
		i = 2 + int(rest[1]&0x7f)
	}
	if i+3 > len(rest) || rest[i] != 0x0a || rest[i+1] != 1 {
		return protoErr("LDAP resultCode", rest)
	}
	if rest[i+2] != 0 {
		return ErrNoTLS
	}
	return nil
}

// RDP negotiation: TPKT header, X.224 Connection Request, RDP_NEG_REQ (MS-RDPBCGR 2.2.1.1).
const (
	rdpProtoSSL    = 0x01
	rdpProtoHybrid = 0x02
)

func rdpRequest() []byte {
	req := []byte{
		0x03, 0x00, 0x00, 0x13, // TPKT: version 3, length 19
		0x0e, 0xe0, 0, 0, 0, 0, 0, // X.224 CR: length indicator 14, no cookie
		0x01, 0x00, 0x08, 0x00, // RDP_NEG_REQ: type, flags, length 8
		0, 0, 0, 0,
	}
	binary.LittleEndian.PutUint32(req[15:], rdpProtoSSL|rdpProtoHybrid)
	return req
}

func rdpUpgrade(s *session) error {
	if err := s.write(rdpRequest()); err != nil {
		return err
	}
	hdr, err := s.readN(4)
	if err != nil {
		return err
	}
	total := int(binary.BigEndian.Uint16(hdr[2:]))
	if hdr[0] != 3 || total < 11 {
		return protoErr("TPKT header", hdr)
	}
	body, err := s.readN(total - 4)
	if err != nil {
		return err
	}
	if body[1] != 0xd0 { // X.224 Connection Confirm
		return protoErr("X.224 type", body[:2])
	}
	neg := body[7:]
	if len(neg) < 8 {
		return ErrNoTLS // no negotiation data: only standard RDP security
	}
	val := binary.LittleEndian.Uint32(neg[4:8])
	switch neg[0] {
	case 0x02: // RDP_NEG_RSP: selectedProtocol
		switch val {
		case rdpProtoSSL, rdpProtoHybrid:
			return nil
		case 0: // PROTOCOL_RDP
			return ErrNoTLS
		}
		return protoErr("RDP selected protocol", neg[:8])
	case 0x03: // RDP_NEG_FAILURE
		if val == 2 || val == 3 { // SSL_NOT_ALLOWED_BY_SERVER, SSL_CERT_NOT_ON_SERVER
			return ErrNoTLS
		}
		return protoErr("RDP failure code", neg[:8])
	}
	return protoErr("RDP negotiation type", neg[:1])
}
