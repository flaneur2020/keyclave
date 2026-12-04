package agent

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// PayloadInfo describes parsed human-readable intent from an SSH_AGENTC_SIGN_REQUEST blob.
type PayloadInfo struct {
	Purpose         string
	SSHUser         string
	Service         string
	SSHSIGNamespace string
}

// InspectSignPayload parses OpenSSH publickey authentication and SSHSIG signing payloads.
func InspectSignPayload(data []byte) PayloadInfo {
	if info, ok := parseSSHSIG(data); ok {
		return info
	}
	if info, ok := parseSSHUserAuth(data); ok {
		return info
	}
	return PayloadInfo{Purpose: "SSH Signature"}
}

// parseSSHSIG checks for OpenSSH's SSHSIG signing format:
//   "SSHSIG" (6 bytes) || string namespace || string reserved || string hash_algorithm || string H(message)
func parseSSHSIG(data []byte) (PayloadInfo, bool) {
	if len(data) < 6 || !bytes.Equal(data[:6], []byte("SSHSIG")) {
		return PayloadInfo{}, false
	}
	rest := data[6:]
	ns, rest, ok := readSSHString(rest)
	if !ok {
		return PayloadInfo{}, false
	}
	// reserved
	_, rest, ok = readSSHString(rest)
	if !ok {
		return PayloadInfo{}, false
	}
	// hash algorithm
	_, rest, ok = readSSHString(rest)
	if !ok {
		return PayloadInfo{}, false
	}
	// message hash
	if _, _, ok := readSSHString(rest); !ok {
		return PayloadInfo{}, false
	}

	namespace := string(ns)
	purpose := fmt.Sprintf("OpenSSH Signature (%s)", namespace)
	if namespace == "git" {
		purpose = "Git Commit/Tag Signing"
	}
	return PayloadInfo{
		Purpose:         purpose,
		SSHSIGNamespace: namespace,
	}, true
}

// parseSSHUserAuth checks RFC 4252 publickey userauth signature payload:
//   string session_id || byte(50) || string username || string service || string "publickey" || byte(1) || string alg || string pubkey
func parseSSHUserAuth(data []byte) (PayloadInfo, bool) {
	_, rest, ok := readSSHString(data) // session_id
	if !ok || len(rest) < 1 || rest[0] != 50 {
		return PayloadInfo{}, false
	}
	rest = rest[1:]
	userBytes, rest, ok := readSSHString(rest)
	if !ok {
		return PayloadInfo{}, false
	}
	serviceBytes, rest, ok := readSSHString(rest)
	if !ok {
		return PayloadInfo{}, false
	}
	methodBytes, rest, ok := readSSHString(rest)
	if !ok || string(methodBytes) != "publickey" {
		return PayloadInfo{}, false
	}
	if len(rest) < 1 || rest[0] != 1 {
		return PayloadInfo{}, false
	}
	return PayloadInfo{
		Purpose: "SSH Authentication",
		SSHUser: string(userBytes),
		Service: string(serviceBytes),
	}, true
}

// SessionBindInfo represents parsed data from OpenSSH's session-bind@openssh.com extension.
type SessionBindInfo struct {
	HostKeyFingerprint string
	IsForwarded        bool
}

// ParseSessionBind parses the wire payload of a session-bind@openssh.com agent extension.
func ParseSessionBind(contents []byte) (SessionBindInfo, error) {
	hostKeyBytes, rest, ok := readSSHString(contents)
	if !ok {
		return SessionBindInfo{}, errors.New("malformed session-bind: missing hostkey")
	}
	_, rest, ok = readSSHString(rest) // session_identifier
	if !ok {
		return SessionBindInfo{}, errors.New("malformed session-bind: missing session_id")
	}
	_, rest, ok = readSSHString(rest) // signature
	if !ok {
		return SessionBindInfo{}, errors.New("malformed session-bind: missing signature")
	}
	if len(rest) < 1 {
		return SessionBindInfo{}, errors.New("malformed session-bind: missing is_forwarding flag")
	}
	isForwarding := rest[0] != 0

	fp := ""
	if pub, err := ssh.ParsePublicKey(hostKeyBytes); err == nil {
		fp = ssh.FingerprintSHA256(pub)
	}
	return SessionBindInfo{
		HostKeyFingerprint: fp,
		IsForwarded:        isForwarding,
	}, nil
}

func readSSHString(b []byte) ([]byte, []byte, bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b[:4])
	if uint64(len(b)-4) < uint64(n) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}
