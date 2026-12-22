package main

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

type peerConfig struct {
	values map[string]string
}

type tunnelConfig struct {
	addresses []netip.Addr
	dns       []netip.Addr
	mtu       int
	iface     map[string]string
	peers     []peerConfig
}

var interfaceKeys = keySet(
	"privatekey", "listenport", "fwmark",
	"jc", "jmin", "jmax", "s1", "s2", "s3", "s4",
	"h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5",
	"headerprotectionkey", "contentpaddingaddition",
	"rekeyaftertime", "rekeytimeout", "rejectaftertime", "keepalivetimeout",
	"maxhandshakeattempts", "randomtrailers", "disablecookies",
)

var peerKeys = keySet("publickey", "presharedkey", "endpoint", "allowedips", "persistentkeepalive")

func keySet(keys ...string) map[string]bool {
	set := make(map[string]bool, len(keys))
	for _, key := range keys {
		set[key] = true
	}
	return set
}

func parseConfig(text string) (*tunnelConfig, error) {
	cfg := &tunnelConfig{mtu: 1280, iface: make(map[string]string)}
	section := ""
	var currentPeer *peerConfig

	for lineNo, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if comment := strings.IndexAny(line, "#;"); comment >= 0 {
			line = strings.TrimSpace(line[:comment])
			if line == "" {
				continue
			}
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			switch section {
			case "interface":
				currentPeer = nil
			case "peer":
				cfg.peers = append(cfg.peers, peerConfig{values: make(map[string]string)})
				currentPeer = &cfg.peers[len(cfg.peers)-1]
			default:
				return nil, fmt.Errorf("line %d: unsupported section [%s]", lineNo+1, section)
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected Key = Value", lineNo+1)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		if section == "interface" {
			switch key {
			case "address":
				addrs, err := parseAddresses(value)
				if err != nil {
					return nil, fmt.Errorf("line %d: Address: %w", lineNo+1, err)
				}
				cfg.addresses = append(cfg.addresses, addrs...)
			case "dns":
				addrs, err := parseAddresses(value)
				if err != nil {
					return nil, fmt.Errorf("line %d: DNS: %w", lineNo+1, err)
				}
				cfg.dns = append(cfg.dns, addrs...)
			case "mtu":
				mtu, err := strconv.Atoi(value)
				if err != nil || mtu < 576 || mtu > 9000 {
					return nil, fmt.Errorf("line %d: MTU must be between 576 and 9000", lineNo+1)
				}
				cfg.mtu = mtu
			default:
				if !interfaceKeys[key] {
					return nil, fmt.Errorf("line %d: unsupported Interface key %q", lineNo+1, key)
				}
				cfg.iface[key] = value
			}
		} else if section == "peer" && currentPeer != nil {
			if !peerKeys[key] {
				return nil, fmt.Errorf("line %d: unsupported Peer key %q", lineNo+1, key)
			}
			currentPeer.values[key] = value
		} else {
			return nil, fmt.Errorf("line %d: option outside [Interface] or [Peer]", lineNo+1)
		}
	}

	if len(cfg.addresses) == 0 {
		return nil, fmt.Errorf("[Interface] Address is required")
	}
	if len(cfg.dns) == 0 {
		cfg.dns = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}
	if len(cfg.peers) == 0 {
		return nil, fmt.Errorf("at least one [Peer] is required")
	}
	if _, err := keyHex(cfg.iface["privatekey"], true); err != nil {
		return nil, fmt.Errorf("[Interface] PrivateKey: %w", err)
	}
	for i, peer := range cfg.peers {
		if _, err := keyHex(peer.values["publickey"], true); err != nil {
			return nil, fmt.Errorf("[Peer %d] PublicKey: %w", i+1, err)
		}
		if _, err := keyHex(peer.values["presharedkey"], false); err != nil {
			return nil, fmt.Errorf("[Peer %d] PresharedKey: %w", i+1, err)
		}
		if peer.values["endpoint"] == "" {
			return nil, fmt.Errorf("[Peer %d] Endpoint is required", i+1)
		}
		if _, err := net.ResolveUDPAddr("udp", peer.values["endpoint"]); err != nil {
			return nil, fmt.Errorf("[Peer %d] Endpoint: %w", i+1, err)
		}
		if peer.values["allowedips"] == "" {
			return nil, fmt.Errorf("[Peer %d] AllowedIPs is required", i+1)
		}
		for _, rawPrefix := range strings.Split(peer.values["allowedips"], ",") {
			if _, err := netip.ParsePrefix(strings.TrimSpace(rawPrefix)); err != nil {
				return nil, fmt.Errorf("[Peer %d] invalid AllowedIPs prefix %q", i+1, rawPrefix)
			}
		}
		if value := peer.values["persistentkeepalive"]; value != "" {
			if _, err := strconv.ParseUint(value, 10, 16); err != nil {
				return nil, fmt.Errorf("[Peer %d] invalid PersistentKeepalive", i+1)
			}
		}
	}
	if value := cfg.iface["headerprotectionkey"]; value != "" {
		if _, err := keyHex(value, true); err != nil {
			return nil, fmt.Errorf("[Interface] HeaderProtectionKey: %w", err)
		}
	}
	for _, key := range []string{"jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "listenport"} {
		if value, ok := cfg.iface[key]; ok {
			n, err := strconv.ParseUint(value, 10, 32)
			if err != nil || n > 65535 {
				return nil, fmt.Errorf("[Interface] %s must be an integer from 0 to 65535", key)
			}
		}
	}
	if cfg.iface["jmin"] != "" && cfg.iface["jmax"] != "" {
		min, _ := strconv.Atoi(cfg.iface["jmin"])
		max, _ := strconv.Atoi(cfg.iface["jmax"])
		if min > max {
			return nil, fmt.Errorf("Jmin cannot exceed Jmax")
		}
	}
	return cfg, nil
}

func parseAddresses(value string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, item := range strings.Split(value, ",") {
		item = strings.TrimSpace(item)
		if prefix, err := netip.ParsePrefix(item); err == nil {
			out = append(out, prefix.Addr())
			continue
		}
		addr, err := netip.ParseAddr(item)
		if err != nil {
			return nil, fmt.Errorf("invalid IP address or CIDR %q", item)
		}
		out = append(out, addr)
	}
	return out, nil
}

func keyHex(value string, required bool) (string, error) {
	if value == "" {
		if required {
			return "", fmt.Errorf("value is required")
		}
		return "", nil
	}
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("expected a base64-encoded 32-byte key")
	}
	return hex.EncodeToString(raw), nil
}

func (cfg *tunnelConfig) uapi() string {
	var lines []string
	priv, _ := keyHex(cfg.iface["privatekey"], true)
	lines = append(lines, "private_key="+priv)
	for _, name := range []string{
		"listenport", "fwmark", "jc", "jmin", "jmax", "s1", "s2", "s3", "s4",
		"h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5",
		"headerprotectionkey", "contentpaddingaddition", "rekeyaftertime",
		"rekeytimeout", "rejectaftertime", "keepalivetimeout", "maxhandshakeattempts",
		"randomtrailers", "disablecookies",
	} {
		if value, ok := cfg.iface[name]; ok {
			if name == "headerprotectionkey" {
				value, _ = keyHex(value, true)
			}
			lines = append(lines, uapiName(name)+"="+value)
		}
	}
	for _, peer := range cfg.peers {
		pub, _ := keyHex(peer.values["publickey"], true)
		lines = append(lines, "public_key="+pub)
		if value := peer.values["presharedkey"]; value != "" {
			psk, _ := keyHex(value, true)
			lines = append(lines, "preshared_key="+psk)
		}
		lines = append(lines, "endpoint="+peer.values["endpoint"])
		for _, cidr := range strings.Split(peer.values["allowedips"], ",") {
			lines = append(lines, "allowed_ip="+strings.TrimSpace(cidr))
		}
		if value := peer.values["persistentkeepalive"]; value != "" {
			lines = append(lines, "persistent_keepalive_interval="+value)
		}
	}
	return strings.Join(lines, "\n") + "\n\n"
}

func uapiName(name string) string {
	switch name {
	case "listenport":
		return "listen_port"
	case "headerprotectionkey":
		return "header_protection_key"
	case "contentpaddingaddition":
		return "content_padding_addition"
	case "rekeyaftertime":
		return "rekey_after_time"
	case "rekeytimeout":
		return "rekey_timeout"
	case "rejectaftertime":
		return "reject_after_time"
	case "keepalivetimeout":
		return "keepalive_timeout"
	case "maxhandshakeattempts":
		return "max_handshake_attempts"
	case "randomtrailers":
		return "random_trailers"
	case "disablecookies":
		return "disable_cookies"
	default:
		return name
	}
}
