package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"
)

func (e *engine) handleSOCKS(client net.Conn) {
	defer client.Close()
	if err := negotiateSOCKS(client); err != nil {
		return
	}
	request := make([]byte, 4)
	if _, err := io.ReadFull(client, request); err != nil || request[0] != 5 || request[2] != 0 {
		return
	}
	host, port, _, _, err := readSOCKSAddress(client, request[3])
	if err != nil {
		writeSOCKSReply(client, 1)
		return
	}
	switch request[1] {
	case 1:
		upstream, err := e.dialTCP(context.Background(), host, port)
		if err != nil {
			writeSOCKSReply(client, 5)
			return
		}
		defer upstream.Close()
		if err := writeSOCKSReply(client, 0); err != nil {
			return
		}
		proxyBidirectional(client, upstream)
	case 3:
		_ = e.serveUDPAssociate(client)
	default:
		_ = writeSOCKSReply(client, 7)
	}
}

func negotiateSOCKS(conn net.Conn) error {
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return err
	}
	if header[0] != 5 || header[1] == 0 {
		return errors.New("invalid SOCKS5 greeting")
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}
	for _, method := range methods {
		if method == 0 {
			_, err := conn.Write([]byte{5, 0})
			return err
		}
	}
	_, _ = conn.Write([]byte{5, 0xff})
	return errors.New("SOCKS5 no-auth method required")
}

func readSOCKSAddress(r io.Reader, atyp byte) (string, uint16, byte, []byte, error) {
	var host string
	switch atyp {
	case 1:
		raw := make([]byte, 4)
		if _, err := io.ReadFull(r, raw); err != nil {
			return "", 0, atyp, nil, err
		}
		host = net.IP(raw).String()
	case 3:
		length := []byte{0}
		if _, err := io.ReadFull(r, length); err != nil {
			return "", 0, atyp, nil, err
		}
		raw := make([]byte, int(length[0]))
		if _, err := io.ReadFull(r, raw); err != nil {
			return "", 0, atyp, nil, err
		}
		host = string(raw)
	case 4:
		raw := make([]byte, 16)
		if _, err := io.ReadFull(r, raw); err != nil {
			return "", 0, atyp, nil, err
		}
		host = net.IP(raw).String()
	default:
		return "", 0, atyp, nil, fmt.Errorf("unsupported SOCKS address type %d", atyp)
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(r, portBytes); err != nil {
		return "", 0, atyp, nil, err
	}
	port := binary.BigEndian.Uint16(portBytes)
	encoded := []byte{atyp}
	if atyp == 3 {
		encoded = append(encoded, byte(len(host)))
	}
	encoded = append(encoded, []byte(host)...)
	encoded = append(encoded, portBytes...)
	return host, port, atyp, encoded, nil
}

func writeSOCKSReply(w io.Writer, code byte) error {
	returnWrite := []byte{5, code, 0, 1, 127, 0, 0, 1, 0, 0}
	_, err := w.Write(returnWrite)
	return err
}

func (e *engine) serveUDPAssociate(control net.Conn) error {
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer relay.Close()
	local := relay.LocalAddr().(*net.UDPAddr)
	reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}
	binary.BigEndian.PutUint16(reply[8:], uint16(local.Port))
	if _, err := control.Write(reply); err != nil {
		return err
	}

	go func() {
		_, _ = io.Copy(io.Discard, control)
		_ = relay.Close()
	}()
	packet := make([]byte, 65535)
	for {
		_ = relay.SetReadDeadline(time.Now().Add(2 * time.Minute))
		n, source, err := relay.ReadFromUDP(packet)
		if err != nil {
			return err
		}
		if n < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
			continue
		}
		host, port, _, encodedHost, err := readSOCKSAddress(bytesReader(packet[4:n]), packet[3])
		if err != nil {
			continue
		}
		payloadOffset := 3 + len(encodedHost)
		if payloadOffset > n {
			continue
		}
		destination, err := e.resolveIP(context.Background(), host)
		if err != nil {
			continue
		}
		upstream, err := e.stack.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(destination, port))
		if err != nil {
			continue
		}
		_ = upstream.SetDeadline(time.Now().Add(8 * time.Second))
		if _, err := upstream.Write(packet[payloadOffset:n]); err != nil {
			_ = upstream.Close()
			continue
		}
		response := make([]byte, 65535)
		responseLen, err := upstream.Read(response)
		_ = upstream.Close()
		if err != nil {
			continue
		}
		out := []byte{0, 0, 0}
		out = append(out, encodedHost...)
		out = append(out, response[:responseLen]...)
		_, _ = relay.WriteToUDP(out, source)
	}
}

func (e *engine) resolveIP(ctx context.Context, host string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(host)
	if err == nil {
		return addr, nil
	}
	resolved, err := e.stack.LookupContextHost(ctx, host)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, candidate := range resolved {
		if addr, err := netip.ParseAddr(candidate); err == nil {
			return addr, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("no IP address for %q", host)
}

func encodeSOCKSAddress(host string, port uint16) ([]byte, error) {
	addr, err := netip.ParseAddr(host)
	var encoded []byte
	switch {
	case err == nil && addr.Is4():
		encoded = append([]byte{1}, addr.AsSlice()...)
	case err == nil && addr.Is6():
		encoded = append([]byte{4}, addr.AsSlice()...)
	default:
		if len(host) > 255 {
			return nil, fmt.Errorf("hostname is too long")
		}
		encoded = append([]byte{3, byte(len(host))}, []byte(host)...)
	}
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], port)
	return append(encoded, portBytes[:]...), nil
}

type byteReader struct {
	data []byte
}

func bytesReader(data []byte) *byteReader { return &byteReader{data: data} }

func (r *byteReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func proxyBidirectional(left, right net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(right, left)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(left, right)
		done <- struct{}{}
	}()
	<-done
	_ = left.Close()
	_ = right.Close()
}
