package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
)

type engine struct {
	wg        *device.Device
	stack     *netstack.Net
	socks     net.Listener
	http      net.Listener
	closeOnce sync.Once
	closed    chan struct{}
}

var active struct {
	sync.Mutex
	engine *engine
}

func main() {}

func StartProxy(text string) error {
	active.Lock()
	defer active.Unlock()
	if active.engine != nil {
		return errors.New("proxy is already running")
	}

	cfg, err := parseConfig(text)
	if err != nil {
		return err
	}
	tunDevice, userspace, err := netstack.CreateNetTUN(cfg.addresses, cfg.dns, cfg.mtu)
	if err != nil {
		return fmt.Errorf("create userspace network stack: %w", err)
	}
	wg := device.NewDevice(tunDevice, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "awgproxy"))
	if err := wg.IpcSetOperation(strings.NewReader(cfg.uapi())); err != nil {
		wg.Close()
		return fmt.Errorf("apply WireGuard/AWG configuration: %w", err)
	}
	if err := wg.Up(); err != nil {
		wg.Close()
		return fmt.Errorf("start WireGuard/AWG device: %w", err)
	}

	socks, err := net.Listen("tcp", "127.0.0.1:1080")
	if err != nil {
		wg.Close()
		return fmt.Errorf("listen on SOCKS5 127.0.0.1:1080: %w", err)
	}
	httpProxy, err := net.Listen("tcp", "127.0.0.1:8080")
	if err != nil {
		socks.Close()
		wg.Close()
		return fmt.Errorf("listen on HTTP 127.0.0.1:8080: %w", err)
	}

	e := &engine{wg: wg, stack: userspace, socks: socks, http: httpProxy, closed: make(chan struct{})}
	active.engine = e
	go e.serve(socks, e.handleSOCKS)
	go e.serve(httpProxy, e.handleHTTP)
	return nil
}

func StopProxy() {
	active.Lock()
	e := active.engine
	active.engine = nil
	active.Unlock()
	if e != nil {
		e.close()
	}
}

func (e *engine) serve(listener net.Listener, handler func(net.Conn)) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			select {
			case <-e.closed:
				return
			default:
				continue
			}
		}
		go handler(conn)
	}
}

func (e *engine) close() {
	e.closeOnce.Do(func() {
		close(e.closed)
		_ = e.socks.Close()
		_ = e.http.Close()
		e.wg.Close()
	})
}

func (e *engine) dialTCP(ctx context.Context, host string, port uint16) (net.Conn, error) {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		resolved, resolveErr := e.stack.LookupContextHost(ctx, host)
		if resolveErr != nil {
			return nil, fmt.Errorf("resolve %q through proxy tunnel: %w", host, resolveErr)
		}
		for _, candidate := range resolved {
			addr, err = netip.ParseAddr(candidate)
			if err == nil {
				break
			}
		}
		if err != nil {
			return nil, fmt.Errorf("no usable IP address for %q", host)
		}
	}
	return e.stack.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(addr, port))
}
