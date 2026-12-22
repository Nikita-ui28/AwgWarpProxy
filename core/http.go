package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
)

func (e *engine) handleHTTP(client net.Conn) {
	defer client.Close()
	reader := bufio.NewReader(client)
	request, err := http.ReadRequest(reader)
	if err != nil {
		return
	}
	if request.Method != http.MethodConnect {
		_, _ = fmt.Fprint(client, "HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\nOnly CONNECT is supported\r\n")
		return
	}
	host, portText, err := net.SplitHostPort(request.Host)
	if err != nil {
		host = strings.Trim(request.Host, "[]")
		portText = "443"
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		_, _ = fmt.Fprint(client, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		return
	}
	upstream, err := e.dialTCP(context.Background(), host, uint16(port))
	if err != nil {
		_, _ = fmt.Fprint(client, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}
	defer upstream.Close()
	_, _ = fmt.Fprint(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
	proxyBidirectional(readerConn{Conn: client, reader: reader}, upstream)
}

type readerConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c readerConn) Read(p []byte) (int, error) { return c.reader.Read(p) }
