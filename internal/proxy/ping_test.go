package proxy

import (
	"net"
	"testing"
)

func TestUnansweredUDPIsNotALowPing(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if ms := MeasureNodeTCPPing("127.0.0.1", listener.LocalAddr().(*net.UDPAddr).Port, ""); ms != 0 {
		t.Fatalf("no server reply but reported %d ms", ms)
	}
}
