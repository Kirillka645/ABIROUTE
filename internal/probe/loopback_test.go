package probe

import (
	"abiroute/internal/config"
	"abiroute/internal/obf"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
)

// Exercise a complete handshake and echo exchange with an ephemeral peer.
// The other end is an in-memory TUN, with no system routes or public traffic.
func TestRouteCheckThroughLocalPeer(t *testing.T) {
	peer, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	channel := tuntest.NewChannelTUN()
	dev := device.NewDevice(channel.TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()
	if err := dev.IpcSet(fmt.Sprintf("private_key=%x\nlisten_port=0\npublic_key=%x\nallowed_ip=10.11.12.13/32\n", peer.Bytes(), client.PublicKey().Bytes())); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	cfg, err := dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	_, tail, _ := strings.Cut(cfg, "listen_port=")
	port, _, _ := strings.Cut(tail, "\n")
	if port == "" || port == "0" {
		t.Fatal("missing loopback port")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case packet := <-channel.Inbound:
				if len(packet) < 28 || packet[9] != 1 {
					continue
				}
				echo := packet[20:]
				echo[0], echo[2], echo[3] = 0, 0, 0
				binary.BigEndian.PutUint16(echo[2:], ipChecksum(echo))
				reply := buildIPv4Packet(1, net.IP(packet[16:20]), net.IP(packet[12:16]), echo)
				select {
				case channel.Outbound <- reply:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	st := config.DefaultSettings()
	st.Warp = &config.WarpAccount{PrivateKey: base64.StdEncoding.EncodeToString(client.Bytes()), PeerPublicKey: base64.StdEncoding.EncodeToString(peer.PublicKey().Bytes()), IPv4: "10.11.12.13"}
	opts := RouteCheck{Pinned: net.JoinHostPort("127.0.0.1", port), TargetIP: "192.0.2.12"}
	nodes, err := CheckRoutes(ctx, st, obf.Profile{}, "127.0.0.1", opts)
	if err != nil || len(nodes) != 1 || nodes[0].TargetIP != opts.TargetIP || nodes[0].GamePingMs <= 0 || nodes[0].LossPct != 0 {
		t.Fatalf("local tunnel check: %v %v", nodes, err)
	}
}
