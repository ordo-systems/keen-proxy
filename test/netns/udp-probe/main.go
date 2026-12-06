// udp-probe sends ordinary UDP and reports the source observed by the WAN peer.
package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"time"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) > 2 && os.Args[1] == "serve" {
		for _, addr := range os.Args[2:] {
			conn, err := net.ListenPacket("udp4", addr)
			if err != nil {
				log.Fatal(err)
			}
			go echo(conn)
		}
		fmt.Println("ready")
		select {}
	}
	if len(os.Args) != 4 || os.Args[1] != "probe" {
		log.Fatal("usage: udp-probe serve ADDR ... | udp-probe probe ADDR EXPECTED_PEER")
	}
	if err := probe(os.Args[2], os.Args[3]); err != nil {
		log.Fatal(err)
	}
}

func echo(conn net.PacketConn) {
	var buf [128]byte
	for {
		n, peer, err := conn.ReadFrom(buf[:64])
		if err != nil {
			log.Fatal(err)
		}
		buf[n] = ' '
		reply := peer.(*net.UDPAddr).AddrPort().Addr().Unmap().AppendTo(buf[:n+1])
		if _, err := conn.WriteTo(reply, peer); err != nil {
			log.Fatal(err)
		}
	}
}

func probe(addr, want string) error {
	conn, err := net.Dial("udp4", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return err
	}
	const payload = "ordinary UDP port probe"
	if _, err := conn.Write([]byte(payload)); err != nil {
		return err
	}
	var buf [128]byte
	n, err := conn.Read(buf[:])
	if err != nil {
		return err
	}
	if got := string(buf[:n]); got != payload+" "+want {
		return fmt.Errorf("%s replied %q, want peer %s", addr, got, want)
	}
	return nil
}
