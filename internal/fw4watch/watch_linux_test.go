package fw4watch

import (
	"errors"
	"net"
	"os"
	"testing"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func TestFW4ChangesOnly(t *testing.T) {
	for _, tc := range []struct {
		name   string
		kind   netlink.HeaderType
		family byte
		table  string
		want   bool
	}{
		{"table removed", unix.NFT_MSG_DELTABLE, unix.NFPROTO_INET, "fw4", true},
		{"chain added", unix.NFT_MSG_NEWCHAIN, unix.NFPROTO_INET, "fw4", true},
		{"rule removed", unix.NFT_MSG_DELRULE, unix.NFPROTO_INET, "fw4", true},
		{"rules repopulated", unix.NFT_MSG_NEWRULE, unix.NFPROTO_INET, "fw4", true},
		{"set element", unix.NFT_MSG_NEWSETELEM, unix.NFPROTO_INET, "fw4", false},
		{"compat mangle", unix.NFT_MSG_NEWRULE, unix.NFPROTO_IPV4, "mangle", false},
		{"wrong family", unix.NFT_MSG_NEWTABLE, unix.NFPROTO_IPV4, "fw4", false},
		{"unrelated table", unix.NFT_MSG_NEWCHAIN, unix.NFPROTO_INET, "fw4-extra", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attrs, err := netlink.MarshalAttributes([]netlink.Attribute{{Type: 1, Data: []byte(tc.table + "\x00")}})
			if err != nil {
				t.Fatal(err)
			}
			msg := netlink.Message{
				Header: netlink.Header{Type: nftablesSubsystem<<8 | tc.kind},
				Data:   append([]byte{tc.family, 0, 0, 0}, attrs...),
			}
			if got := isFW4Change(msg); got != tc.want {
				t.Fatalf("wake watchdog = %t, want %t", got, tc.want)
			}
			msg.Data = msg.Data[:nfgenHeaderSize+1]
			if isFW4Change(msg) {
				t.Fatal("truncated event woke watchdog")
			}
		})
	}
}

func TestReceiveChangesContinuesAfterOverflow(t *testing.T) {
	attrs, err := netlink.MarshalAttributes([]netlink.Attribute{{Type: unix.NFTA_TABLE_NAME, Data: []byte("fw4\x00")}})
	if err != nil {
		t.Fatal(err)
	}
	reads, wakes := 0, 0
	err = receiveChanges(func() ([]netlink.Message, error) {
		reads++
		switch reads {
		case 1:
			return nil, &os.SyscallError{Syscall: "recvmsg", Err: unix.ENOBUFS}
		case 2:
			return []netlink.Message{{
				Header: netlink.Header{Type: nftablesSubsystem<<8 | unix.NFT_MSG_NEWTABLE},
				Data:   append([]byte{unix.NFPROTO_INET, 0, 0, 0}, attrs...),
			}}, nil
		default:
			return nil, net.ErrClosed
		}
	}, func() { wakes++ })
	if !errors.Is(err, net.ErrClosed) || wakes != 2 {
		t.Fatalf("got %d wakes and %v, want one recovery check and one live event before close", wakes, err)
	}
}
