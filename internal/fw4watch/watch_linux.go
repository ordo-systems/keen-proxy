// Package fw4watch observes committed changes to OpenWrt's firewall4 ruleset.
package fw4watch

import (
	"errors"
	"log/slog"
	"sync/atomic"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// Linux UAPI values from nfnetlink.h, not exported by x/sys/unix.
const (
	nftablesSubsystem = 10
	nftablesGroupMask = 1 << (7 - 1) // NFNLGRP_NFTABLES
	nfgenHeaderSize   = 4
)

// Start subscribes without sending any netlink requests. Close the returned
// watcher on shutdown; periodic recovery does not depend on the subscription.
func Start(notify func(), log *slog.Logger) (func(), error) {
	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, &netlink.Config{Groups: nftablesGroupMask})
	if err != nil {
		return nil, err
	}
	done := make(chan struct{})
	var stopping atomic.Bool
	go func() {
		defer close(done)
		defer conn.Close()
		if err := receiveChanges(conn.Receive, notify); !stopping.Load() {
			log.Warn("firewall4 event watcher stopped; polling remains active", "err", err)
		}
	}()
	return func() {
		stopping.Store(true)
		conn.Close()
		<-done
	}, nil
}

func receiveChanges(receive func() ([]netlink.Message, error), notify func()) error {
	for {
		messages, err := receive()
		if errors.Is(err, unix.ENOBUFS) {
			// The socket is still usable, but a missed change may need repair.
			notify()
			continue
		}
		if err != nil {
			return err
		}
		for _, msg := range messages {
			if isFW4Change(msg) {
				notify()
				break
			}
		}
	}
}

// Table, chain and rule events cover rebuilds that reuse existing chains.
// Ignore sets and all other tables, including KeenProxy's own iptables rules.
func isFW4Change(msg netlink.Message) bool {
	if msg.Header.Type>>8 != nftablesSubsystem || len(msg.Data) < nfgenHeaderSize ||
		msg.Data[0] != unix.NFPROTO_INET || msg.Data[1] != 0 {
		return false
	}
	var tableAttr uint16
	switch msg.Header.Type & 0xff {
	case unix.NFT_MSG_NEWTABLE, unix.NFT_MSG_DELTABLE:
		tableAttr = unix.NFTA_TABLE_NAME
	case unix.NFT_MSG_NEWCHAIN, unix.NFT_MSG_DELCHAIN:
		tableAttr = unix.NFTA_CHAIN_TABLE
	case unix.NFT_MSG_NEWRULE, unix.NFT_MSG_DELRULE:
		tableAttr = unix.NFTA_RULE_TABLE
	default:
		return false
	}
	attrs, err := netlink.NewAttributeDecoder(msg.Data[nfgenHeaderSize:])
	if err != nil {
		return false
	}
	matched := false
	for attrs.Next() {
		if attrs.Type() == tableAttr {
			attrs.Do(func(b []byte) error {
				matched = string(b) == "fw4\x00"
				return nil
			})
		}
	}
	return matched && attrs.Err() == nil
}
