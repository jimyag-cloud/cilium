// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cmd

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/cilium/cilium/pkg/common"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/maps/ipcache"
)

const usage = "IP address must be in dotted decimal (192.168.1.1) or IPv6 (feab::f02b) form"

var bpfIPCacheGetCmd = &cobra.Command{
	Use:   "get",
	Short: "Retrieve identity for an ip",
	Run: func(cmd *cobra.Command, args []string) {
		common.RequireRootPrivilege("cilium bpf ipcache get")

		if len(args) < 1 || args[0] == "" {
			Usagef(cmd, "No ip provided. "+usage)
		}

		arg := args[0]

		ip, err := netip.ParseAddr(arg)
		if err != nil {
			Usagef(cmd, "Invalid ip address. "+usage)
		}

		bpfIPCache := dumpIPCache()

		// Native-vpc: print every exact VNI-scoped entry for this IP first.
		// They are keyed by (VNI, IP), so several VPCs may legitimately answer
		// for the same address and an LPM over the merged key space would hide
		// all but one of them.
		vniMatches := lookupVNIEntries(ip)
		for _, m := range vniMatches {
			fmt.Printf("%s maps to identity %s\n", m.key, strings.Join(m.value, ","))
		}

		if len(bpfIPCache) == 0 {
			if len(vniMatches) > 0 {
				return
			}
			fmt.Fprintf(os.Stderr, "No entries found.\n")
			os.Exit(1)
		}

		value, exists := getLPMValue(ip.Unmap(), bpfIPCache)

		if !exists {
			if len(vniMatches) > 0 {
				return
			}
			fmt.Printf("%s does not map to any identity\n", arg)
			os.Exit(1)
		}

		v := value.([]string)
		if len(v) == 0 {
			fmt.Printf("Unable to retrieve identity for LPM entry %s\n", arg)
			os.Exit(1)
		}

		ids := strings.Join(v, ",")
		fmt.Printf("%s maps to identity %s\n", arg, ids)
	},
}

func init() {
	BPFIPCacheCmd.AddCommand(bpfIPCacheGetCmd)
}

func dumpIPCache() map[string][]string {
	bpfIPCache := make(map[string][]string)

	if err := ipcache.IPCacheMap(nil).Dump(bpfIPCache); err != nil {
		Fatalf("unable to dump IPCache: %s\n", err)
	}

	return bpfIPCache
}

type vniEntry struct {
	key   string
	value []string
}

// lookupVNIEntries returns the entries of the native-vpc VNI-scoped ipcache
// ("<prefix>@vni:<vni>") whose prefix contains ip. Entries of different VPCs
// for the same address are all returned: the (VNI, IP) key space is not
// totally ordered by prefix length, so there is no single "best" match without
// a VNI. The map is absent on non-native-vpc nodes, which is not an error.
func lookupVNIEntries(ip netip.Addr) []vniEntry {
	dump := make(map[string][]string)
	if err := ipcache.IPCacheVniMap(nil).Dump(dump); err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			Fatalf("unable to dump native-vpc IPCache: %s\n", err)
		}
		return nil
	}

	var matches []vniEntry
	for key, value := range dump {
		prefixStr, _, found := strings.Cut(key, "@vni:")
		if !found {
			continue
		}
		subnet, err := netip.ParsePrefix(prefixStr)
		if err != nil {
			log.Warn(
				"unable to parse native-vpc ipcache entry as a CIDR",
				logfields.Error, err,
				logfields.Entry, key,
			)
			continue
		}
		if subnet.Contains(ip.Unmap()) {
			matches = append(matches, vniEntry{key: key, value: value})
		}
	}
	sort.Slice(matches, func(i, j int) bool { return matches[i].key < matches[j].key })
	return matches
}

// getLPMValue calculates the longest prefix matching ip amongst the
// keys in entries. The keys in entries must be specified in CIDR notation.
// If LPM is found, the value associated with that entry is returned
// along with boolean true. Otherwise, false is returned.
func getLPMValue(ip netip.Addr, entries map[string][]string) (any, bool) {
	var (
		value   []string
		longest = -1
		found   bool
	)

	for cidr, identity := range entries {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			log.Warn(
				"unable to parse ipcache entry as a CIDR",
				logfields.Error, err,
				logfields.Entry, cidr,
			)
			continue
		}

		prefix = prefix.Masked()

		// No need to include IPv6 addresses if the argument is
		// IPv4 and vice versa.
		if prefix.Addr().Is4() != ip.Is4() {
			continue
		}

		if prefix.Contains(ip) && prefix.Bits() > longest {
			value = identity
			longest = prefix.Bits()
			found = true
		}
	}

	return value, found
}
