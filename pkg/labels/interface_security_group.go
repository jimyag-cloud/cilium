// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package labels

import (
	"crypto/sha256"
	"encoding/hex"
)

const (
	// LabelSourceInterfaceSecurityGroups marks per-NIC security group labels
	// derived by the Cilium native-vpc integration from provider-scoped Pod
	// annotations. They are owned by Cilium and are not shared by every endpoint
	// of a multi-interface Pod.
	LabelSourceInterfaceSecurityGroups = "ifacesg"
	// InterfaceSecurityGroupLabelPrefix precedes a deterministic digest of the
	// upstream security group name in the identity label key.
	InterfaceSecurityGroupLabelPrefix = "io-cilium-interface-sg-"
)

// InterfaceSecurityGroupLabelKey returns a collision-resistant, valid
// Kubernetes-label key for an upstream security group name.
func InterfaceSecurityGroupLabelKey(name string) string {
	sum := sha256.Sum256([]byte(name))
	return InterfaceSecurityGroupLabelPrefix + hex.EncodeToString(sum[:8])
}

// InterfaceSecurityGroupLabel returns the identity label carried only by the
// endpoint whose provider annotations include name.
func InterfaceSecurityGroupLabel(name string) Label {
	return NewLabel(InterfaceSecurityGroupLabelKey(name), "true", LabelSourceInterfaceSecurityGroups)
}
