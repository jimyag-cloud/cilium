// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package watchers

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"

	"github.com/cilium/cilium/api/v1/models"
	fakeipsec "github.com/cilium/cilium/pkg/datapath/linux/ipsec/fake"
	"github.com/cilium/cilium/pkg/endpoint"
	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/node"
	"github.com/cilium/cilium/pkg/option"
	"github.com/cilium/cilium/pkg/policy"
	"github.com/cilium/cilium/pkg/time"
	fakewireguard "github.com/cilium/cilium/pkg/wireguard/fake"
)

func TestPodWatcherRecomputesInterfaceSecurityGroupLabels(t *testing.T) {
	prevEnabled := option.Config.EnableNativeVPC
	prevAnnotation := option.Config.NativeVPCVNIAnnotation
	prevIPv4 := option.Config.EnableIPv4
	option.Config.EnableNativeVPC = true
	option.Config.NativeVPCVNIAnnotation = testVNIAnnotation
	option.Config.EnableIPv4 = false
	t.Cleanup(func() {
		option.Config.EnableNativeVPC = prevEnabled
		option.Config.NativeVPCVNIAnnotation = prevAnnotation
		option.Config.EnableIPv4 = prevIPv4
	})

	logger := hivetest.Logger(t)
	repo := policy.NewPolicyRepository(logger, nil, nil, nil, nil, nil)
	ep := newTestEndpointForLabels(t, logger, repo, &models.EndpointChangeRequest{
		ID: 0, K8sPodName: "vm", K8sNamespace: "tenant-a",
	})
	ep.IPv4 = netip.MustParseAddr("10.16.0.5")

	pod := func(primaryGroups string) *slim_corev1.Pod {
		return &slim_corev1.Pod{
			ObjectMeta: slim_metav1.ObjectMeta{
				Namespace: "tenant-a", Name: "vm",
				Annotations: map[string]string{
					"ovn.kubernetes.io/ip_address":                          "10.16.0.5",
					"ovn.kubernetes.io/tunnel_key":                          "36",
					"ovn.kubernetes.io/cilium_security_groups":              primaryGroups,
					"net1.default.ovn.kubernetes.io/ip_address":             "192.168.1.10",
					"net1.default.ovn.kubernetes.io/tunnel_key":             "37",
					"net1.default.ovn.kubernetes.io/cilium_security_groups": "jcloud-baseline,jcloud-sg-auxiliary",
				},
			},
			Status: slim_corev1.PodStatus{Phase: slim_corev1.PodRunning},
		}
	}
	w := &K8sPodWatcher{
		logger:          logger,
		ipcache:         &recordingIPCache{},
		policyManager:   fakePolicyManager{},
		cgroupManager:   nopCgroupManager{},
		endpointManager: fakeEndpointManager{eps: []*endpoint.Endpoint{ep}},
		wgConfig:        fakewireguard.Config{},
		ipsecConfig:     fakeipsec.Config{},
		localNodeStore:  node.NewTestLocalNodeStore(node.LocalNode{}),
	}

	oldGroup := "jcloud-baseline,jcloud-sg-old"
	newGroup := "jcloud-baseline,jcloud-sg-new"
	before := pod("")
	after := pod(oldGroup)
	require.NoError(t, w.updateK8sPodV1(t.Context(), before, after))
	identityLabels := slices.Clone(ep.GetOpLabels())
	require.Contains(t, identityLabels, interfaceSecurityGroupLabelString("jcloud-baseline"))
	require.Contains(t, identityLabels, interfaceSecurityGroupLabelString("jcloud-sg-old"))
	require.NotContains(t, identityLabels, interfaceSecurityGroupLabelString("jcloud-sg-auxiliary"))
	require.Eventually(t, func() bool { return ep.GetIdentity() != 0 }, time.Second, time.Millisecond)

	before, after = after, pod(newGroup)
	require.NoError(t, w.updateK8sPodV1(t.Context(), before, after))
	identityLabels = slices.Clone(ep.GetOpLabels())
	require.Contains(t, identityLabels, interfaceSecurityGroupLabelString("jcloud-sg-new"))
	require.NotContains(t, identityLabels, interfaceSecurityGroupLabelString("jcloud-sg-old"))
	require.NotContains(t, identityLabels, interfaceSecurityGroupLabelString("jcloud-sg-auxiliary"))
}

func interfaceSecurityGroupLabelString(name string) string {
	label := labels.InterfaceSecurityGroupLabel(name)
	return label.String()
}
