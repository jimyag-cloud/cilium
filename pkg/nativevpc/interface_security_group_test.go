// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package nativevpc

import (
	"testing"

	"github.com/stretchr/testify/require"

	slim_corev1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1"
	slim_metav1 "github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/option"
)

func TestInterfaceSecurityGroupLabelsSelectProviderByAddress(t *testing.T) {
	prevEnabled := option.Config.EnableNativeVPC
	option.Config.EnableNativeVPC = true
	t.Cleanup(func() { option.Config.EnableNativeVPC = prevEnabled })

	pod := &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{Annotations: map[string]string{
		"ovn.kubernetes.io/ip_address":                          "10.16.0.5",
		"ovn.kubernetes.io/cilium_security_groups":              "jcloud-baseline,jcloud-sg-primary",
		"net1.default.ovn.kubernetes.io/ip_address":             "192.168.1.10",
		"net1.default.ovn.kubernetes.io/cilium_security_groups": "jcloud-baseline,jcloud-sg-net1",
	}}}

	primary, res, err := InterfaceSecurityGroupLabelsFromPodForIP(pod, "10.16.0.5")
	require.NoError(t, err)
	require.Equal(t, Valid, res)
	require.Contains(t, primary, labels.InterfaceSecurityGroupLabelKey("jcloud-sg-primary"))
	require.NotContains(t, primary, labels.InterfaceSecurityGroupLabelKey("jcloud-sg-net1"))

	net1, res, err := InterfaceSecurityGroupLabelsFromPodForIP(pod, "192.168.1.10")
	require.NoError(t, err)
	require.Equal(t, Valid, res)
	require.Contains(t, net1, labels.InterfaceSecurityGroupLabelKey("jcloud-sg-net1"))
	require.NotContains(t, net1, labels.InterfaceSecurityGroupLabelKey("jcloud-sg-primary"))
}

func TestInterfaceSecurityGroupLabelsFailClosedOnAmbiguityAndMalformedValues(t *testing.T) {
	prevEnabled := option.Config.EnableNativeVPC
	option.Config.EnableNativeVPC = true
	t.Cleanup(func() { option.Config.EnableNativeVPC = prevEnabled })

	t.Run("same address in two VPCs", func(t *testing.T) {
		pod := &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{Annotations: map[string]string{
			"ovn.kubernetes.io/ip_address":                          "10.16.0.5",
			"ovn.kubernetes.io/cilium_security_groups":              "sg-a",
			"net1.default.ovn.kubernetes.io/ip_address":             "10.16.0.5",
			"net1.default.ovn.kubernetes.io/cilium_security_groups": "sg-b",
		}}}
		got, res, err := InterfaceSecurityGroupLabelsFromPodForIP(pod, "10.16.0.5")
		require.Equal(t, Invalid, res)
		require.ErrorContains(t, err, "claimed by 2 kube-ovn providers")
		require.Empty(t, got)
	})

	for _, value := range []string{"", "sg-a,,sg-b", " "} {
		t.Run("malformed "+value, func(t *testing.T) {
			pod := &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{Annotations: map[string]string{
				"ovn.kubernetes.io/ip_address":             "10.16.0.5",
				"ovn.kubernetes.io/cilium_security_groups": value,
			}}}
			got, res, err := InterfaceSecurityGroupLabelsFromPodForIP(pod, "10.16.0.5")
			require.Equal(t, Invalid, res)
			require.Error(t, err)
			require.Empty(t, got)
		})
	}
}

func TestInterfaceSecurityGroupLabelsAbsentAndChangeDetection(t *testing.T) {
	prevEnabled := option.Config.EnableNativeVPC
	option.Config.EnableNativeVPC = true
	t.Cleanup(func() { option.Config.EnableNativeVPC = prevEnabled })

	pod := &slim_corev1.Pod{ObjectMeta: slim_metav1.ObjectMeta{Annotations: map[string]string{
		"ovn.kubernetes.io/ip_address": "10.16.0.5",
	}}}
	got, res, err := InterfaceSecurityGroupLabelsFromPodForIP(pod, "10.16.0.5")
	require.NoError(t, err)
	require.Equal(t, Absent, res)
	require.NotNil(t, got)
	require.Empty(t, got)
	require.False(t, HasInterfaceSecurityGroupAnnotations(pod))

	changed := map[string]string{
		"ovn.kubernetes.io/cilium_security_groups": "sg-a",
	}
	require.True(t, InterfaceSecurityGroupAnnotationsChanged(pod.Annotations, changed))
	require.False(t, InterfaceSecurityGroupAnnotationsChanged(changed, changed))
}
