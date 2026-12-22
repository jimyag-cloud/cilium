// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package networkpolicy

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"

	cilium_api_v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
)

func TestUpdateConditionObservedGeneration(t *testing.T) {
	first := updateCondition(nil, nil, 1)
	require.Len(t, first, 1)
	require.Equal(t, cilium_api_v2.PolicyConditionValid, first[0].Type)
	require.Equal(t, corev1.ConditionTrue, first[0].Status)
	require.Equal(t, int64(1), first[0].ObservedGeneration)
	transition := first[0].LastTransitionTime

	same := updateCondition(first, nil, 1)
	require.Equal(t, first, same)

	nextGeneration := updateCondition(same, nil, 2)
	require.Equal(t, int64(2), nextGeneration[0].ObservedGeneration)
	require.Equal(t, transition, nextGeneration[0].LastTransitionTime)

	invalid := updateCondition(nextGeneration, errors.New("invalid rule"), 3)
	require.Equal(t, corev1.ConditionFalse, invalid[0].Status)
	require.Equal(t, int64(3), invalid[0].ObservedGeneration)
	require.Equal(t, "invalid rule", invalid[0].Message)
}
