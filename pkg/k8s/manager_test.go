package k8s

import (
	"context"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/secureta/agent-offloader/pkg/auth"
)

func TestUserIsolationAndPodSecurity(t *testing.T) {
	ctx := context.Background()
	fakeClient := fake.NewSimpleClientset()
	mgr := NewManager(fakeClient, Config{
		ControlPlaneNamespace: "offloader-system",
		RuntimeClassName:      "gvisor",
		DefaultTTL:            time.Hour,
		AgentImages:           map[string]string{"codex": "ghcr.io/example/agent-codex:latest"},
	})

	alice, _ := auth.DevVerifier{}.Verify(ctx, "dev:alice")
	bob, _ := auth.DevVerifier{}.Verify(ctx, "dev:bob")

	if err := mgr.EnsureUserNamespace(ctx, alice); err != nil {
		t.Fatalf("EnsureUserNamespace alice: %v", err)
	}
	if err := mgr.EnsureUserNamespace(ctx, bob); err != nil {
		t.Fatalf("EnsureUserNamespace bob: %v", err)
	}

	// Verify PSS restricted label on Alice's namespace.
	ns, err := fakeClient.CoreV1().Namespaces().Get(ctx, alice.Namespace, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get namespace: %v", err)
	}
	if ns.Labels["pod-security.kubernetes.io/enforce"] != "restricted" {
		t.Fatalf("expected restricted PSS label, got %v", ns.Labels)
	}

	// Verify NetworkPolicy exists in Alice's namespace.
	if _, err := fakeClient.NetworkingV1().NetworkPolicies(alice.Namespace).Get(ctx, "offloader-user-isolation", metav1.GetOptions{}); err != nil {
		t.Fatalf("expected NetworkPolicy in alice namespace: %v", err)
	}

	// Create session pod for Alice.
	pod, err := mgr.CreateSessionPod(ctx, alice, "sess001", "codex", "ghcr.io/example/agent-codex:latest", time.Hour)
	if err != nil {
		t.Fatalf("CreateSessionPod: %v", err)
	}

	// Verify zero K8s SA token, memory-backed creds volume, and no secret env vars.
	if pod.Spec.AutomountServiceAccountToken == nil || *pod.Spec.AutomountServiceAccountToken {
		t.Fatal("expected AutomountServiceAccountToken to be false")
	}
	if pod.Spec.RuntimeClassName == nil || *pod.Spec.RuntimeClassName != "gvisor" {
		t.Fatalf("expected gvisor runtimeClassName, got %v", pod.Spec.RuntimeClassName)
	}
	if len(pod.Spec.Containers[0].Env) != 0 {
		t.Fatalf("expected zero env vars in PodSpec (no secret persistence), got %v", pod.Spec.Containers[0].Env)
	}
	var foundMemoryCreds bool
	for _, v := range pod.Spec.Volumes {
		if v.Name == "creds" && v.EmptyDir != nil && v.EmptyDir.Medium == corev1.StorageMediumMemory {
			foundMemoryCreds = true
		}
	}
	if !foundMemoryCreds {
		t.Fatal("expected memory-backed emptyDir volume for creds")
	}

	// Bob MUST NOT be able to access Alice's session pod even knowing sessionID.
	if _, err := mgr.GetSessionPod(ctx, bob, "sess001"); err == nil {
		t.Fatal("expected Bob to be unable to fetch Alice's session pod")
	}
}
