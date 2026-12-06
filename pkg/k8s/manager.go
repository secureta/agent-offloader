package k8s

import (
	"context"
	"fmt"
	"log"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"

	"github.com/secureta/agent-offloader/pkg/adapter"
	"github.com/secureta/agent-offloader/pkg/auth"
)

const (
	LabelManagedBy = "app.kubernetes.io/managed-by"
	ManagedByValue = "agent-offloader"
	LabelSessionID = "offloader.dev/session-id"
	LabelAgent     = "offloader.dev/agent"
	LabelUserHash  = "offloader.dev/user-hash"

	AnnotationExpiresAt = "offloader.dev/expires-at"

	SidecarPort = 9090
)

// Config controls how user namespaces and agent pods are provisioned.
type Config struct {
	ControlPlaneNamespace string
	RuntimeClassName      string // optional, e.g. "gvisor" or "kata"
	DefaultTTL            time.Duration
	AgentImages           map[string]string
}

// Manager handles per-user isolated Kubernetes resources.
type Manager struct {
	client kubernetes.Interface
	cfg    Config
}

// NewManager constructs a Kubernetes resource Manager.
func NewManager(client kubernetes.Interface, cfg Config) *Manager {
	if cfg.ControlPlaneNamespace == "" {
		cfg.ControlPlaneNamespace = "agent-offloader-system"
	}
	if cfg.DefaultTTL <= 0 {
		cfg.DefaultTTL = 2 * time.Hour
	}
	return &Manager{
		client: client,
		cfg:    cfg,
	}
}

// ImageForAgent returns the configured container image for the given agent.
func (m *Manager) ImageForAgent(agent string) (string, error) {
	if img, ok := m.cfg.AgentImages[agent]; ok && img != "" {
		return img, nil
	}
	return "", fmt.Errorf("no container image configured for agent %q", agent)
}

// EnsureUserNamespace creates (if missing) the user's dedicated Namespace,
// ResourceQuota, and strict NetworkPolicy.
func (m *Manager) EnsureUserNamespace(ctx context.Context, id *auth.Identity) error {
	ns := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name: id.Namespace,
			Labels: map[string]string{
				LabelManagedBy:                       ManagedByValue,
				LabelUserHash:                        id.UserHash,
				"pod-security.kubernetes.io/enforce": "restricted",
				"pod-security.kubernetes.io/audit":   "restricted",
				"pod-security.kubernetes.io/warn":    "restricted",
			},
		},
	}
	if _, err := m.client.CoreV1().Namespaces().Create(ctx, ns, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
		return fmt.Errorf("create user namespace %s: %w", id.Namespace, err)
	}

	if err := m.ensureResourceQuota(ctx, id.Namespace); err != nil {
		return err
	}
	if err := m.ensureNetworkPolicy(ctx, id.Namespace); err != nil {
		return err
	}
	return nil
}

func (m *Manager) ensureResourceQuota(ctx context.Context, namespace string) error {
	quota := &corev1.ResourceQuota{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "offloader-user-quota",
			Namespace: namespace,
			Labels: map[string]string{
				LabelManagedBy: ManagedByValue,
			},
		},
		Spec: corev1.ResourceQuotaSpec{
			Hard: corev1.ResourceList{
				corev1.ResourcePods:           resource.MustParse("5"),
				corev1.ResourceRequestsCPU:    resource.MustParse("4"),
				corev1.ResourceLimitsCPU:      resource.MustParse("8"),
				corev1.ResourceRequestsMemory: resource.MustParse("8Gi"),
				corev1.ResourceLimitsMemory:   resource.MustParse("16Gi"),
			},
		},
	}
	if _, err := m.client.CoreV1().ResourceQuotas(namespace).Create(ctx, quota, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
		return fmt.Errorf("create resource quota in %s: %w", namespace, err)
	}
	return nil
}

func (m *Manager) ensureNetworkPolicy(ctx context.Context, namespace string) error {
	tcp := corev1.ProtocolTCP
	udp := corev1.ProtocolUDP
	sidecarPort := intstr.FromInt(SidecarPort)
	dnsPort := intstr.FromInt(53)
	httpsPort := intstr.FromInt(443)

	np := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "offloader-user-isolation",
			Namespace: namespace,
			Labels: map[string]string{
				LabelManagedBy: ManagedByValue,
			},
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{}, // Applies to all pods in this user's Namespace.
			PolicyTypes: []networkingv1.PolicyType{
				networkingv1.PolicyTypeIngress,
				networkingv1.PolicyTypeEgress,
			},
			// Allow Ingress ONLY from the Control Plane namespace on the sidecar port.
			Ingress: []networkingv1.NetworkPolicyIngressRule{
				{
					From: []networkingv1.NetworkPolicyPeer{
						{
							NamespaceSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{
									"kubernetes.io/metadata.name": m.cfg.ControlPlaneNamespace,
								},
							},
						},
					},
					Ports: []networkingv1.NetworkPolicyPort{
						{Protocol: &tcp, Port: &sidecarPort},
					},
				},
			},
			// Allow Egress ONLY for kube-dns and public HTTPS (blocking all private/cluster/Tailscale CIDRs & metadata IP).
			Egress: []networkingv1.NetworkPolicyEgressRule{
				{
					To: []networkingv1.NetworkPolicyPeer{
						{
							NamespaceSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{
									"kubernetes.io/metadata.name": "kube-system",
								},
							},
							PodSelector: &metav1.LabelSelector{
								MatchLabels: map[string]string{
									"k8s-app": "kube-dns",
								},
							},
						},
					},
					Ports: []networkingv1.NetworkPolicyPort{
						{Protocol: &udp, Port: &dnsPort},
						{Protocol: &tcp, Port: &dnsPort},
					},
				},
				{
					To: []networkingv1.NetworkPolicyPeer{
						{
							IPBlock: &networkingv1.IPBlock{
								CIDR: "0.0.0.0/0",
								Except: []string{
									"10.0.0.0/8",
									"100.64.0.0/10", // Tailscale / CGNAT
									"172.16.0.0/12",
									"192.168.0.0/16",
									"169.254.0.0/16", // Cloud metadata & link-local
									"127.0.0.0/8",
								},
							},
						},
					},
					Ports: []networkingv1.NetworkPolicyPort{
						{Protocol: &tcp, Port: &httpsPort},
					},
				},
			},
		},
	}

	if _, err := m.client.NetworkingV1().NetworkPolicies(namespace).Create(ctx, np, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
		return fmt.Errorf("create network policy in %s: %w", namespace, err)
	}
	return nil
}

// CreateSessionPod creates an ephemeral, PSS-restricted Agent Pod in id.Namespace.
// No credentials are ever written to the PodSpec.
func (m *Manager) CreateSessionPod(ctx context.Context, id *auth.Identity, sessionID, agent, image string, ttl time.Duration) (*corev1.Pod, error) {
	if ttl <= 0 {
		ttl = m.cfg.DefaultTTL
	}
	expiresAt := time.Now().UTC().Add(ttl)

	falseVal := false
	trueVal := true
	runAsUser := int64(1000)
	credsLimit := resource.MustParse("16Mi")
	workspaceLimit := resource.MustParse("2Gi")
	tmpLimit := resource.MustParse("512Mi")

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "agent-" + sessionID,
			Namespace: id.Namespace,
			Labels: map[string]string{
				LabelManagedBy: ManagedByValue,
				LabelSessionID: sessionID,
				LabelAgent:     agent,
				LabelUserHash:  id.UserHash,
			},
			Annotations: map[string]string{
				AnnotationExpiresAt: expiresAt.Format(time.RFC3339),
			},
		},
		Spec: corev1.PodSpec{
			AutomountServiceAccountToken: &falseVal,
			RestartPolicy:                corev1.RestartPolicyNever,
			SecurityContext: &corev1.PodSecurityContext{
				RunAsNonRoot: &trueVal,
				RunAsUser:    &runAsUser,
				RunAsGroup:   &runAsUser,
				FSGroup:      &runAsUser,
				SeccompProfile: &corev1.SeccompProfile{
					Type: corev1.SeccompProfileTypeRuntimeDefault,
				},
			},
			Containers: []corev1.Container{
				{
					Name:  "agent-runner",
					Image: image,
					Args: []string{
						"--listen", fmt.Sprintf(":%d", SidecarPort),
						"--session-id", sessionID,
						"--creds-dir", adapter.CredsMountPath,
						"--workspace-dir", "/workspace",
					},
					Ports: []corev1.ContainerPort{
						{Name: "sidecar", ContainerPort: SidecarPort, Protocol: corev1.ProtocolTCP},
					},
					SecurityContext: &corev1.SecurityContext{
						AllowPrivilegeEscalation: &falseVal,
						RunAsNonRoot:             &trueVal,
						Capabilities: &corev1.Capabilities{
							Drop: []corev1.Capability{"ALL"},
						},
					},
					Resources: corev1.ResourceRequirements{
						Requests: corev1.ResourceList{
							corev1.ResourceCPU:    resource.MustParse("500m"),
							corev1.ResourceMemory: resource.MustParse("1Gi"),
						},
						Limits: corev1.ResourceList{
							corev1.ResourceCPU:    resource.MustParse("2"),
							corev1.ResourceMemory: resource.MustParse("4Gi"),
						},
					},
					VolumeMounts: []corev1.VolumeMount{
						{Name: "creds", MountPath: adapter.CredsMountPath},
						{Name: "workspace", MountPath: "/workspace"},
						{Name: "tmp", MountPath: "/tmp"},
					},
				},
			},
			Volumes: []corev1.Volume{
				{
					Name: "creds",
					VolumeSource: corev1.VolumeSource{
						EmptyDir: &corev1.EmptyDirVolumeSource{
							Medium:    corev1.StorageMediumMemory,
							SizeLimit: &credsLimit,
						},
					},
				},
				{
					Name: "workspace",
					VolumeSource: corev1.VolumeSource{
						EmptyDir: &corev1.EmptyDirVolumeSource{
							SizeLimit: &workspaceLimit,
						},
					},
				},
				{
					Name: "tmp",
					VolumeSource: corev1.VolumeSource{
						EmptyDir: &corev1.EmptyDirVolumeSource{
							SizeLimit: &tmpLimit,
						},
					},
				},
			},
		},
	}

	if m.cfg.RuntimeClassName != "" {
		rc := m.cfg.RuntimeClassName
		pod.Spec.RuntimeClassName = &rc
	}

	created, err := m.client.CoreV1().Pods(id.Namespace).Create(ctx, pod, metav1.CreateOptions{})
	if err != nil {
		return nil, fmt.Errorf("create session pod in %s: %w", id.Namespace, err)
	}
	return created, nil
}

// GetSessionPod fetches a session Pod strictly within id.Namespace.
func (m *Manager) GetSessionPod(ctx context.Context, id *auth.Identity, sessionID string) (*corev1.Pod, error) {
	return m.client.CoreV1().Pods(id.Namespace).Get(ctx, "agent-"+sessionID, metav1.GetOptions{})
}

// ListSessionPods lists all session Pods belonging to id.Namespace.
func (m *Manager) ListSessionPods(ctx context.Context, id *auth.Identity) ([]corev1.Pod, error) {
	list, err := m.client.CoreV1().Pods(id.Namespace).List(ctx, metav1.ListOptions{
		LabelSelector: fmt.Sprintf("%s=%s", LabelManagedBy, ManagedByValue),
	})
	if err != nil {
		return nil, err
	}
	return list.Items, nil
}

// DeleteSessionPod deletes a session Pod strictly within id.Namespace.
func (m *Manager) DeleteSessionPod(ctx context.Context, id *auth.Identity, sessionID string) error {
	return m.client.CoreV1().Pods(id.Namespace).Delete(ctx, "agent-"+sessionID, metav1.DeleteOptions{})
}

// WaitForPodIP polls until the Pod has a PodIP assigned or ctx expires.
func (m *Manager) WaitForPodIP(ctx context.Context, id *auth.Identity, sessionID string) (*corev1.Pod, error) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		pod, err := m.GetSessionPod(ctx, id, sessionID)
		if err != nil {
			return nil, err
		}
		if pod.Status.Phase == corev1.PodFailed || pod.Status.Phase == corev1.PodSucceeded {
			return pod, fmt.Errorf("pod terminated prematurely with phase %s", pod.Status.Phase)
		}
		if pod.Status.PodIP != "" && pod.Status.Phase == corev1.PodRunning {
			return pod, nil
		}

		select {
		case <-ctx.Done():
			return pod, fmt.Errorf("timed out waiting for pod IP: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

// StartGC periodically deletes expired session Pods across all managed user namespaces.
func (m *Manager) StartGC(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Minute
	}
	ticker := time.NewTicker(interval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.gcOnce(ctx)
			}
		}
	}()
}

func (m *Manager) gcOnce(ctx context.Context) {
	pods, err := m.client.CoreV1().Pods(metav1.NamespaceAll).List(ctx, metav1.ListOptions{
		LabelSelector: fmt.Sprintf("%s=%s", LabelManagedBy, ManagedByValue),
	})
	if err != nil {
		log.Printf("gc: list pods error: %v", err)
		return
	}
	now := time.Now().UTC()
	for _, pod := range pods.Items {
		rawExp := pod.Annotations[AnnotationExpiresAt]
		if rawExp == "" {
			continue
		}
		exp, err := time.Parse(time.RFC3339, rawExp)
		if err != nil {
			continue
		}
		if now.After(exp) {
			if err := m.client.CoreV1().Pods(pod.Namespace).Delete(ctx, pod.Name, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
				log.Printf("gc: delete expired pod %s/%s failed: %v", pod.Namespace, pod.Name, err)
			} else {
				log.Printf("gc: deleted expired pod %s/%s", pod.Namespace, pod.Name)
			}
		}
	}
}
