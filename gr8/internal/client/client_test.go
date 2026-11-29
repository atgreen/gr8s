package client

import (
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestNewPodRunsAsTheCallerOnTheNodeWithTheHostMounted(t *testing.T) {
	pod := NewPod(PodRequest{
		Namespace: "gr8", Node: "gr8s-local", Image: "pause", Launcher: "/usr/bin/gr8",
		Command:  "ping",
		Identity: Identity{User: "green", UID: 1000, GID: 1000, Groups: []int64{1000, 10, 39}},
	}, "abcde")

	if pod.Name != "gr8-ping-abcde" || pod.Namespace != "gr8" || pod.Spec.NodeName != "gr8s-local" {
		t.Fatalf("placed as %s/%s on %q", pod.Namespace, pod.Name, pod.Spec.NodeName)
	}
	if pod.Labels[LabelCommand] != "ping" || pod.Labels[LabelUser] != "green" {
		t.Errorf("labels %v", pod.Labels)
	}
	context := pod.Spec.SecurityContext
	if *context.RunAsUser != 1000 || *context.RunAsGroup != 1000 {
		t.Errorf("runs as %d:%d", *context.RunAsUser, *context.RunAsGroup)
	}
	if !reflect.DeepEqual(context.SupplementalGroups, []int64{10, 39}) {
		t.Errorf("supplemental groups %v, want the caller's without the primary group", context.SupplementalGroups)
	}
	if len(context.Sysctls) != 1 || context.Sysctls[0].Name != "net.ipv4.ping_group_range" {
		t.Errorf("sysctls %v", context.Sysctls)
	}
	container := pod.Spec.Containers[0]
	if !reflect.DeepEqual(container.Command, []string{"/host/usr/bin/gr8", "--internal", "hold"}) {
		t.Errorf("command %v", container.Command)
	}
	if container.VolumeMounts[0].MountPath != HostRoot || pod.Spec.Volumes[0].HostPath.Path != "/" {
		t.Errorf("host / is not mounted at %s", HostRoot)
	}
	if *pod.Spec.AutomountServiceAccountToken {
		t.Error("the command must not get a service account token")
	}
}

func TestNewNamespaceAdmitsHostPath(t *testing.T) {
	if NewNamespace("gr8").Labels["pod-security.kubernetes.io/enforce"] != "privileged" {
		t.Error("a hostPath volume needs the privileged Pod Security level")
	}
}

func TestPodNameIsADNSSubdomain(t *testing.T) {
	for command, want := range map[string]string{
		"ping":                        "gr8-ping-xyz",
		"Python3.12":                  "gr8-python3-12-xyz",
		"__":                          "gr8-command-xyz",
		strings.Repeat("a", 60) + "!": "gr8-" + strings.Repeat("a", 40) + "-xyz",
	} {
		if got := PodName(command, "xyz"); got != want {
			t.Errorf("PodName(%q) = %q, want %q", command, got, want)
		}
	}
}

func TestLabelValue(t *testing.T) {
	for in, want := range map[string]string{
		"green":                 "green",
		"DOMAIN\\user":          "DOMAIN-user",
		"-x-":                   "x",
		"":                      "unknown",
		strings.Repeat("b", 70): strings.Repeat("b", 63),
	} {
		if got := LabelValue(in); got != want {
			t.Errorf("LabelValue(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSelectEnvPassesOnlyTheAllowlistAndNamedVariables(t *testing.T) {
	environ := []string{"TERM=xterm", "LC_ALL=C", "SSH_AUTH_SOCK=/run/x", "GITHUB_TOKEN=s3cret",
		"AWS_REGION=x", "PATH=/usr/bin", "NOEQUALS"}
	got := SelectEnv(environ, []string{"AWS_REGION"})
	want := []string{"TERM=xterm", "LC_ALL=C", "AWS_REGION=x", "PATH=/usr/bin"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("SelectEnv = %v, want %v", got, want)
	}
}

func node(name string, addresses ...string) corev1.Node {
	n := corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}}
	for _, address := range addresses {
		n.Status.Addresses = append(n.Status.Addresses,
			corev1.NodeAddress{Type: corev1.NodeInternalIP, Address: address})
	}
	return n
}

func TestLocalNodeMatchesThisHostsAddresses(t *testing.T) {
	nodes := []corev1.Node{node("gr8s2", "10.77.77.20"), node("gr8s-local", "10.77.77.10")}
	local := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("10.77.77.10")}
	if name, err := LocalNode(nodes, local); err != nil || name != "gr8s-local" {
		t.Errorf("LocalNode = %q, %v", name, err)
	}
	if _, err := LocalNode(nodes, []net.IP{net.ParseIP("192.0.2.1")}); err == nil {
		t.Error("no matching node should be an error")
	}
	twice := append(nodes, node("other", "10.77.77.10"))
	if _, err := LocalNode(twice, local); err == nil {
		t.Error("two matching nodes should be an error")
	}
}

func TestProfile(t *testing.T) {
	grant := Profile("/usr/local/bin/claude", "/home/u", nil)
	if !reflect.DeepEqual(grant.ReadOnly, append(inHomeOf("/home/u", defaultReadOnly), "/home/u/.local/share/claude", "/home/u/.agents")) {
		t.Errorf("read-only %v", grant.ReadOnly)
	}
	if !reflect.DeepEqual(grant.ReadWrite, []string{"/home/u/.claude", "/home/u/.claude.json", "/home/u/.cache/claude",
		"/home/u/.cache/claude-cli-nodejs", "/home/u/.local/state/claude"}) || grant.Env != nil {
		t.Errorf("read-write %v, env %v", grant.ReadWrite, grant.Env)
	}
	if grant := Profile("ping", "/home/u", nil); grant.ReadWrite != nil {
		t.Errorf("ping gets %v", grant.ReadWrite)
	}
	// A SandboxProfile in the cluster wins over the built-in table.
	var cluster SandboxProfile
	cluster.Commands = []string{"claude"}
	cluster.Home.ReadOnly = []string{".config/claude"}
	cluster.Home.Placeholders = []string{".claude/.credentials.json"}
	cluster.Env = map[string]string{"ANTHROPIC_API_KEY": "gr8s-injected"}
	grant = Profile("claude", "/home/u", []SandboxProfile{cluster})
	if !reflect.DeepEqual(grant.ReadOnly, append(inHomeOf("/home/u", defaultReadOnly), "/home/u/.config/claude")) ||
		grant.ReadWrite != nil || grant.Env["ANTHROPIC_API_KEY"] != "gr8s-injected" ||
		!reflect.DeepEqual(grant.Placeholders, []string{"/home/u/.claude/.credentials.json"}) {
		t.Errorf("cluster profile gave %+v", grant)
	}
}

func TestNewPodMountsTheEgressTrustBundle(t *testing.T) {
	pod := NewPod(PodRequest{Namespace: "gr8", Node: "n", Image: "pause", Launcher: "/usr/bin/gr8",
		Command: "claude", Identity: Identity{User: "u", UID: 1000, GID: 1000}}, "x")
	var found bool
	for _, volume := range pod.Spec.Volumes {
		if volume.Projected != nil && len(volume.Projected.Sources) == 1 {
			bundle := volume.Projected.Sources[0].ClusterTrustBundle
			found = bundle != nil && *bundle.Name == TrustBundle && *bundle.Optional && bundle.Path == TrustFile
		}
	}
	if !found {
		t.Errorf("no optional %s trust bundle volume in %+v", TrustBundle, pod.Spec.Volumes)
	}
}

func TestProfilesForPrefersANamespacesOwnProfile(t *testing.T) {
	named := func(name, command string, selector *metav1.LabelSelector) NamedProfile {
		var item NamedProfile
		item.Metadata.Name = name
		item.Spec.Commands = []string{command}
		item.Spec.Env = map[string]string{"FROM": name}
		item.Spec.NamespaceSelector = selector
		return item
	}
	items := []NamedProfile{
		named("z-default", "claude", nil),
		named("a-default", "claude", nil),
		named("team", "claude", &metav1.LabelSelector{MatchLabels: map[string]string{"team": "a"}}),
		named("prod", "claude", &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "prod"}}),
	}
	from := func(profiles []SandboxProfile) []string {
		var names []string
		for _, profile := range profiles {
			names = append(names, profile.Env["FROM"])
		}
		return names
	}
	if got := from(ProfilesFor(items, "gr8", map[string]string{"team": "a"})); !reflect.DeepEqual(got, []string{"team", "a-default", "z-default"}) {
		t.Errorf("team a: %v", got)
	}
	if got := from(ProfilesFor(items, "prod", nil)); !reflect.DeepEqual(got, []string{"prod", "a-default", "z-default"}) {
		t.Errorf("prod, by its name label: %v", got)
	}
	if got := Profile("claude", "/home/u", ProfilesFor(items, "other", nil)); got.Env["FROM"] != "a-default" {
		t.Errorf("elsewhere the first unscoped profile applies, got %v", got.Env)
	}
}

func TestNewerTokensIsTheSideThatChanged(t *testing.T) {
	old := LoginTokens{AccessToken: "a1", RefreshToken: "r1", ExpiresAt: 100}
	fresh := LoginTokens{AccessToken: "a2", RefreshToken: "r2", ExpiresAt: 200}
	if got := NewerTokens(old, old, true, fresh, true); got == nil || *got != fresh {
		t.Errorf("a refresh in the sandbox must reach the host file, got %v", got)
	}
	if got := NewerTokens(old, fresh, true, old, true); got == nil || *got != fresh {
		t.Errorf("a refresh on the host must reach the Secret, got %v", got)
	}
	// Without an expiry, the side that changed still wins.
	unknown, rotated := LoginTokens{AccessToken: "a1"}, LoginTokens{AccessToken: "a2"}
	if got := NewerTokens(unknown, unknown, true, rotated, true); got == nil || *got != rotated {
		t.Errorf("a rotation without expiry was lost, got %v", got)
	}
	// Both changed: the later expiry, the Secret's on a tie.
	other := LoginTokens{AccessToken: "a3", ExpiresAt: 200}
	if got := NewerTokens(old, other, true, fresh, true); got == nil || *got != fresh {
		t.Errorf("a tie must go to the Secret, got %v", got)
	}
	if NewerTokens(old, old, true, old, true) != nil || NewerTokens(old, old, false, fresh, true) != nil ||
		NewerTokens(old, old, true, fresh, false) != nil {
		t.Error("equal or unknown copies need no sync")
	}
}

func TestDesktopForBindsOnlyTheCallersDisplayAndAudio(t *testing.T) {
	present := map[string]bool{"/run/user/1000/wayland-0": true, "/run/user/1000/pipewire-0": true,
		"/run/user/1000/pulse/native": true}
	exists := func(path string) bool { return present[path] }
	env := func(values map[string]string) func(string) string {
		return func(name string) string { return values[name] }
	}
	got := DesktopFor(env(map[string]string{"XDG_RUNTIME_DIR": "/run/user/1000", "WAYLAND_DISPLAY": "wayland-0"}),
		1000, true, true, exists)
	if !reflect.DeepEqual(got.Sockets, []string{"/run/user/1000/wayland-0", "/run/user/1000/pipewire-0", "/run/user/1000/pulse/native"}) {
		t.Errorf("sockets %v", got.Sockets)
	}
	if !reflect.DeepEqual(got.Env, []string{"WAYLAND_DISPLAY=wayland-0", "PULSE_SERVER=unix:/run/user/1000/pulse/native",
		"XDG_RUNTIME_DIR=/run/user/1000"}) {
		t.Errorf("env %v", got.Env)
	}
	// Without XDG_RUNTIME_DIR, the uid's; opted out, nothing.
	if got := DesktopFor(env(nil), 1000, true, false, exists); !reflect.DeepEqual(got.Sockets, []string{"/run/user/1000/wayland-0"}) {
		t.Errorf("display only: %v", got.Sockets)
	}
	if got := DesktopFor(env(nil), 1000, false, false, exists); got.Sockets != nil || got.Env != nil {
		t.Errorf("opted out: %+v", got)
	}
	// Nothing outside a runtime directory is bound, whatever WAYLAND_DISPLAY says.
	present["/tmp/evil"] = true
	if got := DesktopFor(env(map[string]string{"WAYLAND_DISPLAY": "/tmp/evil"}), 1000, true, false, exists); got.Sockets != nil || got.Env != nil {
		t.Errorf("bound %+v", got)
	}
}

func TestNewPodAsksForTheGPUOnlyWhenWanted(t *testing.T) {
	with := NewPod(PodRequest{Namespace: "gr8", Command: "glxgears", GPU: true}, "x")
	if quantity := with.Spec.Containers[0].Resources.Limits[GPUResource]; quantity.String() != "1" {
		t.Errorf("limits %v", with.Spec.Containers[0].Resources.Limits)
	}
	if without := NewPod(PodRequest{Namespace: "gr8", Command: "ls"}, "x"); len(without.Spec.Containers[0].Resources.Limits) != 0 {
		t.Errorf("limits %v", without.Spec.Containers[0].Resources.Limits)
	}
}

func TestSandboxResourcesAreCappedAndBurstable(t *testing.T) {
	node := corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("16"), corev1.ResourceMemory: resource.MustParse("32Gi")}
	got, err := SandboxResources(node, "", "")
	if err != nil {
		t.Fatal(err)
	}
	check := func(list corev1.ResourceList, name corev1.ResourceName, want string) {
		if quantity := list[name]; quantity.Cmp(resource.MustParse(want)) != 0 {
			t.Errorf("%s %s, want %s", name, quantity.String(), want)
		}
	}
	check(got.Requests, corev1.ResourceCPU, "1")
	check(got.Requests, corev1.ResourceMemory, "1Gi")
	check(got.Limits, corev1.ResourceCPU, "8")
	check(got.Limits, corev1.ResourceMemory, "16Gi")
	// A small node: the request never exceeds the limit.
	small, _ := SandboxResources(corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("1"),
		corev1.ResourceMemory: resource.MustParse("1Gi")}, "", "")
	check(small.Requests, corev1.ResourceCPU, "500m")
	check(small.Requests, corev1.ResourceMemory, "512Mi")
	// Given: request and limit alike.
	given, _ := SandboxResources(node, "4", "8Gi")
	check(given.Requests, corev1.ResourceCPU, "4")
	check(given.Limits, corev1.ResourceMemory, "8Gi")
	if _, err := SandboxResources(node, "lots", ""); err == nil {
		t.Error("a bad quantity was accepted")
	}
	// The GPU slot joins the limits without losing them.
	pod := NewPod(PodRequest{Namespace: "gr8", Command: "x", GPU: true, Resources: got}, "s")
	check(pod.Spec.Containers[0].Resources.Limits, corev1.ResourceMemory, "16Gi")
	check(pod.Spec.Containers[0].Resources.Limits, GPUResource, "1")
}

func inHomeOf(home string, names []string) []string {
	var paths []string
	for _, name := range names {
		paths = append(paths, filepath.Join(home, name))
	}
	return paths
}

func TestToolchainsLeaveCredentialsOut(t *testing.T) {
	for _, name := range defaultReadOnly {
		for _, secret := range []string{".cargo", ".npmrc", ".pypirc", ".local/share/uv", ".ssh", ".aws", ".config/gh", ".docker"} {
			if name == secret {
				t.Errorf("every command reads %s, which keeps credentials", name)
			}
		}
	}
	grant := Profile("claude", "/home/u", nil)
	if !reflect.DeepEqual(grant.Directories, []string{"/home/u/.claude", "/home/u/.cache/claude",
		"/home/u/.cache/claude-cli-nodejs", "/home/u/.local/state/claude"}) {
		t.Errorf("claude's directories: %v", grant.Directories)
	}
}

func TestProtectedMadeNamesOnlyNewOnes(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".envrc"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	before := protectedPresent(dir)
	if err := os.WriteFile(filepath.Join(dir, ".mcp.json"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if got := protectedMade(dir, before); !reflect.DeepEqual(got, []string{".mcp.json"}) {
		t.Errorf("made %v", got)
	}
}

func TestParsePublish(t *testing.T) {
	for spec, want := range map[string]Published{"3000": {3000, 3000}, "8080:3000": {8080, 3000}} {
		if got, err := ParsePublish(spec); err != nil || got != want {
			t.Errorf("%s: %v %v", spec, got, err)
		}
	}
	for _, bad := range []string{"", "x", "0", "70000", "80:", ":80", "1:2:3"} {
		if _, err := ParsePublish(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestAgentsAreToldTheyreSandboxed(t *testing.T) {
	got := WithAgentContext([]string{"/home/u/.local/bin/claude", "-p", "hi"})
	if len(got) != 5 || got[1] != "--append-system-prompt" || got[2] != sandboxContext || got[3] != "-p" {
		t.Errorf("claude: %q", got[:2])
	}
	for _, own := range [][]string{{"claude", "--append-system-prompt", "mine"}, {"claude", "--append-system-prompt=mine"}} {
		if got := WithAgentContext(own); !reflect.DeepEqual(got, own) {
			t.Errorf("a user's own flag was overridden: %q", got)
		}
	}
	if got := WithAgentContext([]string{"curl", "-s"}); !reflect.DeepEqual(got, []string{"curl", "-s"}) {
		t.Errorf("curl: %q", got)
	}
	for _, rule := range []string{"gr8 --allow HOST", "gr8 --undo", "--publish PORT", ".git/config", "stand-ins"} {
		if !strings.Contains(sandboxContext, rule) {
			t.Errorf("the agent isn't told about %s", rule)
		}
	}
}
