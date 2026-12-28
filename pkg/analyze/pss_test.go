package analyze

import (
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/Wamgleb/chartray/pkg/graph"
	"github.com/Wamgleb/chartray/pkg/render"
)

func tpl(t *testing.T, spec string) graph.Template {
	t.Helper()
	var raw map[string]any
	if err := yaml.Unmarshal([]byte("kind: Pod\nmetadata: {name: p}\nspec:\n"+spec), &raw); err != nil {
		t.Fatal(err)
	}
	tp, ok := graph.PodTemplate(&render.Object{Kind: "Pod", Raw: raw})
	if !ok {
		t.Fatal("no template")
	}
	return tp
}

func TestPSSLevels(t *testing.T) {
	restricted := `
  securityContext: {runAsNonRoot: true, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: c
      securityContext:
        allowPrivilegeEscalation: false
        capabilities: {drop: [ALL], add: [NET_BIND_SERVICE]}
  volumes:
    - {name: v, emptyDir: {}}`
	if got := EvaluatePSS(tpl(t, restricted)); got.Level != PSSRestricted {
		t.Errorf("restricted spec = %+v", got)
	}

	baseline := `
  containers:
    - name: c
      securityContext: {capabilities: {add: [CHOWN]}}
  volumes:
    - {name: v, nfs: {server: x, path: /}}`
	got := EvaluatePSS(tpl(t, baseline))
	if got.Level != PSSBaseline || len(got.Baseline) != 0 {
		t.Fatalf("baseline spec = %+v", got)
	}
	joined := strings.Join(got.Restricted, "\n")
	for _, want := range []string{"adds capability CHOWN", "volume v of type nfs", "runAsNonRoot not true", "seccompProfile not RuntimeDefault"} {
		if !strings.Contains(joined, want) {
			t.Errorf("restricted violations miss %q: %v", want, got.Restricted)
		}
	}

	privileged := `
  hostNetwork: true
  securityContext: {sysctls: [{name: kernel.msgmax, value: "1"}]}
  containers:
    - name: c
      securityContext: {privileged: true, capabilities: {add: [SYS_ADMIN]}, procMount: Unmasked, seLinuxOptions: {type: spc_t}}
      ports: [{containerPort: 80, hostPort: 80}]
  volumes:
    - {name: h, hostPath: {path: /}}`
	got = EvaluatePSS(tpl(t, privileged))
	if got.Level != PSSPrivileged {
		t.Fatalf("privileged spec = %+v", got)
	}
	joined = strings.Join(got.Baseline, "\n")
	for _, want := range []string{"hostNetwork", "unsafe sysctl kernel.msgmax", "privileged", "SYS_ADMIN", "procMount Unmasked", "SELinux type spc_t", "hostPort 80", "hostPath volume h"} {
		if !strings.Contains(joined, want) {
			t.Errorf("baseline violations miss %q: %v", want, got.Baseline)
		}
	}
}
