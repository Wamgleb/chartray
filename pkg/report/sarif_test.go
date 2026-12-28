package report

import "testing"

func TestTemplateURI(t *testing.T) {
	cases := []struct{ base, tpl, want string }{
		{"", "app/templates/x.yaml", "app/templates/x.yaml"},
		{"charts/app", "app/templates/x.yaml", "charts/app/templates/x.yaml"},
		{"charts/app", "app/charts/redis/templates/s.yaml", "charts/app/charts/redis/templates/s.yaml"},
		{".", "app/templates/x.yaml", "templates/x.yaml"},
		{"charts/app", "", "Chart.yaml"},
	}
	for _, c := range cases {
		if got := templateURI(c.base, c.tpl); got != c.want {
			t.Errorf("templateURI(%q, %q) = %q, want %q", c.base, c.tpl, got, c.want)
		}
	}
}

func TestRuleName(t *testing.T) {
	if got := ruleName("Service is exposed outside the cluster"); got != "ServiceIsExposedOutsideTheCluster" {
		t.Error(got)
	}
	if got := ruleName("Container runs as root (UID 0)"); got != "ContainerRunsAsRootUID0" {
		t.Error(got)
	}
}
