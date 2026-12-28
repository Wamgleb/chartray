package source_test

import (
	"path/filepath"
	"testing"

	chartutil "helm.sh/helm/v4/pkg/chart/v2/util"
	"helm.sh/helm/v4/pkg/cli"

	"github.com/Wamgleb/chartray/pkg/source"
)

func settings(t *testing.T) *cli.EnvSettings {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HELM_CACHE_HOME", filepath.Join(dir, "cache"))
	t.Setenv("HELM_CONFIG_HOME", filepath.Join(dir, "config"))
	t.Setenv("HELM_DATA_HOME", filepath.Join(dir, "data"))
	return cli.New()
}

func TestLoadDirectory(t *testing.T) {
	s := settings(t)
	ch, err := source.Load(filepath.Join("..", "..", "testdata", "charts", "basic"), source.Options{}, s)
	if err != nil {
		t.Fatal(err)
	}
	if ch.Kind != source.KindDirectory {
		t.Errorf("kind = %s, want directory", ch.Kind)
	}
	if ch.Chart.Metadata.Name != "basic" {
		t.Errorf("name = %s", ch.Chart.Metadata.Name)
	}
}

func TestLoadArchive(t *testing.T) {
	s := settings(t)
	dir, err := source.Load(filepath.Join("..", "..", "testdata", "charts", "parent"), source.Options{}, s)
	if err != nil {
		t.Fatal(err)
	}
	tgz, err := chartutil.Save(dir.Chart, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ch, err := source.Load(tgz, source.Options{}, s)
	if err != nil {
		t.Fatal(err)
	}
	if ch.Kind != source.KindArchive {
		t.Errorf("kind = %s, want archive", ch.Kind)
	}
	if len(ch.Chart.Dependencies()) != 1 {
		t.Errorf("dependencies = %d, want 1", len(ch.Chart.Dependencies()))
	}
}

func TestLoadMissing(t *testing.T) {
	s := settings(t)
	if _, err := source.Load("./does-not-exist", source.Options{}, s); err == nil {
		t.Fatal("expected an error for a missing path")
	}
	if _, err := source.Load("  ", source.Options{}, s); err == nil {
		t.Fatal("expected an error for an empty reference")
	}
}

func TestLoadMissingDependency(t *testing.T) {
	s := settings(t)
	_, err := source.Load(filepath.Join("..", "..", "testdata", "charts", "missing-dep"), source.Options{}, s)
	if err == nil {
		t.Fatal("expected an error for a missing dependency")
	}
}

func TestLoadLibraryChart(t *testing.T) {
	s := settings(t)
	_, err := source.Load(filepath.Join("..", "..", "testdata", "charts", "library"), source.Options{}, s)
	if err == nil {
		t.Fatal("expected an error for a library chart")
	}
}
