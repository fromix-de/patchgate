package report

import "testing"

func TestBaseline(t *testing.T) {
	table, err := Baseline()
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, module := range table.Modules {
		count += len(module.Requirements)
	}
	if count < 40 {
		t.Errorf("%d requirements", count)
	}
}
