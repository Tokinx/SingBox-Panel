package agent

import "testing"

func TestHostSampling(t *testing.T) {
	var h hostSampler
	if h.cpu("cpu 10 0 10 80") != nil {
		t.Fatal("first sample has no rate")
	}
	if pct := h.cpu("cpu 20 0 20 150 10 0 0 0 10 0"); pct == nil || *pct != 20 {
		t.Fatalf("CPU = %v", pct)
	}
	if h.cpu("cpu 1 0 2 3") != nil {
		t.Fatal("counter reset")
	}
	dev := `lo: 5 0 0 0 0 0 0 0 9
eth0: 10 0 0 0 0 0 0 0 20
eth0.2: 10 0 0 0 0 0 0 0 20
veth123: 10 0 0 0 0 0 0 0 20
ens3: 30 0 0 0 0 0 0 0 40`
	got := networkCounters(dev, func(name string) bool { return name == "ens3" })
	if len(got) != 1 || got["ens3"].Upload != 40 || got["ens3"].Download != 30 {
		t.Fatal(got)
	}
	if got := networkCounters(dev, func(string) bool { return false }); len(got) != 2 {
		t.Fatal(got)
	}
}
