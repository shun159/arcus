module github.com/shun159/arcus

go 1.25.3

require (
	github.com/cilium/ebpf v0.20.1-0.20251204155832-f150ced93791
	github.com/pkg/errors v0.9.1
	github.com/shun159/scx_go_utils v0.0.0-20241228162204-517462828ab9
	github.com/sirupsen/logrus v1.9.3
)

require (
	github.com/godbus/dbus/v5 v5.1.0 // indirect
	golang.org/x/sys v0.38.0 // indirect
)

tool github.com/cilium/ebpf/cmd/bpf2go
