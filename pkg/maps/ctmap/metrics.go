// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package ctmap

import (
	"fmt"
	"log/slog"

	"github.com/cilium/cilium/pkg/bpf"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/maps/nat"
	"github.com/cilium/cilium/pkg/metrics"
	"github.com/cilium/cilium/pkg/u8proto"
)

type gcStats struct {
	logger *slog.Logger

	*bpf.DumpStats

	// alive is the number of scanned entries that are still alive.
	alive gcEntryTypes

	// deleted is the number of keys deleted
	deleted gcEntryTypes

	// entries that where marked for deletion but skipped (i.e. due to
	// LRU evictions, etc).
	skipped uint32

	// family is the address family
	family gcFamily

	// mapName is the name of the map
	mapName string

	// proto is the L4 protocol
	proto gcProtocol

	// dumpError records any error that occurred during the dump.
	dumpError error
}

type gcEntryType struct {
	ingress uint32
	egress  uint32
	service uint32
	related uint32
}

func (g gcEntryType) total() uint32 {
	return g.ingress + g.egress + g.service
}

type gcEntryTypes map[u8proto.U8proto]*gcEntryType

func (g gcEntryTypes) get(proto u8proto.U8proto) *gcEntryType {
	e, ok := g[proto]
	if !ok {
		e = &gcEntryType{}
		g[proto] = e
	}
	return e
}

func (g gcEntryTypes) total() uint32 {
	var total uint32
	for _, e := range g {
		total += e.total()
	}
	return total
}

type gcFamily int

const (
	gcFamilyIPv4 gcFamily = iota
	gcFamilyIPv6
)

func (g gcFamily) String() string {
	switch g {
	case gcFamilyIPv4:
		return "ipv4"
	case gcFamilyIPv6:
		return "ipv6"
	default:
		return "unknown"
	}
}

type gcProtocol int

const (
	gcProtocolAny gcProtocol = iota
	gcProtocolTCP
)

func (g gcProtocol) String() string {
	switch g {
	case gcProtocolAny:
		return "non-TCP"
	case gcProtocolTCP:
		return "TCP"
	default:
		return fmt.Sprintf("unknown (%d)", int(g))
	}
}

func statStartGc(m *Map) gcStats {
	result := gcStats{
		logger:    m.Logger,
		alive:     gcEntryTypes{},
		deleted:   gcEntryTypes{},
		mapName:   m.Name(),
		DumpStats: bpf.NewDumpStats(&m.Map),
	}
	if m.mapType.isIPv6() {
		result.family = gcFamilyIPv6
	} else {
		result.family = gcFamilyIPv4
	}
	if m.mapType.isTCP() {
		result.proto = gcProtocolTCP
	} else {
		result.proto = gcProtocolAny
	}

	for _, p := range u8proto.ProtoIDs {
		if (p == u8proto.TCP) != (result.proto == gcProtocolTCP) {
			continue
		}

		if (result.family != gcFamilyIPv4) && (p == u8proto.ICMP || p == u8proto.IGMP) {
			continue
		}

		if (result.family != gcFamilyIPv6) && (p == u8proto.ICMPv6) {
			continue
		}

		result.alive.get(p)
		result.deleted.get(p)
	}

	result.DumpStats.Start()
	return result
}

func (s *gcStats) protocols() []u8proto.U8proto {
	protos := make([]u8proto.U8proto, 0, len(s.alive))
	for proto := range s.alive {
		protos = append(protos, proto)
	}
	for proto := range s.deleted {
		if _, ok := s.alive[proto]; !ok {
			protos = append(protos, proto)
		}
	}
	return protos
}

func setConntrackGCSize(family string, mapName string, proto u8proto.U8proto, status string, entries *gcEntryType) {
	if entries == nil {
		entries = &gcEntryType{}
	}
	protocol := proto.String()
	metrics.ConntrackGCSize.WithLabelValues(family, mapName, protocol, status, metricsTypeIngress).Set(float64(entries.ingress))
	metrics.ConntrackGCSize.WithLabelValues(family, mapName, protocol, status, metricsTypeEgress).Set(float64(entries.egress))
	metrics.ConntrackGCSize.WithLabelValues(family, mapName, protocol, status, metricsTypeService).Set(float64(entries.service))
	metrics.ConntrackGCSize.WithLabelValues(family, mapName, protocol, status, metricsTypeRelated).Set(float64(entries.related))
}

func (s *gcStats) finish() {
	s.DumpStats.Finish()
	duration := s.Duration()
	family := s.family.String()
	switch s.family {
	case gcFamilyIPv6:
		metrics.ConntrackDumpResets.With(labelIPv6CTDumpInterrupts).Add(float64(s.Interrupted))
	case gcFamilyIPv4:
		metrics.ConntrackDumpResets.With(labelIPv4CTDumpInterrupts).Add(float64(s.Interrupted))
	}
	proto := s.proto.String()

	var status string
	if s.Completed {
		status = "completed"
		for _, p := range s.protocols() {
			setConntrackGCSize(family, s.mapName, p, metricsAlive, s.alive[p])
			setConntrackGCSize(family, s.mapName, p, metricsDeleted, s.deleted[p])
		}
	} else {
		status = "uncompleted"
		scopedLog := s.logger.With(
			logfields.Interrupted, s.Interrupted,
		)
		if s.dumpError != nil {
			scopedLog = scopedLog.With(
				logfields.Error, s.dumpError,
			)
		}
		scopedLog.Warn("Garbage collection CT map failed to finish",
			logfields.Family, family,
			logfields.Protocol, proto,
		)
	}

	metrics.ConntrackGCRuns.WithLabelValues(family, proto, status).Inc()
	metrics.ConntrackGCDuration.WithLabelValues(family, proto, status).Observe(duration.Seconds())
	metrics.ConntrackGCKeyFallbacks.WithLabelValues(family, proto).Add(float64(s.KeyFallback))
}

type NatGCStats struct {
	*bpf.DumpStats

	// family is the address family
	Family    gcFamily
	ClusterID uint32

	IngressAlive   uint32
	IngressDeleted uint32
	EgressDeleted  uint32
	EgressAlive    uint32
}

func newNatGCStats(m *nat.Map, family gcFamily, clusterID uint32) NatGCStats {
	return NatGCStats{
		DumpStats: m.DumpStats(),
		Family:    family,
		ClusterID: clusterID,
	}
}

func (s *NatGCStats) finish() {
	family := s.Family.String()
	metrics.NatGCSize.WithLabelValues(family, metricsIngress, metricsAlive).Set(float64(s.IngressAlive))
	metrics.NatGCSize.WithLabelValues(family, metricsIngress, metricsDeleted).Set(float64(s.IngressDeleted))
	metrics.NatGCSize.WithLabelValues(family, metricsEgress, metricsAlive).Set(float64(s.EgressAlive))
	metrics.NatGCSize.WithLabelValues(family, metricsEgress, metricsDeleted).Set(float64(s.EgressDeleted))
}
