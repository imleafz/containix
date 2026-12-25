// Package metrics 提供标准库实现的轻量 Prometheus 指标登记与文本暴露。
//
// 不引入 prometheus/client_golang；只实现本仓基线所需的有界计数器、仪表与
// 直方图（不支持 summary）。指标名与标签名在构造时校验，标签值由各指标类型
// 以固定标签集合存储，帮助下游遵守低基数约束。输出遵循 Prometheus 文本暴露
// 格式（text/plain; version=0.0.4），不输出时间戳与 OpenMetrics EOF 标记。
package metrics

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

var (
	metricNamePattern = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)
	labelNamePattern  = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
)

// ValidMetricName 报告名称是否符合 Prometheus 指标名规则。
func ValidMetricName(name string) bool { return metricNamePattern.MatchString(name) }

// ValidLabelName 报告名称是否符合 Prometheus 标签名规则。
func ValidLabelName(name string) bool {
	return labelNamePattern.MatchString(name) && !strings.HasPrefix(name, "__")
}

func validateMetricMeta(name, help string, labels []string) {
	if !ValidMetricName(name) {
		panic(fmt.Sprintf("metrics: invalid metric name %q", name))
	}
	if strings.TrimSpace(help) == "" {
		panic(fmt.Sprintf("metrics: missing help for %q", name))
	}
	seen := make(map[string]bool, len(labels))
	for _, label := range labels {
		if !ValidLabelName(label) {
			panic(fmt.Sprintf("metrics: invalid label name %q on %q", label, name))
		}
		if label == "le" {
			panic(fmt.Sprintf("metrics: reserved label name le on %q", name))
		}
		if seen[label] {
			panic(fmt.Sprintf("metrics: duplicate label %q on %q", label, name))
		}
		seen[label] = true
	}
}

func validateLabelValues(name string, expected int, values []string) {
	if len(values) != expected {
		panic(fmt.Sprintf("metrics: %q expects %d label values, got %d", name, expected, len(values)))
	}
}

// seriesKey 以长度前缀编码标签值，避免分隔符冲突。
func seriesKey(values []string) string {
	var b strings.Builder
	for _, v := range values {
		b.WriteString(strconv.Itoa(len(v)))
		b.WriteByte(':')
		b.WriteString(v)
		b.WriteByte('|')
	}
	return b.String()
}

// escapeLabelValue 按 Prometheus 文本格式转义标签值。
func escapeLabelValue(v string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(v)
}

func escapeHelp(v string) string {
	return strings.NewReplacer(`\`, `\\`, "\n", `\n`).Replace(v)
}

func formatFloat(v float64) string {
	if math.IsInf(v, 1) {
		return "+Inf"
	}
	if math.IsInf(v, -1) {
		return "-Inf"
	}
	if math.IsNaN(v) {
		return "NaN"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

func formatLabels(labelNames, labelValues []string) string {
	var b strings.Builder
	for i, name := range labelNames {
		if i == 0 {
			b.WriteByte('{')
		} else {
			b.WriteByte(',')
		}
		b.WriteString(name)
		b.WriteString(`="`)
		b.WriteString(escapeLabelValue(labelValues[i]))
		b.WriteByte('"')
	}
	if len(labelNames) > 0 {
		b.WriteByte('}')
	}
	return b.String()
}

func formatSample(buf *bytes.Buffer, name, labels string, value float64) {
	buf.WriteString(name)
	buf.WriteString(labels)
	buf.WriteByte(' ')
	buf.WriteString(formatFloat(value))
	buf.WriteByte('\n')
}

func writeMeta(buf *bytes.Buffer, name, help, typ string) {
	buf.WriteString("# HELP ")
	buf.WriteString(name)
	buf.WriteByte(' ')
	buf.WriteString(escapeHelp(help))
	buf.WriteByte('\n')
	buf.WriteString("# TYPE ")
	buf.WriteString(name)
	buf.WriteByte(' ')
	buf.WriteString(typ)
	buf.WriteByte('\n')
}

type family interface {
	metricName() string
	writeExposition(buf *bytes.Buffer)
}

// Registry 保存已登记的指标家族并输出确定性文本暴露。
type Registry struct {
	mu       sync.RWMutex
	families map[string]family
}

// NewRegistry 构造空指标登记表。
func NewRegistry() *Registry {
	return &Registry{families: make(map[string]family)}
}

// Register 登记指标家族；名称非法或重复时返回错误。
func (r *Registry) Register(f family) error {
	if f == nil {
		return errors.New("metrics: nil metric")
	}
	name := f.metricName()
	if !ValidMetricName(name) {
		return fmt.Errorf("metrics: invalid metric name %q", name)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.families[name]; exists {
		return fmt.Errorf("metrics: duplicate metric %q", name)
	}
	r.families[name] = f
	return nil
}

// MustRegister 登记指标家族，重复或非法时 panic（仅用于启动期常量登记）。
func (r *Registry) MustRegister(f family) {
	if err := r.Register(f); err != nil {
		panic(err)
	}
}

// Write 将全部指标按名称升序写成 Prometheus 文本格式。
func (r *Registry) Write(w io.Writer) error {
	if w == nil {
		return errors.New("metrics: nil writer")
	}
	var buf bytes.Buffer
	r.mu.RLock()
	names := make([]string, 0, len(r.families))
	for name := range r.families {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		r.families[name].writeExposition(&buf)
	}
	r.mu.RUnlock()
	_, err := w.Write(buf.Bytes())
	return err
}

// Expose 返回文本暴露内容（测试与端点使用）。
func (r *Registry) Expose() string {
	var buf bytes.Buffer
	_ = r.Write(&buf)
	return buf.String()
}

// Counter 是无标签单调递增计数器。
type Counter struct {
	mu    sync.Mutex
	name  string
	help  string
	value float64
}

// NewCounter 构造无标签计数器。
func NewCounter(name, help string) *Counter {
	validateMetricMeta(name, help, nil)
	return &Counter{name: name, help: help}
}

func (c *Counter) metricName() string { return c.name }

// Inc 加 1。
func (c *Counter) Inc() { c.Add(1) }

// Add 增加非负值；负值忽略以保持单调性。
func (c *Counter) Add(v float64) {
	if v < 0 || math.IsNaN(v) {
		return
	}
	c.mu.Lock()
	c.value += v
	c.mu.Unlock()
}

// Value 返回当前值。
func (c *Counter) Value() float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.value
}

func (c *Counter) writeExposition(buf *bytes.Buffer) {
	writeMeta(buf, c.name, c.help, "counter")
	c.mu.Lock()
	v := c.value
	c.mu.Unlock()
	formatSample(buf, c.name, "", v)
}

// Gauge 是无标签可增可减仪表。
type Gauge struct {
	mu    sync.Mutex
	name  string
	help  string
	value float64
}

// NewGauge 构造无标签仪表。
func NewGauge(name, help string) *Gauge {
	validateMetricMeta(name, help, nil)
	return &Gauge{name: name, help: help}
}

func (g *Gauge) metricName() string { return g.name }

// Inc 加 1。
func (g *Gauge) Inc() { g.Add(1) }

// Dec 减 1。
func (g *Gauge) Dec() { g.Add(-1) }

// Add 增加指定值（必须有限）。
func (g *Gauge) Add(v float64) {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return
	}
	g.mu.Lock()
	g.value += v
	g.mu.Unlock()
}

// Set 设置当前值（必须有限）。
func (g *Gauge) Set(v float64) {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return
	}
	g.mu.Lock()
	g.value = v
	g.mu.Unlock()
}

// Value 返回当前值。
func (g *Gauge) Value() float64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.value
}

func (g *Gauge) writeExposition(buf *bytes.Buffer) {
	writeMeta(buf, g.name, g.help, "gauge")
	g.mu.Lock()
	v := g.value
	g.mu.Unlock()
	formatSample(buf, g.name, "", v)
}

type counterSeries struct {
	labels []string
	value  float64
}

// CounterVec 是带固定标签集合的计数器。
type CounterVec struct {
	mu         sync.Mutex
	name       string
	help       string
	labelNames []string
	series     map[string]*counterSeries
}

// NewCounterVec 构造带标签计数器。
func NewCounterVec(name, help string, labels []string) *CounterVec {
	validateMetricMeta(name, help, labels)
	return &CounterVec{
		name:       name,
		help:       help,
		labelNames: append([]string(nil), labels...),
		series:     make(map[string]*counterSeries),
	}
}

func (c *CounterVec) metricName() string { return c.name }

// Inc 对应标签值加 1。
func (c *CounterVec) Inc(labelValues ...string) { c.Add(labelValues, 1) }

// Add 对应标签值增加非负值；负值忽略。
func (c *CounterVec) Add(labelValues []string, v float64) {
	validateLabelValues(c.name, len(c.labelNames), labelValues)
	if v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
		return
	}
	key := seriesKey(labelValues)
	c.mu.Lock()
	s, ok := c.series[key]
	if !ok {
		s = &counterSeries{labels: append([]string(nil), labelValues...)}
		c.series[key] = s
	}
	s.value += v
	c.mu.Unlock()
}

// Ensure 预初始化零值序列。
func (c *CounterVec) Ensure(labelValues ...string) {
	validateLabelValues(c.name, len(c.labelNames), labelValues)
	key := seriesKey(labelValues)
	c.mu.Lock()
	if _, ok := c.series[key]; !ok {
		c.series[key] = &counterSeries{labels: append([]string(nil), labelValues...)}
	}
	c.mu.Unlock()
}

// Value 返回指定标签值当前计数（不存在为 0）。
func (c *CounterVec) Value(labelValues ...string) float64 {
	validateLabelValues(c.name, len(c.labelNames), labelValues)
	c.mu.Lock()
	defer c.mu.Unlock()
	if s, ok := c.series[seriesKey(labelValues)]; ok {
		return s.value
	}
	return 0
}

func (c *CounterVec) writeExposition(buf *bytes.Buffer) {
	c.mu.Lock()
	if len(c.series) == 0 {
		c.mu.Unlock()
		return
	}
	writeMeta(buf, c.name, c.help, "counter")
	list := make([]*counterSeries, 0, len(c.series))
	for _, s := range c.series {
		list = append(list, s)
	}
	snap := make([]counterSeries, len(list))
	for i, s := range list {
		snap[i] = counterSeries{labels: append([]string(nil), s.labels...), value: s.value}
	}
	c.mu.Unlock()
	sort.Slice(snap, func(i, j int) bool {
		return lessLabelValues(snap[i].labels, snap[j].labels)
	})
	for _, s := range snap {
		formatSample(buf, c.name, formatLabels(c.labelNames, s.labels), s.value)
	}
}

func lessLabelValues(a, b []string) bool {
	for i := range a {
		if i >= len(b) {
			return false
		}
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return len(a) < len(b)
}

type gaugeSeries struct {
	labels []string
	value  float64
}

// GaugeVec 是带固定标签集合的可增可减仪表。
type GaugeVec struct {
	mu         sync.Mutex
	name       string
	help       string
	labelNames []string
	series     map[string]*gaugeSeries
}

// NewGaugeVec 构造带标签仪表。
func NewGaugeVec(name, help string, labels []string) *GaugeVec {
	validateMetricMeta(name, help, labels)
	return &GaugeVec{
		name:       name,
		help:       help,
		labelNames: append([]string(nil), labels...),
		series:     make(map[string]*gaugeSeries),
	}
}

func (g *GaugeVec) metricName() string { return g.name }

// Inc 对应标签值加 1。
func (g *GaugeVec) Inc(labelValues ...string) { g.Add(labelValues, 1) }

// Dec 对应标签值减 1。
func (g *GaugeVec) Dec(labelValues ...string) { g.Add(labelValues, -1) }

// Add 对应标签值增加指定有限值。
func (g *GaugeVec) Add(labelValues []string, v float64) {
	validateLabelValues(g.name, len(g.labelNames), labelValues)
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return
	}
	key := seriesKey(labelValues)
	g.mu.Lock()
	s, ok := g.series[key]
	if !ok {
		s = &gaugeSeries{labels: append([]string(nil), labelValues...)}
		g.series[key] = s
	}
	s.value += v
	g.mu.Unlock()
}

// Set 设置对应标签值（必须有限）。
func (g *GaugeVec) Set(v float64, labelValues ...string) {
	validateLabelValues(g.name, len(g.labelNames), labelValues)
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return
	}
	key := seriesKey(labelValues)
	g.mu.Lock()
	s, ok := g.series[key]
	if !ok {
		s = &gaugeSeries{labels: append([]string(nil), labelValues...)}
		g.series[key] = s
	}
	s.value = v
	g.mu.Unlock()
}

// Ensure 预初始化零值序列。
func (g *GaugeVec) Ensure(labelValues ...string) {
	g.Set(0, labelValues...)
}

// Value 返回指定标签值当前值。
func (g *GaugeVec) Value(labelValues ...string) float64 {
	validateLabelValues(g.name, len(g.labelNames), labelValues)
	g.mu.Lock()
	defer g.mu.Unlock()
	if s, ok := g.series[seriesKey(labelValues)]; ok {
		return s.value
	}
	return 0
}

func (g *GaugeVec) writeExposition(buf *bytes.Buffer) {
	g.mu.Lock()
	if len(g.series) == 0 {
		g.mu.Unlock()
		return
	}
	writeMeta(buf, g.name, g.help, "gauge")
	snap := make([]gaugeSeries, 0, len(g.series))
	for _, s := range g.series {
		snap = append(snap, gaugeSeries{labels: append([]string(nil), s.labels...), value: s.value})
	}
	g.mu.Unlock()
	sort.Slice(snap, func(i, j int) bool {
		return lessLabelValues(snap[i].labels, snap[j].labels)
	})
	for _, s := range snap {
		formatSample(buf, g.name, formatLabels(g.labelNames, s.labels), s.value)
	}
}

type histogramSeries struct {
	labels       []string
	buckets      []uint64
	sum          float64
	observations uint64
}

// HistogramVec 是带固定标签集合与固定桶边界的直方图。
type HistogramVec struct {
	mu         sync.Mutex
	name       string
	help       string
	labelNames []string
	buckets    []float64
	series     map[string]*histogramSeries
}

// NewHistogramVec 构造带标签直方图；桶边界必须严格升序且有限。
func NewHistogramVec(name, help string, labels []string, buckets []float64) *HistogramVec {
	validateMetricMeta(name, help, labels)
	if len(buckets) == 0 {
		panic(fmt.Sprintf("metrics: histogram %q requires buckets", name))
	}
	prev := 0.0
	for i, b := range buckets {
		if math.IsNaN(b) || math.IsInf(b, 0) || b <= prev || (i > 0 && b <= buckets[i-1]) {
			panic(fmt.Sprintf("metrics: histogram %q buckets must be finite and strictly increasing", name))
		}
		prev = b
	}
	return &HistogramVec{
		name:       name,
		help:       help,
		labelNames: append([]string(nil), labels...),
		buckets:    append([]float64(nil), buckets...),
		series:     make(map[string]*histogramSeries),
	}
}

func (h *HistogramVec) metricName() string { return h.name }

// Observe 为指定标签值记录一次观测（必须有限，负值忽略）。
func (h *HistogramVec) Observe(labelValues []string, v float64) {
	validateLabelValues(h.name, len(h.labelNames), labelValues)
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return
	}
	key := seriesKey(labelValues)
	h.mu.Lock()
	s, ok := h.series[key]
	if !ok {
		s = &histogramSeries{
			labels:  append([]string(nil), labelValues...),
			buckets: make([]uint64, len(h.buckets)),
		}
		h.series[key] = s
	}
	idx := len(h.buckets)
	for i, upper := range h.buckets {
		if v <= upper {
			idx = i
			break
		}
	}
	if idx < len(h.buckets) {
		s.buckets[idx]++
	}
	s.sum += v
	s.observations++
	h.mu.Unlock()
}

// Ensure 预初始化零观测序列，使固定标签家族在首次观测前可见。
func (h *HistogramVec) Ensure(labelValues ...string) {
	validateLabelValues(h.name, len(h.labelNames), labelValues)
	key := seriesKey(labelValues)
	h.mu.Lock()
	if _, ok := h.series[key]; !ok {
		h.series[key] = &histogramSeries{
			labels:  append([]string(nil), labelValues...),
			buckets: make([]uint64, len(h.buckets)),
		}
	}
	h.mu.Unlock()
}

// Count 返回指定标签值观测次数。
func (h *HistogramVec) Count(labelValues ...string) uint64 {
	validateLabelValues(h.name, len(h.labelNames), labelValues)
	h.mu.Lock()
	defer h.mu.Unlock()
	if s, ok := h.series[seriesKey(labelValues)]; ok {
		return s.observations
	}
	return 0
}

func (h *HistogramVec) writeExposition(buf *bytes.Buffer) {
	h.mu.Lock()
	if len(h.series) == 0 {
		h.mu.Unlock()
		return
	}
	writeMeta(buf, h.name, h.help, "histogram")
	snap := make([]histogramSeries, 0, len(h.series))
	for _, s := range h.series {
		snap = append(snap, histogramSeries{
			labels:       append([]string(nil), s.labels...),
			buckets:      append([]uint64(nil), s.buckets...),
			sum:          s.sum,
			observations: s.observations,
		})
	}
	h.mu.Unlock()
	sort.Slice(snap, func(i, j int) bool {
		return lessLabelValues(snap[i].labels, snap[j].labels)
	})
	for _, s := range snap {
		var cumulative uint64
		for i, upper := range h.buckets {
			cumulative += s.buckets[i]
			labels := append(append([]string(nil), s.labels...), formatFloat(upper))
			names := append(append([]string(nil), h.labelNames...), "le")
			formatSample(buf, h.name+"_bucket", formatLabels(names, labels), float64(cumulative))
		}
		infLabels := append(append([]string(nil), s.labels...), "+Inf")
		infNames := append(append([]string(nil), h.labelNames...), "le")
		formatSample(buf, h.name+"_bucket", formatLabels(infNames, infLabels), float64(s.observations))
		formatSample(buf, h.name+"_sum", formatLabels(h.labelNames, s.labels), s.sum)
		formatSample(buf, h.name+"_count", formatLabels(h.labelNames, s.labels), float64(s.observations))
	}
}
