// 示例图表岛：仅用 SVG DOM 属性与 CSS 类渲染柱状图（无内联样式/无 <style> 注入），
// 支持 mount/update/destroy 与 containix-chart-select 事件。
import type { IslandContext, IslandHandle } from "./types";

const SVG_NS = "http://www.w3.org/2000/svg";
const MAX_VALUES = 32;

interface ChartProps {
  label: string;
  values: number[];
}

function parseChartProps(props: unknown): ChartProps {
  if (!props || typeof props !== "object" || Array.isArray(props)) throw new Error("invalid chart props");
  const record = props as Record<string, unknown>;
  const rawValues = record.values;
  if (!Array.isArray(rawValues) || rawValues.length === 0 || rawValues.length > MAX_VALUES) {
    throw new Error("invalid chart values");
  }
  const values: number[] = [];
  for (const raw of rawValues) {
    if (typeof raw !== "number" || !Number.isFinite(raw) || raw < 0) throw new Error("invalid chart value");
    values.push(raw);
  }
  const label = typeof record.label === "string" ? record.label.slice(0, 120) : "";
  return { label, values };
}

function svgEl<K extends keyof SVGElementTagNameMap>(name: K): SVGElementTagNameMap[K] {
  return document.createElementNS(SVG_NS, name);
}

export function mount(root: HTMLElement, ctx: IslandContext): IslandHandle {
  let current = parseChartProps(ctx.props);
  const figure = document.createElement("figure");
  figure.className = "cx-chart";
  const figcaption = document.createElement("figcaption");
  figcaption.className = "cx-chart-caption";
  const svg = svgEl("svg");
  svg.setAttribute("class", "cx-chart-svg");
  svg.setAttribute("viewBox", "0 0 320 160");
  svg.setAttribute("role", "group");
  svg.setAttribute("preserveAspectRatio", "xMidYMid meet");

  function draw(props: ChartProps): void {
    figure.dataset.chartLabel = props.label;
    figcaption.textContent = props.label;
    svg.replaceChildren();
    if (props.label) svg.setAttribute("aria-label", props.label);
    else svg.removeAttribute("aria-label");
    const max = Math.max(...props.values, 1);
    const gap = 8;
    const plotWidth = 300;
    const barWidth = Math.max(4, (plotWidth - gap * (props.values.length - 1)) / props.values.length);
    const baseline = svgEl("line");
    baseline.setAttribute("x1", "10");
    baseline.setAttribute("y1", "140");
    baseline.setAttribute("x2", "310");
    baseline.setAttribute("y2", "140");
    baseline.setAttribute("class", "cx-chart-axis");
    svg.appendChild(baseline);
    props.values.forEach((value, index) => {
      const height = Math.max(2, Math.round((value / max) * 120));
      const x = Math.round(10 + index * (barWidth + gap));
      const y = 140 - height;
      const rect = svgEl("rect");
      rect.setAttribute("x", String(x));
      rect.setAttribute("y", String(y));
      rect.setAttribute("width", String(Math.round(barWidth)));
      rect.setAttribute("height", String(height));
      rect.setAttribute("rx", "3");
      rect.setAttribute("class", "cx-chart-bar");
      rect.setAttribute("tabindex", "0");
      rect.setAttribute("role", "button");
      rect.setAttribute("data-index", String(index));
      rect.setAttribute("data-value", String(value));
      const aria = props.label ? `${props.label} ${index + 1}: ${value}` : `${index + 1}: ${value}`;
      rect.setAttribute("aria-label", aria);
      const activate = () => {
        ctx.emit("containix-chart-select", { index, value });
      };
      rect.addEventListener("click", activate, { signal: ctx.signal });
      rect.addEventListener(
        "keydown",
        (event) => {
          if (event.key === "Enter" || event.key === " ") {
            event.preventDefault();
            activate();
          }
        },
        { signal: ctx.signal },
      );
      svg.appendChild(rect);
    });
  }

  draw(current);
  figure.append(figcaption, svg);
  root.replaceChildren(figure);

  return {
    update(props) {
      current = parseChartProps(props);
      draw(current);
    },
    destroy() {
      root.replaceChildren();
    },
  };
}
