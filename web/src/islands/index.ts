// 岛的静态加载映射（封闭清单）。禁止由 URL/属性/用户输入决定 import 路径；
// esbuild --splitting 为每个岛生成内容哈希分块。
// terminal（xterm 6.0.0）因严格 CSP 准入未满足而刻意不在此表：
// 见 docs/zh-CN/specs/web-ui-conventions.md §5.4 与 ADR 0028。
import type { IslandLoader } from "./types";

export const islandLoaders: Readonly<Record<string, IslandLoader>> = Object.freeze({
  chart: () => import("./chart"),
  "yaml-editor": () => import("./yaml-editor"),
  upload: () => import("./upload"),
});

// 返回静态映射中的加载函数（由运行时调用并 await），未知岛返回 null。
export function loadIsland(name: string): IslandLoader | null {
  if (!Object.prototype.hasOwnProperty.call(islandLoaders, name)) return null;
  return islandLoaders[name];
}

export function isKnownIsland(name: string): boolean {
  return Object.prototype.hasOwnProperty.call(islandLoaders, name);
}
